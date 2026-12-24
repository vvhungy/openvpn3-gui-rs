//! Session lifecycle signal handler
//!
//! Owns the `SessionManagerEvent` loop that reacts to sessions being
//! created and destroyed.  StatusChange is handled in `status_handler`.
//!
//! No testable pure surface — async D-Bus signal loop + side effects.

use futures::StreamExt;
use tracing::{info, warn};
use zbus::proxy::CacheProperties;

use crate::dbus::{
    session::{SessionManagerProxy, SessionProxy},
    types::{SessionManagerEventType, SessionStatus, StatusMajor, StatusMinor},
};
use crate::tray::{SessionInfo, VpnTray};

/// Handles a newly created session: enables log forwarding and adds it to the tray.
async fn handle_session_created(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    session_path: &str,
) -> anyhow::Result<()> {
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;

    if let Err(e) = session.LogForward(true).await {
        warn!("LogForward for {}: {}", session_path, e);
    }

    let config_name = session
        .config_name()
        .await
        .unwrap_or_else(|_| crate::tray::FALLBACK_NAME.to_string());
    let config_path = session
        .config_path()
        .await
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let (major, minor, message) = session.status().await.unwrap_or((0, 0, String::new()));

    info!("SessCreated: '{}' at {}", config_name, session_path);

    let sp = session_path.to_string();
    tray.update(move |t| {
        t.sessions
            .entry(sp.clone())
            .and_modify(|e| {
                // Update placeholder inserted by a StatusChange that arrived before SessCreated
                if e.config_path.is_empty() {
                    e.config_path = config_path.clone();
                    e.config_name = config_name.clone();
                }
            })
            .or_insert_with(|| SessionInfo {
                session_path: sp.clone(),
                config_path,
                config_name,
                status: SessionStatus::new(major, minor, message),
                connected_at: None,
                bytes_in: 0,
                bytes_out: 0,
                last_bytes_in: 0,
                last_bytes_out: 0,
                idle_started_at: None,
                idle_since: None,
                kill_switch_active: false,
            });
    });

    Ok(())
}

/// Attach D-Bus signal handlers for session lifecycle and status changes.
pub(crate) async fn setup_signal_handlers(
    dbus: &zbus::Connection,
    tray: ksni::blocking::Handle<VpnTray>,
    action_tx: crate::tray::ActionSender,
) -> anyhow::Result<()> {
    let session_manager = SessionManagerProxy::builder(dbus)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;

    // --- SessionManagerEvent (session created / destroyed) ---
    // Subscribe once up front so a dead sessionmgr surfaces as a startup error
    // rather than a silently missing watcher; the spawned loop re-subscribes on
    // its own after that.
    let session_events = session_manager.receive_SessionManagerEvent().await?;
    let tray_for_session = tray.clone();
    let action_tx_for_session = action_tx.clone();
    let dbus_for_session = dbus.clone();
    glib::spawn_future_local(async move {
        watch_session_manager_events(
            session_manager,
            session_events,
            dbus_for_session,
            tray_for_session,
            action_tx_for_session,
        )
        .await;
    });

    super::status_handler::setup_status_handler(dbus, &tray).await?;

    Ok(())
}

/// Drain `SessionManagerEvent` forever, re-subscribing whenever the stream ends.
///
/// The stream terminates when sessionmgr exits or the bus drops the match rule.
/// Draining it once and returning left the app blind to every later
/// SessCreated/SessDestroyed for the rest of the process lifetime: destroyed
/// sessions stayed in the tray and their kill-switch rules were never released.
/// Re-arm instead, with exponential backoff (capped at 30s) so a permanently
/// absent service doesn't spin.
///
/// `initial` is the subscription taken by the caller, so a dead sessionmgr fails
/// startup loudly instead of only appearing in this loop's logs.
/// Impure (D-Bus + spawned futures); no unit-test surface.
async fn watch_session_manager_events(
    session_manager: SessionManagerProxy<'static>,
    initial: crate::dbus::session::SessionManagerEventStream,
    dbus: zbus::Connection,
    tray: ksni::blocking::Handle<VpnTray>,
    action_tx: crate::tray::ActionSender,
) {
    let mut pending = Some(initial);
    let mut backoff_secs = 1u32;
    loop {
        let mut stream = match pending.take() {
            Some(s) => s,
            None => match session_manager.receive_SessionManagerEvent().await {
                Ok(s) => {
                    info!("Re-subscribed to SessionManagerEvent");
                    backoff_secs = 1;
                    s
                }
                Err(e) => {
                    warn!(
                        "Re-subscribe to SessionManagerEvent failed: {}; retrying in {}s",
                        e, backoff_secs
                    );
                    glib::timeout_future_seconds(backoff_secs).await;
                    backoff_secs = (backoff_secs * 2).min(30);
                    continue;
                }
            },
        };
        while let Some(signal) = stream.next().await {
            match signal.args() {
                Ok(args) => dispatch_session_manager_event(
                    &dbus,
                    &tray,
                    &action_tx,
                    args.event_type,
                    args.session_path.as_str().to_string(),
                ),
                Err(e) => warn!("Failed to parse SessionManagerEvent: {}", e),
            }
        }
        warn!("SessionManagerEvent stream ended; re-subscribing");
        glib::timeout_future_seconds(backoff_secs).await;
    }
}

/// Route one decoded `SessionManagerEvent` to its lifecycle handler.
/// Impure (spawned futures, tray mutation); no unit-test surface.
fn dispatch_session_manager_event(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &crate::tray::ActionSender,
    event_type: u16,
    session_path: String,
) {
    info!(
        "SessionManagerEvent: type={}, path={}",
        event_type, session_path
    );
    if event_type == SessionManagerEventType::SessCreated as u16 {
        let dbus = dbus.clone();
        let tray = tray.clone();
        glib::spawn_future_local(async move {
            if let Err(e) = handle_session_created(&dbus, &tray, &session_path).await {
                warn!("SessCreated handler error for {}: {}", session_path, e);
            }
        });
    } else if event_type == SessionManagerEventType::SessDestroyed as u16 {
        handle_session_destroyed(dbus, tray, action_tx, session_path);
    }
}

/// What the kill-switch teardown path should do when a protected session is
/// destroyed. The helper's kill-switch is a *single global nft table* bound to
/// one tunnel interface (`AddRules` replaces it wholesale), so tearing it down
/// on any disconnect strips protection from every *other* still-connected
/// session — and even leaving it in place would keep the table bound to the
/// dying interface. The correct response depends on whether a protected
/// survivor remains.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum KillSwitchTeardown {
    /// No protected session remains — release rules + bypass and clear all flags.
    Full,
    /// Another kill-switch-active session is still connected — leave the rules
    /// up, clear only the destroyed session's flag, and rebind the global table
    /// to the survivor at `session_path`.
    RebindTo { session_path: String },
    /// This drop was not a genuine user disconnect (auth-retry swap) — leave the
    /// firewall entirely untouched; a replacement tunnel is coming.
    Skip,
}

/// Decide the teardown action for a destroyed session. Pure: the caller passes
/// the destroyed path, whether it was an auth-retry teardown, and the surviving
/// sessions as `(path, is_connected, kill_switch_active)` tuples, so this is
/// hermetic and unit-testable while the async teardown that consumes it is not.
pub(super) fn decide_kill_switch_teardown(
    destroyed_path: &str,
    is_auth_retry: bool,
    survivors: impl IntoIterator<Item = (String, bool, bool)>,
) -> KillSwitchTeardown {
    if is_auth_retry {
        return KillSwitchTeardown::Skip;
    }
    // A survivor keeps the firewall alive only if it is both still connected
    // and was itself kill-switch-protected. Ignore the destroyed session's own
    // lingering entry (SessDestroyed can race its tray removal).
    let survivor = survivors
        .into_iter()
        .find(|(path, connected, ks_active)| path != destroyed_path && *connected && *ks_active);
    match survivor {
        Some((session_path, _, _)) => KillSwitchTeardown::RebindTo { session_path },
        None => KillSwitchTeardown::Full,
    }
}

/// How `SessDestroyed` should treat a session that is gone.
#[derive(Debug, PartialEq, Eq)]
enum DropAction {
    /// Wanted, or nothing left to protect — run the teardown decision.
    Expected,
    /// The tunnel was lost — keep the firewall; auto-reconnect or prompt.
    Unexpected,
    /// The attempt never came up while an earlier drop's firewall still stands.
    /// Keep it and prompt, but don't auto-reconnect: a broken profile or a
    /// dead server would loop forever.
    PromptOnly,
}

/// Classify a destroyed session. Pure (I6).
///
/// `failure` is `Some(was_connected)` when the app itself ended the session
/// because the backend reported an error. That is not a user request to drop
/// protection, so it must never release the firewall on its own.
fn classify_drop(
    user_initiated: bool,
    auth_retry: bool,
    failure: Option<bool>,
    rules_active: bool,
    protected_survivor: bool,
) -> DropAction {
    if user_initiated || auth_retry {
        return DropAction::Expected;
    }
    match failure {
        None | Some(true) => DropAction::Unexpected,
        // With a protected survivor the rules are its own: Expected rebinds.
        Some(false) if rules_active && !protected_survivor => DropAction::PromptOnly,
        Some(false) => DropAction::Expected,
    }
}

/// Stop a destroyed session's tray entry, which lingers for a few seconds,
/// from passing for a live tunnel. An error state is kept: it says more, and
/// already reads as dead. Pure over `&mut SessionInfo`.
fn mark_destroyed(session: &mut SessionInfo) {
    if !session.status.is_reconnectable() {
        let done = SessionStatus::new(
            StatusMajor::Connection as u32,
            StatusMinor::ConnDone as u32,
            String::new(),
        );
        super::status_handler::apply_status_transition(session, done);
    }
}

/// Full kill-switch teardown: release rules, clear every session's
/// `kill_switch_active` flag, notify if rules were up. Bypass routes don't
/// depend on the kill-switch (D4), so they go only once no tunnel uses them.
/// The one path for "no protected survivor remains" — called both for the
/// `Full` decision and as the fallback when a `RebindTo` can't actually keep a
/// live rule bound to the survivor (apply_kill_switch returned Ok(false)/Err).
/// Impure (D-Bus + tray + notification); no test surface.
async fn full_killswitch_teardown(tray: &ksni::blocking::Handle<VpnTray>) {
    let had_rules = crate::dbus::killswitch::rules_active();
    crate::dbus::killswitch::remove_rules().await;
    let bypass_in_use = tray
        .update(|t| {
            for s in t.sessions.values_mut() {
                s.kill_switch_active = false;
            }
            t.sessions.values().any(|s| s.status.is_connected())
        })
        .unwrap_or(false);
    if !bypass_in_use {
        crate::dbus::killswitch::remove_bypass_routes().await;
        tray.update(|t| t.bypass_state = crate::tray::BypassState::Off);
    }
    if had_rules {
        crate::dialogs::show_killswitch_inactive_notification();
    }
}

/// Carry out a teardown decision for the session at `gone`.
/// Impure (D-Bus + tray + notification); the decision itself is
/// [`decide_kill_switch_teardown`].
async fn run_teardown(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    gone: &str,
    teardown: KillSwitchTeardown,
) {
    let session_path = match teardown {
        KillSwitchTeardown::Skip => return,
        KillSwitchTeardown::Full => return full_killswitch_teardown(tray).await,
        KillSwitchTeardown::RebindTo { session_path } => session_path,
    };
    // Keep the firewall up; rebind the global table to the surviving protected
    // tunnel's interface (the gone session's `oifname accept` is now stale).
    // Bypass routes are global and independent — leave them in place.
    let allow_lan = crate::settings::Settings::new().kill_switch_allow_lan();
    // Ok(false) means the helper isn't installed. Either way a failed rebind
    // would leave the survivor flagged active with the table bound to the dead
    // interface (leak), so fall back to a full teardown.
    match super::status_handler::apply_kill_switch(dbus, &session_path, allow_lan).await {
        Ok(true) => {
            tray.update(|t| {
                if let Some(s) = t.sessions.get_mut(gone) {
                    s.kill_switch_active = false;
                }
            });
        }
        Ok(false) => {
            warn!(
                "kill-switch: rebind to surviving session {} skipped (helper absent); falling back to full teardown",
                session_path
            );
            full_killswitch_teardown(tray).await;
        }
        Err(e) => {
            warn!(
                "kill-switch: rebind to surviving session {} failed: {}; falling back to full teardown",
                session_path, e
            );
            full_killswitch_teardown(tray).await;
        }
    }
}

/// Release what an unexpectedly dropped tunnel left behind, after the user
/// chose Dismiss. The notification is persistent, so decide from the sessions
/// that are up now: a tunnel connected since then keeps its protection.
pub(super) fn dismiss_drop(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    let sessions = tray
        .update(|t| {
            t.sessions
                .iter()
                .map(|(p, s)| (p.clone(), s.status.is_connected(), s.kill_switch_active))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // No path to exclude: a destroyed session no longer reads as connected.
    let teardown = decide_kill_switch_teardown("", false, sessions);
    let (dbus, tray) = (dbus.clone(), tray.clone());
    glib::spawn_future_local(async move {
        run_teardown(&dbus, &tray, "", teardown).await;
    });
}

/// React to a destroyed session: schedule its tray removal, then either release
/// kill-switch rules (user-initiated disconnect) or surface a reconnect path
/// (unexpected drop — auto-reconnect if enabled, else a notification).
///
/// Impure (tray mutation, spawned futures, D-Bus via spawned tasks); named for
/// readability, no unit-test surface (CLAUDE.md §Testing).
fn handle_session_destroyed(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &crate::tray::ActionSender,
    session_path: String,
) {
    // The session is gone — its connection-timeout watcher (if any) can no
    // longer be current, so drop the generation entry rather than let
    // TIMEOUT_GEN leak one slot per dead session (#2, T4).
    super::timeout_watcher::remove_timeout_gen(&session_path);

    // Capture config info + the survivor snapshot BEFORE removing from tray or
    // spawning async teardown (#6). Fall back to RECENT_DESTROYED_SESSIONS —
    // status_handler removes the entry from tray.sessions 3s after Disconnected,
    // but SessDestroyed can arrive several seconds later (~9s in the
    // resume-after-long-pause path), so without this cache the reconnect
    // notification silently fails to fire.
    //
    // The survivor snapshot is taken here (synchronously, at destroy time) — not
    // inside the spawned teardown future — so the kill-switch decision reflects
    // the exact state when the session died, immune to the 5s delayed removal
    // racing the teardown (a survivor could be torn down or change state in the
    // gap between scheduling the teardown and the future's first poll).
    let (session_info, survivors_at_destroy) = tray
        .update(|t| {
            let info = t
                .sessions
                .get(&session_path)
                .map(|s| (s.config_path.clone(), s.config_name.clone()));
            let survivors = t
                .sessions
                .iter()
                .map(|(p, s)| (p.clone(), s.status.is_connected(), s.kill_switch_active))
                .collect::<Vec<_>>();
            if let Some(s) = t.sessions.get_mut(&session_path) {
                mark_destroyed(s);
            }
            (info, survivors)
        })
        .map(|(info, survivors)| {
            let info = info.or_else(|| {
                super::session_ops::RECENT_DESTROYED_SESSIONS
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&session_path))
            });
            (info, survivors)
        })
        .unwrap_or((None, Vec::new()));

    // Delay removal so status notifications complete with the correct profile
    // name. The status_handler also schedules a 3s delayed removal on
    // is_disconnected(); this 5s removal is a safety net in case no terminal
    // StatusChange arrives.
    let sp = session_path.clone();
    let tray_for_removal = tray.clone();
    glib::spawn_future_local(async move {
        glib::timeout_future_seconds(5).await;
        tray_for_removal.update(move |t| {
            t.sessions.remove(&sp);
        });
    });
    info!("Session destroyed, scheduled delayed removal");

    // Classify the drop. USER_DISCONNECTED = a real user disconnect (tear the
    // firewall down). AUTH_RETRY_SESSIONS = a wrong-password swap (suppress the
    // reconnect prompt but leave the firewall alone — a replacement tunnel is
    // coming). A failure marker = the app ended a session the backend reported
    // as failed. Drain all three so the markers don't leak across sessions.
    let user_initiated = if let Ok(mut set) = super::session_ops::USER_DISCONNECTED.lock() {
        set.remove(&session_path)
    } else {
        false
    };
    let auth_retry = if let Ok(mut set) = super::session_ops::AUTH_RETRY_SESSIONS.lock() {
        set.remove(&session_path)
    } else {
        false
    };

    let failure = super::session_ops::take_session_failure(&session_path);
    let teardown = decide_kill_switch_teardown(&session_path, auth_retry, survivors_at_destroy);
    let action = classify_drop(
        user_initiated,
        auth_retry,
        failure,
        crate::dbus::killswitch::rules_active(),
        matches!(teardown, KillSwitchTeardown::RebindTo { .. }),
    );

    if action == DropAction::Expected {
        // Expected disconnect — release kill-switch rules so the user's internet
        // keeps working, UNLESS another protected session is still connected (the
        // helper's kill-switch is a single global table; a blanket teardown would
        // strip that survivor's protection — H2) or this was an auth-retry swap
        // (Skip — H3). `teardown` was decided from the snapshot captured at
        // destroy time (#6), not re-read inside the future.
        let tray_clear = tray.clone();
        let dbus_rebind = dbus.clone();
        let destroyed = session_path.clone();
        glib::spawn_future_local(async move {
            run_teardown(&dbus_rebind, &tray_clear, &destroyed, teardown).await;
        });
    } else if let Some((config_path, config_name)) = session_info.as_ref()
        && !config_path.is_empty()
    {
        // Unexpected drop — keep rules in place; the notification's
        // Reconnect/Dismiss handlers manage their lifecycle from here.
        let settings = crate::settings::Settings::new();
        if action == DropAction::Unexpected && settings.auto_reconnect() {
            // Pass only the resolved delay: the spawned future rebuilds
            // Settings::new() itself, so capturing a whole Settings here would
            // hold a live GSettings client for the reconnect window for nothing.
            let delay = settings.auto_reconnect_delay_seconds();
            spawn_auto_reconnect(
                dbus,
                tray,
                action_tx,
                config_path.clone(),
                config_name.clone(),
                delay,
            );
        } else {
            info!(
                "Unexpected session drop for '{}', showing reconnect notification",
                config_name
            );
            crate::dialogs::show_reconnect_notification(
                config_path.clone(),
                config_name.clone(),
                action_tx.clone(),
            );
        }
    } else {
        // Deliberate no-op, logged so it isn't silent (H4): either we have no
        // captured identity for this path, or its config_path is empty — the
        // race where Connected beat SessCreated and the identity backfill hadn't
        // landed before the drop. With nothing to reconnect to, there's no
        // notification or auto-reconnect to fire.
        match session_info.as_ref() {
            Some((cp, cn)) if cp.is_empty() => {
                info!(
                    "Unexpected drop for '{}' has no config_path (backfill not yet complete); reconnect suppressed",
                    cn
                );
            }
            None => {
                info!("Session destroyed with no captured identity; no reconnect action");
            }
            _ => {}
        }
    }
}

/// On an unexpected session drop with auto-reconnect enabled, wait `delay`
/// seconds then try to re-establish the tunnel; fall back to a reconnect
/// notification on failure. Impure (spawned future + D-Bus); no test surface.
fn spawn_auto_reconnect(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &crate::tray::ActionSender,
    config_path: String,
    config_name: String,
    delay: u32,
) {
    info!(
        "Unexpected session drop for '{}', auto-reconnect in {}s",
        config_name, delay
    );
    let dbus = dbus.clone();
    let tray = tray.clone();
    let action_tx = action_tx.clone();
    glib::spawn_future_local(async move {
        glib::timeout_future_seconds(delay).await;
        let settings = crate::settings::Settings::new();
        match super::session_ops::connect_to_config(&dbus, &config_path, &tray, &settings).await {
            Ok(()) => info!("Auto-reconnect succeeded for '{}'", config_name),
            Err(e) => {
                warn!(
                    "Auto-reconnect failed for '{}': {}; falling back to notification",
                    config_name, e
                );
                crate::dialogs::show_reconnect_notification(config_path, config_name, action_tx);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{DropAction, KillSwitchTeardown, classify_drop, decide_kill_switch_teardown};

    fn session_with_status(major: u32, minor: u32) -> crate::tray::SessionInfo {
        crate::tray::SessionInfo {
            session_path: A.to_string(),
            config_path: "/c/work".to_string(),
            config_name: "Work".to_string(),
            status: crate::dbus::types::SessionStatus::new(major, minor, String::new()),
            connected_at: None,
            bytes_in: 0,
            bytes_out: 0,
            last_bytes_in: 0,
            last_bytes_out: 0,
            idle_started_at: None,
            idle_since: None,
            kill_switch_active: true,
        }
    }

    #[test]
    fn destroyed_session_no_longer_reads_as_connected() {
        // SessDestroyed can arrive with no preceding Disconnected status.
        let mut s = session_with_status(2, 7);
        super::mark_destroyed(&mut s);
        assert!(!s.status.is_connected());
        assert!(s.status.is_disconnected());
    }

    #[test]
    fn destroyed_session_keeps_its_error_status() {
        let mut s = session_with_status(2, 10);
        super::mark_destroyed(&mut s);
        assert!(s.status.is_error());
    }

    // classify_drop(user_initiated, auth_retry, failure, rules_active, protected_survivor)

    #[test]
    fn user_disconnect_is_expected_even_after_a_failure() {
        assert_eq!(
            classify_drop(true, false, None, true, false),
            DropAction::Expected
        );
        assert_eq!(
            classify_drop(true, false, Some(true), true, false),
            DropAction::Expected
        );
    }

    #[test]
    fn auth_retry_swap_is_expected() {
        assert_eq!(
            classify_drop(false, true, None, true, false),
            DropAction::Expected
        );
    }

    #[test]
    fn unmarked_drop_is_unexpected() {
        assert_eq!(
            classify_drop(false, false, None, false, false),
            DropAction::Unexpected
        );
    }

    #[test]
    fn failure_of_a_connected_tunnel_is_unexpected() {
        // The leak: ProcKilled/ConnFailed on a live tunnel released the firewall.
        for rules_active in [true, false] {
            assert_eq!(
                classify_drop(false, false, Some(true), rules_active, false),
                DropAction::Unexpected
            );
        }
    }

    #[test]
    fn failed_reconnect_keeps_the_standing_firewall_without_looping() {
        assert_eq!(
            classify_drop(false, false, Some(false), true, false),
            DropAction::PromptOnly
        );
    }

    #[test]
    fn failed_first_connect_without_firewall_is_expected() {
        assert_eq!(
            classify_drop(false, false, Some(false), false, false),
            DropAction::Expected
        );
    }

    #[test]
    fn failed_connect_beside_a_protected_tunnel_rebinds_to_it() {
        // The rules belong to the other tunnel; Expected leads to RebindTo.
        assert_eq!(
            classify_drop(false, false, Some(false), true, true),
            DropAction::Expected
        );
    }

    const A: &str = "/net/openvpn/v3/sessions/aaaa";
    const B: &str = "/net/openvpn/v3/sessions/bbbb";

    // (path, is_connected, kill_switch_active)
    fn sess(path: &str, connected: bool, ks: bool) -> (String, bool, bool) {
        (path.to_string(), connected, ks)
    }

    #[test]
    fn auth_retry_always_skips_teardown() {
        // Even with no survivors, an auth-retry swap must leave the firewall up.
        let d = decide_kill_switch_teardown(A, true, vec![]);
        assert_eq!(d, KillSwitchTeardown::Skip);
    }

    #[test]
    fn last_protected_session_tears_down_fully() {
        // Only the destroyed session remains in the map (SessDestroyed races its
        // own tray removal) — no survivor, so full teardown.
        let d = decide_kill_switch_teardown(A, false, vec![sess(A, true, true)]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn no_sessions_left_tears_down_fully() {
        let d = decide_kill_switch_teardown(A, false, vec![]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn surviving_protected_session_triggers_rebind() {
        // H2 core: disconnect A while B is connected + kill-switch-active → keep
        // the firewall up and rebind the global table to B, never a blanket wipe.
        let d =
            decide_kill_switch_teardown(A, false, vec![sess(A, false, true), sess(B, true, true)]);
        assert_eq!(
            d,
            KillSwitchTeardown::RebindTo {
                session_path: B.to_string()
            }
        );
    }

    #[test]
    fn survivor_without_kill_switch_does_not_block_teardown() {
        // B is connected but was never kill-switch-protected — nothing to
        // preserve, so tearing down is correct.
        let d = decide_kill_switch_teardown(A, false, vec![sess(B, true, false)]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn disconnected_protected_survivor_does_not_block_teardown() {
        // B carries a stale kill_switch_active flag but is no longer connected —
        // it can't keep the firewall meaningful, so full teardown.
        let d = decide_kill_switch_teardown(A, false, vec![sess(B, false, true)]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn auth_retry_wins_even_with_protected_survivor() {
        // Skip takes precedence over Rebind: an auth-retry swap must not touch
        // the firewall at all, regardless of survivors.
        let d = decide_kill_switch_teardown(A, true, vec![sess(B, true, true)]);
        assert_eq!(d, KillSwitchTeardown::Skip);
    }
}
