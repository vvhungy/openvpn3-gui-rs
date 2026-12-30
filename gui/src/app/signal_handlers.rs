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
use crate::tray::{SessionInfo, Survivors, VpnTray};

use super::lost_vpn::Loss;
use super::session_ops::EndedSession;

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
    let status = SessionStatus::new(major, minor, message);
    // Its Connected signal may already be behind us.
    let connected_at = status.is_connected().then(std::time::Instant::now);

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
                status,
                connected_at,
                up_since: connected_at,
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

    super::status_handler::setup_status_handler(dbus, &tray, action_tx).await?;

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

/// Whether a destroyed session made way for a new tunnel. If the user disconnected
/// it just as the app was about to replace it, the user's decision counts: the
/// firewall is released. Pure (I6).
fn was_replaced(user_initiated: bool, marked_replaced: bool) -> bool {
    marked_replaced && !user_initiated
}

/// How `SessDestroyed` should treat a session that is gone.
#[derive(Debug, PartialEq, Eq)]
enum DropAction {
    /// Wanted, or nothing left to protect — run the teardown decision.
    Expected,
    /// The tunnel was lost, or never came up and nothing said why — keep the
    /// firewall; auto-reconnect or prompt. See [`loss`].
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
        // With a protected VPN up the rules are its own, and it isn't blocked.
        Some(false) if rules_active && !protected_survivor => DropAction::PromptOnly,
        Some(false) => DropAction::Expected,
    }
}

/// How the VPN of a session with this drop was lost. `was_up`: the session had been
/// connected. If not, nothing was lost, only an attempt failed. Pure (I6).
fn loss(action: &DropAction, was_up: bool) -> Loss {
    match action {
        DropAction::Unexpected if was_up => Loss::Dropped,
        DropAction::Unexpected => Loss::NeverUp,
        DropAction::Expected | DropAction::PromptOnly => Loss::Ask,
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

/// Remove the bypass routes once no tunnel uses them. They don't depend on the
/// kill-switch (D4). Impure; no test surface.
async fn remove_unused_bypass(tray: &ksni::blocking::Handle<VpnTray>) {
    let bypass_in_use = tray
        .update(|t| t.sessions.values().any(|s| s.status.is_connected()))
        .unwrap_or(false);
    if !bypass_in_use {
        crate::dbus::killswitch::remove_bypass_routes().await;
        super::bypass_apply::set_bypass_off(tray);
    }
}

/// Bring firewall and bypass routes in line with the VPNs that are left. See
/// [`settle_rules`](super::status_handler::settle_rules). Impure.
/// `keep`: the rules have to stay up in any case.
fn settle(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    survivors: Survivors,
    keep: bool,
) {
    // Asked now, and again when the rules' lock is free.
    let needed = keep || super::status_handler::rules_needed(tray, survivors);
    let (dbus, tray) = (dbus.clone(), tray.clone());
    glib::spawn_future_local(async move {
        if super::status_handler::settle_rules(&dbus, &tray, survivors, needed).await {
            remove_unused_bypass(&tray).await;
        }
    });
}

/// Which lost VPN a Dismiss is about; `None`: all of them. Lifting the block is an
/// answer for every one, wherever it was given. Pure (I6).
fn answered_for(asked: Option<&str>, lifts_block: bool) -> Option<&str> {
    asked.filter(|_| !lifts_block)
}

/// Release what an unexpectedly dropped tunnel left behind, after the user
/// chose Dismiss, or Unblock Internet in the tray menu. The notification is
/// persistent, so decide from the sessions that are up now: a tunnel connected
/// since then keeps its protection.
///
/// `config_path`: the VPN that the user was asked about, if any.
pub(super) fn dismiss_drop(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    config_path: Option<&str>,
) {
    // Prompts still up are closed once the block is really lifted.
    let config_path = answered_for(config_path, crate::tray::can_unblock(tray));
    super::lost_vpn::go_on_without(config_path);
    if let Some(config_path) = config_path {
        tray.update(|t| t.forget_vpn(None, config_path));
    }
    settle(dbus, tray, Survivors::Connected, false);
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
    // Nothing left to sign in to.
    crate::dialogs::close_credentials_dialog(&session_path);

    // Drained even when unused, or the entry would stay for good. It is there because
    // status_handler removes the tray entry 3s after Disconnected, but SessDestroyed can
    // arrive several seconds later (~9s in the resume-after-long-pause path): without it
    // the reconnect notification silently fails to fire.
    let cached = super::session_ops::RECENT_DESTROYED_SESSIONS
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&session_path));
    // USER_DISCONNECTED = a real user disconnect. AUTH_RETRY_SESSIONS = being replaced by
    // a new tunnel, after a wrong password or by the tray's Reconnect (suppress the
    // reconnect prompt but leave the firewall alone). A failure marker = the app ended a
    // session the backend reported as failed. All three are drained so that they don't
    // leak across sessions.
    let markers = super::session_ops::take_end_markers(&session_path);
    let (session_info, protected_survivor, only_cancelled) = tray
        .update(|t| {
            // Taken before the entry is changed below.
            let info = t
                .sessions
                .get(&session_path)
                .map(EndedSession::from)
                .or(cached);
            if let Some(s) = t.sessions.get_mut(&session_path) {
                mark_destroyed(s);
            }
            let config_path = info.as_ref().map_or("", |ended| &ended.config_path);
            // The VPN, not only this session: it may have been on its way back.
            let session = t.sessions.get(&session_path);
            let vpn_was_up =
                session.is_none_or(|s| s.connected_at.is_some()) || t.is_lost(config_path);
            if markers.by_user {
                t.forget_vpn(Some(&session_path), config_path);
            } else {
                t.end_is_known(&session_path, config_path);
            }
            // Whoever cancels an attempt for one VPN hasn't given up another, lost one.
            let only_cancelled = !vpn_was_up && t.has_lost_vpn();
            (info, t.has_protected_tunnel(), only_cancelled)
        })
        .unwrap_or((None, false, false));

    // Delay removal so status notifications complete with the correct profile
    // name. The status_handler also schedules a 3s delayed removal on
    // is_disconnected(); this 5s removal is a safety net in case no terminal
    // StatusChange arrives.
    let sp = session_path.clone();
    let tray_for_removal = tray.clone();
    glib::spawn_future_local(async move {
        glib::timeout_future_seconds(5).await;
        super::session_ops::forget_end(&sp);
        tray_for_removal.update(move |t| {
            t.sessions.remove(&sp);
        });
    });
    info!("Session destroyed, scheduled delayed removal");

    let replaced = was_replaced(markers.by_user, markers.replaced);
    let action = classify_drop(
        markers.by_user,
        replaced,
        markers.failure,
        crate::dbus::killswitch::rules_active(),
        protected_survivor,
    );

    if replaced {
        info!("Session makes way for a new one; firewall left alone");
    } else if action == DropAction::Expected {
        // Release the rules so the user's internet keeps working, unless another VPN
        // needs them: they are a single global table (H2).
        settle(dbus, tray, Survivors::All, only_cancelled);
    } else if let Some(ended) = session_info.as_ref()
        && !ended.config_path.is_empty()
    {
        // Unexpected drop — keep rules in place; the notification's
        // Reconnect/Dismiss handlers manage their lifecycle from here.
        let was_up = ended.was_up || markers.failure == Some(true);
        super::lost_vpn::reconnect_or_prompt(
            dbus,
            tray,
            action_tx,
            &ended.config_path,
            &ended.config_name,
            loss(&action, was_up),
        );
    } else if action == DropAction::PromptOnly
        && let Some((path, name)) = super::lost_vpn::last_lost()
    {
        super::lost_vpn::reconnect_or_prompt(dbus, tray, action_tx, &path, &name, Loss::Ask);
    } else {
        // Deliberate no-op, logged so it isn't silent (H4): either we have no
        // captured identity for this path, or its config_path is empty — the
        // race where Connected beat SessCreated and the identity backfill hadn't
        // landed before the drop. With nothing to reconnect to, there's no
        // notification or auto-reconnect to fire.
        match session_info.as_ref() {
            Some(ended) if ended.config_path.is_empty() => {
                info!(
                    "Unexpected drop for '{}' has no config_path (backfill not yet complete); reconnect suppressed",
                    ended.config_name
                );
            }
            None => {
                info!("Session destroyed with no captured identity; no reconnect action");
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DropAction, EndedSession, Loss, answered_for, classify_drop, loss, was_replaced};

    fn session_with_status(major: u32, minor: u32) -> crate::tray::SessionInfo {
        crate::tray::SessionInfo {
            session_path: A.to_string(),
            config_path: "/c/work".to_string(),
            config_name: "Work".to_string(),
            status: crate::dbus::types::SessionStatus::new(major, minor, String::new()),
            connected_at: None,
            up_since: None,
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

    #[test]
    fn an_ended_session_is_remembered_with_whether_it_was_up() {
        let mut s = session_with_status(2, 6);
        s.kill_switch_active = false;
        assert!(!EndedSession::from(&s).was_up);
        s.connected_at = Some(std::time::Instant::now());
        super::mark_destroyed(&mut s);
        let ended = EndedSession::from(&s);
        assert!(ended.was_up);
        assert_eq!(
            (&*ended.config_path, &*ended.config_name),
            ("/c/work", "Work")
        );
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
        // The rules belong to the other tunnel, and are loaded again for it.
        assert_eq!(
            classify_drop(false, false, Some(false), true, true),
            DropAction::Expected
        );
    }

    #[test]
    fn only_a_vpn_that_was_up_counts_as_dropped() {
        assert_eq!(loss(&DropAction::Unexpected, true), Loss::Dropped);
        // OpenVPN3 also ends a session without a reason that it failed to set up.
        assert_eq!(loss(&DropAction::Unexpected, false), Loss::NeverUp);
        for was_up in [true, false] {
            assert_eq!(loss(&DropAction::PromptOnly, was_up), Loss::Ask);
        }
    }

    const A: &str = "/net/openvpn/v3/sessions/aaaa";

    #[test]
    fn dismiss_is_about_one_vpn_unless_it_lifts_the_block() {
        assert_eq!(answered_for(Some("/c/a"), false), Some("/c/a"));
        assert_eq!(answered_for(Some("/c/a"), true), None);
        assert_eq!(answered_for(None, false), None);
    }

    #[test]
    fn a_users_disconnect_counts_even_during_a_swap() {
        assert!(!was_replaced(true, true));
        assert!(was_replaced(false, true));
        assert!(!was_replaced(true, false));
    }
}
