//! Kill-switch glue invoked from the StatusChange loop.
//!
//! All knowledge about *when* to apply or remove firewall rules in response
//! to per-session connection-state transitions lives here, so the main loop
//! stays focused on connection-lifecycle dispatch + auth fan-out.
//!
//! Most of this module is async D-Bus glue + side effects (notifications,
//! firewall calls) with no testable pure surface; the pause-teardown gate is
//! the exception and is extracted as [`should_teardown_on_pause`] so it is
//! unit-testable in isolation. Whether a *survivor* keeps the firewall up on
//! pause is not decided here — [`on_paused`] delegates to
//! [`decide_kill_switch_teardown`], the same pure
//! decision the destroy path uses, so both lifecycles hold one invariant.
//! One-shot semantics are covered indirectly by the status_handler integration
//! smoke test.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::warn;

use crate::app::signal_handlers::{KillSwitchTeardown, decide_kill_switch_teardown};
use crate::tray::VpnTray;

/// One-shot flag — fire the "helper missing" notification at most once per
/// app session. The Preferences hint label persists as the visual reminder.
static HELPER_MISSING_NOTIFIED: AtomicBool = AtomicBool::new(false);

/// Result of [`sync_kill_switch`].
pub(crate) enum KillSwitchSync {
    /// Rules are loaded and cover these session paths.
    Applied(Vec<String>),
    /// The helper package is not installed.
    HelperMissing,
    /// No VPN is connected; nothing was changed.
    NoTunnel,
    /// The user has turned the kill-switch off; nothing was changed.
    TurnedOff,
}

/// Serializes loading and releasing rules. Each load replaces the global table
/// with the sessions it read, so an older one finishing last would cut off a
/// VPN that connected in between.
pub(super) static RULES_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Tunnel interface and server address of a connected session.
async fn tunnel_endpoint(
    conn: &zbus::Connection,
    session_path: &str,
) -> anyhow::Result<(String, String)> {
    let proxy = crate::dbus::session::SessionProxy::builder(conn)
        .path(session_path)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    let device_name = proxy.device_name().await?;
    if device_name.is_empty() {
        anyhow::bail!("session reports no tunnel interface");
    }
    let (_proto, server_ip, _port) = proxy.connected_to().await?;
    if server_ip.is_empty() {
        anyhow::bail!("session reports no server address");
    }
    Ok((device_name, server_ip))
}

/// Load kill-switch rules covering every connected session, and flag those
/// sessions as protected.
///
/// The helper's table is global and blocks everything it doesn't list, so it is
/// always built from all connected sessions, never just the one that changed.
/// A session whose tunnel can't be read is left out (its traffic is blocked,
/// not leaked). `Err` means the rules could not be loaded — the caller must
/// surface it.
pub(crate) async fn sync_kill_switch(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    let _guard = RULES_LOCK.lock().await;
    // Asked here: it may have been turned off since the caller looked.
    if !crate::settings::Settings::new().enable_kill_switch() {
        return Ok(KillSwitchSync::TurnedOff);
    }
    let was_broken = tray.update(|t| t.firewall_broken).unwrap_or(false);
    let synced = sync_locked(conn, tray).await;
    match &synced {
        // Replaces the warning, unless the caller has something else to say.
        Ok(KillSwitchSync::Applied(_)) if was_broken => super::rules_check::tell_restored(tray),
        // What is up now, if anything, isn't what should be. The regular check tries
        // again.
        Err(_) if crate::dbus::killswitch::rules_to_keep().is_some() => {
            tray.update(|t| t.firewall_broken = true);
        }
        _ => {}
    }
    if matches!(synced, Ok(KillSwitchSync::Applied(_))) {
        super::rules_check::seen_up();
    }
    synced
}

/// Body of [`sync_kill_switch`]. The caller holds [`RULES_LOCK`].
pub(super) async fn sync_locked(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<KillSwitchSync> {
    let paths: Vec<String> = tray
        .update(|t| {
            t.sessions
                .iter()
                .filter(|(_, s)| s.status.is_connected())
                .map(|(p, _)| p.clone())
                .collect()
        })
        .unwrap_or_default();

    let mut protected = Vec::new();
    // Sets: two VPNs may share a server, and nft rejects repeated elements.
    let mut interfaces = BTreeSet::new();
    let mut server_ips = BTreeSet::new();
    let mut failure = None;
    for path in paths {
        match tunnel_endpoint(conn, &path).await {
            Ok((interface, server_ip)) => {
                interfaces.insert(interface);
                server_ips.insert(server_ip);
                protected.push(path);
            }
            Err(e) => {
                warn!("kill-switch: cannot cover session {}: {}", path, e);
                failure = Some(e);
            }
        }
    }
    if protected.is_empty() {
        return failure.map_or(Ok(KillSwitchSync::NoTunnel), Err);
    }

    let allow_lan = crate::settings::Settings::new().kill_switch_allow_lan();
    let applied = crate::dbus::killswitch::add_rules(
        interfaces.into_iter().collect(),
        server_ips.into_iter().collect(),
        allow_lan,
    )
    .await?;
    if !applied {
        return Ok(KillSwitchSync::HelperMissing);
    }
    tray.update(|t| {
        t.firewall_up = true;
        t.firewall_broken = false;
        for path in &protected {
            if let Some(s) = t.sessions.get_mut(path) {
                s.kill_switch_active = true;
            }
        }
    });
    Ok(KillSwitchSync::Applied(protected))
}

/// Release the kill-switch rules and clear every session's flag. Tells the user
/// if rules were up, or that traffic may stay blocked if they can't be removed.
pub(crate) async fn release_kill_switch(tray: &ksni::blocking::Handle<VpnTray>) {
    let _guard = RULES_LOCK.lock().await;
    release_locked(tray).await;
}

/// Release the rules because the session at `gone` went away, unless another
/// connected session is protected by them. Returns whether they were released.
///
/// The caller has already decided this, but from an earlier look: a VPN that was
/// still loading its rules then may have finished while this waited for the lock,
/// and releasing would strip it.
pub(crate) async fn release_kill_switch_after(
    tray: &ksni::blocking::Handle<VpnTray>,
    gone: &str,
) -> bool {
    let _guard = RULES_LOCK.lock().await;
    let now = decide_kill_switch_teardown(gone, false, protection_snapshot(tray));
    if matches!(now, KillSwitchTeardown::RebindTo { .. }) {
        return false;
    }
    release_locked(tray).await;
    true
}

/// `(path, is_connected, kill_switch_active)` for every session, as
/// [`decide_kill_switch_teardown`] takes them.
pub(crate) fn protection_snapshot(
    tray: &ksni::blocking::Handle<VpnTray>,
) -> Vec<(String, bool, bool)> {
    tray.update(|t| {
        t.sessions
            .iter()
            .map(|(p, s)| (p.clone(), s.status.is_connected(), s.kill_switch_active))
            .collect()
    })
    .unwrap_or_default()
}

/// Body of [`release_kill_switch`]. The caller holds [`RULES_LOCK`].
async fn release_locked(tray: &ksni::blocking::Handle<VpnTray>) {
    let had_rules = crate::dbus::killswitch::rules_active();
    if crate::dbus::killswitch::remove_rules().await {
        tray.update(|t| {
            t.firewall_up = false;
            end_protection(t);
        });
        // Drift is about sets that are part of the rules.
        if crate::app::stats_poller::clear_drift(tray) {
            crate::dialogs::withdraw_bypass_notification();
        }
        if had_rules {
            crate::dialogs::close_all_drop_prompts();
            crate::dialogs::show_killswitch_inactive_notification();
        }
    } else if had_rules {
        tray.update(end_protection);
        // "Active" and "Not working" are both wrong now.
        crate::dialogs::withdraw_killswitch_notification();
        crate::dialogs::show_error_notification(
            "Kill-Switch Still Active",
            "Firewall rules could not be removed, so traffic may stay blocked. \
             Quitting the app makes the helper try again.",
        );
    }
}

/// No VPN counts on the rules any more, even if some couldn't be removed. Otherwise the
/// next disconnect would load them again for another VPN. Pure.
fn end_protection(tray: &mut VpnTray) {
    tray.firewall_broken = false;
    for session in tray.sessions.values_mut() {
        session.kill_switch_active = false;
    }
}

/// The session at `path` is gone or paused: the rules needn't cover it any more.
pub(crate) fn uncover(tray: &ksni::blocking::Handle<VpnTray>, path: &str) {
    tray.update(|t| {
        if let Some(s) = t.sessions.get_mut(path) {
            s.kill_switch_active = false;
        }
    });
}

pub(super) fn on_connected(
    conn: &zbus::Connection,
    session_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    let settings = crate::settings::Settings::new();
    let path = session_path.to_string();
    let conn = conn.clone();
    let tray = tray.clone();

    // Bypass routing is independent of kill-switch (D4). Apply whenever
    // the user has configured bypass CIDRs — no KS gate.
    let bypass_cidrs =
        crate::settings::enabled_cidrs(&settings.bypass_cidrs(), &settings.bypass_cidrs_disabled());
    let ks_enabled = settings.enable_kill_switch();

    glib::spawn_future_local(async move {
        // Push bypass CIDRs and install routing (replaces any prior state). The
        // SetBypassCidrs→ApplyBypassRoutes gate lives inside apply_bypass.
        crate::app::bypass_apply::apply_bypass(&tray, bypass_cidrs, "session connect").await;

        // Kill-switch firewall — gated by user preference.
        if !ks_enabled {
            return;
        }
        let problem = match sync_kill_switch(&conn, &tray).await {
            Ok(KillSwitchSync::Applied(covered)) if covered.contains(&path) => {
                crate::dialogs::show_killswitch_active_notification();
                return;
            }
            Ok(KillSwitchSync::Applied(_)) => {
                "This VPN's tunnel could not be read, so its traffic is blocked.".to_string()
            }
            Ok(KillSwitchSync::HelperMissing) => {
                if !HELPER_MISSING_NOTIFIED.swap(true, Ordering::Relaxed) {
                    crate::dialogs::show_helper_missing_notification();
                }
                return;
            }
            // Already disconnected, or turned off.
            Ok(KillSwitchSync::NoTunnel | KillSwitchSync::TurnedOff) => return,
            Err(e) => format!("Firewall rules could not be applied: {e}"),
        };
        warn!("kill-switch: {}", problem);
        crate::dialogs::show_killswitch_failed_notification(&problem);
    });
}

/// Reload the rules for the VPNs that remain when the one at `gone` has ended or paused.
/// Returns `false` if there is nothing to keep them up for, so that they have to be
/// released.
///
/// If loading fails, the ones from before stay. They still name the tunnel that is gone,
/// but block everything else, and the regular check tries again. Releasing them would
/// end the protection of a VPN that the user didn't touch.
pub(crate) async fn reload_without(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    gone: &str,
) -> bool {
    match sync_kill_switch(conn, tray).await {
        Ok(KillSwitchSync::Applied(_)) => {}
        Ok(_) => {
            warn!("kill-switch: no tunnel or helper left to reload for");
            return false;
        }
        Err(e) => {
            warn!("kill-switch: reload for remaining tunnels failed: {}", e);
            if crate::dbus::killswitch::rules_to_keep().is_none() {
                return false;
            }
            crate::dialogs::show_killswitch_failed_notification(&format!(
                "Firewall rules could not be updated: {e}"
            ));
        }
    }
    uncover(tray, gone);
    true
}

/// Pure decision: whether the kill-switch firewall should be torn down when a
/// session pauses. Returns `true` only when the kill-switch is enabled AND the
/// user has not set block-during-pause (which keeps rules up to stay protected
/// while paused). Separated from [`on_paused`] so the gate is unit-testable
/// without a D-Bus connection or live firewall (I6 pure/impure split).
///
/// This gate answers "does pausing release the firewall at all?" — it does not
/// answer "is anyone else still protected?". That second question is
/// [`decide_kill_switch_teardown`], shared with the destroy path.
fn should_teardown_on_pause(enable_kill_switch: bool, block_during_pause: bool) -> bool {
    enable_kill_switch && !block_during_pause
}

/// Release the kill-switch on pause — but only as far as the *other* sessions
/// allow. The helper's kill-switch is a single global nft table, so the old
/// blanket `remove_rules()` + clear-every-flag stripped protection from a
/// still-connected, still-protected survivor whenever any one session paused.
/// Reuses the destroy path's survivor decision so both lifecycles enforce the
/// same invariant.
///
/// Bypass routes are deliberately left alone: they are independent of the
/// kill-switch (D4) and `on_connected` re-applies them on resume.
pub(super) fn on_paused(
    conn: &zbus::Connection,
    paused_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    let settings = crate::settings::Settings::new();
    if !should_teardown_on_pause(
        settings.enable_kill_switch(),
        settings.kill_switch_block_during_pause(),
    ) {
        return;
    }
    let tray = tray.clone();
    let conn = conn.clone();
    let paused = paused_path.to_string();
    glib::spawn_future_local(async move {
        // Survivors are read inside, under the rules lock: the decision must run
        // against tray state as it is at teardown time, not as it was when the
        // StatusChange arrived (I7 — captured state has a TTL).
        if release_kill_switch_after(&tray, &paused).await {
            return;
        }
        // Another tunnel is still connected and protected. Reload the table
        // without the paused one.
        if !reload_without(&conn, &tray, &paused).await {
            release_kill_switch(&tray).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{end_protection, should_teardown_on_pause};
    use crate::app::signal_handlers::{KillSwitchTeardown, decide_kill_switch_teardown};

    /// The user has turned the kill-switch off, but the rules couldn't be removed.
    #[test]
    fn a_disconnect_after_the_end_of_protection_loads_nothing_for_others() {
        let mut tray = crate::tray::VpnTray::new(futures::channel::mpsc::unbounded().0);
        let status = crate::dbus::types::SessionStatus::new(2, 7, String::new());
        for path in ["/s/a", "/s/b"] {
            let mut session = super::super::handlers::build_unseen_session(path, status.clone());
            session.kill_switch_active = true;
            tray.sessions.insert(path.into(), session);
        }
        let decide = |tray: &crate::tray::VpnTray| {
            let sessions = tray.sessions.iter();
            let snapshot =
                sessions.map(|(p, s)| (p.clone(), s.status.is_connected(), s.kill_switch_active));
            decide_kill_switch_teardown("/s/a", false, snapshot.collect::<Vec<_>>())
        };
        assert!(matches!(decide(&tray), KillSwitchTeardown::RebindTo { .. }));
        end_protection(&mut tray);
        assert_eq!(
            decide(&tray),
            KillSwitchTeardown::Full,
            "tries to remove them again"
        );
    }

    const PAUSED: &str = "/net/openvpn/v3/sessions/paused";
    const OTHER: &str = "/net/openvpn/v3/sessions/other";

    fn sess(path: &str, connected: bool, ks: bool) -> (String, bool, bool) {
        (path.to_string(), connected, ks)
    }

    #[test]
    fn teardown_on_pause_only_when_enabled_and_not_blocking() {
        // Kill-switch disabled → no teardown regardless of the block flag.
        assert!(!should_teardown_on_pause(false, false));
        assert!(!should_teardown_on_pause(false, true));
        // Enabled + block-during-pause → keep rules (stay protected while paused).
        assert!(!should_teardown_on_pause(true, true));
        // Enabled + not blocking → tear the firewall down on pause.
        assert!(should_teardown_on_pause(true, false));
    }

    // The pause path reuses the destroy path's survivor decision, so these
    // assert the *pause* wiring holds the same invariant: a connected+protected
    // survivor must never be stripped by another session pausing (#5).

    #[test]
    fn pause_with_protected_survivor_rebinds_instead_of_wiping() {
        let d = decide_kill_switch_teardown(
            PAUSED,
            false,
            vec![sess(PAUSED, false, true), sess(OTHER, true, true)],
        );
        assert_eq!(
            d,
            KillSwitchTeardown::RebindTo {
                session_path: OTHER.to_string()
            },
            "pausing one session must not tear down a still-protected survivor"
        );
    }

    #[test]
    fn pause_of_only_protected_session_tears_down_fully() {
        let d = decide_kill_switch_teardown(PAUSED, false, vec![sess(PAUSED, false, true)]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn pause_with_unprotected_survivor_tears_down_fully() {
        // A connected but never-kill-switch-protected session has nothing to
        // preserve, so releasing the firewall on pause is correct.
        let d = decide_kill_switch_teardown(PAUSED, false, vec![sess(OTHER, true, false)]);
        assert_eq!(d, KillSwitchTeardown::Full);
    }

    #[test]
    fn pause_never_skips_teardown() {
        // Skip exists only for auth-retry session swaps; a pause always passes
        // is_auth_retry = false, so the pause path can never reach Skip and
        // silently leave the firewall bound to the paused tunnel.
        for survivors in [
            vec![],
            vec![sess(PAUSED, false, true)],
            vec![sess(OTHER, true, true)],
        ] {
            assert_ne!(
                decide_kill_switch_teardown(PAUSED, false, survivors),
                KillSwitchTeardown::Skip
            );
        }
    }
}
