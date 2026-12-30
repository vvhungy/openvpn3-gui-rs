//! Watches for OpenVPN3 D-Bus service restarts and re-initializes state.
//!
//! Subscribes to `NameOwnerChanged` for two services:
//!   - `net.openvpn.v3.configuration`: appearance triggers full re-init.
//!   - `net.openvpn.v3.sessions`: disappearance clears stale `tray.sessions`.
//!     Without this, killing the sessionmgr leaves dead SessionInfo entries that
//!     silently fail every Disconnect/Pause/Resume. A standing kill-switch
//!     firewall is kept, as after any other unexpected drop.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::StreamExt;
use tracing::{debug, info, warn};
use zbus::MessageStream;
use zbus::message::Type as MessageType;

use crate::config::{OPENVPN3_SERVICE, OPENVPN3_SESSIONS_SERVICE};
use crate::settings::Settings;
use crate::tray::{ActionSender, VpnTray};

use super::bypass_apply::Why;
use super::dbus_init::{handle_startup_connect, init_dbus};
use super::lost_vpn::Loss;
use super::session_ops::EndedSession;

/// Set when OpenVPN3 was unavailable at launch, so the startup auto-connect is
/// still owed. Consumed once: later service restarts must not reconnect a VPN
/// the user has disconnected.
static STARTUP_CONNECT_DEFERRED: AtomicBool = AtomicBool::new(false);

/// Run the startup auto-connect when the configuration service first appears.
pub(crate) fn defer_startup_connect() {
    STARTUP_CONNECT_DEFERRED.store(true, Ordering::Relaxed);
}

pub(crate) async fn watch_service_restart(
    dbus: &zbus::Connection,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &ActionSender,
) {
    if let Err(e) = subscribe_to_owner_changes(dbus).await {
        warn!("Failed to subscribe to NameOwnerChanged: {}", e);
        return;
    }

    let mut stream = MessageStream::from(dbus);
    while let Some(res) = stream.next().await {
        let msg = match classify_stream_item(res) {
            StreamItem::Deliver(m) => m,
            StreamItem::SkipTransientError(e) => {
                warn!("Service watcher stream error: {}", e);
                // Avoid a busy-spin if the bus keeps yielding transient errors
                // (a flapping connection). 1s caps the restart-detection latency
                // and bounds CPU while the stream stays unhealthy.
                glib::timeout_future_seconds(1).await;
                continue;
            }
        };
        let Some((name, old_owner, new_owner)) = parse_name_owner_changed(&msg) else {
            continue;
        };

        if is_service_appeared(&name, OPENVPN3_SERVICE, &old_owner, &new_owner) {
            // Spawned, like the arm below: these make calls on this same
            // connection, and zbus stops reading it (replies included) once an
            // undrained stream's queue is full.
            let (dbus, settings, tray) = (dbus.clone(), settings.clone(), tray.clone());
            glib::spawn_future_local(async move {
                handle_config_service_appeared(&dbus, &settings, &tray).await;
            });
        } else if is_service_lost(&name, OPENVPN3_SESSIONS_SERVICE, &old_owner, &new_owner) {
            let (dbus, tray, action_tx) = (dbus.clone(), tray.clone(), action_tx.clone());
            glib::spawn_future_local(async move {
                handle_sessions_service_lost(&dbus, &tray, &action_tx).await;
            });
        }
    }
}

/// What the watcher loop should do with one item yielded by the message stream.
#[derive(Debug)]
enum StreamItem {
    /// A decoded message to inspect for `NameOwnerChanged`.
    Deliver(zbus::Message),
    /// A transient stream error: log it and keep polling — never stop.
    SkipTransientError(zbus::Error),
}

/// Classify one `MessageStream` item.
///
/// The point of this fn is the *absence* of a "stop watching" outcome. The loop
/// used to be written `while let Some(Ok(msg)) = stream.next().await`, which
/// treats the first `Err` as end-of-stream and silently kills the watcher for
/// the rest of the process lifetime — after that, a sessionmgr crash leaves dead
/// sessions in the tray and never offers to reconnect. Extracted so the
/// no-terminal-error property is unit-assertable rather than only reviewable.
fn classify_stream_item(item: Result<zbus::Message, zbus::Error>) -> StreamItem {
    match item {
        Ok(m) => StreamItem::Deliver(m),
        Err(e) => StreamItem::SkipTransientError(e),
    }
}

/// Registers `NameOwnerChanged` match rules for the two OpenVPN3 services.
///
/// The match rules outlive this call; a failure here means the stream would
/// silently miss every restart, so it is fatal to the watcher.
async fn subscribe_to_owner_changes(dbus: &zbus::Connection) -> Result<(), zbus::Error> {
    for svc in [OPENVPN3_SERVICE, OPENVPN3_SESSIONS_SERVICE] {
        let match_rule = format!(
            "type='signal',sender='org.freedesktop.DBus',\
             interface='org.freedesktop.DBus',member='NameOwnerChanged',\
             arg0='{}'",
            svc
        );
        dbus.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "AddMatch",
            &match_rule,
        )
        .await?;
    }
    Ok(())
}

/// Filters a stream message down to a `NameOwnerChanged` signal body, or
/// `None` for anything else (non-signals, other members, undecodable bodies).
fn parse_name_owner_changed(msg: &zbus::Message) -> Option<(String, String, String)> {
    if msg.message_type() != MessageType::Signal {
        return None;
    }
    if msg.header().member().map(|m| m.as_str()) != Some("NameOwnerChanged") {
        return None;
    }
    msg.body().deserialize::<(String, String, String)>().ok()
}

/// Re-init path for when the configuration service (re)appears: reloads the
/// profiles with a bounded retry. It also idles out and comes back in normal use,
/// right as a connect needs it, so the sessions — another service's — are kept.
async fn handle_config_service_appeared(
    dbus: &zbus::Connection,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!("OpenVPN3 configuration service appeared, re-initializing");
    crate::dialogs::withdraw_first_run_help_notification();
    tray.update(|t| t.configs.clear());
    for attempt in 1..=5u32 {
        match init_dbus(dbus, settings, tray).await {
            Ok(_) => {
                info!("Re-initialization after service restart complete");
                if STARTUP_CONNECT_DEFERRED.swap(false, Ordering::Relaxed) {
                    handle_startup_connect(settings, dbus, tray).await;
                }
                break;
            }
            Err(e) => {
                debug!("Re-init attempt {}/5: {}", attempt, e);
                glib::timeout_future(std::time::Duration::from_secs(2)).await;
            }
        }
    }
}

/// A session that was still listed when the sessions service went away.
struct LostSession {
    config_path: String,
    config_name: String,
    connected: bool,
    /// It had been up, though perhaps not any more.
    was_up: bool,
    protected: bool,
    /// Its end was already announced or is a leftover entry: nothing to follow up.
    ended: bool,
    /// The user asked to disconnect it and SessDestroyed hadn't arrived yet.
    user_ended: bool,
}

/// Whether the firewall outlives the sessions service. Pure (I6).
///
/// The service exits by itself once it has been idle for a few minutes, so its
/// absence is no reason to unblock traffic: after a drop with nobody at the
/// keyboard that would undo the kill-switch. Only a disconnect the user had
/// already asked for releases it, and not if another protected VPN was lost.
/// `needed`: some other VPN is on its way back.
fn firewall_stays(rules_active: bool, lost: &[LostSession], needed: bool) -> bool {
    let user_ended = lost.iter().any(|s| s.user_ended);
    let lost_protected = lost
        .iter()
        .any(|s| s.protected && !s.ended && !s.user_ended);
    rules_active && (!user_ended || lost_protected || needed)
}

/// A session that has left the tray, but whose end hasn't been reported, if it was
/// protected. Pure.
fn unreported(
    tray: &VpnTray,
    recent: &HashMap<String, EndedSession>,
) -> Vec<(String, LostSession)> {
    let gone = recent.iter().filter(|(path, ended)| {
        !tray.sessions.contains_key(*path) && tray.end_is_open(&ended.config_path)
    });
    let lost = |(path, ended): (&String, &EndedSession)| {
        let session = LostSession {
            config_path: ended.config_path.clone(),
            config_name: ended.config_name.clone(),
            connected: true,
            was_up: true,
            protected: true,
            ended: false,
            user_ended: false,
        };
        (path.clone(), session)
    };
    gone.map(lost).collect()
}

/// Take stock of the sessions that went with the service.
fn collect_lost_sessions(tray: &ksni::blocking::Handle<VpnTray>) -> Vec<(String, LostSession)> {
    // The session manager is gone, so every cached "recently destroyed"
    // session is dead too — drain the map rather than let it accumulate one
    // entry per session ever connected across service restarts (#2, T4).
    let recent = crate::app::session_ops::RECENT_DESTROYED_SESSIONS
        .lock()
        .map(|mut map| std::mem::take(&mut *map))
        .unwrap_or_default();
    let mut lost: Vec<(String, LostSession)> = tray
        .update(|t| {
            let tracked = t.sessions.iter().map(|(path, s)| {
                // A protected one would no longer be if its end had been reported.
                let unreported = s.status.is_disconnected() && s.kill_switch_active;
                let session = LostSession {
                    config_path: s.config_path.clone(),
                    config_name: s.config_name.clone(),
                    connected: s.status.is_connected() || unreported,
                    was_up: s.was_up(),
                    protected: s.kill_switch_active,
                    ended: s.status.is_disconnected() && !unreported,
                    user_ended: false,
                };
                (path.clone(), session)
            });
            tracked.chain(unreported(t, &recent)).collect()
        })
        .unwrap_or_default();
    if let Ok(mut set) = crate::app::session_ops::USER_DISCONNECTED.lock() {
        for (path, s) in &mut lost {
            s.user_ended = set.remove(path);
        }
    }
    lost
}

/// The sessions service is gone, and every session with it: clear their state.
/// A standing firewall is kept (see [`firewall_stays`]) and the lost VPNs are
/// followed up like any other unexpected drop.
async fn handle_sessions_service_lost(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &ActionSender,
) {
    let (paths, lost): (Vec<_>, Vec<_>) = collect_lost_sessions(tray).into_iter().unzip();
    // Only the ones seen above: a VPN may connect during the calls below.
    tray.update(|t| {
        for (path, s) in paths.iter().zip(&lost) {
            if s.user_ended {
                t.forget_vpn(Some(path), &s.config_path);
            } else {
                t.end_is_known(path, &s.config_path);
            }
            t.sessions.remove(path);
        }
        t.no_end_is_open();
    });
    let needed = super::status_handler::rules_needed(tray, crate::tray::Survivors::All);
    let keep = firewall_stays(crate::dbus::killswitch::rules_active(), &lost, needed);
    info!(
        "OpenVPN3 sessions service disappeared, clearing {} stale session(s); firewall {}",
        lost.len(),
        if keep { "kept" } else { "released" }
    );

    if !keep {
        super::status_handler::release_kill_switch(tray).await;
        super::bypass_apply::settle_bypass(dbus, tray, Why::Ended).await;
    }

    for path in &paths {
        crate::dialogs::close_credentials_dialog(path);
    }

    if keep {
        for s in lost.iter().filter(|s| !s.ended && !s.user_ended) {
            if !s.config_path.is_empty() {
                let loss = if s.connected {
                    Loss::Dropped
                } else {
                    // Also paused, for instance.
                    Loss::Ask { was_up: s.was_up }
                };
                super::lost_vpn::reconnect_or_prompt(
                    dbus,
                    tray,
                    action_tx,
                    &s.config_path,
                    &s.config_name,
                    loss,
                );
            }
        }
    } else if !lost.is_empty() {
        crate::dialogs::show_info_notification(
            "OpenVPN3 Sessions Service Stopped",
            "Active connections were cleared. Reconnect after the service restarts.",
        );
    }
}

fn is_service_appeared(name: &str, expected: &str, old_owner: &str, new_owner: &str) -> bool {
    name == expected && old_owner.is_empty() && !new_owner.is_empty()
}

fn is_service_lost(name: &str, expected: &str, old_owner: &str, new_owner: &str) -> bool {
    name == expected && !old_owner.is_empty() && new_owner.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lost(connected: bool, protected: bool, user_ended: bool) -> LostSession {
        LostSession {
            config_path: "/c/work".into(),
            config_name: "Work".into(),
            connected,
            was_up: connected,
            protected,
            ended: false,
            user_ended,
        }
    }

    #[test]
    fn idle_exit_after_a_drop_keeps_the_firewall() {
        // The leak: the service exits a few minutes after the last session, with
        // the block from the drop still up and nobody there to reconnect.
        assert!(firewall_stays(true, &[], false));
    }

    #[test]
    fn losing_the_service_under_a_live_vpn_keeps_the_firewall() {
        assert!(firewall_stays(true, &[lost(true, true, false)], false));
        // Auto-reconnect was still under way.
        assert!(firewall_stays(true, &[lost(false, false, false)], false));
    }

    #[test]
    fn a_disconnect_the_user_asked_for_still_releases() {
        assert!(!firewall_stays(true, &[lost(true, true, true)], false));
    }

    #[test]
    fn another_protected_vpn_outweighs_a_user_disconnect() {
        // Also one that was reconnecting.
        for connected in [true, false] {
            let sessions = [lost(true, true, true), lost(connected, true, false)];
            assert!(firewall_stays(true, &sessions, false));
        }
        let mut ended = lost(false, true, false);
        ended.ended = true;
        assert!(!firewall_stays(
            true,
            &[lost(true, true, true), ended],
            false
        ));
    }

    #[test]
    fn a_vpn_that_is_on_its_way_back_outweighs_a_user_disconnect() {
        assert!(firewall_stays(true, &[lost(true, true, true)], true));
    }

    /// B left the tray, but nothing has said why it ended.
    #[test]
    fn a_vpn_whose_end_was_not_reported_is_followed_up() {
        let recent = |config: &str| {
            let ended = EndedSession {
                config_path: config.to_string(),
                config_name: "Work".to_string(),
                was_up: true,
            };
            HashMap::from([("/s/b".to_string(), ended)])
        };
        let mut tray = VpnTray::new(futures::channel::mpsc::unbounded().0);
        assert!(
            unreported(&tray, &recent("/c/b")).is_empty(),
            "no protection"
        );
        tray.lose_for_test("/s/b", "/c/b");
        let found = unreported(&tray, &recent("/c/b"));
        let [(path, session)] = found.as_slice() else {
            panic!("not found");
        };
        assert_eq!(
            (path.as_str(), session.config_path.as_str()),
            ("/s/b", "/c/b")
        );
        assert!(session.protected && !session.ended);
        assert!(unreported(&tray, &recent("/c/other")).is_empty());
        tray.no_end_is_open();
        assert!(unreported(&tray, &recent("/c/b")).is_empty());
    }

    #[test]
    fn without_rules_there_is_nothing_to_keep() {
        assert!(!firewall_stays(false, &[], false));
        assert!(!firewall_stays(false, &[lost(true, false, false)], false));
    }

    #[test]
    fn test_service_appeared_valid() {
        assert!(is_service_appeared(
            "net.openvpn.v3.configuration",
            OPENVPN3_SERVICE,
            "",
            ":1.42"
        ));
    }

    #[test]
    fn test_service_appeared_wrong_name() {
        assert!(!is_service_appeared(
            "com.example.Other",
            OPENVPN3_SERVICE,
            "",
            ":1.42"
        ));
    }

    #[test]
    fn test_service_appeared_old_owner_not_empty() {
        assert!(!is_service_appeared(
            "net.openvpn.v3.configuration",
            OPENVPN3_SERVICE,
            ":1.10",
            ":1.42"
        ));
    }

    #[test]
    fn test_service_appeared_new_owner_empty() {
        assert!(!is_service_appeared(
            "net.openvpn.v3.configuration",
            OPENVPN3_SERVICE,
            "",
            ""
        ));
    }

    #[test]
    fn test_service_appeared_both_owners_empty() {
        assert!(!is_service_appeared(
            "net.openvpn.v3.configuration",
            OPENVPN3_SERVICE,
            "",
            ""
        ));
    }

    #[test]
    fn test_service_lost_valid() {
        assert!(is_service_lost(
            "net.openvpn.v3.sessions",
            OPENVPN3_SESSIONS_SERVICE,
            ":1.42",
            ""
        ));
    }

    #[test]
    fn test_service_lost_wrong_name() {
        assert!(!is_service_lost(
            "com.example.Other",
            OPENVPN3_SESSIONS_SERVICE,
            ":1.42",
            ""
        ));
    }

    #[test]
    fn test_service_lost_old_owner_empty() {
        assert!(!is_service_lost(
            "net.openvpn.v3.sessions",
            OPENVPN3_SESSIONS_SERVICE,
            "",
            ""
        ));
    }

    #[test]
    fn test_service_lost_new_owner_not_empty() {
        // Owner *changed* (restart in place) — not a "lost" event.
        assert!(!is_service_lost(
            "net.openvpn.v3.sessions",
            OPENVPN3_SESSIONS_SERVICE,
            ":1.42",
            ":1.43"
        ));
    }

    #[test]
    fn stream_error_is_skipped_not_terminal() {
        // #4: a transient stream error must not end the watcher. There is no
        // "stop" variant to classify into, so a future edit reintroducing a
        // terminal path has to change this enum and trip this test.
        let item = classify_stream_item(Err(zbus::Error::InvalidReply));
        assert!(matches!(item, StreamItem::SkipTransientError(_)));
    }

    #[test]
    fn every_stream_item_outcome_keeps_watching() {
        // Enumerate the taxonomy (CLAUDE.md §D-Bus: a classifier test asserts
        // every variant). Both outcomes continue the loop — Deliver inspects the
        // message, SkipTransientError logs and polls again.
        for err in [
            zbus::Error::InvalidReply,
            zbus::Error::Unsupported,
            zbus::Error::InvalidField,
        ] {
            match classify_stream_item(Err(err)) {
                StreamItem::SkipTransientError(_) => {}
                StreamItem::Deliver(_) => panic!("an Err must not be delivered as a message"),
            }
        }
    }
}
