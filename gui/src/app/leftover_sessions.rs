//! Sessions OpenVPN3 keeps after their tunnel has ended
//!
//! When a server ends a session (e.g. `SESSION_EXPIRED` on resume) the backend
//! reports `ConnDisconnected` and exits, but the session manager only closes a
//! session on Done, Failed or an error. The dead one stays registered: no
//! `SessDestroyed` follows, so nobody is asked to reconnect, and `NewTunnel`
//! refuses the profile as "already running". The app closes them itself.
//!
//! Closing one whose backend is gone works but still returns an error, so
//! success is read from the session manager's list, never from the reply.

use std::collections::{HashMap, HashSet};

use tracing::{info, warn};
use zbus::proxy::CacheProperties;

use crate::dbus::session::SessionManagerProxy;
use crate::tray::{SessionInfo, VpnTray};

use super::session_ops::{
    AUTH_RETRY_SESSIONS, EndedSession, RECENT_DESTROYED_SESSIONS, USER_DISCONNECTED,
    record_session_failure, session_action, take_session_failure,
};

/// How long an ended session stays in the tray, so that the notifications about
/// its end (Disconnecting → Disconnected → Done) still carry its profile name.
const ENDED_SESSION_LINGER_SECS: u32 = 3;

/// Sessions of `config_path` that have ended but may still be registered: the
/// ones the tray shows as ended, and the ones already gone from it whose
/// `SessDestroyed` hasn't come (`recent`). The tray wins where both know a
/// session, as it may have been started again since. Pure (I6).
fn find_leftovers(
    config_path: &str,
    tracked: &HashMap<String, SessionInfo>,
    recent: &HashMap<String, EndedSession>,
) -> Vec<String> {
    let ended = tracked
        .iter()
        .filter(|(_, s)| s.config_path == config_path && s.status.is_reconnectable())
        .map(|(path, _)| path);
    let untracked = recent
        .iter()
        .filter(|(path, ended)| ended.config_path == config_path && !tracked.contains_key(*path))
        .map(|(path, _)| path);
    ended.chain(untracked).cloned().collect()
}

/// Remove `path` from the tracked sessions if it is still disconnected, and
/// return whether its tunnel had been up. `None` if it is gone or has been
/// started again. Pure (I6).
fn take_if_ended(tracked: &mut HashMap<String, SessionInfo>, path: &str) -> Option<bool> {
    if !tracked.get(path)?.status.is_disconnected() {
        return None;
    }
    tracked.remove(path).map(|s| s.was_up())
}

/// [`take_if_ended`] for the tray. If the VPN was protected it still is: its
/// SessDestroyed, which says what to do about it, may be to come. Pure (I6).
fn take_out_ended(tray: &mut VpnTray, path: &str) -> Option<bool> {
    let session = tray.sessions.get(path)?.clone();
    let was_connected = take_if_ended(&mut tray.sessions, path)?;
    tray.lose_removed(session);
    Some(was_connected)
}

/// Whether the session manager still lists the session; `None` if it can't be
/// asked. Unlike reading a property of the session, this doesn't disturb it:
/// OpenVPN3 drops a session with a dead backend on any access.
pub(super) async fn is_registered(dbus: &zbus::Connection, session_path: &str) -> Option<bool> {
    let manager = SessionManagerProxy::builder(dbus)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .ok()?;
    match manager.FetchAvailableSessions().await {
        Ok(paths) => Some(paths.iter().any(|p| p.as_str() == session_path)),
        Err(e) => {
            warn!("Could not list the OpenVPN3 sessions: {}", e);
            None
        }
    }
}

/// Close a session on the backend. Returns whether it is known to be gone.
async fn close(dbus: &zbus::Connection, session_path: &str) -> bool {
    if let Err(e) = session_action(dbus, session_path, "disconnect").await {
        // Expected if its backend is dead; the list below has the answer.
        info!("Closing ended session {}: {}", session_path, e);
    }
    is_registered(dbus, session_path).await == Some(false)
}

/// Remember the sessions of `config_path` that need closing before it can
/// connect again. Call before dropping them from the tray.
pub(super) fn collect(tray: &ksni::blocking::Handle<VpnTray>, config_path: &str) -> Vec<String> {
    let recent = RECENT_DESTROYED_SESSIONS
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default();
    tray.update(|t| find_leftovers(config_path, &t.sessions, &recent))
        .unwrap_or_default()
}

/// Mark a session as making way for a new one, so that its end leaves the
/// firewall alone and asks nothing — unless the user disconnected it, which must
/// still release the firewall. Returns whether this call marked it.
pub(super) fn mark_replaced(session_path: &str) -> bool {
    let (Ok(by_user), Ok(mut replaced)) = (USER_DISCONNECTED.lock(), AUTH_RETRY_SESSIONS.lock())
    else {
        return false;
    };
    mark(session_path, &by_user, &mut replaced)
}

/// [`mark_replaced`] on the given sets. Pure (I6).
fn mark(path: &str, by_user: &HashSet<String>, replaced: &mut HashSet<String>) -> bool {
    !by_user.contains(path) && replaced.insert(path.to_string())
}

/// Take back [`mark_replaced`]: the session stays, so its end, when it comes, is a
/// real one.
pub(super) fn unmark_replaced(session_path: &str) {
    if let Ok(mut set) = AUTH_RETRY_SESSIONS.lock() {
        set.remove(session_path);
    }
}

/// Close what [`collect`] found, to make way for a new tunnel (see
/// [`mark_replaced`]).
pub(super) async fn close_replaced(dbus: &zbus::Connection, leftovers: Vec<String>) {
    for path in leftovers {
        let marked = mark_replaced(&path);
        if close(dbus, &path).await {
            info!("Closed ended session {} before reconnecting", path);
            continue;
        }
        warn!("Ended session {} could not be closed", path);
        if marked {
            unmark_replaced(&path);
        }
    }
}

/// A session reported Disconnected: take it out of the tray shortly, and close it
/// on the backend if it is still there by then. The `SessDestroyed` that brings
/// on is what offers to reconnect. Impure (spawned future + D-Bus).
pub(super) fn schedule_removal(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    session_path: &str,
) {
    let dbus = dbus.clone();
    let tray = tray.clone();
    let path = session_path.to_string();
    glib::spawn_future_local(async move {
        glib::timeout_future_seconds(ENDED_SESSION_LINGER_SECS).await;
        let ended = tray.update(|t| take_out_ended(t, &path));
        let Some(was_connected) = ended.flatten() else {
            return;
        };
        close_ended(&dbus, &path, was_connected).await;
    });
}

/// Close an ended session that OpenVPN3 still holds. Recorded as a failure, so
/// that an attempt that never came up is not retried forever.
async fn close_ended(dbus: &zbus::Connection, path: &str, was_connected: bool) {
    // Usually closed by OpenVPN3 already.
    if is_registered(dbus, path).await == Some(false) {
        return;
    }
    record_session_failure(path, was_connected);
    if close(dbus, path).await {
        info!("Closed session {} left behind by OpenVPN3", path);
    } else {
        warn!("Ended session {} could not be closed", path);
        take_session_failure(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::SessionStatus;
    use std::sync::{Arc, Mutex};
    use zbus::zvariant::OwnedObjectPath;

    const WORK: &str = "/net/openvpn/v3/configuration/work";
    const HOME: &str = "/net/openvpn/v3/configuration/home";

    fn session(config_path: &str, minor: u32) -> SessionInfo {
        SessionInfo {
            session_path: String::new(),
            config_path: config_path.into(),
            config_name: "VPN".into(),
            status: SessionStatus::new(2, minor, String::new()),
            connected_at: None,
            up_since: None,
            bytes_in: 0,
            bytes_out: 0,
            last_bytes_in: 0,
            last_bytes_out: 0,
            idle_started_at: None,
            idle_since: None,
            kill_switch_active: false,
        }
    }

    fn tracked(entries: &[(&str, &str, u32)]) -> HashMap<String, SessionInfo> {
        entries
            .iter()
            .map(|(path, config, minor)| (path.to_string(), session(config, *minor)))
            .collect()
    }

    fn recent(entries: &[(&str, &str)]) -> HashMap<String, EndedSession> {
        let ended = |(path, config): &(&str, &str)| {
            let session = EndedSession::from(&session(config, 9));
            (path.to_string(), session)
        };
        entries.iter().map(ended).collect()
    }

    /// Its SessDestroyed may be to come, and nobody has given it up.
    #[test]
    fn a_protected_vpn_stays_so_when_its_ended_session_leaves_the_tray() {
        for (covered, minor, open) in [(true, 9, true), (false, 9, false), (true, 7, false)] {
            let mut tray = VpnTray::new(futures::channel::mpsc::unbounded().0);
            let mut ended = session(WORK, minor);
            ended.kill_switch_active = covered;
            tray.sessions.insert("/s/1".into(), ended);
            take_out_ended(&mut tray, "/s/1");
            assert_eq!(tray.end_is_open(WORK), open);
            assert_eq!(tray.sessions.is_empty(), minor == 9);
        }
    }

    #[test]
    fn nothing_known_means_nothing_to_close() {
        assert!(find_leftovers(WORK, &HashMap::new(), &HashMap::new()).is_empty());
    }

    #[test]
    fn ended_session_is_found_in_the_tray_and_after_leaving_it() {
        // 9 = Disconnected, 10 = Failed
        let in_tray = tracked(&[("/s/1", WORK, 9), ("/s/2", WORK, 10)]);
        let mut found = find_leftovers(WORK, &in_tray, &HashMap::new());
        found.sort();
        assert_eq!(found, ["/s/1", "/s/2"]);
        let gone = recent(&[("/s/1", WORK)]);
        assert_eq!(find_leftovers(WORK, &HashMap::new(), &gone), ["/s/1"]);
        // Known to both: closed once.
        let in_tray = tracked(&[("/s/1", WORK, 9)]);
        assert_eq!(find_leftovers(WORK, &in_tray, &gone), ["/s/1"]);
    }

    #[test]
    fn a_session_in_use_is_never_a_leftover() {
        // Connecting, Connected, Reconnecting, Paused — even if it had been
        // seen to disconnect before.
        for minor in [6, 7, 12, 14] {
            let in_tray = tracked(&[("/s/1", WORK, minor)]);
            let seen = recent(&[("/s/1", WORK)]);
            assert!(find_leftovers(WORK, &in_tray, &seen).is_empty(), "{minor}");
        }
    }

    #[test]
    fn other_profiles_are_left_alone() {
        let in_tray = tracked(&[("/s/1", HOME, 9)]);
        let gone = recent(&[("/s/2", HOME)]);
        assert!(find_leftovers(WORK, &in_tray, &gone).is_empty());
    }

    #[test]
    fn only_a_session_still_disconnected_is_taken() {
        let mut t = tracked(&[("/s/1", WORK, 9), ("/s/2", WORK, 6)]);
        assert_eq!(take_if_ended(&mut t, "/s/1"), Some(false));
        assert_eq!(take_if_ended(&mut t, "/s/1"), None);
        assert_eq!(take_if_ended(&mut t, "/s/2"), None, "started again");
        assert!(t.contains_key("/s/2"));
    }

    #[test]
    fn taking_reports_whether_the_tunnel_had_been_up() {
        let mut t = tracked(&[("/s/1", WORK, 9), ("/s/2", WORK, 9)]);
        t.get_mut("/s/1").unwrap().connected_at = Some(std::time::Instant::now());
        t.get_mut("/s/2").unwrap().kill_switch_active = true;
        assert_eq!(take_if_ended(&mut t, "/s/1"), Some(true));
        assert_eq!(take_if_ended(&mut t, "/s/2"), Some(true));
    }

    // --- Against a stand-in for the session manager --------------------------
    // Follows openvpn3-linux v27: `Session::Authorize` pings the backend on any
    // access, and if that fails removes the session *and* returns an error.

    #[derive(Clone, Copy, PartialEq)]
    enum Backend {
        /// Closes when asked.
        Alive,
        /// Its process has exited.
        Dead,
        /// Refuses to close, e.g. a session of another user.
        Refuses,
    }

    type Registered = Arc<Mutex<HashMap<String, Backend>>>;

    struct FakeManager(Registered);

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeManager {
        #[zbus(name = "FetchAvailableSessions")]
        fn fetch(&self) -> Vec<OwnedObjectPath> {
            let sessions = self.0.lock().unwrap();
            sessions
                .keys()
                .map(|p| OwnedObjectPath::try_from(p.as_str()).unwrap())
                .collect()
        }
    }

    struct FakeSession(Registered, String);

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeSession {
        #[zbus(name = "Disconnect")]
        fn disconnect(&self) -> zbus::fdo::Result<()> {
            let mut sessions = self.0.lock().unwrap();
            let failed = |m: &str| Err(zbus::fdo::Error::Failed(m.into()));
            match sessions.get(&self.1) {
                Some(Backend::Alive) => {
                    sessions.remove(&self.1);
                    Ok(())
                }
                Some(Backend::Dead) => {
                    sessions.remove(&self.1);
                    failed("Backend VPN process did not respond")
                }
                Some(Backend::Refuses) => failed("Access denied"),
                None => failed("Object does not exist"),
            }
        }
    }

    /// Run `test` against a session manager holding one session at `path`.
    fn with_session<F, Fut>(path: &'static str, backend: Backend, test: F)
    where
        F: FnOnce(zbus::Connection, Registered) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let registered: Registered =
            Arc::new(Mutex::new(HashMap::from([(path.to_string(), backend)])));
        crate::dbus::stand_in::with_service(
            |bus| {
                bus.serve_at("/net/openvpn/v3/sessions", FakeManager(registered.clone()))?
                    .serve_at(path, FakeSession(registered.clone(), path.to_string()))
            },
            |dbus| test(dbus, registered.clone()),
        );
    }

    fn is_replaced(path: &str) -> bool {
        AUTH_RETRY_SESSIONS.lock().unwrap().contains(path)
    }

    #[test]
    fn dead_session_is_closed_though_the_call_reports_an_error() {
        let path = "/net/openvpn/v3/sessions/left1";
        with_session(path, Backend::Dead, |dbus, registered| async move {
            assert_eq!(is_registered(&dbus, path).await, Some(true));
            close_replaced(&dbus, vec![path.into()]).await;
            assert!(registered.lock().unwrap().is_empty());
            // For the SessDestroyed to come: a new tunnel takes its place.
            assert!(is_replaced(path));
        });
    }

    #[test]
    fn ended_session_with_a_live_backend_is_closed() {
        let path = "/net/openvpn/v3/sessions/left2";
        with_session(path, Backend::Alive, |dbus, registered| async move {
            close_replaced(&dbus, vec![path.into()]).await;
            assert!(registered.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn a_session_that_stays_is_not_taken_for_replaced() {
        let path = "/net/openvpn/v3/sessions/left3";
        with_session(path, Backend::Refuses, |dbus, registered| async move {
            close_replaced(&dbus, vec![path.into()]).await;
            assert!(!registered.lock().unwrap().is_empty());
            assert!(!is_replaced(path));
        });
    }

    #[test]
    fn a_session_the_user_disconnected_still_releases_the_firewall() {
        let path = "/net/openvpn/v3/sessions/left4";
        with_session(path, Backend::Dead, |dbus, _| async move {
            USER_DISCONNECTED.lock().unwrap().insert(path.into());
            close_replaced(&dbus, vec![path.into()]).await;
            assert!(!is_replaced(path));
            assert!(USER_DISCONNECTED.lock().unwrap().remove(path));
        });
    }

    #[test]
    fn a_mark_is_put_once_and_never_on_a_user_disconnect() {
        let by_user = HashSet::from(["/s/1".to_string()]);
        let mut replaced = HashSet::new();
        assert!(!mark("/s/1", &by_user, &mut replaced));
        assert!(replaced.is_empty());
        assert!(mark("/s/2", &by_user, &mut replaced));
        // Whoever put it first takes it back, nobody else.
        assert!(!mark("/s/2", &by_user, &mut replaced));
        assert!(replaced.contains("/s/2"));
    }

    #[test]
    fn closing_an_expired_session_counts_as_losing_the_vpn() {
        let path = "/net/openvpn/v3/sessions/left5";
        with_session(path, Backend::Dead, |dbus, registered| async move {
            close_ended(&dbus, path, true).await;
            assert!(registered.lock().unwrap().is_empty());
            assert_eq!(take_session_failure(path), Some(true));
        });
    }

    #[test]
    fn no_failure_is_left_for_a_session_already_gone_or_staying() {
        let path = "/net/openvpn/v3/sessions/left6";
        with_session(path, Backend::Refuses, |dbus, registered| async move {
            close_ended(&dbus, path, true).await;
            assert_eq!(take_session_failure(path), None);
            registered.lock().unwrap().clear();
            close_ended(&dbus, path, true).await;
            assert_eq!(take_session_failure(path), None);
        });
    }

    #[test]
    fn an_unreachable_session_manager_is_not_an_answer() {
        let path = "/net/openvpn/v3/sessions/left7";
        with_session(path, Backend::Dead, |dbus, _| async move {
            dbus.clone().close().await.unwrap();
            assert_eq!(is_registered(&dbus, path).await, None);
        });
    }
}
