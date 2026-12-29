//! Session D-Bus operations

use std::collections::{HashMap, HashSet};

use tracing::{error, info, warn};

/// Session paths the user explicitly disconnected (not unexpected drops)
pub(crate) static USER_DISCONNECTED: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// Session paths being replaced by a new tunnel for the same config: by the
/// auth-retry loop (wrong password) or by connecting again. Like
/// `USER_DISCONNECTED` these suppress the SessDestroyed reconnect prompt, but
/// they are NOT a user request to drop protection: a replacement session is coming, so the kill-switch teardown
/// path must skip them. Keeping this separate from `USER_DISCONNECTED` is what
/// stops an auth retry from stripping the firewall mid-swap (H3).
pub(crate) static AUTH_RETRY_SESSIONS: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// Session paths the app is tearing down because the backend reported an error,
/// with whether the tunnel had been up. Not a user request to drop protection:
/// counting these as `USER_DISCONNECTED` released the firewall at the moment
/// the tunnel died. Drained on SessDestroyed.
static FAILED_SESSIONS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, bool>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Mark a session as failed. Call before spawning the disconnect so
/// SessDestroyed can't be handled ahead of the marker. Poison-tolerant: an
/// unmarked session reads as an unexpected drop, which keeps the firewall up.
pub(crate) fn record_session_failure(session_path: &str, was_connected: bool) {
    if let Ok(mut m) = FAILED_SESSIONS.lock() {
        // Sticky: a session often reports several errors, and the tray entry
        // that proves it was up may be gone by the later ones.
        *m.entry(session_path.to_string()).or_default() |= was_connected;
    }
}

/// Consume the failure marker: `Some(was_connected)` if the app ended the session.
pub(crate) fn take_session_failure(session_path: &str) -> Option<bool> {
    FAILED_SESSIONS
        .lock()
        .ok()
        .and_then(|mut m| m.remove(session_path))
}

/// Sessions that were ended on purpose and are gone, for a while after that.
static ENDED_ON_PURPOSE: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// What was known about the end of a session before it came.
pub(crate) struct EndMarkers {
    /// See [`USER_DISCONNECTED`].
    pub(crate) by_user: bool,
    /// See [`AUTH_RETRY_SESSIONS`].
    pub(crate) replaced: bool,
    /// See [`take_session_failure`].
    pub(crate) failure: Option<bool>,
}

impl EndMarkers {
    fn on_purpose(&self) -> bool {
        self.by_user || self.replaced || self.failure.is_some()
    }
}

/// Consume all markers of a session that is gone, so that none is left behind.
/// [`ended_on_purpose`] still knows until [`forget_end`].
pub(crate) fn take_end_markers(session_path: &str) -> EndMarkers {
    let take = |set: &std::sync::Mutex<HashSet<String>>| {
        set.lock().is_ok_and(|mut set| set.remove(session_path))
    };
    let markers = EndMarkers {
        by_user: take(&USER_DISCONNECTED),
        replaced: take(&AUTH_RETRY_SESSIONS),
        failure: take_session_failure(session_path),
    };
    if markers.on_purpose()
        && let Ok(mut ended) = ENDED_ON_PURPOSE.lock()
    {
        ended.insert(session_path.to_string());
    }
    markers
}

/// Forget how a session ended. By then nothing is being done with it any more.
pub(crate) fn forget_end(session_path: &str) {
    if let Ok(mut ended) = ENDED_ON_PURPOSE.lock() {
        ended.remove(session_path);
    }
}

/// Whether the user or the app has ended the session, or is about to. Then nobody
/// has to be told that something else failed because of it.
///
/// That a session has ended is not enough: OpenVPN3 (v27) also sends SessDestroyed
/// for one that it failed to set up, and then the error is all the user gets.
fn ended_on_purpose(session_path: &str) -> bool {
    let has = |set: &std::sync::Mutex<HashSet<String>>| {
        set.lock().is_ok_and(|set| set.contains(session_path))
    };
    has(&USER_DISCONNECTED)
        || has(&AUTH_RETRY_SESSIONS)
        || FAILED_SESSIONS
            .lock()
            .is_ok_and(|failed| failed.contains_key(session_path))
        || has(&ENDED_ON_PURPOSE)
}

/// Last stall-driven auto-reconnect attempt, keyed by **config_path** — the
/// stable identity across a session's destroy/recreate cycle. A stall-driven
/// disconnect tears down the session (SessDestroyed) and the reconnect builds a
/// fresh one, so a per-session timestamp would be lost at exactly the boundary
/// it needs to survive → against a dead server reconnect fired every
/// `stall_threshold` instead of `cooldown_secs` (H5). Scoping by config_path
/// makes the cooldown outlive the session it throttles.
pub(crate) static AUTO_RECONNECT_ATTEMPTED_AT: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::time::Instant>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Read this config's last stall-driven reconnect attempt (for cooldown check).
/// Poison-tolerant: a poisoned lock reads as "never attempted" (worst case one
/// un-throttled reconnect, which is safe).
pub(crate) fn last_auto_reconnect_attempt(config_path: &str) -> Option<std::time::Instant> {
    AUTO_RECONNECT_ATTEMPTED_AT
        .lock()
        .ok()
        .and_then(|m| m.get(config_path).copied())
}

/// Stamp that a stall-driven reconnect fired for this config now.
/// Poison-tolerant: a poisoned lock skips the stamp (worst case one extra
/// reconnect sooner, which is safe).
pub(crate) fn record_auto_reconnect_attempt(config_path: &str) {
    if let Ok(mut m) = AUTO_RECONNECT_ATTEMPTED_AT.lock() {
        m.insert(config_path.to_string(), std::time::Instant::now());
    }
}

/// Side-channel cache of (config_path, config_name) for sessions removed from
/// the tray on `ConnDisconnected` before `SessDestroyed` arrives.
///
/// `status_handler` schedules a 3s `tray.sessions.remove()` on disconnect to
/// suppress zombie "Profile: Done" entries, but the SessionManager's
/// `SessDestroyed` event can take ~8s after that. Without this cache, the
/// SessDestroyed handler reads `tray.sessions.get()` and gets `None`, so the
/// unexpected-drop reconnect notification silently fails to fire. Populated
/// before removal; drained on SessDestroyed read.
pub(crate) static RECENT_DESTROYED_SESSIONS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, (String, String)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

use crate::dbus::session::{SessionManagerProxy, SessionProxy};
use crate::dbus::types::SessionStatus;
use crate::settings::Settings;
use crate::tray::{SessionInfo, VpnTray};

use super::connecting::{ConnectGuard, OpenSession};

/// D-Bus error names that indicate cold-start activation race — first
/// `NewTunnel` after fresh login can fire before openvpn3-sessionmgr has
/// spawned; the service activates on demand and subsequent attempts succeed.
fn is_retryable_activation_error_name(name: &str) -> bool {
    matches!(
        name,
        "org.freedesktop.DBus.Error.UnknownObject"
            | "org.freedesktop.DBus.Error.UnknownMethod"
            | "org.freedesktop.DBus.Error.ServiceUnknown"
            | "org.freedesktop.DBus.Error.NameHasNoOwner"
    )
}

fn is_retryable_activation_error(err: &zbus::Error) -> bool {
    matches!(err, zbus::Error::MethodError(name, _, _) if is_retryable_activation_error_name(name.as_str()))
}

/// Wrap `NewTunnel` with backoff for cold-start D-Bus activation races.
/// 3 retries at 500ms / 1s / 2s; non-activation errors bubble up immediately.
async fn new_tunnel_with_retry(
    session_manager: &SessionManagerProxy<'_>,
    obj_path: zbus::zvariant::ObjectPath<'_>,
) -> zbus::Result<OwnedObjectPath> {
    const BACKOFFS_MS: [u64; 3] = [500, 1000, 2000];
    for (attempt, delay_ms) in BACKOFFS_MS.iter().enumerate() {
        match session_manager.NewTunnel(obj_path.clone()).await {
            Ok(p) => return Ok(p),
            Err(e) if is_retryable_activation_error(&e) => {
                warn!(
                    "NewTunnel attempt {}/4 failed (activation race): {}; retrying in {}ms",
                    attempt + 1,
                    e,
                    delay_ms
                );
                glib::timeout_future(std::time::Duration::from_millis(*delay_ms)).await;
            }
            Err(e) => return Err(e),
        }
    }
    session_manager.NewTunnel(obj_path).await
}

/// Connect to a VPN configuration. No-op if its tunnel is already up or coming
/// up: a delayed auto-reconnect or an old Reconnect notification can fire after
/// the user has reconnected, and a second tunnel would push the first out of
/// the tray with no way to disconnect it. A session waiting for the user gets its
/// sign-in window back instead.
pub(crate) async fn connect_to_config(
    dbus: &zbus::Connection,
    config_path_str: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
    settings: &Settings,
) -> anyhow::Result<()> {
    if tray
        .update(|t| t.has_active_tunnel(config_path_str))
        .unwrap_or(false)
    {
        info!("Connect skipped: {} already has a tunnel", config_path_str);
        return Ok(());
    }
    let Some(guard) = ConnectGuard::acquire(config_path_str) else {
        info!("Connect skipped: {} is being connected", config_path_str);
        return Ok(());
    };

    // Get config name (canonical VpnTray lookup). Fallback is FALLBACK_NAME
    // ("VPN Connection"), NOT UNKNOWN_CONFIG_NAME: this name is persisted as
    // most-recent AND drives the pre-0.3.11 keyring-migration lookup, so the
    // sentinel must match. (v0.4.2 regression: D3 hoist collapsed this onto
    // "Unknown"; restored v0.4.3.)
    let config_name =
        crate::tray::resolve_config_name_or(tray, config_path_str, crate::tray::FALLBACK_NAME);

    // Save as most recent
    settings.set_most_recent_config(config_path_str, &config_name);

    match super::connecting::continue_open_session(dbus, tray, config_path_str, &config_name)
        .await?
    {
        OpenSession::None => {}
        OpenSession::Settled => return Ok(()),
        OpenSession::NeedsCredentials(path) => {
            drop(guard);
            let asked = ask_for_credentials(dbus, &path, config_path_str, &config_name).await;
            return match asked {
                Ok(()) => Ok(()),
                Err(e) => unless_ended_on_purpose(&path, e),
            };
        }
    }

    // Remove any stale sessions for this config before creating a new one.
    // Sessions linger in the tray for 3-5s after disconnect (delayed removal);
    // without cleanup, reconnecting would leave duplicate entries. OpenVPN3 may
    // still hold them too, and allows only one session per config.
    let leftovers = super::leftover_sessions::collect(tray, config_path_str);
    {
        let cp = config_path_str.to_string();
        tray.update(move |t| {
            t.sessions.retain(|_, s| s.config_path != cp);
        });
    }
    super::leftover_sessions::close_replaced(dbus, leftovers).await;

    // Create session
    let session_manager = SessionManagerProxy::builder(dbus)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let obj_path = zbus::zvariant::ObjectPath::try_from(config_path_str)?;
    let session_path = new_tunnel_with_retry(&session_manager, obj_path).await?;
    info!("Session created: {}", session_path);
    if ended_on_purpose(session_path.as_str()) {
        info!("Session {} was ended already", session_path);
        return Ok(());
    }

    // Add session to tray immediately
    let sp = session_path.as_str().to_string();
    let cp = config_path_str.to_string();
    let cn = config_name.clone();
    tray.update(move |t| {
        t.sessions.insert(
            sp.clone(),
            SessionInfo {
                session_path: sp,
                config_path: cp,
                config_name: cn,
                status: SessionStatus::new(0, 0, "Connecting".to_string()),
                connected_at: None,
                bytes_in: 0,
                bytes_out: 0,
                last_bytes_in: 0,
                last_bytes_out: 0,
                idle_started_at: None,
                idle_since: None,
                kill_switch_active: false,
            },
        );
    });

    let path = session_path.as_str();
    let started = start_new_session(dbus, path, config_path_str, &config_name, guard).await;
    let Err(e) = started else {
        return Ok(());
    };
    let result = unless_ended_on_purpose(path, e);
    // OpenVPN3 couldn't set it up. It may have said so before the entry was made.
    if result.is_err() && super::leftover_sessions::is_registered(dbus, path).await == Some(false) {
        let path = path.to_string();
        tray.update(move |t| t.remove_unless_ended(&path));
    }
    result
}

/// Pass on `error`, which came of something done with a session, unless the session
/// was ended on purpose meanwhile: see [`ended_on_purpose`].
pub(super) fn unless_ended_on_purpose(
    session_path: &str,
    error: anyhow::Error,
) -> anyhow::Result<()> {
    if ended_on_purpose(session_path) {
        info!("Session {} was ended meanwhile: {}", session_path, error);
        return Ok(());
    }
    Err(error)
}

/// Start a session just created, or show its sign-in window. Lets go of `guard`
/// before waiting for the user.
async fn start_new_session(
    dbus: &zbus::Connection,
    session_path: &str,
    config_path: &str,
    config_name: &str,
    guard: ConnectGuard,
) -> anyhow::Result<()> {
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .build()
        .await?;
    let started = start_session(&session).await?;
    drop(guard);
    if !started {
        ask_for_credentials(dbus, session_path, config_path, config_name).await?;
    }
    Ok(())
}

/// Tell a session that isn't running to connect. Returns `false` if it needs
/// credentials first.
pub(super) async fn start_session(session: &SessionProxy<'_>) -> anyhow::Result<bool> {
    let path = session.inner().path().as_str();
    // Ready() fails if credentials are needed
    if let Err(e) = session.Ready().await {
        info!("Session not ready (needs credentials): {}", e);
        return Ok(false);
    }
    session.Connect().await?;
    info!("Session connected: {}", path);
    Ok(true)
}

/// Show the sign-in window for a session without anything filled in but what the
/// keyring holds. Waits for the keyring to be unlocked, i.e. for the user.
async fn ask_for_credentials(
    dbus: &zbus::Connection,
    session_path: &str,
    config_path: &str,
    config_name: &str,
) -> anyhow::Result<()> {
    super::credential_handler::request_credentials(
        dbus,
        session_path,
        config_path,
        config_name,
        HashMap::new(),
    )
    .await
}

/// Perform a session action (disconnect, pause, resume, restart)
pub(crate) async fn session_action(
    dbus: &zbus::Connection,
    session_path_str: &str,
    action: &str,
) -> anyhow::Result<()> {
    let session_path = OwnedObjectPath::try_from(session_path_str)?;
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .build()
        .await?;

    match action {
        "disconnect" => session.Disconnect().await?,
        "pause" => session.Pause("User requested").await?,
        "resume" => session.Resume().await?,
        "restart" => session.Restart().await?,
        _ => warn!("Unknown session action: {}", action),
    }

    info!("Session {}: {}", action, session_path_str);
    Ok(())
}

/// Resume a paused session, re-requesting credentials if the server
/// invalidated the session while paused (e.g. session timeout).
pub(crate) async fn resume_session(
    dbus: &zbus::Connection,
    session_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<()> {
    match resume_or_ask(dbus, session_path, tray).await {
        Ok(()) => Ok(()),
        Err(e) => unless_ended_on_purpose(session_path, e),
    }
}

async fn resume_or_ask(
    dbus: &zbus::Connection,
    session_path_str: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
) -> anyhow::Result<()> {
    let session_path = OwnedObjectPath::try_from(session_path_str)?;
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .build()
        .await?;

    session.Resume().await?;
    info!("Session resumed: {}", session_path_str);

    match session.Ready().await {
        Ok(()) => {
            info!(
                "Session {} ready after resume — no credentials needed (re-auth, if required, will arrive via StatusChange)",
                session_path_str
            );
        }
        Err(e) => {
            info!("Session not ready after resume (needs credentials): {}", e);
            let (config_name, config_path) =
                crate::tray::session_config_identity(tray, session_path_str);
            ask_for_credentials(dbus, session_path_str, &config_path, &config_name).await?;
        }
    }

    Ok(())
}

/// Disconnect a session at the user's request, marked as such so SessDestroyed
/// releases the firewall and shows no reconnect prompt. An error for a session
/// that is gone is no failure: OpenVPN3 returns one when it closes a session
/// whose backend has died.
pub(crate) async fn disconnect_by_user(
    dbus: &zbus::Connection,
    session_path: &str,
) -> anyhow::Result<()> {
    let marked = mark_user_disconnect(session_path);
    let result = session_action(dbus, session_path, "disconnect").await;
    if let Err(e) = &result {
        if super::leftover_sessions::is_registered(dbus, session_path).await == Some(false) {
            info!("Session {} is gone: {}", session_path, e);
            return Ok(());
        }
        let still_alive = session_is_alive(dbus, session_path).await;
        settle_failed_disconnect(session_path, marked, still_alive);
    }
    result
}

/// Record that the user asked to end this session. Returns `false` if an earlier
/// request had already done so. Poison-tolerant: worst case is a redundant
/// reconnect prompt, never a panic that blocks the disconnect.
fn mark_user_disconnect(session_path: &str) -> bool {
    match USER_DISCONNECTED.lock() {
        Ok(mut set) => set.insert(session_path.to_string()),
        Err(_) => {
            warn!("USER_DISCONNECTED lock poisoned — SessDestroyed may show reconnect prompt");
            false
        }
    }
}

/// After a Disconnect call failed: a session that is still there keeps running,
/// so forget the request — a later drop would be a real one, and must keep the
/// firewall up. A session that is gone still has its SessDestroyed to come.
///
/// `marked`: this call recorded the request. If not, an earlier Disconnect did,
/// and may be what this one collided with.
fn settle_failed_disconnect(session_path: &str, marked: bool, still_alive: bool) {
    if marked
        && still_alive
        && let Ok(mut set) = USER_DISCONNECTED.lock()
    {
        set.remove(session_path);
    }
}

/// Whether the session still answers on D-Bus.
async fn session_is_alive(dbus: &zbus::Connection, session_path: &str) -> bool {
    let Ok(builder) = SessionProxy::builder(dbus).path(session_path) else {
        return false;
    };
    match builder.cache_properties(CacheProperties::No).build().await {
        Ok(session) => session.status().await.is_ok(),
        Err(_) => false,
    }
}

/// End a session whose sign-in the user cancelled, and say so.
///
/// Recorded as an attempt that never came up, not as a disconnect by the user:
/// auto-reconnect may have opened that window after a drop, and closing it is no
/// request to take down the firewall the drop left standing.
pub(crate) async fn cancel_sign_in(dbus: &zbus::Connection, session_path: &str, message: &str) {
    record_session_failure(session_path, false);
    if let Err(e) = session_action(dbus, session_path, "disconnect").await {
        error!("Failed to disconnect session {}: {}", session_path, e);
        // Still there, so it may yet connect; a later drop is a new event.
        if session_is_alive(dbus, session_path).await {
            take_session_failure(session_path);
        }
    }
    crate::dialogs::show_connection_error_notification("Connection Cancelled", message);
}

/// Disconnect a session and show an error notification, without classifying
/// why it ended.
pub(crate) async fn disconnect_and_notify(
    dbus: &zbus::Connection,
    session_path: &str,
    title: &str,
    message: &str,
) {
    if let Err(e) = session_action(dbus, session_path, "disconnect").await {
        error!("Failed to disconnect session {}: {}", session_path, e);
    }
    crate::dialogs::show_connection_error_notification(title, message);
}

#[cfg(test)]
mod tests {
    use super::*;

    const P1: &str = "/net/openvpn/v3/sessions/test000000000001";
    const P2: &str = "/net/openvpn/v3/sessions/test000000000002";

    fn cleanup(paths: &[&str]) {
        if let Ok(mut set) = USER_DISCONNECTED.lock() {
            for p in paths {
                set.remove(*p);
            }
        }
    }

    #[test]
    fn test_user_disconnected_insert_and_remove() {
        cleanup(&[P1]);
        USER_DISCONNECTED.lock().unwrap().insert(P1.to_string());
        let removed = USER_DISCONNECTED.lock().unwrap().remove(P1);
        assert!(removed, "inserted path should be removable");
        let again = USER_DISCONNECTED.lock().unwrap().remove(P1);
        assert!(!again, "second remove of same path should return false");
    }

    #[test]
    fn test_user_disconnected_missing_path_returns_false() {
        cleanup(&[P2]);
        let removed = USER_DISCONNECTED.lock().unwrap().remove(P2);
        assert!(!removed, "removing absent path should return false");
    }

    #[test]
    fn test_user_disconnected_multiple_sessions() {
        cleanup(&[P1, P2]);
        {
            let mut set = USER_DISCONNECTED.lock().unwrap();
            set.insert(P1.to_string());
            set.insert(P2.to_string());
        }
        USER_DISCONNECTED.lock().unwrap().remove(P1);
        let p2_present = USER_DISCONNECTED.lock().unwrap().contains(P2);
        assert!(p2_present, "P2 should still be present after removing P1");
        cleanup(&[P2]);
    }

    #[test]
    fn test_user_disconnected_lock_accessible() {
        let _guard = USER_DISCONNECTED.lock().unwrap();
    }

    #[test]
    fn failed_disconnect_of_a_live_session_is_forgotten() {
        // Otherwise a real drop hours later counts as wanted and the firewall
        // is released.
        const PATH: &str = "/net/openvpn/v3/sessions/test_disconnect_failed";
        USER_DISCONNECTED.lock().unwrap().insert(PATH.to_string());
        settle_failed_disconnect(PATH, true, true);
        assert!(!USER_DISCONNECTED.lock().unwrap().contains(PATH));
    }

    #[test]
    fn a_failed_second_disconnect_keeps_the_first_request() {
        // The first call is still ending the session; without its marker that
        // would count as a drop and keep the firewall up.
        const PATH: &str = "/net/openvpn/v3/sessions/test_disconnect_twice";
        assert!(mark_user_disconnect(PATH));
        assert!(!mark_user_disconnect(PATH));
        settle_failed_disconnect(PATH, false, true);
        assert!(USER_DISCONNECTED.lock().unwrap().remove(PATH));
    }

    #[test]
    fn failed_disconnect_of_a_gone_session_still_counts_as_wanted() {
        // It went away by itself first; SessDestroyed is still on its way.
        const PATH: &str = "/net/openvpn/v3/sessions/test_disconnect_gone";
        USER_DISCONNECTED.lock().unwrap().insert(PATH.to_string());
        settle_failed_disconnect(PATH, true, false);
        assert!(USER_DISCONNECTED.lock().unwrap().remove(PATH));
    }

    fn error_after(path: &str) -> anyhow::Result<()> {
        unless_ended_on_purpose(path, anyhow::anyhow!("no such session"))
    }

    #[test]
    fn an_error_is_dropped_only_for_a_session_ended_on_purpose() {
        // By the user, by the app after a failure, or to make way for a new one.
        const USER: &str = "/net/openvpn/v3/sessions/test_purpose_user";
        const FAILED: &str = "/net/openvpn/v3/sessions/test_purpose_failed";
        const REPLACED: &str = "/net/openvpn/v3/sessions/test_purpose_replaced";
        assert!(mark_user_disconnect(USER));
        record_session_failure(FAILED, false);
        assert!(crate::app::leftover_sessions::mark_replaced(REPLACED));
        for path in [USER, FAILED, REPLACED] {
            assert!(error_after(path).is_ok(), "{path}");
        }
        // Still there after all: the next error is a real one.
        settle_failed_disconnect(USER, true, true);
        take_session_failure(FAILED);
        crate::app::leftover_sessions::unmark_replaced(REPLACED);
        for path in [USER, FAILED, REPLACED] {
            assert!(error_after(path).is_err(), "{path}");
        }
    }

    #[test]
    fn a_session_that_ended_by_itself_or_never_started_keeps_its_error() {
        // OpenVPN3 sends SessDestroyed for one that it failed to set up, too.
        const PATH: &str = "/net/openvpn/v3/sessions/test_purpose_none";
        assert!(!take_end_markers(PATH).on_purpose());
        assert!(error_after(PATH).is_err());
    }

    #[test]
    fn the_purpose_is_known_for_a_while_after_the_session_is_gone() {
        const PATH: &str = "/net/openvpn/v3/sessions/test_purpose_gone";
        assert!(mark_user_disconnect(PATH));
        let markers = take_end_markers(PATH);
        assert!(markers.by_user && !markers.replaced && markers.failure.is_none());
        // The call that fails because of it may return after SessDestroyed.
        assert!(error_after(PATH).is_ok());
        assert!(!take_end_markers(PATH).by_user, "consumed once");
        forget_end(PATH);
        assert!(error_after(PATH).is_err());
    }

    #[test]
    fn session_failure_marker_is_consumed_once() {
        const PATH: &str = "/net/openvpn/v3/sessions/test_failure_marker";
        record_session_failure(PATH, true);
        assert_eq!(take_session_failure(PATH), Some(true));
        assert_eq!(take_session_failure(PATH), None);
    }

    #[test]
    fn later_failure_signal_does_not_forget_the_tunnel_was_up() {
        // ConnFailed then ProcStopped: by the second, the tray entry may be gone.
        const PATH: &str = "/net/openvpn/v3/sessions/test_failure_sticky";
        record_session_failure(PATH, true);
        record_session_failure(PATH, false);
        assert_eq!(take_session_failure(PATH), Some(true));
    }

    #[test]
    fn test_retryable_activation_error_unknown_object() {
        assert!(is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.UnknownObject"
        ));
    }

    #[test]
    fn test_retryable_activation_error_unknown_method() {
        // Observed on real cold-start: openvpn3-sessions service activates
        // mid-call and replies UnknownMethod before the object is registered.
        assert!(is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.UnknownMethod"
        ));
    }

    #[test]
    fn test_retryable_activation_error_service_unknown() {
        assert!(is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.ServiceUnknown"
        ));
    }

    #[test]
    fn test_retryable_activation_error_name_has_no_owner() {
        assert!(is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        ));
    }

    #[test]
    fn test_retryable_activation_error_rejects_access_denied() {
        // Credential / auth errors must NOT be masked by retry.
        assert!(!is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.AccessDenied"
        ));
    }

    #[test]
    fn test_retryable_activation_error_rejects_no_reply() {
        assert!(!is_retryable_activation_error_name(
            "org.freedesktop.DBus.Error.NoReply"
        ));
    }

    #[test]
    fn test_retryable_activation_error_rejects_empty() {
        assert!(!is_retryable_activation_error_name(""));
    }
}
