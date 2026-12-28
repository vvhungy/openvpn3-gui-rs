//! Connecting a profile only once at a time
//!
//! OpenVPN3 allows one session per profile and refuses a second with an error.
//! Connect, Reconnect, auto-reconnect and an old notification can all ask for the
//! same profile, so an attempt in progress is guarded ([`ConnectGuard`]), and a
//! session that is already there, but not up, is carried on with
//! ([`continue_open_session`]).

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use tracing::info;
use zbus::proxy::CacheProperties;

use crate::dbus::session::SessionProxy;
use crate::dbus::types::{SessionStatus, StatusMajor, StatusMinor};
use crate::tray::VpnTray;

use super::leftover_sessions::{close_replaced, is_registered, mark_replaced, unmark_replaced};

/// Profiles being connected right now.
static CONNECTING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Held while a profile is being connected. The tray can't tell: it has no entry
/// yet for part of that time, and one without a status for the rest.
///
/// Let go of it before waiting for the user, who may take forever: meanwhile
/// every other attempt would do nothing.
pub(super) struct ConnectGuard(String);

impl ConnectGuard {
    /// `None` if the profile is being connected already.
    pub(super) fn acquire(config_path: &str) -> Option<Self> {
        CONNECTING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(config_path.to_string())
            .then(|| Self(config_path.to_string()))
    }
}

impl Drop for ConnectGuard {
    fn drop(&mut self) {
        CONNECTING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// What a session that is not up needs before its profile is connected.
#[derive(Debug, PartialEq, Eq)]
enum NextStep {
    /// Nothing: it is up, coming up or paused.
    Leave,
    /// The user has to finish signing in on a web page.
    OpenBrowser,
    /// It has ended or is about to; a new one has to take its place.
    Replace,
    /// Anything else, known or not: ask it to connect. It says so itself if it
    /// wants a password first, or if it can't.
    Start,
}

/// Pure (I6).
fn next_step(status: &SessionStatus) -> NextStep {
    use StatusMinor::*;
    if status.needs_url_auth() {
        NextStep::OpenBrowser
    } else if status.is_reconnectable()
        || matches!(
            status.minor,
            ConnDisconnecting | SessRemoved | ProcStopped | ProcKilled
        )
    {
        NextStep::Replace
    } else if status.major == StatusMajor::Connection
        && matches!(
            status.minor,
            ConnInit
                | ConnConnecting
                | ConnConnected
                | ConnReconnecting
                | ConnPausing
                | ConnPaused
                | ConnResuming
        )
    {
        NextStep::Leave
    } else {
        NextStep::Start
    }
}

/// What came of the session a profile already had.
pub(super) enum OpenSession {
    /// There is none, or it has ended: a new one is needed.
    None,
    /// Nothing left to do.
    Settled,
    /// The one at this path waits for the user's credentials.
    NeedsCredentials(String),
}

/// The session's own idea of its status, with the message; `None` if it is gone.
///
/// OpenVPN3 drops a session whose backend has died as soon as it is read. That one
/// is left marked as replaced, or its end would be reported as a lost VPN.
async fn read_status(
    dbus: &zbus::Connection,
    session: &SessionProxy<'_>,
    path: &str,
) -> anyhow::Result<Option<(SessionStatus, String)>> {
    let marked = mark_replaced(path);
    let reply = session.status().await;
    if reply.is_err() && is_registered(dbus, path).await == Some(false) {
        return Ok(None);
    }
    if marked {
        unmark_replaced(path);
    }
    let (major, minor, message) = reply?;
    let status = SessionStatus::new(major, minor, String::new());
    Ok(Some((status, message)))
}

/// Carry on with the session `config_path` already has, if any.
///
/// Asks the session itself. The tray doesn't know: a session that wants a password
/// from the start has said so before the app began to listen.
pub(super) async fn continue_open_session(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    config_path: &str,
    config_name: &str,
) -> anyhow::Result<OpenSession> {
    let open = tray.update(|t| t.open_session(config_path)).flatten();
    let Some(path) = open else {
        return Ok(OpenSession::None);
    };
    let session = SessionProxy::builder(dbus)
        .path(path.as_str())?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let Some((status, message)) = read_status(dbus, &session, &path).await? else {
        info!("Session {} is gone, starting a new one", path);
        return Ok(OpenSession::None);
    };
    let step = next_step(&status);
    info!("'{}' has a session already: {:?}", config_name, step);
    match step {
        NextStep::Leave => Ok(OpenSession::Settled),
        NextStep::OpenBrowser => {
            super::auth_handlers::try_handle_auth(dbus, tray, &status, &path, &message);
            Ok(OpenSession::Settled)
        }
        NextStep::Replace => {
            // The tray, which leftovers are found by, hasn't heard of it yet.
            close_replaced(dbus, vec![path]).await;
            Ok(OpenSession::None)
        }
        NextStep::Start => Ok(if super::session_ops::start_session(&session).await? {
            OpenSession::Settled
        } else {
            OpenSession::NeedsCredentials(path)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_is_connected_once_at_a_time() {
        let first = ConnectGuard::acquire("/c/guard-1");
        assert!(first.is_some());
        assert!(ConnectGuard::acquire("/c/guard-1").is_none());
        assert!(ConnectGuard::acquire("/c/guard-2").is_some());
        // A refused attempt must not release the one that holds it.
        assert!(ConnectGuard::acquire("/c/guard-1").is_none());
        drop(first);
        assert!(ConnectGuard::acquire("/c/guard-1").is_some());
    }

    #[test]
    fn the_guard_is_released_when_an_attempt_fails_or_is_dropped() {
        let attempt = async {
            let _guard = ConnectGuard::acquire("/c/guard-3").unwrap();
            Err::<(), _>("refused")
        };
        assert!(futures::executor::block_on(attempt).is_err());
        assert!(ConnectGuard::acquire("/c/guard-3").is_some());
    }

    fn step(major: u32, minor: u32) -> NextStep {
        next_step(&SessionStatus::new(major, minor, String::new()))
    }

    #[test]
    fn a_session_that_is_up_or_coming_up_is_left_alone() {
        // Init, connecting, connected, reconnecting, pausing, paused, resuming
        for minor in [5, 6, 7, 12, 13, 14, 15] {
            assert_eq!(step(2, minor), NextStep::Leave, "2/{minor}");
        }
    }

    #[test]
    fn a_session_that_ended_or_is_ending_is_replaced() {
        // Disconnecting, disconnected, failed, sign-in refused, done, killed
        for minor in [8, 9, 10, 11, 16, 29] {
            assert_eq!(step(2, minor), NextStep::Replace, "2/{minor}");
        }
        // OpenVPN3 reports the end of a session under either major code.
        for (major, minor) in [(3, 19), (3, 28), (3, 29), (5, 28), (5, 29)] {
            assert_eq!(step(major, minor), NextStep::Replace, "{major}/{minor}");
        }
    }

    #[test]
    fn a_session_waiting_for_input_is_asked_to_start() {
        // Input required, user/password, challenge: it answers what it wants.
        for (major, minor) in [(2, 4), (3, 20), (3, 21)] {
            assert_eq!(step(major, minor), NextStep::Start, "{major}/{minor}");
        }
        assert_eq!(step(3, 22), NextStep::OpenBrowser);
    }

    #[test]
    fn an_unexpected_status_never_passes_for_connected() {
        // No status, ready, new session, backend ready, process started, unknown
        for (major, minor) in [(0, 0), (2, 2), (3, 17), (3, 18), (5, 27), (9, 7), (2, 99)] {
            assert_eq!(step(major, minor), NextStep::Start, "{major}/{minor}");
        }
    }

    // --- Against a stand-in for OpenVPN3 (v27) -------------------------------

    #[derive(Default)]
    struct State {
        /// Whether the session manager lists the session.
        listed: bool,
        /// `None` if reading it fails.
        status: Option<(u32, u32, String)>,
        /// Whether `Ready()` refuses, as something is still to be entered.
        wants_input: bool,
        connect_fails: bool,
        connected: u32,
    }

    type Shared = std::sync::Arc<Mutex<State>>;

    struct FakeManager(Shared, String);

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeManager {
        #[zbus(name = "FetchAvailableSessions")]
        fn fetch(&self) -> Vec<zbus::zvariant::OwnedObjectPath> {
            let path = self.1.as_str().try_into().unwrap();
            if self.0.lock().unwrap().listed {
                vec![path]
            } else {
                vec![]
            }
        }
    }

    struct FakeSession(Shared);

    fn failed<T>(message: &str) -> zbus::fdo::Result<T> {
        Err(zbus::fdo::Error::Failed(message.into()))
    }

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeSession {
        #[zbus(property, name = "status")]
        fn status(&self) -> zbus::fdo::Result<(u32, u32, String)> {
            match &self.0.lock().unwrap().status {
                Some(status) => Ok(status.clone()),
                None => failed("Backend VPN process did not respond"),
            }
        }

        #[zbus(name = "Ready")]
        fn ready(&self) -> zbus::fdo::Result<()> {
            if self.0.lock().unwrap().wants_input {
                return failed("Missing user credentials");
            }
            Ok(())
        }

        #[zbus(name = "Connect")]
        fn connect(&self) -> zbus::fdo::Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.connect_fails {
                return failed("Session is changing connection state");
            }
            state.connected += 1;
            Ok(())
        }
    }

    /// Run `test` with a proxy for the session at `path`, which is in `state`.
    fn with_session<T>(
        path: &'static str,
        state: State,
        test: impl AsyncFnOnce(&zbus::Connection, SessionProxy<'_>, Shared) -> T,
    ) -> T {
        let shared: Shared = std::sync::Arc::new(Mutex::new(state));
        crate::dbus::stand_in::with_service(
            |bus| {
                bus.serve_at(
                    "/net/openvpn/v3/sessions",
                    FakeManager(shared.clone(), path.to_string()),
                )?
                .serve_at(path, FakeSession(shared.clone()))
            },
            |dbus| {
                let shared = shared.clone();
                async move {
                    let session = SessionProxy::builder(&dbus)
                        .path(path)
                        .unwrap()
                        .cache_properties(CacheProperties::No)
                        .build()
                        .await
                        .unwrap();
                    test(&dbus, session, shared).await
                }
            },
        )
    }

    fn is_marked(path: &str) -> bool {
        crate::app::session_ops::AUTH_RETRY_SESSIONS
            .lock()
            .unwrap()
            .contains(path)
    }

    #[test]
    fn a_live_session_is_read_and_not_left_marked() {
        const PATH: &str = "/net/openvpn/v3/sessions/open1";
        let state = State {
            listed: true,
            status: Some((3, 22, "https://sign.in".into())),
            ..State::default()
        };
        with_session(PATH, state, async |dbus, session, _| {
            let (status, message) = read_status(dbus, &session, PATH).await.unwrap().unwrap();
            assert!(status.needs_url_auth());
            assert_eq!(message, "https://sign.in");
            assert!(!is_marked(PATH), "a later drop must be reported");
        });
    }

    #[test]
    fn a_dead_session_is_gone_and_its_end_goes_unreported() {
        const PATH: &str = "/net/openvpn/v3/sessions/open2";
        with_session(PATH, State::default(), async |dbus, session, _| {
            assert!(read_status(dbus, &session, PATH).await.unwrap().is_none());
            assert!(is_marked(PATH));
        });
    }

    #[test]
    fn a_session_that_exists_but_cannot_be_read_is_an_error() {
        const PATH: &str = "/net/openvpn/v3/sessions/open3";
        let state = State {
            listed: true,
            ..State::default()
        };
        with_session(PATH, state, async |dbus, session, _| {
            assert!(read_status(dbus, &session, PATH).await.is_err());
            assert!(!is_marked(PATH));
        });
    }

    #[test]
    fn a_session_starts_or_says_that_it_needs_credentials() {
        const PATH: &str = "/net/openvpn/v3/sessions/open4";
        with_session(PATH, State::default(), async |_, session, state| {
            let start = async || crate::app::session_ops::start_session(&session).await;
            state.lock().unwrap().wants_input = true;
            assert!(!start().await.unwrap());
            assert_eq!(state.lock().unwrap().connected, 0);
            // Nothing left to enter, though it may still say "input required".
            state.lock().unwrap().wants_input = false;
            assert!(start().await.unwrap());
            assert_eq!(state.lock().unwrap().connected, 1);
            state.lock().unwrap().connect_fails = true;
            assert!(start().await.is_err(), "reported, not swallowed");
        });
    }
}
