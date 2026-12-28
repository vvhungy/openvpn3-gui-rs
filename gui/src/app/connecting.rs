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

/// Profiles being connected right now.
static CONNECTING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Held while a profile is being connected. The tray can't tell: it has no entry
/// yet for part of that time, and one without a status for the rest.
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
    /// Nothing: it is up or changing by itself.
    Leave,
    /// It waits for the user.
    SignIn,
    /// It was created but never told to connect.
    Start,
    /// It has ended; a new one has to take its place.
    Replace,
}

/// Pure (I6).
fn next_step(status: &SessionStatus) -> NextStep {
    if status.is_reconnectable() {
        NextStep::Replace
    } else if status.is_auth_request() {
        NextStep::SignIn
    } else if status.major == StatusMajor::Unset || status.minor == StatusMinor::CfgOk {
        NextStep::Start
    } else {
        NextStep::Leave
    }
}

/// Carry on with the session `config_path` already has, if any: bring back its
/// sign-in window or start it. Returns `false` if there is none, or it has ended,
/// so that a new one is needed.
///
/// Asks the session itself. The tray doesn't know: a session that wants a password
/// from the start has said so before the app began to listen.
pub(super) async fn continue_open_session(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    config_path: &str,
    config_name: &str,
) -> anyhow::Result<bool> {
    let open = tray.update(|t| t.open_session(config_path)).flatten();
    let Some(path) = open else {
        return Ok(false);
    };
    let session = SessionProxy::builder(dbus)
        .path(path.as_str())?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let (major, minor, message) = match session.status().await {
        Ok(status) => status,
        Err(e) => {
            if super::leftover_sessions::is_registered(dbus, &path).await == Some(false) {
                info!("Session {} is gone, starting a new one", path);
                return Ok(false);
            }
            return Err(e.into());
        }
    };
    let status = SessionStatus::new(major, minor, String::new());
    let step = next_step(&status);
    info!("'{}' has a session already: {:?}", config_name, step);
    match step {
        NextStep::Leave => {}
        NextStep::SignIn => {
            super::auth_handlers::try_handle_auth(dbus, tray, &status, &path, &message);
        }
        NextStep::Start => {
            super::session_ops::start_session(dbus, &session, &path, config_path, config_name)
                .await?;
        }
        NextStep::Replace => {
            // The tray, which leftovers are found by, hasn't heard of it yet.
            super::leftover_sessions::close_replaced(dbus, vec![path]).await;
            return Ok(false);
        }
    }
    Ok(true)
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

    #[test]
    fn each_kind_of_session_gets_its_step() {
        let step = |major, minor| next_step(&SessionStatus::new(major, minor, String::new()));
        // Input required, user/password, challenge, web sign-in
        for (major, minor) in [(2, 4), (3, 20), (3, 21), (3, 22)] {
            assert_eq!(step(major, minor), NextStep::SignIn, "{major}/{minor}");
        }
        // Nothing reported yet, ready to connect
        for (major, minor) in [(0, 0), (2, 2)] {
            assert_eq!(step(major, minor), NextStep::Start, "{major}/{minor}");
        }
        // Connecting, connected, disconnecting, reconnecting, paused
        for minor in [6, 7, 8, 12, 14] {
            assert_eq!(step(2, minor), NextStep::Leave, "2/{minor}");
        }
        // Disconnected, failed, sign-in refused, done
        for minor in [9, 10, 11, 16] {
            assert_eq!(step(2, minor), NextStep::Replace, "2/{minor}");
        }
    }
}
