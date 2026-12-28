//! Auth dispatch — maps D-Bus input queue groups to the correct handler.
//!
//! Pure routing logic (testable) + async D-Bus query helper.

use tracing::warn;
use zbus::zvariant::OwnedObjectPath;

use crate::dbus::session::SessionProxy;

/// Which handler to invoke based on the server's input queue group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDispatch {
    /// All auth handled through credentials dialog (shows 3 standard fields)
    Credentials,
}

/// What the sign-in window can ask for, by `ClientAttentionGroup`: user and
/// password, proxy login, key passphrase, static and dynamic challenge, pending
/// authentication. It has a field for every value the session waits for.
const SIGN_IN_GROUPS: std::ops::RangeInclusive<u32> = 1..=6;

/// Determine which handler to dispatch to based on the (type, group) pairs
/// returned by `UserInputQueueGetTypeGroup()`. Only type 1 (credentials) can be
/// handled.
pub fn dispatch_from_groups(type_groups: &[(u32, u32)]) -> Option<AuthDispatch> {
    type_groups
        .iter()
        .any(|(att_type, group)| *att_type == 1 && SIGN_IN_GROUPS.contains(group))
        .then_some(AuthDispatch::Credentials)
}

/// Query the session's D-Bus input queue and determine which handler to dispatch to.
pub(crate) async fn dispatch_for_session(
    dbus: &zbus::Connection,
    session_path: &str,
) -> Option<AuthDispatch> {
    let session_path_obj = match OwnedObjectPath::try_from(session_path) {
        Ok(p) => p,
        Err(e) => {
            warn!("Invalid session path for auth dispatch: {}", e);
            return None;
        }
    };
    let session = match SessionProxy::builder(dbus)
        .path(session_path_obj)
        .ok()
        .map(|b| b.build())
    {
        Some(fut) => match fut.await {
            Ok(s) => s,
            Err(e) => {
                warn!("Failed to create session proxy for auth dispatch: {}", e);
                return None;
            }
        },
        None => return None,
    };

    match session.UserInputQueueGetTypeGroup().await {
        Ok(type_groups) => dispatch_from_groups(&type_groups),
        Err(e) => {
            warn!("Failed to query input queue for auth dispatch: {}", e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dispatch_user_password() {
        // (type=CREDENTIALS, group=USER_PASSWORD)
        assert_eq!(
            dispatch_from_groups(&[(1, 1)]),
            Some(AuthDispatch::Credentials)
        );
    }

    #[test]
    fn test_dispatch_static_challenge() {
        assert_eq!(
            dispatch_from_groups(&[(1, 4)]),
            Some(AuthDispatch::Credentials)
        );
    }

    #[test]
    fn test_dispatch_dynamic_challenge() {
        assert_eq!(
            dispatch_from_groups(&[(1, 5)]),
            Some(AuthDispatch::Credentials)
        );
    }

    #[test]
    fn test_dispatch_auth_pending() {
        assert_eq!(
            dispatch_from_groups(&[(1, 6)]),
            Some(AuthDispatch::Credentials)
        );
    }

    #[test]
    fn proxy_login_and_key_passphrase_are_asked_for_too() {
        // On their own; without a window the session waits forever.
        for group in [2, 3] {
            assert_eq!(
                dispatch_from_groups(&[(1, group)]),
                Some(AuthDispatch::Credentials),
                "group {group}"
            );
        }
    }

    #[test]
    fn test_dispatch_mixed_credentials_and_challenge() {
        // Always Credentials — dialog shows all 3 fields, submit matches
        // actual queue slots.
        assert_eq!(
            dispatch_from_groups(&[(1, 1), (1, 4)]),
            Some(AuthDispatch::Credentials)
        );
    }

    #[test]
    fn test_dispatch_unknown_group() {
        // Unknown group but type=1 → no match
        assert_eq!(dispatch_from_groups(&[(1, 99)]), None);
    }

    #[test]
    fn test_dispatch_wrong_type() {
        // type=2 (PKCS11) → ignored
        assert_eq!(dispatch_from_groups(&[(2, 1)]), None);
    }

    #[test]
    fn test_dispatch_empty() {
        assert_eq!(dispatch_from_groups(&[]), None);
    }
}
