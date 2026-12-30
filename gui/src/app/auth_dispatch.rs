//! Auth dispatch — maps D-Bus input queue groups to the correct handler.
//!
//! Pure routing logic (testable) + async D-Bus query helper.

use crate::dbus::session::SessionProxy;

/// Which handler to invoke based on the server's input queue group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDispatch {
    /// All auth handled through credentials dialog (shows 3 standard fields)
    Credentials,
    /// Something the app has no window for, e.g. PKCS#11.
    Unsupported,
}

/// What the sign-in window can ask for, by `ClientAttentionGroup`: user and
/// password, proxy login, key passphrase, static and dynamic challenge, pending
/// authentication. It has a field for every value the session waits for.
const SIGN_IN_GROUPS: std::ops::RangeInclusive<u32> = 1..=6;

/// Determine which handler to dispatch to based on the (type, group) pairs
/// returned by `UserInputQueueGetTypeGroup()`. Only type 1 (credentials) can be
/// handled. `None` if the session waits for nothing (any more).
pub fn dispatch_from_groups(type_groups: &[(u32, u32)]) -> Option<AuthDispatch> {
    let supported =
        |(att_type, group): &(u32, u32)| *att_type == 1 && SIGN_IN_GROUPS.contains(group);
    match type_groups {
        [] => None,
        groups if groups.iter().any(supported) => Some(AuthDispatch::Credentials),
        _ => Some(AuthDispatch::Unsupported),
    }
}

/// Query the session's D-Bus input queue and determine which handler to dispatch to.
/// An error means that the session couldn't be asked, which says nothing about whether
/// it waits (I3).
pub(crate) async fn dispatch_for_session(
    dbus: &zbus::Connection,
    session_path: &str,
) -> anyhow::Result<Option<AuthDispatch>> {
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .build()
        .await?;
    let type_groups = session.UserInputQueueGetTypeGroup().await?;
    Ok(dispatch_from_groups(&type_groups))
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
        // Unknown group but type=1: the session waits, and the user has to know.
        assert_eq!(
            dispatch_from_groups(&[(1, 99)]),
            Some(AuthDispatch::Unsupported)
        );
    }

    #[test]
    fn test_dispatch_wrong_type() {
        // type=2 (PKCS11)
        assert_eq!(
            dispatch_from_groups(&[(2, 1)]),
            Some(AuthDispatch::Unsupported)
        );
    }

    #[test]
    fn test_dispatch_empty() {
        assert_eq!(dispatch_from_groups(&[]), None);
    }
}
