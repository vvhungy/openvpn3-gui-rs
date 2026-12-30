//! What the user hears about a sign-in that failed.
//!
//! None of the errors says that the server has refused the credentials: that comes as a
//! status of the session (`ConnAuthFailed`). So the cause isn't known here, and the text
//! doesn't name one.

use tracing::error;

use crate::app::leftover_sessions::is_registered;
use crate::app::session_ops::unless_ended_on_purpose;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInProblem {
    /// The user or the app has ended the session: nobody has to be told.
    OnPurpose,
    /// The session ended by itself.
    Ended,
    /// It waits for something the app has no window for, so trying again is no use.
    Unsupported,
    /// Anything else. The session may still be waiting for a sign-in.
    Unknown,
}

impl SignInProblem {
    /// `registered`: whether the session manager lists the session, `None` if it can't be
    /// asked. Pure (I6).
    fn classify(on_purpose: bool, registered: Option<bool>) -> Self {
        match registered {
            _ if on_purpose => Self::OnPurpose,
            Some(false) => Self::Ended,
            Some(true) | None => Self::Unknown,
        }
    }

    /// Look into `error`, which came of signing in to the session.
    pub(crate) async fn find(
        dbus: &zbus::Connection,
        session_path: &str,
        error: anyhow::Error,
    ) -> Self {
        let text = error.to_string();
        // Before the purpose is asked for: the user may end it during the call.
        let registered = is_registered(dbus, session_path).await;
        let on_purpose = unless_ended_on_purpose(session_path, error).is_ok();
        let problem = Self::classify(on_purpose, registered);
        if problem != Self::OnPurpose {
            error!(
                "Sign-in to {} failed ({:?}): {}",
                session_path, problem, text
            );
        }
        problem
    }

    /// Title and text of the notification. Pure (I6).
    fn message(self, config_name: &str) -> Option<(&'static str, String)> {
        match self {
            Self::OnPurpose => None,
            Self::Ended => Some((
                "Connection Failed",
                format!("The session for '{config_name}' ended during sign-in."),
            )),
            Self::Unsupported => Some((
                "Sign-In Not Supported",
                format!(
                    "'{config_name}' asks for a kind of sign-in that this app doesn't support."
                ),
            )),
            Self::Unknown => Some((
                "Sign-In Failed",
                format!("Sign-in to '{config_name}' failed. Please try again."),
            )),
        }
    }

    pub(crate) fn tell(self, config_name: &str) {
        if let Some((title, text)) = self.message(config_name) {
            crate::dialogs::show_connection_error_notification(title, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cause_is_named_only_if_it_is_known() {
        for registered in [Some(true), Some(false), None] {
            let problem = SignInProblem::classify(true, registered);
            assert_eq!(problem, SignInProblem::OnPurpose, "{registered:?}");
        }
        let found = |registered| SignInProblem::classify(false, registered);
        assert_eq!(found(Some(false)), SignInProblem::Ended);
        // Still there, or nobody knows: no reason to say that it has ended.
        assert_eq!(found(Some(true)), SignInProblem::Unknown);
        assert_eq!(found(None), SignInProblem::Unknown);
    }

    #[test]
    fn every_failure_that_nobody_asked_for_has_a_text() {
        let text = |problem: SignInProblem| problem.message("Work");
        assert_eq!(text(SignInProblem::OnPurpose), None);
        let (_, ended) = text(SignInProblem::Ended).unwrap();
        assert_eq!(ended, "The session for 'Work' ended during sign-in.");
        let (_, unsupported) = text(SignInProblem::Unsupported).unwrap();
        assert!(!unsupported.contains("try again"), "{unsupported}");
        let (title, unknown) = text(SignInProblem::Unknown).unwrap();
        assert_eq!(title, "Sign-In Failed");
        assert_eq!(unknown, "Sign-in to 'Work' failed. Please try again.");
    }
}
