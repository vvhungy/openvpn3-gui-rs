//! Session status — application-level interpretation of OpenVPN3 status codes

use super::types::{StatusMajor, StatusMinor};

/// Decoded status of a VPN session
#[derive(Debug, Clone)]
pub struct SessionStatus {
    pub major: StatusMajor,
    pub minor: StatusMinor,
}

impl SessionStatus {
    pub fn new(major: u32, minor: u32, _message: String) -> Self {
        Self {
            major: StatusMajor::from_u32(major),
            minor: StatusMinor::from_u32(minor),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.major == StatusMajor::Connection && self.minor == StatusMinor::ConnConnected
    }

    pub fn is_disconnected(&self) -> bool {
        self.major == StatusMajor::Connection
            && matches!(
                self.minor,
                StatusMinor::ConnDisconnected | StatusMinor::ConnDone
            )
    }

    pub fn needs_credentials(&self) -> bool {
        self.major == StatusMajor::Session && self.minor == StatusMinor::SessAuthUserpass
    }

    pub fn needs_challenge(&self) -> bool {
        self.major == StatusMajor::Session && self.minor == StatusMinor::SessAuthChallenge
    }

    pub fn needs_user_input(&self) -> bool {
        self.major == StatusMajor::Connection && self.minor == StatusMinor::CfgRequireUser
    }

    pub fn is_error(&self) -> bool {
        self.major == StatusMajor::CfgError
            || (self.major == StatusMajor::Connection
                && matches!(
                    self.minor,
                    StatusMinor::CfgError
                        | StatusMinor::CfgInlineMissing
                        | StatusMinor::ConnFailed
                        | StatusMinor::ConnAuthFailed
                ))
            || (self.major == StatusMajor::Process
                && matches!(
                    self.minor,
                    StatusMinor::ProcStopped | StatusMinor::ProcKilled
                ))
    }

    /// True when the session is in a terminal state and can only be reconnected
    /// (not restarted/resumed). Covers disconnected, done, and all error states.
    pub fn is_reconnectable(&self) -> bool {
        self.is_disconnected() || self.is_error()
    }

    pub fn needs_url_auth(&self) -> bool {
        self.major == StatusMajor::Session && self.minor == StatusMinor::SessAuthUrl
    }

    pub fn is_auth_request(&self) -> bool {
        self.needs_user_input()
            || self.needs_credentials()
            || self.needs_url_auth()
            || self.needs_challenge()
    }
}

impl SessionStatus {
    pub fn is_connecting(&self) -> bool {
        self.major == StatusMajor::Connection
            && matches!(
                self.minor,
                StatusMinor::ConnInit | StatusMinor::ConnConnecting | StatusMinor::ConnReconnecting
            )
    }

    pub fn is_paused(&self) -> bool {
        self.major == StatusMajor::Connection && self.minor == StatusMinor::ConnPaused
    }

    /// True once the session has been started and has all it asked for so far: up,
    /// paused, or on its way from one to the other.
    ///
    /// OpenVPN3 (v27) starts a session only with every value provided, and announces
    /// each one it wants later with "input required". What its input queue still
    /// lists in these states is a request that was settled in another way.
    pub fn is_under_way(&self) -> bool {
        use StatusMinor::*;
        self.major == StatusMajor::Connection
            && matches!(
                self.minor,
                ConnConnecting
                    | ConnConnected
                    | ConnReconnecting
                    | ConnPausing
                    | ConnPaused
                    | ConnResuming
            )
    }
}

impl Default for SessionStatus {
    fn default() -> Self {
        Self {
            major: StatusMajor::Unset,
            minor: StatusMinor::Unset,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_status_new() {
        let s = SessionStatus::new(2, 7, "Connected".to_string());
        assert_eq!(s.major, StatusMajor::Connection);
        assert_eq!(s.minor, StatusMinor::ConnConnected);
    }

    #[test]
    fn test_session_status_default() {
        let s = SessionStatus::default();
        assert_eq!(s.major, StatusMajor::Unset);
        assert_eq!(s.minor, StatusMinor::Unset);
    }

    #[test]
    fn test_is_connected() {
        assert!(SessionStatus::new(2, 7, String::new()).is_connected());
        assert!(!SessionStatus::new(2, 6, String::new()).is_connected());
        assert!(!SessionStatus::new(3, 7, String::new()).is_connected());
    }

    #[test]
    fn a_session_is_under_way_only_while_it_wants_nothing() {
        // Connecting, connected, reconnecting, pausing, paused, resuming
        for minor in [6, 7, 12, 13, 14, 15] {
            assert!(SessionStatus::new(2, minor, String::new()).is_under_way());
        }
        // Configuration OK, input required, disconnecting, disconnected, failed,
        // sign-in refused, done; challenge, web sign-in; no status, unknown
        let others = [(2, 2), (2, 4), (2, 8), (2, 9), (2, 10), (2, 11), (2, 16)];
        let more = [(3, 21), (3, 22), (0, 0), (3, 7), (2, 99)];
        for (major, minor) in others.into_iter().chain(more) {
            let status = SessionStatus::new(major, minor, String::new());
            assert!(!status.is_under_way(), "{major}/{minor}");
        }
    }

    #[test]
    fn test_is_connecting() {
        // ConnInit=5, ConnConnecting=6, ConnReconnecting=12
        assert!(SessionStatus::new(2, 5, String::new()).is_connecting());
        assert!(SessionStatus::new(2, 6, String::new()).is_connecting());
        assert!(SessionStatus::new(2, 12, String::new()).is_connecting());
        assert!(!SessionStatus::new(2, 7, String::new()).is_connecting());
    }

    #[test]
    fn test_is_paused() {
        assert!(SessionStatus::new(2, 14, String::new()).is_paused());
        assert!(!SessionStatus::new(2, 7, String::new()).is_paused());
    }

    #[test]
    fn test_is_disconnected() {
        // ConnDisconnected=9, ConnDone=16
        assert!(SessionStatus::new(2, 9, String::new()).is_disconnected());
        assert!(SessionStatus::new(2, 16, String::new()).is_disconnected());
        assert!(!SessionStatus::new(2, 7, String::new()).is_disconnected());
    }

    #[test]
    fn test_is_error() {
        assert!(SessionStatus::new(1, 0, String::new()).is_error());
        assert!(SessionStatus::new(2, 10, String::new()).is_error());
        assert!(SessionStatus::new(2, 11, String::new()).is_error());
        assert!(SessionStatus::new(5, 28, String::new()).is_error());
        assert!(SessionStatus::new(5, 29, String::new()).is_error());
        assert!(!SessionStatus::new(2, 7, String::new()).is_error());
    }

    #[test]
    fn test_needs_user_input() {
        // CfgRequireUser: major=2/Connection, minor=4/CfgRequireUser
        assert!(SessionStatus::new(2, 4, String::new()).needs_user_input());
        // Should not match other statuses
        assert!(!SessionStatus::new(3, 20, String::new()).needs_user_input()); // SessAuthUserpass
        assert!(!SessionStatus::new(2, 7, String::new()).needs_user_input()); // ConnConnected
        assert!(!SessionStatus::new(2, 11, String::new()).needs_user_input()); // ConnAuthFailed
    }
    #[test]
    fn test_is_auth_request() {
        // Composition of the four auth-predicates. T2 replaced the duplicated
        // needs_cold_start_auth free fn with this method; these keep coverage
        // on the canonical surface rather than the deleted twin.
        assert!(SessionStatus::new(2, 4, String::new()).is_auth_request()); // needs_user_input
        assert!(!SessionStatus::new(2, 7, String::new()).is_auth_request()); // ConnConnected
        assert!(!SessionStatus::new(2, 11, String::new()).is_auth_request()); // ConnAuthFailed
        assert!(!SessionStatus::new(2, 999, String::new()).is_auth_request()); // unknown minor
    }

    #[test]
    fn test_is_reconnectable() {
        // Disconnected/done states
        assert!(SessionStatus::new(2, 9, String::new()).is_reconnectable()); // ConnDisconnected
        assert!(SessionStatus::new(2, 16, String::new()).is_reconnectable()); // ConnDone
        // Error states
        assert!(SessionStatus::new(1, 0, String::new()).is_reconnectable()); // CfgError
        assert!(SessionStatus::new(2, 10, String::new()).is_reconnectable()); // ConnFailed
        assert!(SessionStatus::new(2, 11, String::new()).is_reconnectable()); // ConnAuthFailed
        assert!(SessionStatus::new(5, 28, String::new()).is_reconnectable()); // ProcStopped
        // Not reconnectable
        assert!(!SessionStatus::new(2, 7, String::new()).is_reconnectable()); // ConnConnected
        assert!(!SessionStatus::new(2, 6, String::new()).is_reconnectable()); // ConnConnecting
        assert!(!SessionStatus::new(2, 14, String::new()).is_reconnectable()); // ConnPaused
    }
}
