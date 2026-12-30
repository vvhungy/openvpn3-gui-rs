//! Single-source helpers for resolving a session/config display name from the
//! tray.
//!
//! Centralises the fallback string so a session with no tray entry shows the
//! same label regardless of which code path fired (auth, timeout, log, error,
//! resume …). Before this module the fallback was duplicated as `"VPN"` at five
//! sites and `"VPN Connection"` at two — a session dropped from the tray could
//! surface a different name depending on the notification path.
//!
//! The pure lookup logic lives on [`VpnTray`] (testable without a live ksni
//! handle); the free fns are thin adapters over the blocking `Handle`, which
//! returns `None` only when the tray itself has been torn down.

use ksni::blocking::Handle;

use super::VpnTray;

/// Fallback label when a session/config name is unavailable (no tray entry).
pub(crate) const FALLBACK_NAME: &str = "VPN Connection";

/// Fallback label when a *config path* has no entry in the loaded config list
/// (removed between menu render and click, or deleted since last run).
pub(crate) const UNKNOWN_CONFIG_NAME: &str = "Unknown";

impl VpnTray {
    /// Display name of the session at `session_path`, or [`FALLBACK_NAME`] if
    /// the session is no longer in the tray (e.g. already removed on disconnect).
    pub(crate) fn session_config_name(&self, session_path: &str) -> String {
        self.sessions
            .get(session_path)
            .map(|s| s.config_name.clone())
            .unwrap_or_else(|| FALLBACK_NAME.to_string())
    }

    /// `(config_name, config_path)` of the session at `session_path`, or
    /// `([`FALLBACK_NAME`], "")` if the session is gone from the tray.
    pub(crate) fn session_config_identity(&self, session_path: &str) -> (String, String) {
        self.sessions
            .get(session_path)
            .map(|s| (s.config_name.clone(), s.config_path.clone()))
            .unwrap_or_else(|| (FALLBACK_NAME.to_string(), String::new()))
    }

    /// Display name of the config at `config_path`, or `fallback` if it is no
    /// longer in the loaded config list (e.g. removed between the menu render
    /// and the click, or deleted since last run). The single canonical path→name
    /// lookup — every call site routes through the free-fn adapter below. Pass
    /// [`UNKNOWN_CONFIG_NAME`] for a generic "Unknown" label, or a caller-chosen
    /// string where the fallback carries meaning (the persisted most-recent name
    /// `"VPN Connection"` to match the pre-0.3.11 keyring-migration sentinel, or
    /// the config path itself).
    pub(crate) fn resolve_config_name_or(&self, config_path: &str, fallback: &str) -> String {
        self.configs
            .iter()
            .find(|c| c.path == config_path)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| fallback.to_string())
    }

    /// True if `config_path` is in the loaded config list. Sibling of
    /// [`resolve_config_name`] for the existence
    /// check (the startup-connect gate) — keeps the path→config probe in one
    /// place alongside the path→name lookup.
    pub(crate) fn config_exists(&self, config_path: &str) -> bool {
        self.configs.iter().any(|c| c.path == config_path)
    }

    /// True if a tunnel for `config_path` is up, paused, or coming up —
    /// connecting again would start a second one.
    pub(crate) fn has_active_tunnel(&self, config_path: &str) -> bool {
        self.sessions.values().any(|s| {
            s.config_path == config_path
                && (s.status.is_connected() || s.status.is_paused() || s.status.is_connecting())
        })
    }

    /// True while the user still has to be asked about the lost VPN of
    /// `config_path`. One that is only coming up doesn't settle it as long as the
    /// kill-switch holds back all traffic: it may never get there.
    pub(crate) fn drop_needs_answer(&self, config_path: &str) -> bool {
        self.is_blocking() || !self.has_active_tunnel(config_path)
    }

    /// The session of `config_path` that is still open, if any, including one
    /// waiting for credentials.
    pub(crate) fn open_session(&self, config_path: &str) -> Option<String> {
        self.sessions
            .iter()
            .find(|(_, s)| s.config_path == config_path && !s.status.is_reconnectable())
            .map(|(path, _)| path.clone())
    }

    /// Take out a session that was never set up. One that has ended stays for the
    /// moment: its end is still to be dealt with, and that needs its profile.
    pub(crate) fn remove_unless_ended(&mut self, session_path: &str) {
        self.sessions
            .retain(|path, s| path != session_path || s.status.is_reconnectable());
    }

    /// True if [`Self::open_session`] finds one.
    pub(crate) fn has_open_session(&self, config_path: &str) -> bool {
        self.open_session(config_path).is_some()
    }
}

/// Display name of the session at `session_path`, or [`FALLBACK_NAME`] if the
/// session is no longer in the tray, or the tray handle itself is gone.
pub(crate) fn session_config_name(tray: &Handle<VpnTray>, session_path: &str) -> String {
    tray.update(|t| t.session_config_name(session_path))
        .unwrap_or_else(|| FALLBACK_NAME.to_string())
}

/// `(config_name, config_path)` of the session at `session_path`, or
/// `([`FALLBACK_NAME`], "")` if the session is gone from the tray, or the tray
/// handle itself is gone.
pub(crate) fn session_config_identity(
    tray: &Handle<VpnTray>,
    session_path: &str,
) -> (String, String) {
    tray.update(|t| t.session_config_identity(session_path))
        .unwrap_or_else(|| (FALLBACK_NAME.to_string(), String::new()))
}

/// Display name of the config at `config_path`, or [`UNKNOWN_CONFIG_NAME`] if
/// the config is gone from the tray's loaded list, or the tray handle itself
/// is gone. Thin adapter over the blocking `Handle`.
pub(crate) fn resolve_config_name(tray: &Handle<VpnTray>, config_path: &str) -> String {
    resolve_config_name_or(tray, config_path, UNKNOWN_CONFIG_NAME)
}

/// Variant of [`resolve_config_name`] with a caller-supplied `fallback`
/// instead of [`UNKNOWN_CONFIG_NAME`] — for sites where the fallback carries
/// meaning (the persisted most-recent name `"VPN Connection"`, or the config
/// path). Same thin adapter over the blocking `Handle`; returns `fallback` too
/// when the tray handle itself is gone.
pub(crate) fn resolve_config_name_or(
    tray: &Handle<VpnTray>,
    config_path: &str,
    fallback: &str,
) -> String {
    tray.update(|t| t.resolve_config_name_or(config_path, fallback))
        .unwrap_or_else(|| fallback.to_string())
}

/// Whether the kill-switch is holding back all traffic (see
/// [`VpnTray::is_blocking`]), or `false` if the tray handle itself is gone.
pub(crate) fn is_blocking(tray: &Handle<VpnTray>) -> bool {
    tray.update(|t| t.is_blocking()).unwrap_or(false)
}

/// Whether the user is offered to unblock the Internet, i.e. nothing gets out or in
/// ([`VpnTray::can_unblock`]). Unlike [`is_blocking`] also while that doesn't work.
pub(crate) fn can_unblock(tray: &Handle<VpnTray>) -> bool {
    tray.update(|t| t.can_unblock()).unwrap_or(false)
}

/// Whether `config_path` is in the tray's loaded config list, or `false` if
/// the tray handle itself is gone. Thin adapter over the blocking `Handle`;
/// used by the startup-connect existence gate.
pub(crate) fn config_exists(tray: &Handle<VpnTray>, config_path: &str) -> bool {
    tray.update(|t| t.config_exists(config_path))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::SessionStatus;
    use crate::tray::{ConfigInfo, SessionInfo, TrayAction};
    use futures::channel::mpsc;

    fn empty_tray() -> VpnTray {
        let (tx, _rx) = mpsc::unbounded::<TrayAction>();
        VpnTray::new(tx)
    }

    fn tray_with_status(major: u32, minor: u32) -> VpnTray {
        let mut tray = empty_tray();
        let mut session = named_session("/s/1", "Work", "/c/work");
        session.status = SessionStatus::new(major, minor, String::new());
        tray.sessions.insert("/s/1".to_string(), session);
        tray
    }

    #[test]
    fn active_tunnel_covers_connected_connecting_and_paused() {
        for minor in [7, 6, 12, 14] {
            assert!(
                tray_with_status(2, minor).has_active_tunnel("/c/work"),
                "minor {minor}"
            );
        }
    }

    #[test]
    fn dead_or_waiting_session_does_not_block_a_new_connect() {
        // Disconnected, failed, auth failed, waiting for credentials.
        for (major, minor) in [(2, 9), (2, 10), (2, 11), (3, 20)] {
            assert!(
                !tray_with_status(major, minor).has_active_tunnel("/c/work"),
                "{major}/{minor}"
            );
        }
    }

    #[test]
    fn active_tunnel_of_another_config_does_not_count() {
        assert!(!tray_with_status(2, 7).has_active_tunnel("/c/home"));
        assert!(!tray_with_status(2, 7).has_open_session("/c/home"));
    }

    #[test]
    fn open_session_includes_one_waiting_for_credentials() {
        assert!(tray_with_status(3, 20).has_open_session("/c/work"));
        assert!(tray_with_status(2, 7).has_open_session("/c/work"));
        assert!(!tray_with_status(2, 9).has_open_session("/c/work"));
    }

    #[test]
    fn a_blocked_user_is_asked_unless_the_vpn_is_back() {
        // Connecting or paused is not back: traffic is still held.
        for minor in [6, 12, 14] {
            let mut tray = tray_with_status(2, minor);
            tray.firewall_up = true;
            assert!(tray.drop_needs_answer("/c/work"), "minor {minor}");
        }
        let mut tray = tray_with_status(2, 7);
        tray.firewall_up = true;
        assert!(!tray.drop_needs_answer("/c/work"));
    }

    #[test]
    fn a_session_waiting_or_without_a_status_is_open() {
        // Placeholder, input required, user/password, connected, paused
        for (major, minor) in [(0, 0), (2, 4), (3, 20), (2, 7), (2, 14)] {
            let open = tray_with_status(major, minor).open_session("/c/work");
            assert!(open.is_some(), "{major}/{minor}");
        }
        for minor in [9, 10, 11, 16] {
            let open = tray_with_status(2, minor).open_session("/c/work");
            assert_eq!(open, None, "2/{minor}");
        }
        assert_eq!(tray_with_status(2, 7).open_session("/c/other"), None);
    }

    #[test]
    fn a_session_that_has_ended_keeps_its_profile_until_that_is_dealt_with() {
        let left = |major, minor, path: &str| {
            let mut tray = tray_with_status(major, minor);
            tray.remove_unless_ended(path);
            tray.sessions.len()
        };
        // Placeholder, configuration OK, input required
        for (major, minor) in [(0, 0), (2, 2), (2, 4)] {
            assert_eq!(left(major, minor, "/s/1"), 0, "{major}/{minor}");
            assert_eq!(left(major, minor, "/s/2"), 1, "another session");
        }
        for minor in [9, 10, 16] {
            assert_eq!(left(2, minor, "/s/1"), 1, "2/{minor}");
        }
    }

    #[test]
    fn without_a_block_a_vpn_coming_up_answers_the_question() {
        assert!(!tray_with_status(2, 6).drop_needs_answer("/c/work"));
        assert!(tray_with_status(2, 9).drop_needs_answer("/c/work"));
        assert!(empty_tray().drop_needs_answer("/c/work"));
    }

    fn named_session(path: &str, name: &str, cfg_path: &str) -> SessionInfo {
        SessionInfo {
            session_path: path.to_string(),
            config_path: cfg_path.to_string(),
            config_name: name.to_string(),
            status: SessionStatus::new(0, 0, String::new()),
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

    #[test]
    fn fallback_name_is_canonical() {
        // Guards the exact inconsistency T1 unified: five sites used "VPN",
        // two used "VPN Connection". A session with no tray entry must show
        // one label everywhere.
        assert_eq!(FALLBACK_NAME, "VPN Connection");
    }

    #[test]
    fn miss_returns_fallback_name() {
        let tray = empty_tray();
        assert_eq!(tray.session_config_name("/missing"), FALLBACK_NAME);
    }

    #[test]
    fn miss_returns_fallback_identity_with_empty_path() {
        let tray = empty_tray();
        let (name, path) = tray.session_config_identity("/missing");
        assert_eq!(name, FALLBACK_NAME);
        assert!(path.is_empty());
    }

    #[test]
    fn hit_returns_stored_name_and_path() {
        let mut tray = empty_tray();
        tray.sessions.insert(
            "/sess/1".to_string(),
            named_session("/sess/1", "Work VPN", "/cfg/1"),
        );
        assert_eq!(tray.session_config_name("/sess/1"), "Work VPN");
        let (name, path) = tray.session_config_identity("/sess/1");
        assert_eq!(name, "Work VPN");
        assert_eq!(path, "/cfg/1");
    }

    #[test]
    fn lookup_is_keyed_by_session_path_not_name() {
        // Two sessions sharing a display name must still resolve by path, so
        // one miss can't shadow the other (matters for the keyring key path,
        // which must stay unique per session).
        let mut tray = empty_tray();
        tray.sessions.insert(
            "/sess/1".to_string(),
            named_session("/sess/1", "Shared", "/cfg/1"),
        );
        tray.sessions.insert(
            "/sess/2".to_string(),
            named_session("/sess/2", "Shared", "/cfg/2"),
        );
        assert_eq!(tray.session_config_identity("/sess/2").1, "/cfg/2");
        assert_eq!(tray.session_config_name("/sess/3"), FALLBACK_NAME);
    }

    // --- resolve_config_name (config-path lookup, moved from app/actions.rs) ---

    fn cfg(path: &str, name: &str) -> ConfigInfo {
        ConfigInfo {
            path: path.to_string(),
            name: name.to_string(),
        }
    }

    fn tray_with_configs(configs: &[ConfigInfo]) -> VpnTray {
        let mut tray = empty_tray();
        tray.configs = configs.to_vec();
        tray
    }

    #[test]
    fn resolve_config_name_matches_by_path() {
        let tray = tray_with_configs(&[cfg("/a.ovpn", "Alpha"), cfg("/b.ovpn", "Beta")]);
        assert_eq!(
            tray.resolve_config_name_or("/b.ovpn", UNKNOWN_CONFIG_NAME),
            "Beta"
        );
    }

    #[test]
    fn resolve_config_name_unknown_when_missing() {
        let tray = tray_with_configs(&[cfg("/a.ovpn", "Alpha")]);
        assert_eq!(
            tray.resolve_config_name_or("/missing.ovpn", UNKNOWN_CONFIG_NAME),
            UNKNOWN_CONFIG_NAME
        );
    }

    #[test]
    fn resolve_config_name_unknown_when_empty() {
        let tray = tray_with_configs(&[]);
        assert_eq!(
            tray.resolve_config_name_or("/anything.ovpn", UNKNOWN_CONFIG_NAME),
            UNKNOWN_CONFIG_NAME
        );
    }

    #[test]
    fn resolve_config_name_first_match_wins_on_duplicate_paths() {
        // Duplicate paths aren't expected, but resolution must stay
        // deterministic: first match wins (mirrors the original `.find`).
        let tray = tray_with_configs(&[cfg("/dup.ovpn", "First"), cfg("/dup.ovpn", "Second")]);
        assert_eq!(
            tray.resolve_config_name_or("/dup.ovpn", UNKNOWN_CONFIG_NAME),
            "First"
        );
    }

    #[test]
    fn resolve_config_name_or_uses_caller_fallback_when_missing() {
        // The persisted most-recent name + keyring-migration sentinel must be
        // FALLBACK_NAME, not UNKNOWN_CONFIG_NAME (v0.4.2 regression guard).
        let tray = tray_with_configs(&[cfg("/a.ovpn", "Alpha")]);
        assert_eq!(
            tray.resolve_config_name_or("/missing.ovpn", FALLBACK_NAME),
            "VPN Connection"
        );
        assert_eq!(
            tray.resolve_config_name_or("/a.ovpn", FALLBACK_NAME),
            "Alpha"
        );
        // The path-as-fallback variant (dbus_init connect-specific):
        assert_eq!(
            tray.resolve_config_name_or("/missing.ovpn", "/etc/openvpn/x.ovpn"),
            "/etc/openvpn/x.ovpn"
        );
    }

    #[test]
    fn config_exists_matches_by_path() {
        let tray = tray_with_configs(&[cfg("/a.ovpn", "Alpha"), cfg("/b.ovpn", "Beta")]);
        assert!(tray.config_exists("/b.ovpn"));
        assert!(!tray.config_exists("/missing.ovpn"));
        assert!(!tray.config_exists(""));
    }
}
