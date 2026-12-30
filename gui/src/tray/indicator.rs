//! Tray indicator using ksni (StatusNotifierItem + dbusmenu)

use std::collections::HashMap;

use futures::channel::mpsc::UnboundedSender;
use ksni::{self, MenuItem};

use crate::dbus::types::SessionStatus;
use crate::status::{get_status_description, get_status_icon};
use tracing::error;

/// Bypass (split-tunnel) state surfaced in the tray indicator row.
///
/// `Off` covers "no list configured" and "list cleared".
/// `Active { applied, failed }` carries per-CIDR partial-failure granularity
/// from the helper (S28 T3): a partially-applied apply lands here with
/// `failed > 0` rather than collapsing to `Failed`. `Failed` is reserved for
/// system-wide apply failures (helper missing, gateway capture, rp_filter,
/// table populate) where no per-CIDR detail is available. `Drifted` (S38 T2)
/// means the kill-switch table is present but the live nft sets diverge from
/// the desired list — `missing` CIDRs (external tamper or partial teardown
/// removed them) and/or `extra` CIDRs (something widened the set). Distinct
/// from `Failed` (apply never succeeded) so the tray can name the right
/// remediation ("reconnect" vs "check what changed the set").
///
/// `Drifted` also carries `prev_applied`/`prev_failed` — the apply-outcome
/// counts from the `Active` state it drifted out of. Drift detection checks
/// nft set *membership*, which is a different measurement than the route
/// apply-outcome; on recovery the tray restores the original counts rather
/// than fabricating a full-success `Active` that was never re-verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BypassState {
    Off,
    Active {
        applied: usize,
        failed: usize,
    },
    /// Applying failed. Tried again with the regular check.
    Failed,
    /// Nobody wants the routes any more, but they couldn't be removed: those networks may
    /// still go around the VPN. Tried again with the regular check.
    StillOn,
    Drifted {
        missing: usize,
        extra: usize,
        prev_applied: usize,
        prev_failed: usize,
    },
}

/// Why there is no VPN, as far as the user is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoVpn {
    /// It was up, and has dropped.
    Lost,
    /// It couldn't be connected.
    NotConnected,
    /// The same, and it was the app that tried, by itself: nothing else says that it has
    /// given up.
    GivenUp,
}

/// Action to dispatch from tray menu clicks back to the GTK app
#[derive(Debug, Clone)]
pub enum TrayAction {
    Connect(String),           // config D-Bus path
    Disconnect(String),        // session D-Bus path
    Pause(String),             // session D-Bus path
    Resume(String),            // session D-Bus path
    Restart(String),           // session D-Bus path
    Reconnect(String, String), // (session_path, config_path) for disconnected/error sessions
    Statistics(String),        // session D-Bus path
    RemoveConfig(String),      // config D-Bus path
    ForgetCredentials(String), // config D-Bus path — forget saved creds, keep config
    /// "Dismiss" on the unexpected-disconnect notification, or "Unblock Internet"
    /// in the menu: release what the dropped tunnel left behind, sparing tunnels
    /// that are still up. The config D-Bus path of the VPN that the user was asked
    /// about; `None` for the menu.
    DismissDrop(Option<String>),
    /// (config_path, config_name, why): ask in a window what to do about a VPN that was lost
    /// or couldn't be connected.
    AskAfterDrop(String, String, NoVpn),
    ImportConfig,
    About,
    Quit,

    Preferences,
    ViewLogs,
}

/// A known VPN configuration
#[derive(Debug, Clone)]
pub struct ConfigInfo {
    pub path: String,
    pub name: String,
}

/// An active VPN session
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_path: String,
    pub config_path: String,
    pub config_name: String,
    pub status: SessionStatus,
    pub connected_at: Option<std::time::Instant>,
    /// When it last became connected: unlike `connected_at`, also after a pause, a
    /// restart or a reconnect.
    pub up_since: Option<std::time::Instant>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Previous poll cycle byte counts — used for stall detection
    pub last_bytes_in: u64,
    pub last_bytes_out: u64,
    /// When zero-delta polling first started (the idle start-clock). Persists
    /// across polls so elapsed idle time accumulates. `None` means traffic was
    /// seen on the last poll or the session is not connected.
    pub idle_started_at: Option<std::time::Instant>,
    /// Set to the idle start time only once the stall threshold is crossed —
    /// `is_some()` is the "show idle/stall warning" flag for icon and label.
    /// `None` while still below threshold, so a single zero-delta poll never
    /// surfaces the warning prematurely.
    pub idle_since: Option<std::time::Instant>,
    /// Kill-switch firewall rules are active for this session.
    pub kill_switch_active: bool,
}

impl SessionInfo {
    /// Whether this session has ever been connected. The rules cover only such ones.
    pub fn was_up(&self) -> bool {
        self.connected_at.is_some() || self.kill_switch_active
    }

    /// `firewall_broken`: see [`VpnTray::firewall_problem`].
    pub fn status_label(&self, firewall_broken: bool) -> String {
        let desc = get_status_description(self.status.major, self.status.minor);
        let protected = self.kill_switch_active && !firewall_broken;
        let ks = if protected { " 🔒" } else { "" };
        if self.status.is_connected() {
            if let Some(since) = self.idle_since {
                let secs = since.elapsed().as_secs();
                return format!(
                    "{}: {}{} (idle {})",
                    self.config_name,
                    desc,
                    ks,
                    format_duration(secs)
                );
            }
            if self.bytes_in > 0 || self.bytes_out > 0 {
                return format!(
                    "{}: {}{} ↓ {} ↑ {}",
                    self.config_name,
                    desc,
                    ks,
                    format_bytes(self.bytes_in),
                    format_bytes(self.bytes_out)
                );
            }
        }
        format!("{}: {}{}", self.config_name, desc, ks)
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Channel sender for dispatching tray actions to the GTK main loop
pub type ActionSender = UnboundedSender<TrayAction>;

/// What is wrong with the kill-switch rules that should be up. It is tried again until
/// they are loaded or nobody needs them any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallProblem {
    /// They could not be loaded as they should be. Older ones may be up.
    NotLoaded,
    /// There are none.
    Gone,
}

/// The tray state, owned by ksni
pub struct VpnTray {
    /// Available configurations
    pub configs: Vec<ConfigInfo>,
    /// Active sessions (keyed by session D-Bus path)
    pub sessions: HashMap<String, SessionInfo>,
    /// Channel to send actions to the GTK main loop
    pub action_tx: ActionSender,
    /// Pre-rendered ARGB32 pixmaps for each status icon (GNOME compat)
    pixmaps: HashMap<&'static str, Vec<ksni::Icon>>,
    /// Whether kill-switch is enabled in settings (shown in menu row)
    pub kill_switch_enabled: bool,
    /// Whether the kill-switch helper isn't installed, as far as the bus could tell last.
    /// Asked while the kill-switch is on.
    pub helper_missing: bool,
    /// Whether the kill-switch rules are loaded. They outlive the session that
    /// brought them, so the per-session flags can't tell.
    pub firewall_up: bool,
    /// What is wrong with those rules, if anything: nothing is blocked, or not the right
    /// things.
    pub firewall_problem: Option<FirewallProblem>,
    /// Which VPNs those rules are for.
    pub(super) protection: super::protection::Protection,
    /// Bypass (split-tunnel) state — system-wide, not per-session.
    /// Reflects the *install* state of routes, not the configured-list state.
    pub bypass_state: BypassState,
}

impl VpnTray {
    pub fn new(action_tx: ActionSender) -> Self {
        Self {
            configs: Vec::new(),
            sessions: HashMap::new(),
            pixmaps: super::pixmaps::build_pixmap_cache(),
            action_tx,
            kill_switch_enabled: false,
            helper_missing: false,
            firewall_up: false,
            firewall_problem: None,
            protection: Default::default(),
            bypass_state: BypassState::Off,
        }
    }

    /// Whether the kill-switch is holding back all traffic: its rules are loaded
    /// and no VPN is up to carry any.
    pub(crate) fn is_blocking(&self) -> bool {
        self.can_unblock() && self.firewall_problem.is_none()
    }

    /// Whether the kill-switch is meant to hold back all traffic, even if it can't
    /// right now: it is tried again until the user goes on without it.
    pub(super) fn can_unblock(&self) -> bool {
        self.firewall_up && !self.sessions.values().any(|s| s.status.is_connected())
    }

    /// Get the icon theme paths where our custom icons are installed
    fn icon_theme_paths() -> String {
        // Check common install locations
        for path in &[
            format!(
                "{}/.local/share/icons",
                std::env::var("HOME").unwrap_or_default()
            ),
            "/usr/local/share/icons".to_string(),
            "/usr/share/icons".to_string(),
        ] {
            if std::path::Path::new(path).exists() {
                return path.clone();
            }
        }
        String::new()
    }

    /// Determine the aggregate icon based on all session states
    fn current_icon(&self) -> &'static str {
        if self.sessions.is_empty() {
            return "openvpn3-gui-rs-idle";
        }

        // Priority: error > loading/idle-warn > active > paused > idle
        let mut has_error = false;
        let mut has_loading = false;
        let mut has_active = false;
        let mut has_paused = false;

        for session in self.sessions.values() {
            // Idle-but-connected sessions show the warning (loading) icon
            if session.idle_since.is_some() {
                has_loading = true;
                continue;
            }
            let icon = get_status_icon(session.status.major, session.status.minor);
            match icon {
                "openvpn3-gui-rs-idle-error" => has_error = true,
                "openvpn3-gui-rs-loading" => has_loading = true,
                "openvpn3-gui-rs-active" => has_active = true,
                "openvpn3-gui-rs-paused" => has_paused = true,
                _ => {}
            }
        }

        if has_error {
            "openvpn3-gui-rs-idle-error"
        } else if has_loading {
            "openvpn3-gui-rs-loading"
        } else if has_active {
            "openvpn3-gui-rs-active"
        } else if has_paused {
            "openvpn3-gui-rs-paused"
        } else {
            "openvpn3-gui-rs-idle"
        }
    }

    /// Send an action to the GTK main loop
    pub(super) fn send_action(&self, action: TrayAction) {
        if let Err(e) = self.action_tx.unbounded_send(action) {
            error!("Failed to send tray action: {}", e);
        }
    }
}

impl ksni::Tray for VpnTray {
    fn id(&self) -> String {
        "openvpn3-gui-rs".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn title(&self) -> String {
        "OpenVPN3 Indicator".into()
    }

    fn icon_name(&self) -> String {
        // Return empty so GNOME's AppIndicator extension falls through to
        // icon_pixmap() instead of creating an unresolvable Gio.ThemedIcon.
        // KDE/XFCE also render IconPixmap correctly via the pre-rasterized data.
        String::new()
    }

    fn icon_theme_path(&self) -> String {
        Self::icon_theme_paths()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.pixmaps
            .get(self.current_icon())
            .cloned()
            .unwrap_or_default()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "OpenVPN3 GUI".into(),
            description: if self.sessions.is_empty() {
                "No active connections".into()
            } else {
                "VPN active".into()
            },
            ..Default::default()
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        super::menu::build_menu(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::{SessionStatus, StatusMajor, StatusMinor};

    fn make_session(major: StatusMajor, minor: StatusMinor, name: &str) -> SessionInfo {
        SessionInfo {
            session_path: "/test/path".into(),
            config_path: "/test/config".into(),
            config_name: name.into(),
            status: SessionStatus { major, minor },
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
    fn test_status_label_format() {
        let s = make_session(StatusMajor::Connection, StatusMinor::ConnConnected, "MyVPN");
        assert_eq!(s.status_label(false), "MyVPN: Connected");
    }

    #[test]
    fn test_status_label_with_stats() {
        let mut s = make_session(StatusMajor::Connection, StatusMinor::ConnConnected, "MyVPN");
        s.bytes_in = 1024 * 1024 * 42; // 42 MB
        s.bytes_out = 1024 * 1024 * 33; // 33 MB
        assert_eq!(
            s.status_label(false),
            "MyVPN: Connected ↓ 42.0 MB ↑ 33.0 MB"
        );
    }

    #[test]
    fn test_status_label_disconnected() {
        let s = make_session(
            StatusMajor::Connection,
            StatusMinor::ConnDisconnected,
            "Work VPN",
        );
        assert_eq!(s.status_label(false), "Work VPN: Disconnected");
    }

    #[test]
    fn test_status_label_kill_switch_marker_connected() {
        let mut s = make_session(StatusMajor::Connection, StatusMinor::ConnConnected, "MyVPN");
        s.kill_switch_active = true;
        assert_eq!(s.status_label(false), "MyVPN: Connected 🔒");
    }

    #[test]
    fn test_status_label_kill_switch_marker_with_stats() {
        let mut s = make_session(StatusMajor::Connection, StatusMinor::ConnConnected, "MyVPN");
        s.kill_switch_active = true;
        s.bytes_in = 1024 * 1024;
        s.bytes_out = 2 * 1024 * 1024;
        assert_eq!(
            s.status_label(false),
            "MyVPN: Connected 🔒 ↓ 1.0 MB ↑ 2.0 MB"
        );
    }

    #[test]
    fn test_status_label_kill_switch_marker_paused() {
        let mut s = make_session(StatusMajor::Connection, StatusMinor::ConnPaused, "MyVPN");
        s.kill_switch_active = true;
        assert_eq!(s.status_label(false), "MyVPN: Paused 🔒");
    }

    #[test]
    fn test_status_label_no_marker_when_inactive() {
        let s = make_session(StatusMajor::Connection, StatusMinor::ConnConnected, "MyVPN");
        assert!(!s.status_label(false).contains('🔒'));
    }
}
