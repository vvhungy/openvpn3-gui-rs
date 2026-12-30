//! Tray menu construction
//!
//! Builds the ksni menu tree for `VpnTray`. Separated from indicator.rs so
//! that the menu logic can grow independently of the tray state definitions.

use ksni::MenuItem;
use ksni::menu::{StandardItem, SubMenu};

use super::indicator::{BypassState, TrayAction, VpnTray};

mod submenus;

use submenus::{config_submenu, session_submenu};

/// Format the tray "Split tunnel" row body for an `Active` bypass state.
/// Shape: `"N active"` (no failures), `"N active, M failed"` (partial), or
/// `"Apply failed"` (zero applied — surface this rather than say "0 active").
fn format_bypass_active(applied: usize, failed: usize) -> String {
    match (applied, failed) {
        (0, 0) => "🌐 Split tunnel: Off".to_string(),
        (0, _) => "⚠️ Split tunnel: Apply failed".to_string(),
        (1, 0) => "🌐 Split tunnel: 1 network".to_string(),
        (a, 0) => format!("🌐 Split tunnel: {a} networks"),
        (a, f) => format!("⚠️ Split tunnel: {a} active, {f} failed"),
    }
}

/// Render the drift row from both drift dimensions. `missing` is CIDRs the
/// desired list has that the live set lacks (removed under us); `extra` is
/// CIDRs the live set has that desired does not (widened). Both are drift; the
/// label names whichever dimension(s) are non-zero so an extra-only tamper
/// never renders the self-contradictory "0 CIDR(s) missing".
fn format_bypass_drifted(missing: usize, extra: usize) -> String {
    match (missing, extra) {
        (0, 0) => "⚠️ Split tunnel: firewall drift".to_string(),
        (m, 0) => format!("⚠️ Split tunnel: {m} CIDR(s) missing from firewall"),
        (0, e) => format!("⚠️ Split tunnel: {e} unexpected CIDR(s) in firewall"),
        (m, e) => format!("⚠️ Split tunnel: {m} missing, {e} unexpected in firewall"),
    }
}

/// Build the full tray menu for the given tray state.
pub(super) fn build_menu(tray: &VpnTray) -> Vec<MenuItem<VpnTray>> {
    let mut items: Vec<MenuItem<VpnTray>> = Vec::new();

    let blocking = tray.is_blocking();
    let label = if tray.firewall_problem.is_some() {
        "⚠️ Kill-switch: Not working".to_string()
    } else if blocking {
        "🔒 Kill-switch: Blocking all traffic".to_string()
    } else if tray.kill_switch_enabled && tray.helper_missing && !tray.firewall_up {
        // A helper that still runs keeps its rules, even if its package is gone.
        "⚠️ Kill-switch: Helper not installed".to_string()
    } else if tray.kill_switch_enabled {
        "🔒 Kill-switch: On".to_string()
    } else {
        "🔓 Kill-switch: Off".to_string()
    };
    items.push(
        StandardItem {
            label,
            enabled: false,
            ..Default::default()
        }
        .into(),
    );

    // The notification that offers this can be closed or dropped by the desktop.
    if tray.can_unblock() {
        items.push(
            StandardItem {
                label: "Unblock Internet".into(),
                activate: Box::new(|tray: &mut VpnTray| {
                    tray.send_action(TrayAction::DismissDrop(None));
                }),
                ..Default::default()
            }
            .into(),
        );
    }

    let bypass_label = match &tray.bypass_state {
        BypassState::Off => "🌐 Split tunnel: Off".to_string(),
        BypassState::Active { applied, failed } => format_bypass_active(*applied, *failed),
        BypassState::Failed => "⚠️ Split tunnel: Apply failed".to_string(),
        BypassState::StillOn => "⚠️ Split tunnel: Could not be turned off".to_string(),
        BypassState::Drifted { missing, extra, .. } => format_bypass_drifted(*missing, *extra),
    };
    items.push(
        StandardItem {
            label: bypass_label,
            enabled: false,
            ..Default::default()
        }
        .into(),
    );

    items.push(MenuItem::Separator);

    if tray.configs.is_empty() && tray.sessions.is_empty() {
        items.push(
            StandardItem {
                label: "No profiles imported".into(),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
    }

    // --- Active sessions ---
    for session in tray.sessions.values() {
        items.push(
            SubMenu {
                label: session.status_label(tray.firewall_problem.is_some()),
                submenu: session_submenu(session),
                ..Default::default()
            }
            .into(),
        );
    }

    // --- Configs without an active session ---
    let active_config_paths: Vec<&str> = tray
        .sessions
        .values()
        .map(|s| s.config_path.as_str())
        .collect();

    for config in &tray.configs {
        if active_config_paths.contains(&config.path.as_str()) {
            continue;
        }
        items.push(
            SubMenu {
                label: config.name.clone(),
                submenu: config_submenu(config),
                ..Default::default()
            }
            .into(),
        );
    }

    // --- Separator if we had any configs/sessions ---
    if !items.is_empty() {
        items.push(MenuItem::Separator);
    }

    // --- Import Config ---
    items.push(
        StandardItem {
            label: "Import Config...".into(),
            activate: Box::new(|tray: &mut VpnTray| {
                tray.send_action(TrayAction::ImportConfig);
            }),
            ..Default::default()
        }
        .into(),
    );

    items.push(MenuItem::Separator);

    // --- View Logs (always visible) ---
    items.push(
        StandardItem {
            label: "View Logs".into(),
            activate: Box::new(|tray: &mut VpnTray| {
                tray.send_action(TrayAction::ViewLogs);
            }),
            ..Default::default()
        }
        .into(),
    );

    // --- Preferences ---
    items.push(
        StandardItem {
            label: "Preferences...".into(),
            activate: Box::new(|tray: &mut VpnTray| {
                tray.send_action(TrayAction::Preferences);
            }),
            ..Default::default()
        }
        .into(),
    );

    // --- About ---
    items.push(
        StandardItem {
            label: "About".into(),
            activate: Box::new(|tray: &mut VpnTray| {
                tray.send_action(TrayAction::About);
            }),
            ..Default::default()
        }
        .into(),
    );

    // --- Quit ---
    items.push(
        StandardItem {
            label: "Quit".into(),
            activate: Box::new(|tray: &mut VpnTray| {
                tray.send_action(TrayAction::Quit);
            }),
            ..Default::default()
        }
        .into(),
    );

    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::{SessionStatus, StatusMajor, StatusMinor};
    use crate::tray::indicator::{ConfigInfo, FirewallProblem, SessionInfo};

    fn menu_labels(items: &[MenuItem<VpnTray>]) -> Vec<String> {
        items
            .iter()
            .map(|item| match item {
                MenuItem::Standard(s) => s.label.clone(),
                MenuItem::SubMenu(s) => format!("[{}]", s.label),
                MenuItem::Separator => "---".into(),
                _ => "?".into(),
            })
            .collect()
    }

    fn make_tray() -> VpnTray {
        let (tx, _rx) = futures::channel::mpsc::unbounded();
        VpnTray::new(tx)
    }

    fn make_session(
        session_path: &str,
        config_path: &str,
        config_name: &str,
        minor: StatusMinor,
    ) -> SessionInfo {
        SessionInfo {
            session_path: session_path.into(),
            config_path: config_path.into(),
            config_name: config_name.into(),
            status: SessionStatus {
                major: StatusMajor::Connection,
                minor,
            },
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
    fn test_empty_tray_menu() {
        let tray = make_tray();
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(
            labels,
            [
                "🔓 Kill-switch: Off",
                "🌐 Split tunnel: Off",
                "---",
                "No profiles imported",
                "---",
                "Import Config...",
                "---",
                "View Logs",
                "Preferences...",
                "About",
                "Quit"
            ]
        );
    }

    #[test]
    fn test_no_hint_when_session_present() {
        let mut tray = make_tray();
        tray.sessions.insert(
            "/sess/1".into(),
            make_session("/sess/1", "", "VPN", StatusMinor::ConnConnected),
        );
        let labels = menu_labels(&build_menu(&tray));
        assert!(!labels.contains(&"No profiles imported".into()));
    }

    #[test]
    fn test_menu_with_config_only() {
        let mut tray = make_tray();
        tray.configs.push(ConfigInfo {
            path: "/cfg/1".into(),
            name: "Work VPN".into(),
        });
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[0], "🔓 Kill-switch: Off");
        assert_eq!(labels[1], "🌐 Split tunnel: Off");
        assert_eq!(labels[2], "---");
        assert_eq!(labels[3], "[Work VPN]");
        assert_eq!(labels[4], "---");
    }

    #[test]
    fn test_kill_switch_enabled_row() {
        let mut tray = make_tray();
        tray.kill_switch_enabled = true;
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[0], "🔒 Kill-switch: On");
    }

    #[test]
    fn without_the_helper_the_kill_switch_is_not_shown_as_on() {
        const MISSING: &str = "⚠️ Kill-switch: Helper not installed";
        let label = |change: fn(&mut VpnTray)| {
            let mut tray = make_tray();
            tray.kill_switch_enabled = true;
            tray.helper_missing = true;
            change(&mut tray);
            menu_labels(&build_menu(&tray)).swap_remove(0)
        };
        let connect = |tray: &mut VpnTray| {
            let vpn = make_session("/s/1", "/c/1", "VPN", StatusMinor::ConnConnected);
            tray.sessions.insert("/s/1".into(), vpn);
        };
        assert_eq!(label(|_| {}), MISSING, "before anything is lost");
        assert_eq!(label(connect), MISSING);
        // Whoever hasn't turned it on doesn't need the helper for it.
        let off = label(|tray| tray.kill_switch_enabled = false);
        assert_eq!(off, "🔓 Kill-switch: Off");
        // It was removed after it had loaded the rules, and still runs, or not.
        let up = label(|tray| tray.firewall_up = true);
        assert_eq!(up, "🔒 Kill-switch: Blocking all traffic");
        let gone = label(|tray| {
            tray.firewall_up = true;
            tray.firewall_problem = Some(FirewallProblem::Gone);
        });
        assert_eq!(gone, "⚠️ Kill-switch: Not working");
    }

    const UNBLOCK: &str = "Unblock Internet";

    #[test]
    fn blocked_menu_says_so_and_offers_a_way_out() {
        // The notification offering it may have been closed.
        let mut tray = make_tray();
        tray.kill_switch_enabled = true;
        tray.firewall_up = true;
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[0], "🔒 Kill-switch: Blocking all traffic");
        assert_eq!(labels[1], UNBLOCK);
        assert_eq!(labels[2], "🌐 Split tunnel: Off");
    }

    #[test]
    fn a_firewall_that_is_gone_is_not_shown_as_on() {
        let mut tray = make_tray();
        tray.kill_switch_enabled = true;
        tray.firewall_up = true;
        tray.firewall_problem = Some(FirewallProblem::Gone);
        assert!(!tray.is_blocking());
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[0], "⚠️ Kill-switch: Not working");
        // It may be back any moment.
        assert_eq!(labels[1], UNBLOCK);
        let mut vpn = make_session("/s/1", "/c/1", "VPN", StatusMinor::ConnConnected);
        vpn.kill_switch_active = true;
        tray.sessions.insert("/s/1".into(), vpn);
        let labels = menu_labels(&build_menu(&tray));
        assert!(
            !labels.iter().any(|label| label.contains('🔒')),
            "{labels:?}"
        );
        assert_eq!(labels[0], "⚠️ Kill-switch: Not working");
        assert!(!labels.contains(&UNBLOCK.into()));
    }

    #[test]
    fn unblock_is_offered_only_while_no_vpn_is_connected() {
        for (minor, offered) in [
            (StatusMinor::ConnConnected, false),
            (StatusMinor::ConnConnecting, true),
            (StatusMinor::ConnPaused, true),
            (StatusMinor::ConnDone, true),
        ] {
            let mut tray = make_tray();
            tray.kill_switch_enabled = true;
            tray.firewall_up = true;
            tray.sessions
                .insert("/s/1".into(), make_session("/s/1", "/c/1", "VPN", minor));
            let labels = menu_labels(&build_menu(&tray));
            assert_eq!(labels.contains(&UNBLOCK.into()), offered, "{minor:?}");
        }
    }

    #[test]
    fn unblock_is_not_offered_without_rules() {
        let mut tray = make_tray();
        tray.kill_switch_enabled = true;
        assert!(!menu_labels(&build_menu(&tray)).contains(&UNBLOCK.into()));
    }

    #[test]
    fn unblock_does_the_same_as_dismiss() {
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let mut tray = VpnTray::new(tx);
        tray.firewall_up = true;
        let item = build_menu(&tray).into_iter().find_map(|item| match item {
            MenuItem::Standard(s) if s.label == UNBLOCK => Some(s),
            _ => None,
        });
        let item = item.expect("offered while blocked");
        assert!(item.enabled);
        (item.activate)(&mut tray);
        assert!(matches!(rx.try_recv(), Ok(TrayAction::DismissDrop(None))));
    }

    #[test]
    fn test_menu_with_active_session_hides_config() {
        let mut tray = make_tray();
        tray.configs.push(ConfigInfo {
            path: "/cfg/1".into(),
            name: "Work VPN".into(),
        });
        tray.sessions.insert(
            "/sess/1".into(),
            make_session("/sess/1", "/cfg/1", "Work VPN", StatusMinor::ConnConnected),
        );
        let labels = menu_labels(&build_menu(&tray));
        assert!(labels[3].starts_with("[Work VPN:"));
        assert!(!labels.contains(&"[Work VPN]".into()));
    }

    #[test]
    fn test_bypass_row_off_when_default() {
        let tray = make_tray();
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "🌐 Split tunnel: Off");
    }

    #[test]
    fn test_bypass_row_singular_when_one() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Active {
            applied: 1,
            failed: 0,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "🌐 Split tunnel: 1 network");
    }

    #[test]
    fn test_bypass_row_plural_when_many() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Active {
            applied: 3,
            failed: 0,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "🌐 Split tunnel: 3 networks");
    }

    #[test]
    fn test_bypass_row_failed_state() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Failed;
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "⚠️ Split tunnel: Apply failed");
    }

    #[test]
    fn test_bypass_row_routes_that_could_not_be_removed() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::StillOn;
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "⚠️ Split tunnel: Could not be turned off");
    }

    #[test]
    fn test_bypass_row_partial_failure() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Active {
            applied: 3,
            failed: 2,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "⚠️ Split tunnel: 3 active, 2 failed");
    }

    #[test]
    fn test_bypass_row_all_failed_renders_as_failed() {
        // Zero successful applies — render as "Apply failed" rather than
        // "0 active, N failed" which would read as still-partial-working.
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Active {
            applied: 0,
            failed: 2,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(labels[1], "⚠️ Split tunnel: Apply failed");
    }

    #[test]
    fn test_bypass_row_drift_missing_only() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Drifted {
            missing: 2,
            extra: 0,
            prev_applied: 3,
            prev_failed: 0,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(
            labels[1],
            "⚠️ Split tunnel: 2 CIDR(s) missing from firewall"
        );
    }

    #[test]
    fn test_bypass_row_drift_extra_only_not_zero_missing() {
        // Regression: an extra-only tamper (widened set, nothing missing) must
        // not render the self-contradictory "0 CIDR(s) missing".
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Drifted {
            missing: 0,
            extra: 1,
            prev_applied: 3,
            prev_failed: 0,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(
            labels[1],
            "⚠️ Split tunnel: 1 unexpected CIDR(s) in firewall"
        );
    }

    #[test]
    fn test_bypass_row_drift_both_dimensions() {
        let mut tray = make_tray();
        tray.bypass_state = BypassState::Drifted {
            missing: 2,
            extra: 1,
            prev_applied: 3,
            prev_failed: 0,
        };
        let labels = menu_labels(&build_menu(&tray));
        assert_eq!(
            labels[1],
            "⚠️ Split tunnel: 2 missing, 1 unexpected in firewall"
        );
    }
}
