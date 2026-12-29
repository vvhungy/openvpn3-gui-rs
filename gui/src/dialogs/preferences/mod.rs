//! Preferences dialog — notebook shell delegating to tab modules.
//!
//! The Save flow is decomposed into focused helpers (CLAUDE.md:63): the only
//! pure surface — startup-action radio selection — is unit-tested; the rest is
//! impure GTK/settings glue and live kill-switch / bypass re-apply, each in its
//! own small gateway function orchestrated by the Save closure.

mod general_tab;
mod routing_tab;
mod security_tab;

use gtk4::prelude::*;
use gtk4::{Box as GtkBox, Label, Notebook, Orientation};

use super::layout::make_button_row;
use crate::app::KillSwitchSync;
use crate::app::bypass_apply::{apply_bypass, may_have_routes};
use crate::settings::Settings;
use crate::tray::ConfigInfo;

use general_tab::GeneralWidgets;
use routing_tab::RoutingWidgets;
use security_tab::SecurityWidgets;

/// Show the preferences dialog.
///
/// Reads current settings and writes them back on Save.
pub fn show_preferences_dialog(
    parent: Option<&gtk4::Window>,
    settings: &Settings,
    configs: Vec<ConfigInfo>,
    tray: ksni::blocking::Handle<crate::tray::VpnTray>,
    dbus: zbus::Connection,
) {
    let parent = parent.cloned();
    let settings = settings.clone();
    super::singleton::present_global("preferences", move || {
        build_preferences_window(parent.as_ref(), &settings, configs, tray, dbus)
    });
}

fn build_preferences_window(
    parent: Option<&gtk4::Window>,
    settings: &Settings,
    configs: Vec<ConfigInfo>,
    tray: ksni::blocking::Handle<crate::tray::VpnTray>,
    dbus: zbus::Connection,
) -> gtk4::Window {
    // Non-modal: leaves tray and other surfaces interactable while user
    // configures — fixes the race where modal Preferences hides incoming
    // connection notifications.
    let window = gtk4::Window::builder()
        .title("Preferences")
        .modal(false)
        .resizable(false)
        .build();

    if let Some(p) = parent {
        window.set_transient_for(Some(p));
    }

    let outer = GtkBox::new(Orientation::Vertical, 0);

    let (general, gw) = general_tab::build(settings, &configs);
    let (security, sw, was_killswitch_on) = security_tab::build(settings, &window);
    let (routing, rw) = routing_tab::build(settings);

    let notebook = Notebook::builder().hexpand(true).vexpand(true).build();
    let general_tab_label = Label::new(Some("General"));
    let security_tab_label = Label::new(Some("Security"));
    let routing_tab_label = Label::new(Some("Routing"));
    notebook.append_page(&general, Some(&general_tab_label));
    notebook.append_page(&security, Some(&security_tab_label));
    notebook.append_page(&routing, Some(&routing_tab_label));
    outer.append(&notebook);

    let settings_clone = settings.clone();
    let tray_for_save = tray.clone();
    let dbus_for_save = dbus.clone();
    outer.append(&make_button_row(
        "Cancel",
        "Save",
        {
            let window = window.clone();
            move || window.close()
        },
        {
            let window = window.clone();
            move || {
                let lan_changed =
                    settings_clone.kill_switch_allow_lan() != sw.allow_lan_check.is_active();
                persist_preferences(&settings_clone, &gw, &sw, &tray_for_save);
                let bypass = persist_bypass_changes(&settings_clone, &rw);
                let firewall = firewall_change(
                    was_killswitch_on,
                    sw.enable_killswitch_check.is_active(),
                    lan_changed || bypass.is_some(),
                );
                glib::spawn_future_local(apply_live_changes(
                    dbus_for_save.clone(),
                    tray_for_save.clone(),
                    bypass,
                    firewall,
                ));
                window.close();
            }
        },
    ));

    window.set_child(Some(&outer));
    window
}

/// Pure: select the startup action from the General-tab radio state.
///
/// Order mirrors the original `if radio_specific / else if radio_recent / else`
/// chain — "specific" wins when both read active (the radios are grouped, so
/// that case is defensive only).
fn resolve_startup_action(radio_specific: bool, radio_recent: bool) -> &'static str {
    if radio_specific {
        "connect-specific"
    } else if radio_recent {
        "connect-recent"
    } else {
        "none"
    }
}

/// Remember the chosen specific config when the "specific" startup action is
/// selected. Reads combo state, writes Settings — impure GTK glue, no unit
/// surface.
fn remember_specific_config(settings: &Settings, gw: &GeneralWidgets) {
    if gw.radio_specific.is_active()
        && let Some(id) = gw.config_combo.active_id()
    {
        settings.set_specific_config_path(&id);
    }
}

/// Persist every General + Security tab value to Settings and mirror the
/// kill-switch flag onto the tray handle. Impure GTK glue — no unit surface.
fn persist_preferences(
    settings: &Settings,
    gw: &GeneralWidgets,
    sw: &SecurityWidgets,
    tray: &ksni::blocking::Handle<crate::tray::VpnTray>,
) {
    remember_specific_config(settings, gw);
    settings.set_startup_action(resolve_startup_action(
        gw.radio_specific.is_active(),
        gw.radio_recent.is_active(),
    ));
    settings.set_show_notifications(gw.notif_check.is_active());
    settings.set_show_first_run_help(gw.first_run_check.is_active());
    settings.set_stats_refresh_interval(gw.interval_spin.value() as u32);
    settings.set_connection_timeout(gw.timeout_spin.value() as u32);
    settings.set_health_check_stall_seconds(if gw.stall_check.is_active() {
        gw.stall_spin.value() as u32
    } else {
        0
    });
    settings.set_auto_reconnect(gw.auto_reconnect_check.is_active());
    settings.set_auto_reconnect_delay_seconds(gw.auto_reconnect_spin.value() as u32);
    settings.set_restart_on_network_change(gw.restart_on_change_check.is_active());
    if let Some(id) = gw.log_level_combo.active_id() {
        settings.set_log_level(&id);
    }
    settings.set_warn_on_unexpected_disconnect(sw.warn_disconnect_check.is_active());
    settings.set_enable_kill_switch(sw.enable_killswitch_check.is_active());
    settings.set_kill_switch_allow_lan(sw.allow_lan_check.is_active());
    settings.set_kill_switch_block_during_pause(sw.block_during_pause_check.is_active());
    let ks_on = sw.enable_killswitch_check.is_active();
    tray.update(move |t| {
        t.kill_switch_enabled = ks_on;
    });
}

/// What a Preferences save means for the live firewall.
#[derive(Debug, PartialEq, Eq)]
enum FirewallChange {
    TurnOn,
    TurnOff,
    /// Still on, but the loaded rules are out of date.
    Refresh,
    Keep,
}

/// Pure (I6). `inputs_changed`: Allow LAN or the bypass list, both of which are
/// written into the rules when they are loaded.
fn firewall_change(was_on: bool, now_on: bool, inputs_changed: bool) -> FirewallChange {
    match (was_on, now_on) {
        (false, true) => FirewallChange::TurnOn,
        (true, false) => FirewallChange::TurnOff,
        (true, true) if inputs_changed => FirewallChange::Refresh,
        _ => FirewallChange::Keep,
    }
}

/// Whether a new bypass list is applied right away, or by the next connect. Routes stay
/// while the VPN is paused or has dropped, so turning split tunneling off must reach them.
/// But the firewall, if it is still up then, can't take in another list without a tunnel:
/// a new network would be reported as bypassed and be blocked. Pure (I6).
fn takes_effect_now(connected: bool, routes_up: bool, enabled: &[String]) -> bool {
    connected || (routes_up && enabled.is_empty())
}

/// Bring the live routes and firewall in line with the saved preferences.
///
/// One ordered future: the helper writes its stored bypass list into the rules
/// as it loads them, so the list has to arrive first.
async fn apply_live_changes(
    dbus: zbus::Connection,
    tray: ksni::blocking::Handle<crate::tray::VpnTray>,
    bypass: Option<Vec<String>>,
    firewall: FirewallChange,
) {
    let (connected, routes_up) = tray
        .update(|t| {
            let connected = t.sessions.values().any(|s| s.status.is_connected());
            (connected, may_have_routes(&t.bypass_state))
        })
        .unwrap_or_default();
    if let Some(enabled) = bypass
        && takes_effect_now(connected, routes_up, &enabled)
    {
        apply_bypass(&tray, enabled, "preferences save").await;
    }
    match firewall {
        FirewallChange::Keep => return,
        FirewallChange::TurnOff => return crate::app::release_kill_switch(&tray).await,
        FirewallChange::TurnOn | FirewallChange::Refresh => {}
    }
    match crate::app::sync_kill_switch(&dbus, &tray).await {
        Ok(KillSwitchSync::Applied(_)) if firewall == FirewallChange::TurnOn => {
            crate::dialogs::show_killswitch_active_notification();
        }
        Ok(KillSwitchSync::HelperMissing) if firewall == FirewallChange::TurnOn => {
            crate::dialogs::show_helper_missing_notification();
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!("kill-switch: apply from preferences failed: {}", e);
            crate::dialogs::show_error_notification(
                "Kill-Switch Failed",
                &format!("Firewall rules could not be applied: {}", e),
            );
        }
    }
}

/// Persist the Routing tab's bypass CIDR list if it changed, returning the
/// enabled entries then. Disabled entries are GUI-side state and never reach
/// the helper. Without a VPN, the next connect pushes the list.
fn persist_bypass_changes(settings: &Settings, rw: &RoutingWidgets) -> Option<Vec<String>> {
    let new_cidrs = rw.entries.borrow().clone();
    let new_disabled = rw.disabled.borrow().clone();
    let cidrs_changed = new_cidrs != rw.initial;
    let disabled_changed = new_disabled != rw.initial_disabled;
    if cidrs_changed {
        settings.set_bypass_cidrs(&new_cidrs);
    }
    if disabled_changed {
        settings.set_bypass_cidrs_disabled(&new_disabled);
    }
    (cidrs_changed || disabled_changed)
        .then(|| crate::settings::enabled_cidrs(&new_cidrs, &new_disabled))
}

#[cfg(test)]
mod tests {
    use super::{FirewallChange, firewall_change, resolve_startup_action, takes_effect_now};

    #[test]
    fn without_a_vpn_split_tunneling_can_only_be_turned_off() {
        let list = ["10.0.0.0/8".to_string()];
        for routes_up in [true, false] {
            assert!(takes_effect_now(true, routes_up, &list));
            assert!(takes_effect_now(true, routes_up, &[]));
            assert!(!takes_effect_now(false, routes_up, &list));
        }
        assert!(takes_effect_now(false, true, &[]));
        assert!(!takes_effect_now(false, false, &[]));
    }

    #[test]
    fn toggling_the_kill_switch_wins_over_other_changes() {
        for inputs_changed in [true, false] {
            assert_eq!(
                firewall_change(false, true, inputs_changed),
                FirewallChange::TurnOn
            );
            assert_eq!(
                firewall_change(true, false, inputs_changed),
                FirewallChange::TurnOff
            );
        }
    }

    #[test]
    fn changed_inputs_reload_active_rules() {
        assert_eq!(firewall_change(true, true, true), FirewallChange::Refresh);
        assert_eq!(firewall_change(true, true, false), FirewallChange::Keep);
    }

    #[test]
    fn nothing_to_do_while_the_kill_switch_stays_off() {
        assert_eq!(firewall_change(false, false, true), FirewallChange::Keep);
    }

    #[test]
    fn specific_radio_yields_connect_specific() {
        assert_eq!(resolve_startup_action(true, false), "connect-specific");
    }

    #[test]
    fn specific_takes_precedence_over_recent() {
        // Both active shouldn't happen (radios are grouped), but the original
        // if/else-if order checked specific first — pin that precedence.
        assert_eq!(resolve_startup_action(true, true), "connect-specific");
    }

    #[test]
    fn recent_radio_yields_connect_recent() {
        assert_eq!(resolve_startup_action(false, true), "connect-recent");
    }

    #[test]
    fn neither_radio_yields_none() {
        assert_eq!(resolve_startup_action(false, false), "none");
    }
}
