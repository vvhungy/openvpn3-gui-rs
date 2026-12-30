//! Tray action dispatch
//!
//! `handle_tray_action` is a thin match dispatcher; each [`TrayAction`] variant
//! delegates to a dedicated helper so neither the dispatcher nor any helper
//! trips the cognitive-complexity gate. The session-lifecycle helpers
//! (connect/reconnect/disconnect/pause/restart/resume) share one
//! [`spawn_session_action`] scaffold for their spawn-on-error-notify tail.
//! The one pure, branching piece — resolving a config's display name by path —
//! lives on [`VpnTray`] (`resolve_config_name`) and is
//! unit-tested in `tray::lookup`.

use tracing::{error, info};

use gtk4::prelude::*;
use gtk4::{Application as GtkApplication, ApplicationWindow};

use crate::settings::Settings;
use crate::tray::{NoVpn, TrayAction, VpnTray};

use super::config_ops::{import_config, refresh_configs, remove_config};
use super::session_ops::{
    connect_to_config, disconnect_by_user, session_action, unless_ended_on_purpose,
};

/// Handle an action dispatched from the tray menu.
///
/// Thin dispatcher only — every variant's work lives in its own `handle_*`
/// helper. Keeping the branching out of this function (and each helper small)
/// is what holds both under the complexity gate (CLAUDE.md:63).
pub(crate) fn handle_tray_action(
    action: &TrayAction,
    dbus: &zbus::Connection,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
    gtk_app: &GtkApplication,
    parent: &ApplicationWindow,
) {
    match action {
        TrayAction::Connect(config_path) => handle_connect(config_path, dbus, settings, tray),
        TrayAction::Reconnect(session_path, config_path) => {
            handle_reconnect(session_path, config_path, dbus, settings, tray)
        }
        TrayAction::Statistics(session_path) => handle_statistics(session_path, parent, dbus, tray),
        TrayAction::Disconnect(session_path) => handle_disconnect(session_path, dbus, tray),
        TrayAction::Pause(session_path) => handle_pause(session_path, dbus),
        TrayAction::Resume(session_path) => handle_resume(session_path, dbus, tray),
        TrayAction::Restart(session_path) => handle_restart(session_path, dbus),
        TrayAction::RemoveConfig(config_path) => {
            handle_remove_config(config_path, dbus, tray, parent)
        }
        TrayAction::ForgetCredentials(config_path) => {
            handle_forget_credentials(config_path, tray, parent)
        }
        TrayAction::DismissDrop(config_path) => {
            super::signal_handlers::dismiss_drop(dbus, tray, config_path.as_deref())
        }
        TrayAction::AskAfterDrop(config_path, config_name, why) => {
            handle_ask_after_drop(config_path, config_name, *why, tray, parent)
        }
        TrayAction::ImportConfig => handle_import_config(dbus, tray, parent),
        TrayAction::Preferences => handle_preferences(parent, settings, tray, dbus),
        TrayAction::ViewLogs => handle_view_logs(parent, tray, dbus),
        TrayAction::About => handle_about(parent),
        TrayAction::Quit => handle_quit(settings, tray, gtk_app, parent),
    }
}

/// Spawn a tray session action on the GLib main loop, surfacing failure as an
/// error notification. Shared by the connect/reconnect/disconnect/pause/
/// restart handlers (D4/D5) — only the underlying future and the failure
/// wording differ, so each handler keeps its own clone/log/prelude and hands
/// the ready future here.
fn spawn_session_action(
    verb: &'static str,
    fail_title: &'static str,
    fail_body: &'static str,
    fut: impl std::future::Future<Output = anyhow::Result<()>> + 'static,
) {
    glib::spawn_future_local(async move {
        if let Err(e) = fut.await {
            error!("Failed to {}: {}", verb, e);
            crate::dialogs::show_connection_error_notification(
                fail_title,
                &format!("{}: {}", fail_body, e),
            );
        }
    });
}

/// Connect, and if that fails while the firewall from an earlier drop still
/// blocks everything, offer Reconnect/Dismiss again: the notification that led
/// here is gone, and with it the way to lift the block.
///
/// For the user's own Connect and Reconnect, so earlier failed attempts are forgotten.
async fn connect_or_prompt(
    dbus: &zbus::Connection,
    config_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
    settings: &Settings,
) -> anyhow::Result<()> {
    super::lost_vpn::start_over(config_path);
    let turn = super::lost_vpn::turn(config_path);
    let result = connect_to_config(dbus, config_path, tray, settings).await;
    // Otherwise it was decided meanwhile, or the end of the session is followed up already.
    let is_open = super::lost_vpn::turn(config_path) == turn;
    if result.is_err() && is_open && crate::dbus::killswitch::rules_active() {
        let action_tx = tray
            .update(|t| {
                let in_use = t.sessions.values().any(|s| s.status.is_connected());
                (!in_use).then(|| t.action_tx.clone())
            })
            .flatten();
        if let Some(action_tx) = action_tx {
            let name = crate::tray::resolve_config_name(tray, config_path);
            let path = config_path.to_string();
            let blocked = crate::tray::is_blocking(tray);
            let why = NoVpn::NotConnected;
            crate::dialogs::show_reconnect_notification(path, name, why, blocked, action_tx);
        }
    }
    result
}

/// The user clicked the notification about a lost VPN. It may be hours old, so
/// what to ask depends on how things are now.
fn handle_ask_after_drop(
    config_path: &str,
    config_name: &str,
    why: NoVpn,
    tray: &ksni::blocking::Handle<VpnTray>,
    parent: &ApplicationWindow,
) {
    let state = tray.update(|t| {
        t.drop_needs_answer(config_path)
            .then(|| (t.is_blocking(), t.action_tx.clone()))
    });
    let Some((blocked, action_tx)) = state.flatten() else {
        info!("'{}' is back or on its way, nothing to ask", config_name);
        return;
    };
    let parent = Some(parent.upcast_ref());
    crate::dialogs::show_drop_dialog(parent, config_path, config_name, why, blocked, action_tx);
}

fn handle_connect(
    config_path: &str,
    dbus: &zbus::Connection,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!("Tray action: Connect to {}", config_path);
    let dbus = dbus.clone();
    let config_path = config_path.to_string();
    let tray = tray.clone();
    let settings = settings.clone();
    spawn_session_action(
        "connect",
        "Connection Failed",
        "Could not connect to VPN",
        async move { connect_or_prompt(&dbus, &config_path, &tray, &settings).await },
    );
}

fn handle_reconnect(
    session_path: &str,
    config_path: &str,
    dbus: &zbus::Connection,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!(
        "Tray action: Reconnect {} via {}",
        session_path, config_path
    );
    // Connecting closes the old session and marks it as replaced.
    let dbus = dbus.clone();
    let config_path = config_path.to_string();
    let tray = tray.clone();
    let settings = settings.clone();
    spawn_session_action(
        "reconnect",
        "Reconnect Failed",
        "Could not reconnect to VPN",
        async move { connect_or_prompt(&dbus, &config_path, &tray, &settings).await },
    );
}

fn handle_statistics(
    session_path: &str,
    parent: &ApplicationWindow,
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!("Tray action: Statistics {}", session_path);
    crate::dialogs::show_stats_dialog(Some(parent.upcast_ref()), dbus, tray, session_path);
}

fn handle_disconnect(
    session_path: &str,
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!("Tray action: Disconnect {}", session_path);
    // Reset this config's auth-retry budget. A manual Disconnect is a
    // clean-slate signal: if the user reconnects and mistypes the
    // password again they should get the full 3 attempts, not be
    // locked out by failures from the just-abandoned session inside
    // the 5-min window. Keyed on the config path (same scheme as
    // next_attempt); an empty path (session already gone) skips.
    // Mirrors the clear-on-lockout and clear-on-connect sites in
    // status_handler. Poison-tolerant: a poisoned lock is best-effort
    // skip (worst case the stale window holds — safe).
    if let Some(config_path) = tray
        .update(|t| t.sessions.get(session_path).map(|s| s.config_path.clone()))
        .flatten()
        && !config_path.is_empty()
        && let Ok(mut attempts) = super::credential_handler::CREDENTIAL_ATTEMPTS.lock()
    {
        attempts.remove(&config_path);
    }
    let dbus = dbus.clone();
    let session_path = session_path.to_string();
    spawn_session_action(
        "disconnect",
        "Disconnect Failed",
        "Could not disconnect VPN session",
        async move {
            // Session destruction will be handled by SessionManagerEvent signal
            disconnect_by_user(&dbus, &session_path).await
        },
    );
}

fn handle_pause(session_path: &str, dbus: &zbus::Connection) {
    info!("Tray action: Pause {}", session_path);
    let dbus = dbus.clone();
    let session_path = session_path.to_string();
    spawn_session_action(
        "pause",
        "Pause Failed",
        "Could not pause VPN session",
        async move {
            session_action(&dbus, &session_path, "pause")
                .await
                .or_else(|e| unless_ended_on_purpose(&session_path, e))
        },
    );
}

fn handle_resume(
    session_path: &str,
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
) {
    info!("Tray action: Resume {}", session_path);
    let dbus = dbus.clone();
    let session_path = session_path.to_string();
    let tray = tray.clone();
    spawn_session_action(
        "resume",
        "Resume Failed",
        "Could not resume VPN session",
        async move { super::session_ops::resume_session(&dbus, &session_path, &tray).await },
    );
}

fn handle_restart(session_path: &str, dbus: &zbus::Connection) {
    info!("Tray action: Restart {}", session_path);
    let dbus = dbus.clone();
    let session_path = session_path.to_string();
    spawn_session_action(
        "restart",
        "Restart Failed",
        "Could not restart VPN session",
        async move {
            session_action(&dbus, &session_path, "restart")
                .await
                .or_else(|e| unless_ended_on_purpose(&session_path, e))
        },
    );
}

fn handle_remove_config(
    config_path: &str,
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    parent: &ApplicationWindow,
) {
    info!("Tray action: Remove config {}", config_path);
    let dbus = dbus.clone();
    let config_path = config_path.to_string();
    let tray = tray.clone();

    // Drop this config's auth-retry budget when the config is removed
    // — otherwise its counter lingers in CREDENTIAL_ATTEMPTS for the
    // 5-min stale window (harmless, since the path is gone, but the
    // map would grow without bound across many imports/removes).
    // Keyed on path; poison-tolerant best-effort.
    if let Ok(mut attempts) = super::credential_handler::CREDENTIAL_ATTEMPTS.lock() {
        attempts.remove(&config_path);
    }

    // Get config name for confirmation dialog
    let name = crate::tray::resolve_config_name(&tray, &config_path);

    let parent = parent.clone();
    // Clone for the closure: the dialog borrows `name` for its label,
    // and the Fn closure (may fire repeatedly) must own its own copy.
    // `&config_path.clone()` is load-bearing: the confirm-dialog call
    // borrows a throwaway clone while the `move` closure takes the
    // original — borrowing `&config_path` directly would conflict with
    // the move.
    let name_for_closure = name.clone();
    crate::dialogs::show_config_remove_dialog(
        Some(parent.upcast_ref()),
        &config_path.clone(),
        &name,
        move || {
            let dbus = dbus.clone();
            let config_path = config_path.clone();
            let tray = tray.clone();
            let name = name_for_closure.clone();
            glib::spawn_future_local(async move {
                match remove_config(&dbus, &config_path, &name).await {
                    Ok(_) => {
                        crate::dialogs::show_info_notification(
                            "Configuration Removed",
                            "Configuration has been removed",
                        );
                        refresh_configs(&dbus, &tray).await;
                    }
                    Err(e) => {
                        error!("Failed to remove config: {}", e);
                        crate::dialogs::show_error_notification(
                            "Remove Failed",
                            &format!("Could not remove configuration: {}", e),
                        );
                    }
                }
            });
        },
    );
}

fn handle_forget_credentials(
    config_path: &str,
    tray: &ksni::blocking::Handle<VpnTray>,
    parent: &ApplicationWindow,
) {
    info!("Tray action: Forget credentials {}", config_path);
    let config_path = config_path.to_string();
    let tray = tray.clone();

    // Resolve the display name for the confirm dialog. Key the
    // keyring delete on config_path (S35 scheme) — never the name,
    // which two configs may share and would cross-wipe.
    let name = crate::tray::resolve_config_name(&tray, &config_path);

    let parent = parent.clone();
    let key = format!("forget-{}", config_path);
    let name_for_closure = name.clone();
    crate::dialogs::show_config_forget_dialog(Some(parent.upcast_ref()), &key, &name, move || {
        let config_path = config_path.clone();
        let name = name_for_closure.clone();
        glib::spawn_future_local(async move {
            let store = crate::credentials::CredentialStore::default();
            match store.delete_for_config_async(&config_path).await {
                Ok(0) => crate::dialogs::show_info_notification(
                    "Credentials Forgotten",
                    &format!("No saved credentials found for '{}'.", name),
                ),
                Ok(n) => crate::dialogs::show_info_notification(
                    "Credentials Forgotten",
                    &format!("{} saved credential(s) removed for '{}'.", n, name),
                ),
                Err(e) => {
                    error!("Failed to forget credentials: {}", e);
                    let hint = if crate::credentials::store::is_locked_error(&e) {
                        "Keyring is locked — saved credentials could not be forgotten.".to_string()
                    } else {
                        format!("Could not forget credentials: {}", e)
                    };
                    crate::dialogs::show_error_notification("Forget Failed", &hint);
                }
            }
        });
    });
}

fn handle_import_config(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    parent: &ApplicationWindow,
) {
    info!("Tray action: Import config");
    let dbus = dbus.clone();
    let tray = tray.clone();
    let p_select = parent.clone();
    let p_import = parent.clone();
    crate::dialogs::show_config_select_dialog(Some(p_select.upcast_ref()), move |path| {
        let dbus = dbus.clone();
        let tray = tray.clone();
        let p = p_import.clone();
        let p_dialog = p.clone();
        crate::dialogs::show_config_import_dialog(
            Some(p_dialog.upcast_ref()),
            path,
            move |name, path| {
                let dbus = dbus.clone();
                let tray = tray.clone();
                // Clone per closure invocation: the outer closure is Fn
                // (may fire several times), but the async block consumes
                // its captures once.
                let p_result = p.clone();
                glib::spawn_future_local(async move {
                    let parent: Option<&gtk4::Window> = Some(p_result.upcast_ref());
                    match import_config(&dbus, &name, &path).await {
                        Ok(_) => {
                            refresh_configs(&dbus, &tray).await;
                            crate::dialogs::show_import_result_dialog(parent, true, &name, None);
                        }
                        Err(e) => {
                            error!("Failed to import config: {}", e);
                            let detail = format!("{}", e);
                            crate::dialogs::show_error_notification(
                                "Import Failed",
                                &format!("Could not import configuration: {}", detail),
                            );
                            crate::dialogs::show_import_result_dialog(
                                parent,
                                false,
                                &name,
                                Some(&detail),
                            );
                        }
                    }
                });
            },
        );
    });
}

fn handle_preferences(
    parent: &ApplicationWindow,
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
    dbus: &zbus::Connection,
) {
    info!("Tray action: Preferences");
    let configs = tray.update(|t| t.configs.clone()).unwrap_or_default();
    crate::dialogs::show_preferences_dialog(
        Some(parent.upcast_ref()),
        settings,
        configs,
        tray.clone(),
        dbus.clone(),
    );
}

fn handle_view_logs(
    parent: &ApplicationWindow,
    tray: &ksni::blocking::Handle<VpnTray>,
    dbus: &zbus::Connection,
) {
    info!("Tray action: View Logs");
    crate::dialogs::show_log_viewer(Some(parent.upcast_ref()), tray, dbus);
}

fn handle_about(parent: &ApplicationWindow) {
    info!("Tray action: About");
    crate::dialogs::show_about_dialog(Some(parent.upcast_ref()));
}

fn handle_quit(
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
    gtk_app: &GtkApplication,
    parent: &ApplicationWindow,
) {
    info!("Tray action: Quit");
    quit_or_ask(settings, tray, gtk_app, parent, None);
}

/// Quit, unless there is something to warn about that the user hasn't `agreed` to.
/// Checked again when they agree: the VPN may have dropped or come up while the
/// question was open.
fn quit_or_ask(
    settings: &Settings,
    tray: &ksni::blocking::Handle<VpnTray>,
    gtk_app: &GtkApplication,
    parent: &ApplicationWindow,
    agreed: Option<&'static str>,
) {
    let (blocking, connected) = tray
        .update(|t| {
            let connected = t.sessions.values().any(|s| s.status.is_connected());
            (t.is_blocking(), connected)
        })
        .unwrap_or_default();
    let warning = quit_warning(blocking, connected, settings.enable_kill_switch());
    let Some(warning) = unanswered(warning, agreed) else {
        gtk_app.quit();
        return;
    };
    let on_agree = {
        let (settings, tray) = (settings.clone(), tray.clone());
        let (gtk_app, parent) = (gtk_app.clone(), parent.clone());
        move || quit_or_ask(&settings, &tray, &gtk_app, &parent, Some(warning))
    };
    crate::dialogs::show_quit_confirmation_dialog(Some(parent.upcast_ref()), warning, on_agree);
}

/// The warning still to be shown, if any. Pure (I6).
fn unanswered(warning: Option<&'static str>, agreed: Option<&'static str>) -> Option<&'static str> {
    warning.filter(|_| warning != agreed)
}

/// What to warn about before quitting, which always removes the firewall rules.
/// `None` if there is nothing to lose. Pure (I6).
fn quit_warning(blocking: bool, connected: bool, kill_switch_on: bool) -> Option<&'static str> {
    if blocking {
        // Also with the setting off: what counts is that the rules are up.
        Some(
            "The kill-switch is blocking all traffic because no VPN is connected.\n\
             Quitting will unblock it, and your apps will go online\n\
             without a VPN.",
        )
    } else if connected && kill_switch_on {
        Some(
            "Quitting will remove the kill-switch firewall rules.\n\
             Your VPN session will stay connected, but traffic will\n\
             no longer be blocked if the tunnel drops.",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{quit_warning, unanswered};

    #[test]
    fn quitting_asks_whenever_protection_would_end() {
        // After a drop, or paused with "block while paused": no VPN is up.
        for setting in [true, false] {
            let warning = quit_warning(true, false, setting).unwrap();
            assert!(warning.contains("unblock"), "{warning}");
        }
        let warning = quit_warning(false, true, true).unwrap();
        assert!(warning.contains("stay connected"), "{warning}");
    }

    #[test]
    fn agreeing_holds_only_for_what_was_shown() {
        let connected = quit_warning(false, true, true);
        let blocking = quit_warning(true, false, true);
        assert_eq!(unanswered(connected, None), connected);
        assert_eq!(unanswered(connected, connected), None);
        // The VPN dropped, or came back, while the question was open.
        assert_eq!(unanswered(blocking, connected), blocking);
        assert_eq!(unanswered(connected, blocking), connected);
        // Nothing left to lose by the time the user agreed.
        assert_eq!(unanswered(None, connected), None);
    }

    #[test]
    fn quitting_does_not_ask_with_nothing_to_lose() {
        assert_eq!(quit_warning(false, false, true), None);
        assert_eq!(quit_warning(false, true, false), None);
        assert_eq!(quit_warning(false, false, false), None);
    }
}
