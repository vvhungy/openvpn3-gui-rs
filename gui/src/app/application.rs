//! GTK Application — entry point and GTK signal wiring
//!
//! No testable pure surface — GTK Application bootstrap and signal wiring.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use futures::StreamExt;
use gio::ApplicationFlags;
use glib::ExitCode;
use gtk4::prelude::*;
use gtk4::{Application as GtkApplication, ApplicationWindow};
use tracing::{error, info};

use crate::config::APPLICATION_ID;
use crate::credentials::CredentialStore;
use crate::settings::Settings;
use crate::tray::{TrayAction, VpnTray};

use super::actions::handle_tray_action;
use super::config_ops::{import_config, refresh_configs};
use super::dbus_init::{handle_startup_connect, init_dbus};
use super::service_watcher::watch_service_restart;
use super::signal_handlers::setup_signal_handlers;

/// How long quitting may wait for the notification daemon.
const QUIT_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Command-line arguments consumed by the application
#[derive(Debug, Clone, Default)]
pub struct AppArgs {
    pub clear_secret_storage: bool,
    /// Program name plus files to open, without the app's own flags.
    pub gtk_argv: Vec<String>,
}

/// Main application
pub struct Application;

impl Application {
    pub fn run(args: AppArgs) -> anyhow::Result<ExitCode> {
        libadwaita::init()?;
        let gtk_app = GtkApplication::builder()
            .application_id(APPLICATION_ID)
            .flags(ApplicationFlags::HANDLES_OPEN)
            .build();

        let settings = Settings::new();
        crate::autostart::sync_gsettings_from_fs(&settings);
        crate::logging::follow(&settings);

        // `--clear-secret-storage` is handled after the window appears (below, in
        // `connect_startup`) rather than with a blocking `rt.block_on` here:
        // clearing can trigger the Secret Service unlock prompt, and doing it on
        // the launch thread froze the window+tray until the prompt resolved
        // (#15). The flag threads into the startup closure so the clear runs on
        // the glib main loop and reports via the notification system.
        let clear_secret_storage = args.clear_secret_storage;

        // Create D-Bus system connection (for OpenVPN3)
        let rt = tokio::runtime::Handle::current();
        let dbus_connection = rt.block_on(zbus::Connection::system())?;

        // Create the action channel (tray callbacks → GTK main loop)
        let (action_tx, action_rx) = futures::channel::mpsc::unbounded::<TrayAction>();

        // Keep a sender clone for signal handlers (reconnect notifications etc.)
        let action_tx_for_signals = action_tx.clone();

        // Filled in by the startup signal, which only the primary instance gets.
        // A second launch just hands its files over and exits; spawning a tray
        // for it would leave an icon whose menu does nothing.
        let tray_slot: Rc<OnceCell<ksni::blocking::Handle<VpnTray>>> = Rc::default();
        let startup_error: Rc<RefCell<Option<anyhow::Error>>> = Rc::default();
        let hold = Rc::new(RefCell::new(None));

        // --- Startup signal ---
        let dbus_conn = dbus_connection.clone();
        let settings_clone = settings.clone();
        let tray_slot_for_startup = tray_slot.clone();
        let startup_error_out = startup_error.clone();
        let hold_slot = hold.clone();
        let action_rx = RefCell::new(Some(action_rx));

        gtk_app.connect_startup(move |gtk_app| {
            info!("Application startup");
            let action_tx_for_watcher = action_tx.clone();

            // Keep running without a visible window.
            *hold_slot.borrow_mut() = Some(gtk_app.hold());

            // The blocking API runs the tray on its own thread.
            let tray_handle_clone = {
                use ksni::blocking::TrayMethods;
                let mut tray = VpnTray::new(action_tx.clone());
                // Set here, not once OpenVPN3 answers: it may only appear later.
                tray.kill_switch_enabled = settings_clone.enable_kill_switch();
                match tray.assume_sni_available(true).spawn() {
                    Ok(handle) => handle,
                    Err(e) => {
                        *startup_error_out.borrow_mut() = Some(e.into());
                        gtk_app.quit();
                        return;
                    }
                }
            };
            let _ = tray_slot_for_startup.set(tray_handle_clone.clone());
            info!("Tray indicator spawned");
            let tray = tray_handle_clone.clone();
            glib::spawn_future_local(async move { super::look_for_helper(&tray).await });

            // Register bundled icons so adw::AboutWindow (and any icon-name
            // lookup) finds them both when running from the build directory
            // and when installed.
            if let Some(display) = gtk4::gdk::Display::default() {
                let theme = gtk4::IconTheme::for_display(&display);
                theme.add_search_path("data/icons");
            }

            // Hidden window — never shown, used as transient parent for all dialogs
            // so GTK doesn't warn about dialogs without a transient parent.
            let parent_window = ApplicationWindow::builder().application(gtk_app).build();
            super::set_dialog_parent(parent_window.clone());

            // `--clear-secret-storage`: run off the launch thread (#15) so a
            // locked Secret Service (unlock prompt) no longer freezes the
            // window+tray at startup. Reports the outcome through the existing
            // notification surface once the clear resolves.
            if clear_secret_storage {
                info!("Clearing secret storage (async, post-startup)");
                glib::spawn_future_local(async move {
                    let store = CredentialStore::default();
                    match store.clear_all_async().await {
                        Ok(0) => {
                            info!("No saved credentials found");
                            crate::dialogs::show_info_notification(
                                "Secret Storage",
                                "No saved credentials were found.",
                            );
                        }
                        Ok(n) => {
                            info!("Cleared {} saved credential(s)", n);
                            crate::dialogs::show_info_notification(
                                "Secret Storage Cleared",
                                &format!("Cleared {n} saved credential(s)."),
                            );
                        }
                        Err(e) => {
                            error!("Failed to clear credentials: {}", e);
                            crate::dialogs::show_error_notification(
                                "Clear Failed",
                                "Could not clear saved credentials (is the secret service running?).",
                            );
                        }
                    }
                });
            }

            // Wire up the action receiver on the glib main loop
            let dbus = dbus_conn.clone();
            let settings_for_actions = settings_clone.clone();
            let tray = tray_handle_clone.clone();
            let gtk_app_clone = gtk_app.clone();
            let rx = action_rx.borrow_mut().take().expect("startup called once");
            glib::spawn_future_local(async move {
                let mut rx = rx;
                while let Some(action) = rx.next().await {
                    handle_tray_action(
                        &action,
                        &dbus,
                        &settings_for_actions,
                        &tray,
                        &gtk_app_clone,
                        &parent_window,
                    );
                }
            });

            // Periodic stats poller — doubles as the tooltip-refresh tick.
            super::stats_poller::setup_stats_poller(&dbus_conn, &tray_handle_clone);
            super::network_watch::setup(&dbus_conn, &tray_handle_clone);

            // Initialize D-Bus and populate tray, with retry until the service is up
            let dbus = dbus_conn.clone();
            let settings = settings_clone.clone();
            let tray = tray_handle_clone.clone();
            let action_tx = action_tx_for_signals.clone();
            glib::spawn_future_local(async move {
                // Retry init up to 10 times (max ~30s) to handle slow service activation
                let mut initialized = false;
                for attempt in 1..=10u32 {
                    match init_dbus(&dbus, &settings, &tray).await {
                        Ok(_) => {
                            info!("D-Bus initialization complete");
                            initialized = true;
                            break;
                        }
                        Err(e) => {
                            if attempt == 1 {
                                info!("OpenVPN3 service not ready, retrying…");
                            }
                            tracing::debug!("D-Bus init attempt {}/10: {}", attempt, e);
                            glib::timeout_future(std::time::Duration::from_secs(3)).await;
                        }
                    }
                }
                if !initialized {
                    error!("Failed to connect to OpenVPN3 D-Bus service after 10 attempts");
                    crate::dialogs::show_first_run_help_notification(action_tx.clone());
                }

                let monitoring = match setup_signal_handlers(&dbus, tray.clone(), action_tx).await {
                    Ok(_) => {
                        info!("Signal handlers setup complete");
                        true
                    }
                    Err(e) => {
                        error!("Failed to setup signal handlers: {}", e);
                        crate::dialogs::show_error_notification(
                            "Status Monitoring Failed",
                            "Could not subscribe to VPN status updates. \
                             The app will run but may not reflect connection changes.",
                        );
                        false
                    }
                };

                // Start buffering Log signals for the log viewer
                super::log_buffer::subscribe(&dbus, &tray).await;

                // Auto-connect only once signals are being watched: the
                // kill-switch and tray status are driven by them, so an earlier
                // or unmonitored connect would run unprotected.
                if monitoring && initialized {
                    handle_startup_connect(&settings, &dbus, &tray).await;
                } else if monitoring {
                    super::service_watcher::defer_startup_connect();
                }
            });

            // Watch for OpenVPN3 service restart — re-initializes tray on recovery
            let dbus = dbus_conn.clone();
            let settings = settings_clone.clone();
            let tray = tray_handle_clone.clone();
            glib::spawn_future_local(async move {
                watch_service_restart(&dbus, &settings, &tray, &action_tx_for_watcher).await;
            });
        });

        // --- Activate signal ---
        gtk_app.connect_activate(|_| {
            info!("Application activated");
        });

        // --- Open signal (file associations) ---
        let dbus_conn = dbus_connection.clone();
        gtk_app.connect_open(move |app, files, _hint| {
            let Some(tray_for_open) = tray_slot.get() else {
                return;
            };
            let parent = app.windows().into_iter().next();
            for file in files {
                if let Some(path) = file.path() {
                    tracing::debug!("Open file: {:?}", path);
                    let dbus = dbus_conn.clone();
                    let tray = tray_for_open.clone();
                    // Clone per iteration: the move closure below captures this,
                    // and `connect_open` may fire multiple times for one window.
                    let p_result = parent.clone();
                    let p_dialog = p_result.clone();
                    crate::dialogs::show_config_import_dialog(
                        p_dialog.as_ref(),
                        path.clone(),
                        move |name, path| {
                            let dbus = dbus.clone();
                            let tray = tray.clone();
                            // Clone per closure invocation: the outer closure is Fn
                            // (may fire several times), but the async block consumes
                            // its captures once.
                            let p_result = p_result.clone();
                            glib::spawn_future_local(async move {
                                let parent: Option<&gtk4::Window> =
                                    p_result.as_ref().map(|w| w.upcast_ref::<gtk4::Window>());
                                match import_config(&dbus, &name, &path).await {
                                    Ok(_) => {
                                        refresh_configs(&dbus, &tray).await;
                                        crate::dialogs::show_import_result_dialog(
                                            parent, true, &name, None,
                                        );
                                    }
                                    Err(e) => {
                                        error!("Failed to import config: {}", e);
                                        let detail = format!("{e}");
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
                }
            }
        });

        // Not `run()`: that forwards the raw command line, and GApplication
        // exits with "Unknown option" on our own flags.
        let code = gtk_app.run_with_args(&args.gtk_argv);
        drop(hold.take());
        // Persistent toasts would outlive the app: "Kill-Switch Active" after the
        // helper has removed the rules, or a Reconnect button nobody answers.
        // Bounded, so a stuck notification daemon can't keep the app (and with
        // it the firewall) alive.
        let _ = rt.block_on(async {
            tokio::time::timeout(
                QUIT_CLEANUP_TIMEOUT,
                crate::dialogs::close_all_notifications(),
            )
            .await
        });
        match startup_error.take() {
            Some(e) => Err(e),
            None => Ok(code),
        }
    }
}
