//! What follows when a VPN was lost: reconnect by itself, or ask the user.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use tracing::{info, warn};

use crate::tray::VpnTray;

/// `(config_path, config_name)` of the VPN last lost, for a follow-up attempt
/// that ends before its own profile is known. While the firewall blocks
/// everything the user must be asked, even then.
static LAST_LOST: Mutex<Option<(String, String)>> = Mutex::new(None);

/// See [`LAST_LOST`].
pub(super) fn last_lost() -> Option<(String, String)> {
    LAST_LOST.lock().ok().and_then(|last| last.clone())
}

/// The user has decided: no more questions about it, and no reconnect.
pub(super) fn go_on_without() {
    info!("The user goes on without the lost VPN");
    DISMISSALS.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut last) = LAST_LOST.lock() {
        *last = None;
    }
}

/// How often the user chose to go on without a lost VPN. An auto-reconnect that waits
/// while this goes up isn't wanted any more: it would ask for a sign-in.
static DISMISSALS: AtomicU32 = AtomicU32::new(0);

/// Wait, and say whether `dismissals` is still the same then.
async fn undisturbed(wait: impl Future<Output = ()>, dismissals: &AtomicU32) -> bool {
    let before = dismissals.load(Ordering::Relaxed);
    wait.await;
    dismissals.load(Ordering::Relaxed) == before
}

/// Follow up on a lost VPN: reconnect by itself if that is enabled and
/// `may_retry`, otherwise ask with Reconnect/Dismiss. Impure; no test surface.
pub(super) fn reconnect_or_prompt(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &crate::tray::ActionSender,
    config_path: &str,
    config_name: &str,
    may_retry: bool,
) {
    let (path, name) = (config_path.to_string(), config_name.to_string());
    if let Ok(mut last) = LAST_LOST.lock() {
        *last = Some((path.clone(), name.clone()));
    }
    let settings = crate::settings::Settings::new();
    if may_retry && settings.auto_reconnect() {
        // Pass only the resolved delay: the spawned future rebuilds
        // Settings::new() itself, so capturing a whole Settings here would hold
        // a live GSettings client for the reconnect window for nothing.
        let delay = settings.auto_reconnect_delay_seconds();
        spawn_auto_reconnect(dbus, tray, action_tx, path, name, delay);
    } else {
        // Logged at the default level: if it doesn't show up, this tells whether
        // the app or the desktop is to blame.
        warn!("'{}' was lost, showing reconnect notification", name);
        let blocked = crate::tray::is_blocking(tray);
        crate::dialogs::show_reconnect_notification(path, name, blocked, action_tx.clone());
    }
}

/// On an unexpected session drop with auto-reconnect enabled, wait `delay`
/// seconds then try to re-establish the tunnel, unless the user has chosen to go on
/// without it; fall back to a reconnect notification on failure. Impure (spawned
/// future + D-Bus); the wait is [`undisturbed`].
fn spawn_auto_reconnect(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    action_tx: &crate::tray::ActionSender,
    config_path: String,
    config_name: String,
    delay: u32,
) {
    info!(
        "Unexpected session drop for '{}', auto-reconnect in {}s",
        config_name, delay
    );
    let dbus = dbus.clone();
    let tray = tray.clone();
    let action_tx = action_tx.clone();
    glib::spawn_future_local(async move {
        let dismissals = DISMISSALS.load(Ordering::Relaxed);
        if !undisturbed(glib::timeout_future_seconds(delay), &DISMISSALS).await {
            info!("Auto-reconnect of '{}' cancelled by the user", config_name);
            return;
        }
        let settings = crate::settings::Settings::new();
        match super::session_ops::connect_to_config(&dbus, &config_path, &tray, &settings).await {
            Ok(()) => info!("Auto-reconnect of '{}' is under way", config_name),
            // Meanwhile the user has decided to go on without it: no more questions.
            Err(e) if DISMISSALS.load(Ordering::Relaxed) != dismissals => {
                info!("Auto-reconnect of '{}' given up: {}", config_name, e);
            }
            Err(e) => {
                warn!(
                    "Auto-reconnect failed for '{}': {}; falling back to notification",
                    config_name, e
                );
                let blocked = crate::tray::is_blocking(&tray);
                crate::dialogs::show_reconnect_notification(
                    config_path,
                    config_name,
                    blocked,
                    action_tx,
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn going_on_without_the_vpn_cancels_a_reconnect_that_waits() {
        let dismissals = AtomicU32::new(3);
        let nothing = undisturbed(async {}, &dismissals);
        assert!(
            futures::executor::block_on(nothing),
            "earlier ones don't count"
        );
        let unblock = async {
            dismissals.fetch_add(1, Ordering::Relaxed);
        };
        assert!(!futures::executor::block_on(undisturbed(
            unblock,
            &dismissals
        )));
        // The next drop is a new one.
        assert!(futures::executor::block_on(undisturbed(
            async {},
            &dismissals
        )));
    }
}
