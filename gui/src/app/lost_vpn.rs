//! What follows when a VPN was lost: reconnect by itself, or ask the user.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use tracing::{info, warn};

use crate::tray::{Returning, VpnTray};

/// `(config_path, config_name)` of the VPN last lost, for a follow-up attempt
/// that ends before its own profile is known. While the firewall blocks
/// everything the user must be asked, even then.
static LAST_LOST: Mutex<Option<(String, String)>> = Mutex::new(None);

/// See [`LAST_LOST`].
pub(super) fn last_lost() -> Option<(String, String)> {
    LAST_LOST.lock().ok().and_then(|last| last.clone())
}

/// The user has decided: no more questions, and no reconnect. `config_path`: only for
/// this VPN; without it, for every lost one.
pub(super) fn go_on_without(config_path: Option<&str>) {
    info!(
        "The user goes on without {}",
        config_path.unwrap_or("any lost VPN")
    );
    history().dismiss(config_path);
    if let Ok(mut last) = LAST_LOST.lock()
        && config_path.is_none_or(|path| last.as_ref().is_some_and(|(lost, _)| lost == path))
    {
        *last = None;
    }
}

/// What has happened to lost VPNs, as counts: whoever waits can tell whether something
/// has changed meanwhile.
#[derive(Default)]
struct History {
    all_dismissed: u32,
    dismissed: HashMap<String, u32>,
    followed_up: HashMap<String, u32>,
}

static HISTORY: LazyLock<Mutex<History>> = LazyLock::new(Mutex::default);

fn history() -> MutexGuard<'static, History> {
    HISTORY.lock().unwrap_or_else(PoisonError::into_inner)
}

impl History {
    fn dismiss(&mut self, config_path: Option<&str>) {
        match config_path {
            Some(path) => *self.dismissed.entry(path.into()).or_default() += 1,
            None => self.all_dismissed += 1,
        }
    }

    /// How often the user chose to go on without this VPN. An auto-reconnect that waits
    /// while this goes up isn't wanted any more: it would ask for a sign-in.
    fn dismissals(&self, config_path: &str) -> u32 {
        self.all_dismissed + self.dismissed.get(config_path).copied().unwrap_or_default()
    }

    fn follow_up(&mut self, config_path: &str) {
        *self.followed_up.entry(config_path.into()).or_default() += 1;
    }

    /// Changes when the user has decided about this VPN, and when it was lost again. In
    /// both cases an attempt that fails leaves nothing to ask: either there is an answer,
    /// or the later loss has its own follow-up.
    fn turn(&self, config_path: &str) -> (u32, u32) {
        let followed_up = self.followed_up.get(config_path).copied();
        (
            self.dismissals(config_path),
            followed_up.unwrap_or_default(),
        )
    }
}

/// See [`History::turn`].
pub(super) fn turn(config_path: &str) -> (u32, u32) {
    history().turn(config_path)
}

/// Wait, and say whether `dismissals` is still the same then.
async fn undisturbed(wait: impl Future<Output = ()>, dismissals: impl Fn() -> u32) -> bool {
    let before = dismissals();
    wait.await;
    dismissals() == before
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
    history().follow_up(&path);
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
    // From now on, or the rules might be released before the wait begins.
    let returning = Returning::expect(&config_path);
    glib::spawn_future_local(async move {
        let _returning = returning;
        let turn = turn(&config_path);
        let dismissals = || history().dismissals(&config_path);
        if !undisturbed(glib::timeout_future_seconds(delay), dismissals).await {
            info!("Auto-reconnect of '{}' cancelled by the user", config_name);
            return;
        }
        let settings = crate::settings::Settings::new();
        match super::session_ops::connect_to_config(&dbus, &config_path, &tray, &settings).await {
            Ok(()) => info!("Auto-reconnect of '{}' is under way", config_name),
            Err(e) if self::turn(&config_path) != turn => {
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

    const A: &str = "/c/a";
    const B: &str = "/c/b";

    /// Whether a reconnect of B still goes ahead if `answer` comes while it waits.
    fn b_reconnects(answer: Option<&str>) -> bool {
        let history = Mutex::new(History::default());
        // Earlier ones don't count.
        history.lock().unwrap().dismiss(Some(B));
        history.lock().unwrap().dismiss(None);
        let wait = async { history.lock().unwrap().dismiss(answer) };
        let dismissals = || history.lock().unwrap().dismissals(B);
        futures::executor::block_on(undisturbed(wait, dismissals))
    }

    #[test]
    fn going_on_without_a_vpn_cancels_its_reconnect_and_no_other() {
        assert!(!b_reconnects(Some(B)));
        assert!(!b_reconnects(None), "Unblock Internet is for all of them");
        assert!(b_reconnects(Some(A)));
    }

    #[test]
    fn a_reconnect_that_nobody_disturbs_goes_ahead() {
        assert!(futures::executor::block_on(undisturbed(async {}, || 3)));
    }

    /// The new session ended by itself: that loss has its own reconnect or question.
    #[test]
    fn a_failed_attempt_asks_only_if_nothing_else_came_up() {
        let mut history = History::default();
        history.follow_up(B);
        let turn = history.turn(B);
        history.follow_up(A);
        history.dismiss(Some(A));
        assert_eq!(history.turn(B), turn, "another VPN");
        history.follow_up(B);
        assert_ne!(history.turn(B), turn, "lost again");
        let turn = history.turn(B);
        history.dismiss(Some(B));
        assert_ne!(history.turn(B), turn, "decided");
    }
}
