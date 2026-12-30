//! Interactive notifications with action buttons.
//!
//! Both reconnect and first-run help follow the same pattern: subscribe to
//! `ActionInvoked`/`NotificationClosed`, dispatch on user action, exit on
//! daemon close. A terminal user action (Reconnect/Dismiss) also closes the
//! toast explicitly (#11) — a critical-urgency toast would otherwise persist —
//! and every `AddMatch` is paired with a `RemoveMatch` at teardown (#12) so the
//! bus match-rule count stays flat across reconnect cycles.

use std::future::Future;
use std::pin::Pin;

use futures::StreamExt;
use tracing::{info, warn};
use zbus::message::Type as MessageType;

use crate::settings::Settings;
use crate::tray::NoVpn;

/// A notification-daemon signal relevant to the interactive notification that
/// owns `target_id`, after filtering out everything addressed elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NotifSignal {
    /// `ActionInvoked` for our notification, carrying the action key.
    Action(String),
    /// `NotificationClosed` for our notification.
    Closed,
}

/// Classify a D-Bus message as a notification signal for `target_id`.
///
/// Returns `None` for everything the interactive-notification loop should
/// skip: non-signals, signals on a different interface, signals for a
/// different notification id, and malformed bodies. Pure — it only reads the
/// message, no connection or I/O.
fn classify_notification_signal(msg: &zbus::Message, target_id: u32) -> Option<NotifSignal> {
    if msg.message_type() != MessageType::Signal {
        return None;
    }
    let header = msg.header();
    if header.interface().map(|i| i.as_str()) != Some("org.freedesktop.Notifications") {
        return None;
    }
    match header.member().map(|m| m.as_str()) {
        Some("ActionInvoked") => msg
            .body()
            .deserialize::<(u32, &str)>()
            .ok()
            .filter(|(id, _)| *id == target_id)
            .map(|(_, key)| NotifSignal::Action(key.to_string())),
        Some("NotificationClosed") => msg
            .body()
            .deserialize::<(u32, u32)>()
            .ok()
            .filter(|(id, _)| *id == target_id)
            .map(|_| NotifSignal::Closed),
        _ => None,
    }
}

/// Subscribe `conn` to `ActionInvoked` and `NotificationClosed` so the
/// interactive-notification loop receives them. Impure transport glue.
async fn subscribe_to_notification_signals(conn: &zbus::Connection) -> anyhow::Result<()> {
    for member in &["ActionInvoked", "NotificationClosed"] {
        conn.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "AddMatch",
            &format!(
                "type='signal',interface='org.freedesktop.Notifications',member='{}'",
                member
            ),
        )
        .await?;
    }
    Ok(())
}

/// Remove the `ActionInvoked` + `NotificationClosed` match rules added by
/// [`subscribe_to_notification_signals`]. Pairs every `AddMatch` with a
/// `RemoveMatch` (#12): the log viewer does this explicitly at teardown
/// (`logs/mod.rs:379-388`), and doing it here — rather than relying on the
/// connection dropping — keeps the bus match-rule count stable across many
/// reconnect cycles even if a future change extends the connection's lifetime.
/// Best-effort: a failed remove is logged, never fatal.
async fn unsubscribe_notification_signals(conn: &zbus::Connection) {
    for member in &["ActionInvoked", "NotificationClosed"] {
        if let Err(e) = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "RemoveMatch",
                &format!(
                    "type='signal',interface='org.freedesktop.Notifications',member='{}'",
                    member
                ),
            )
            .await
        {
            warn!("Failed to remove match rule for {member}: {e}");
        }
    }
}

/// Handle one `ActionInvoked` key for the reconnect dialog.
///
/// Returns `true` when the toast should close (Reconnect, Dismiss, or a click on
/// it, which opens the window that asks the same); `false` for an unrecognised
/// key so the loop keeps listening. All go through
/// the tray-action channel, whose handlers see the current sessions — the toast
/// is persistent, so other tunnels may have come up since it was shown.
fn handle_reconnect_action(
    key: &str,
    config_path: &str,
    config_name: &str,
    why: NoVpn,
    action_tx: &crate::tray::ActionSender,
) -> bool {
    match key {
        "default" => {
            let _ = action_tx.unbounded_send(crate::tray::TrayAction::AskAfterDrop(
                config_path.to_string(),
                config_name.to_string(),
                why,
            ));
            true
        }
        "reconnect" => {
            // Don't remove rules here — the new tunnel's connect path re-applies
            // them (helper has replace semantics).
            let _ =
                action_tx.unbounded_send(crate::tray::TrayAction::Connect(config_path.to_string()));
            true
        }
        "dismiss" => {
            let _ = action_tx.unbounded_send(crate::tray::TrayAction::DismissDrop(Some(
                config_path.to_string(),
            )));
            true
        }
        _ => false,
    }
}

/// Handle one `ActionInvoked` key for the first-run help dialog. Impure
/// dispatch: opens Preferences or persists "don't show again".
fn handle_first_run_action(key: &str, action_tx: &crate::tray::ActionSender) {
    match key {
        "preferences" => {
            let _ = action_tx.unbounded_send(crate::tray::TrayAction::Preferences);
        }
        "dont-show" => Settings::new().set_show_first_run_help(false),
        _ => {}
    }
}

/// Payload for an action-button notification: the `Notify` D-Bus call
/// arguments plus the dedup key its id is recorded under. Reconnect
/// and first-run help differ only in these fields, so both route through one
/// runner.
struct NotifSpec<'a> {
    icon: &'a str,
    summary: &'a str,
    body: String,
    actions: &'a [&'a str],
    urgency: u8,
    /// Expiry hint: `0` = never expire (persistent dialog), `-1` = daemon default.
    expire_timeout: i32,
    /// Key under which the returned notification id is stored, so later code
    /// (e.g. [`withdraw_first_run_help_notification`]) can close it.
    dedup_key: String,
}

/// Show the notification in place of an older one under the same key. Returns its
/// connection, the signals arriving there and its id. The caller holds the key's
/// send lock.
async fn open_action_notification(
    spec: &NotifSpec<'_>,
) -> anyhow::Result<(zbus::Connection, zbus::MessageStream, u32)> {
    // Not the shared connection: this one's signal stream lives as long as the toast.
    let conn = zbus::Connection::session().await?;
    subscribe_to_notification_signals(&conn).await?;
    // Before sending, so an answer can't arrive unseen.
    let stream = zbus::MessageStream::from(&conn);

    // Single shared Notify call (core::send_notify) — interactive toasts are
    // always fresh (replaces_id 0); the dedup map records the id for the
    // withdraw path. See the reconnect comment for why replace is avoided here.
    let notification_id: u32 = super::core::send_notify(
        &conn,
        spec.icon,
        spec.summary,
        spec.body.as_str(),
        spec.actions,
        spec.urgency,
        0,
        spec.expire_timeout,
    )
    .await?;
    // One toast per key: an older one asks the same thing.
    if let Some(older) = super::dedup::take(&spec.dedup_key) {
        super::core::close_notification(&conn, older).await;
    }
    super::dedup::record(&spec.dedup_key, notification_id);
    Ok((conn, stream, notification_id))
}

/// Run an interactive notification to completion, dispatching each
/// `ActionInvoked` signal to `on_action`. Returns when the handler signals a
/// terminal action or the notification closes. Shared scaffold for reconnect
/// and first-run help — only the [`NotifSpec`] and the handler differ.
///
/// `on_action` returns a boxed `'static` future per click so it can `await`
/// across the dispatch loop (`ActionSender`/`Handle` are cheap Arc clones,
/// moved into the future rather than borrowed). Both callers already produce
/// this boxed form, so the handler type is concrete — no `<F, Fut>` generics
/// or where-clause needed.
async fn run_action_notification(
    spec: NotifSpec<'_>,
    on_action: impl Fn(String) -> Pin<Box<dyn Future<Output = bool>>>,
) -> anyhow::Result<()> {
    // Serialized from the start, so that a withdrawal arriving before the toast
    // is up waits for it and closes it, instead of finding nothing to close.
    let (conn, mut stream, notification_id) =
        super::core::with_key_serialized(&spec.dedup_key, || open_action_notification(&spec))
            .await?;
    // `terminal_action` distinguishes "we broke because the user picked
    // Reconnect/Dismiss" (toast still on screen → close it, #11) from "we broke
    // because the daemon closed the toast" (nothing to close).
    let mut terminal_action = false;
    while let Some(res) = stream.next().await {
        let msg = match res {
            Ok(m) => m,
            // Mirror the service-watcher resilience (T2 #4): a transient stream
            // error must not kill the listener for a persistent toast.
            Err(e) => {
                warn!("Interactive notification stream error: {e}");
                // Backoff so a stream that keeps erroring can't busy-spin while
                // we hold the toast open. 1s caps latency to the next genuine
                // ActionInvoked/NotificationClosed.
                glib::timeout_future_seconds(1).await;
                continue;
            }
        };
        match classify_notification_signal(&msg, notification_id) {
            Some(NotifSignal::Action(action_key)) => {
                if on_action(action_key).await {
                    terminal_action = true;
                    break;
                }
            }
            Some(NotifSignal::Closed) => {
                info!("'{}' notification closed without an answer", spec.summary);
                break;
            }
            None => {}
        }
    }

    if terminal_action {
        // #11: a critical-urgency toast persists until explicitly closed; the
        // action handler only signals us, it does not dismiss the toast.
        super::core::close_notification(&conn, notification_id).await;
    }
    // #12: pair every AddMatch with a RemoveMatch so the bus match-rule count
    // stays flat across reconnect cycles.
    unsubscribe_notification_signals(&conn).await;

    Ok(())
}

/// Spawn a notification future on the GLib main loop, logging on error.
/// Both `show_*` entry points share this gate-then-spawn scaffold.
fn spawn_notif<F>(label: &'static str, fut: F)
where
    F: std::future::Future<Output = anyhow::Result<()>> + 'static,
{
    glib::spawn_future_local(async move {
        if let Err(e) = fut.await {
            warn!("{} error: {}", label, e);
        }
    });
}

/// Build the reconnect notification spec. Pure — split out so the fields are
/// testable without a D-Bus connection (I6 pure/impure split).
fn reconnect_spec(
    config_path: &str,
    config_name: &str,
    why: NoVpn,
    blocked: bool,
) -> NotifSpec<'static> {
    // The buttons may be folded away, so the text has to say what to do.
    let body = match why {
        _ if blocked => "Internet is blocked. Click here to reconnect or unblock.".to_string(),
        NoVpn::Lost => {
            format!("'{config_name}' disconnected unexpectedly. Click here to reconnect.")
        }
        NoVpn::NotConnected | NoVpn::GivenUp => {
            format!("'{config_name}' could not be connected. Click here to try again.")
        }
    };
    NotifSpec {
        icon: "network-vpn",
        summary: match why {
            NoVpn::Lost => "VPN Disconnected",
            NoVpn::NotConnected | NoVpn::GivenUp => "VPN Not Connected",
        },
        body,
        // "default" is a click on the notification itself, not a button.
        actions: &[
            "default",
            "Open",
            "reconnect",
            "Reconnect",
            "dismiss",
            "Dismiss",
        ],
        urgency: 2,        // critical — unexpected disconnect
        expire_timeout: 0, // never auto-dismiss; user must acknowledge
        dedup_key: reconnect_key(config_path),
    }
}

/// Not the config name, which the status toasts use: a "Disconnected" arriving
/// late would replace this toast with one that has no buttons.
fn reconnect_key(config_path: &str) -> String {
    format!("{RECONNECT_KEY_PREFIX}{config_path}")
}

const RECONNECT_KEY_PREFIX: &str = "__reconnect__";

/// Close every Reconnect/Dismiss toast.
pub fn withdraw_all_reconnect_notifications() {
    super::core::withdraw_with_prefix(RECONNECT_KEY_PREFIX);
}

/// Close the Reconnect/Dismiss toast of a config that is connected again.
pub fn withdraw_reconnect_notification(config_path: &str) {
    super::core::withdraw(&reconnect_key(config_path));
}

/// Build the first-run help notification spec. Pure — see [`reconnect_spec`].
fn first_run_help_spec() -> NotifSpec<'static> {
    NotifSpec {
        icon: "dialog-information",
        summary: "OpenVPN3 Service Not Running",
        body: "The OpenVPN3 backend could not be reached. VPN profiles will not appear until the service is running."
            .to_string(),
        actions: &[
            "preferences",
            "Open Preferences",
            "dont-show",
            "Don't Show Again",
        ],
        urgency: 1,         // normal — informational
        expire_timeout: -1, // daemon default
        dedup_key: FIRST_RUN_HELP_KEY.to_string(),
    }
}

/// Whether the user has to be asked. The `warn-on-unexpected-disconnect` setting (`warn`)
/// doesn't count while the firewall is still up: then asking is how the user gets their
/// connection back. Nor if the app has given up: auto-reconnect is on, so they count on it.
/// Pure (I6).
fn must_ask(why: NoVpn, rules_up: bool, warn: bool) -> bool {
    why == NoVpn::GivenUp || rules_up || warn
}

/// Show a notification with a "Reconnect" action button if there is no VPN, see
/// [`must_ask`].
/// When the user clicks Reconnect, dispatches `TrayAction::Connect(config_path)`.
/// `blocked`: no other VPN is up, so the firewall is holding back everything.
pub fn show_reconnect_notification(
    config_path: String,
    config_name: String,
    why: NoVpn,
    blocked: bool,
    action_tx: crate::tray::ActionSender,
) {
    let rules_up = crate::dbus::killswitch::rules_active();
    let warn = Settings::new().warn_on_unexpected_disconnect();
    if !must_ask(why, rules_up, warn) {
        info!("'{config_name}': {why:?}, not asking: the warning is off, and nothing is blocked");
        return;
    }
    // If it doesn't show up, this tells whether the app or the desktop is to blame.
    warn!("'{config_name}': {why:?}, showing reconnect notification");
    // Not only when `blocked`: this has to be seen beside another VPN as well.
    if rules_up {
        // Persistent and critical as well, so they would stay in front.
        super::killswitch::withdraw_killswitch_notification();
        super::bypass::withdraw_bypass_notification();
    }
    spawn_notif(
        "Reconnect notification",
        do_reconnect_notification(config_path, config_name, why, blocked, action_tx),
    );
}

async fn do_reconnect_notification(
    config_path: String,
    config_name: String,
    why: NoVpn,
    blocked: bool,
    action_tx: crate::tray::ActionSender,
) -> anyhow::Result<()> {
    // Always create a fresh notification — the reconnect notification is a
    // persistent action-button dialog, not a status toast.  Reusing the ID
    // from a previous connection toast fails when the daemon already reaped it.
    let spec = reconnect_spec(&config_path, &config_name, why, blocked);
    run_action_notification(spec, |action_key: String| {
        let close =
            handle_reconnect_action(&action_key, &config_path, &config_name, why, &action_tx);
        Box::pin(std::future::ready(close))
    })
    .await
}

/// Dedup key for the first-run help notification.
const FIRST_RUN_HELP_KEY: &str = "__first_run_help__";

/// Show a one-shot help notification when the OpenVPN3 service is persistently
/// absent after startup retries. Gated behind `show-first-run-help` (independent
/// of `warn-on-unexpected-disconnect`).
pub fn show_first_run_help_notification(action_tx: crate::tray::ActionSender) {
    if !Settings::new().show_first_run_help() {
        return;
    }
    spawn_notif(
        "First-run help notification",
        do_first_run_help_notification(action_tx),
    );
}

async fn do_first_run_help_notification(
    action_tx: crate::tray::ActionSender,
) -> anyhow::Result<()> {
    run_action_notification(first_run_help_spec(), |action_key: String| {
        let action_tx = action_tx.clone();
        Box::pin(async move {
            handle_first_run_action(&action_key, &action_tx);
            true // any action dismisses the first-run dialog
        })
    })
    .await
}

/// Close the first-run help notification if it is currently displayed.
/// Called from `watch_service_restart` when the OpenVPN3 service appears.
pub fn withdraw_first_run_help_notification() {
    super::core::withdraw(FIRST_RUN_HELP_KEY);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a `org.freedesktop.Notifications` signal message offline (no
    /// connection) so the pure classifier can be exercised end-to-end.
    fn notif_signal(
        member: &str,
        body: &(impl zbus::export::serde::Serialize + zbus::zvariant::Type),
    ) -> zbus::Message {
        zbus::Message::signal(
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            member,
        )
        .expect("valid signal header")
        .build(body)
        .expect("valid body")
    }

    #[test]
    fn dismiss_defers_teardown_to_the_tray_handler() {
        // The toast may be hours old: only the handler knows which tunnels are
        // up now, so tearing down from here could strip a live one.
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        assert!(handle_reconnect_action(
            "dismiss",
            "/c/work",
            "Work",
            NoVpn::Lost,
            &tx
        ));
        match rx.try_recv() {
            Ok(crate::tray::TrayAction::DismissDrop(path)) => {
                assert_eq!(path.as_deref(), Some("/c/work"));
            }
            other => panic!("expected DismissDrop, got {other:?}"),
        }
    }

    #[test]
    fn unknown_action_keeps_the_toast_and_does_nothing() {
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        assert!(!handle_reconnect_action(
            "other",
            "/c/work",
            "Work",
            NoVpn::Lost,
            &tx
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn clicking_the_reconnect_toast_itself_opens_the_window() {
        // Its buttons may be folded away, and without this GNOME would throw the
        // toast out on such a click.
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let why = NoVpn::NotConnected;
        assert!(handle_reconnect_action(
            "default", "/c/work", "Work", why, &tx
        ));
        match rx.try_recv() {
            Ok(crate::tray::TrayAction::AskAfterDrop(path, name, asked)) => {
                assert_eq!((path.as_str(), name.as_str()), ("/c/work", "Work"));
                assert_eq!(asked, why);
            }
            other => panic!("expected AskAfterDrop, got {other:?}"),
        }
    }

    #[test]
    fn reconnect_toast_says_what_a_click_does() {
        for why in [NoVpn::Lost, NoVpn::NotConnected, NoVpn::GivenUp] {
            let blocked = reconnect_spec("/c/acme", "acme", why, true).body;
            assert_eq!(
                blocked,
                "Internet is blocked. Click here to reconnect or unblock."
            );
            let open = reconnect_spec("/c/acme", "acme", why, false).body;
            assert!(open.contains("'acme'") && open.contains("Click here"));
            assert!(!open.contains("blocked"));
        }
    }

    #[test]
    fn a_vpn_that_was_never_up_is_not_called_disconnected() {
        for why in [NoVpn::NotConnected, NoVpn::GivenUp] {
            let spec = reconnect_spec("/c/acme", "acme", why, false);
            assert_eq!(spec.summary, "VPN Not Connected");
            assert_eq!(
                spec.body,
                "'acme' could not be connected. Click here to try again."
            );
        }
    }

    #[test]
    fn giving_up_never_happens_in_silence() {
        for (rules_up, warn) in [(false, false), (false, true), (true, false), (true, true)] {
            assert!(must_ask(NoVpn::GivenUp, rules_up, warn));
            // Otherwise the user can choose, unless everything is blocked. They know of
            // their own Connect.
            for why in [NoVpn::Lost, NoVpn::NotConnected] {
                assert_eq!(must_ask(why, rules_up, warn), rules_up || warn);
            }
        }
    }

    #[test]
    fn classify_action_invoked_for_our_id() {
        let msg = notif_signal("ActionInvoked", &(7u32, "reconnect"));
        assert_eq!(
            classify_notification_signal(&msg, 7),
            Some(NotifSignal::Action("reconnect".into()))
        );
    }

    #[test]
    fn classify_action_invoked_for_other_id_is_skipped() {
        let msg = notif_signal("ActionInvoked", &(99u32, "reconnect"));
        assert_eq!(classify_notification_signal(&msg, 7), None);
    }

    #[test]
    fn classify_closed_for_our_id() {
        let msg = notif_signal("NotificationClosed", &(7u32, 2u32));
        assert_eq!(
            classify_notification_signal(&msg, 7),
            Some(NotifSignal::Closed)
        );
    }

    #[test]
    fn classify_closed_for_other_id_is_skipped() {
        let msg = notif_signal("NotificationClosed", &(99u32, 2u32));
        assert_eq!(classify_notification_signal(&msg, 7), None);
    }

    #[test]
    fn classify_unknown_member_is_skipped() {
        let msg = notif_signal("UnrelatedSignal", &(7u32, "x"));
        assert_eq!(classify_notification_signal(&msg, 7), None);
    }

    // --- spec-builder smoke tests (I6: pure half of the DRY'd scaffold) ---

    #[test]
    fn reconnect_spec_is_critical_and_persistent() {
        let s = reconnect_spec("/c/acme", "acme", NoVpn::Lost, false);
        assert_eq!(s.icon, "network-vpn");
        assert_eq!(s.summary, "VPN Disconnected");
        assert!(
            s.body.contains("'acme'"),
            "body names the config: {}",
            s.body
        );
        assert_eq!(
            s.actions,
            &[
                "default",
                "Open",
                "reconnect",
                "Reconnect",
                "dismiss",
                "Dismiss"
            ]
        );
        assert_eq!(s.urgency, 2, "unexpected disconnect is critical");
        assert_eq!(s.expire_timeout, 0, "must not auto-dismiss");
        assert_ne!(s.dedup_key, "acme", "status toasts replace that one");
    }

    #[test]
    fn first_run_help_spec_is_informational_with_default_expiry() {
        let s = first_run_help_spec();
        assert_eq!(s.icon, "dialog-information");
        assert_eq!(s.summary, "OpenVPN3 Service Not Running");
        assert!(s.body.contains("could not be reached"));
        assert_eq!(
            s.actions,
            &[
                "preferences",
                "Open Preferences",
                "dont-show",
                "Don't Show Again"
            ]
        );
        assert_eq!(s.urgency, 1, "first-run help is normal urgency");
        assert_eq!(s.expire_timeout, -1, "daemon picks the expiry");
        assert_eq!(s.dedup_key, FIRST_RUN_HELP_KEY);
    }
}
