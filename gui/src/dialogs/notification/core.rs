//! Core transport + simple fire-and-forget notifications.
//!
//! `send_notify` is the low-level shim around
//! `org.freedesktop.Notifications.Notify` (one call, one reply). The
//! `send_dbus_notification` and `send_state_notification` wrappers sit on top of
//! it, sharing the [`next_retry_id`] policy: a stale `replaces_id` retries once
//! as a fresh toast, a deserialize failure is terminal.
//!
//! Every send path routes through [`with_key_serialized`] (#13) so the
//! replaces_id read → Notify → record span is atomic per key: a rapid same-key
//! burst replaces instead of stacking duplicate toasts.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock};

use futures::lock::Mutex;
use tokio::sync::OnceCell;
use tracing::{debug, warn};

use super::dedup::{self, NOTIFICATION_IDS};
use crate::settings::Settings;

/// Session-bus connection for every toast that needs no reply signals. Kept for
/// the process lifetime: some notification daemons drop an app's toasts when the
/// connection that sent them closes.
static SESSION_BUS: OnceCell<zbus::Connection> = OnceCell::const_new();

async fn session_bus() -> zbus::Result<&'static zbus::Connection> {
    SESSION_BUS.get_or_try_init(zbus::Connection::session).await
}

/// Ask the notification daemon to close a toast. Best-effort: one the user has
/// already dismissed is reported as an error.
pub(super) async fn close_notification(conn: &zbus::Connection, notification_id: u32) {
    if let Err(e) = conn
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "CloseNotification",
            &notification_id,
        )
        .await
    {
        debug!("Could not close notification {notification_id}: {e}");
    }
}

/// Close the toast last sent under `key`, if any. Waits for a send in progress
/// under the same key, so that toast can't appear afterwards and stay.
pub(super) fn withdraw(key: &str) {
    let key = key.to_string();
    glib::spawn_future_local(async move {
        with_key_serialized(&key, || async {
            let Some(id) = dedup::take(&key) else { return };
            match session_bus().await {
                Ok(conn) => close_notification(conn, id).await,
                Err(e) => warn!("Failed to withdraw notification: {}", e),
            }
        })
        .await;
    });
}

/// Keys starting with `prefix` that a toast was sent under, or is being sent
/// under right now.
fn sent_keys(prefix: &str) -> Vec<String> {
    // Every send takes its key's lock before it starts.
    let Ok(locks) = SEND_LOCKS.lock() else {
        return Vec::new();
    };
    let matching = locks.keys().filter(|k| k.starts_with(prefix));
    matching.cloned().collect()
}

/// [`withdraw`] every toast whose key starts with `prefix`.
pub(super) fn withdraw_with_prefix(prefix: &str) {
    sent_keys(prefix).iter().for_each(|key| withdraw(key));
}

/// Close every toast this app still has on screen. For quitting.
pub async fn close_all_notifications() {
    let ids = dedup::take_all();
    if ids.is_empty() {
        return;
    }
    if let Ok(conn) = session_bus().await {
        for id in ids {
            close_notification(conn, id).await;
        }
    }
}

/// Per-key serialization locks for `Notify` sends (#13). A rapid same-key burst
/// raced the synchronous `replaces_id` read against the async send+record, so
/// two callers both saw a stale id and each produced a fresh toast. Routing
/// every send through [`with_key_serialized`] makes the read→send→record span
/// atomic per key: the second caller waits for the first to record before it
/// reads, then replaces the first's toast instead of stacking a new one.
///
/// Keys are notification summaries / config names (bounded by the app's
/// notification surface), so the registry does not need its own cap.
static SEND_LOCKS: LazyLock<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Run `f` while holding the per-key async lock, so concurrent same-key sends
/// serialize. The `Arc<Mutex<()>>` is created lazily and reused across calls;
/// `futures::lock::Mutex` is executor-agnostic so it works under `glib`'s
/// `spawn_future_local`.
pub(super) async fn with_key_serialized<F, Fut, R>(key: &str, f: F) -> R
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = R>,
{
    let lock = {
        let mut regs = SEND_LOCKS
            .lock()
            .expect("notification SEND_LOCKS registry poisoned");
        regs.entry(key.to_string()).or_default().clone()
    };
    let _guard = lock.lock().await;
    f().await
}

/// Which stage of a `send_notify` attempt failed. The distinction drives the
/// retry policy: a failed Notify *call* with a stale `replaces_id` is
/// retryable (fall back to a fresh toast), but a reply that arrived and then
/// failed to deserialize is **terminal** — the daemon already displayed a
/// toast, so retrying would stack a duplicate on top of it (Finding A / S47-T1).
#[derive(Debug)]
pub(super) enum SendError {
    /// The `org.freedesktop.Notifications.Notify` call itself failed
    /// (transport error, or a stale `replaces_id` the daemon rejected).
    Call(anyhow::Error),
    /// The call returned a reply but its body did not deserialize to a `u32`.
    /// Terminal: the notification was already shown.
    Deserialize(anyhow::Error),
}

impl From<SendError> for anyhow::Error {
    fn from(e: SendError) -> Self {
        match e {
            SendError::Call(e) | SendError::Deserialize(e) => e,
        }
    }
}

/// Shared retry policy for both send wrappers (`send_dbus_notification` and
/// `send_state_notification`) — pure, so it is unit-testable without a live
/// D-Bus session (S47-T4). Given the failure and the
/// `replaces_id` that was used, returns `Some(new_id)` to retry with that id,
/// or `None` to stop (terminal).
///
/// The only retryable case is a failed Notify *call* whose `replaces_id` was
/// non-zero (the stale-id case): retry once as a brand-new toast (`0`). A
/// deserialize failure is always terminal — the toast was already displayed,
/// so a retry would duplicate it. A call failure that already used a fresh id
/// (`replaces_id == 0`) has nothing left to fall back to.
pub(super) fn next_retry_id(err: &SendError, replaces_id: u32) -> Option<u32> {
    match err {
        SendError::Call(_) if replaces_id != 0 => Some(0),
        _ => None,
    }
}

/// Resolve the `replaces_id` to send for a dedup key: the id last stored under
/// `key` (so the new toast replaces it), or `0` for a brand-new toast when the
/// key has no entry. Pure over an injected map so the dedup routing is
/// unit-testable without the `NOTIFICATION_IDS` global (S47-T5).
pub(super) fn resolve_replaces_id(map: &HashMap<String, u32>, key: &str) -> u32 {
    *map.get(key).unwrap_or(&0)
}

/// Send one `org.freedesktop.Notifications.Notify` call and return the
/// daemon-assigned id. Shared transport primitive — every notification path
/// routes through here (the fire-and-forget retry wrapper below, the kill-switch
/// state toasts, and the interactive action-button loop), so the Notify
/// tuple construction lives in exactly one place. `actions` is empty for
/// non-interactive toasts; `replaces_id`/`expire_timeout` are caller-controlled.
///
/// The two failure stages are kept distinct in [`SendError`] so the retry
/// wrapper can tell a retryable call failure from a terminal deserialize
/// failure; direct callers that don't retry just `?` it into `anyhow::Error`.
// 8 args mirror the org.freedesktop.Notifications.Notify signature 1:1;
// grouping into a struct would just re-spread these fields at every call site.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_notify(
    conn: &zbus::Connection,
    icon: &str,
    summary: &str,
    body: &str,
    actions: &[&str],
    urgency: u8,
    replaces_id: u32,
    expire_timeout: i32,
) -> Result<u32, SendError> {
    let hints: HashMap<&str, zbus::zvariant::Value<'_>> =
        HashMap::from([("urgency", zbus::zvariant::Value::U8(urgency))]);
    let reply = conn
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                "openvpn3-gui-rs",
                replaces_id,
                icon,
                summary,
                body,
                actions,
                &hints,
                expire_timeout,
            ),
        )
        .await
        .map_err(|e| SendError::Call(e.into()))?;
    reply
        .body()
        .deserialize()
        .map_err(|e| SendError::Deserialize(e.into()))
}

/// Send a notification, optionally replacing an existing one.
/// Returns the notification ID assigned by the daemon.
/// If `replaces_id` is stale (notification already reaped), falls back to
/// a fresh notification silently. Fire-and-forget toasts use the fixed
/// `network-vpn` icon, no actions, and the daemon-default expiry (-1).
pub(super) async fn send_dbus_notification(
    summary: &str,
    body: &str,
    urgency: u8,
    replaces_id: u32,
) -> anyhow::Result<u32> {
    let conn = session_bus().await?;
    let mut rid = replaces_id;
    loop {
        match send_notify(conn, "network-vpn", summary, body, &[], urgency, rid, -1).await {
            Ok(id) => return Ok(id),
            Err(e) => match next_retry_id(&e, rid) {
                Some(new_rid) => {
                    rid = new_rid;
                    continue;
                }
                None => return Err(e.into()),
            },
        }
    }
}

/// Send a state-transition toast keyed on `dedup_key`, sharing the retry
/// policy with the fire-and-forget wrapper. State toasts (kill-switch
/// active/inactive, bypass apply/drift/recovered) all replace a prior toast via
/// the id stored under `dedup_key`; when that id is stale ([`next_retry_id`]
/// returns `Some(0)`) this retries once as a fresh toast rather than dropping
/// the notification — closing the `NOTIFICATION_IDS` TOCTOU where a reaped
/// `replaces_id` made the send error and the state change went unsignalled
/// (Finding C / S47-T3). On success the freshly assigned id is stored back
/// under `dedup_key` for the next replace.
pub(super) async fn send_state_notification(
    dedup_key: &str,
    icon: &str,
    summary: &str,
    body: &str,
    urgency: u8,
    expire_timeout: i32,
) -> anyhow::Result<u32> {
    let conn = session_bus().await?;
    // #13: serialize same-key sends. The read of `rid`, the Notify call(s), and
    // the record of `new_id` are one atomic span per key, so a concurrent
    // same-key caller waits for this one to record before reading its replaces_id.
    let dedup_key = dedup_key.to_string();
    with_key_serialized(&dedup_key, || async {
        let mut rid = NOTIFICATION_IDS
            .lock()
            .map(|m| resolve_replaces_id(&m, &dedup_key))
            .unwrap_or(0);
        let new_id = loop {
            match send_notify(conn, icon, summary, body, &[], urgency, rid, expire_timeout).await {
                Ok(id) => break id,
                Err(e) => match next_retry_id(&e, rid) {
                    Some(new_rid) => {
                        rid = new_rid;
                        continue;
                    }
                    None => return Err(e.into()),
                },
            }
        };
        dedup::record(&dedup_key, new_id);
        Ok(new_id)
    })
    .await
}

/// Fire-and-forget notification, deduped on `summary`. A second call with the
/// same summary replaces the prior toast instead of stacking. The dedup key is
/// the summary (the title) because info/error toasts are categorized by title
/// (e.g. "Import Failed", "Clear Credentials Failed"); repeated failures of the
/// same kind should coalesce, not pile up. Per CLAUDE.md every notification
/// must route through the `NOTIFICATION_IDS` dedup map — these generic toasts
/// previously bypassed it.
pub(super) fn send_notification(summary: &str, body: &str, urgency: u8) {
    let summary = summary.to_string();
    let body = body.to_string();
    let key = summary.clone();
    glib::spawn_future_local(async move {
        // #13: read replaces_id inside the per-key lock so a rapid burst
        // serializes — the second caller sees the first caller's freshly
        // recorded id and replaces its toast instead of stacking a new one.
        with_key_serialized(&key, || async {
            let replaces_id = NOTIFICATION_IDS
                .lock()
                .map(|m| *m.get(&key).unwrap_or(&0))
                .unwrap_or(0);
            match send_dbus_notification(&summary, &body, urgency, replaces_id).await {
                Ok(new_id) => dedup::record(&key, new_id),
                Err(e) => warn!("Failed to send notification: {}", e),
            }
        })
        .await;
    });
}

/// Show an info notification (suppressed when show_notifications is off)
pub fn show_info_notification(title: &str, message: &str) {
    if !Settings::new().show_notifications() {
        return;
    }
    send_notification(title, message, 1);
}

/// Show an error notification (always shown regardless of show_notifications)
pub fn show_error_notification(title: &str, message: &str) {
    send_notification(title, message, 2);
}

/// Urgency of a failed-connection toast. Pure.
///
/// Desktops show one banner at a time and leave a critical one up until it is
/// closed. While the firewall blocks traffic, the one the user must see is
/// Reconnect/Dismiss, so nothing about how it came to that may stand in front.
fn connection_error_urgency(blocking: bool) -> u8 {
    if blocking { 1 } else { 2 }
}

/// Show why a connection attempt or a VPN ended (always shown, like
/// [`show_error_notification`]).
pub fn show_connection_error_notification(title: &str, message: &str) {
    let blocking = crate::dbus::killswitch::rules_active();
    send_notification(title, message, connection_error_urgency(blocking));
}

/// Show a connection status notification, replacing any previous toast for this
/// config so rapid status transitions don't stack separate notifications.
/// Suppressed when show_notifications is off.
pub fn show_connection_notification(config_name: &str, status: &str) {
    if !Settings::new().show_notifications() {
        return;
    }
    let title = format!("VPN: {}", config_name);
    let status = status.to_string();
    let key = config_name.to_string();
    glib::spawn_future_local(async move {
        // #13: same per-key serialization as send_notification — rapid status
        // transitions for one config must replace, not stack.
        with_key_serialized(&key, || async {
            let replaces_id = NOTIFICATION_IDS
                .lock()
                .map(|m| *m.get(&key).unwrap_or(&0))
                .unwrap_or(0);
            match send_dbus_notification(&title, &status, 1, replaces_id).await {
                Ok(new_id) => dedup::record(&key, new_id),
                Err(e) => warn!("Failed to send notification: {}", e),
            }
        })
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- T4: retry policy (next_retry_id) — all three arms ----

    #[test]
    fn call_failure_with_stale_id_retries_fresh() {
        // Stale replaces_id: the Notify *call* failed with a non-zero id.
        // Retry once as a brand-new toast (0).
        let err = SendError::Call(anyhow::anyhow!("stale replaces_id"));
        assert_eq!(next_retry_id(&err, 42), Some(0));
    }

    #[test]
    fn call_failure_with_fresh_id_is_terminal() {
        // Already used a fresh id — nothing left to fall back to.
        let err = SendError::Call(anyhow::anyhow!("transport error"));
        assert_eq!(next_retry_id(&err, 0), None);
    }

    #[test]
    fn deserialize_failure_is_always_terminal() {
        // Finding A: a reply arrived and the daemon already showed a toast.
        // Retrying would duplicate it — terminal regardless of replaces_id.
        let err = SendError::Deserialize(anyhow::anyhow!("bad body"));
        assert_eq!(next_retry_id(&err, 99), None);
        assert_eq!(next_retry_id(&err, 0), None);
    }

    #[test]
    fn sent_keys_include_a_toast_still_being_sent() {
        // Not recorded yet, but it would appear after the others were closed.
        const KEY: &str = "__sent_keys_test__/c/work";
        let seen = futures::executor::block_on(with_key_serialized(KEY, || async {
            sent_keys("__sent_keys_test__")
        }));
        assert_eq!(seen, [KEY]);
        assert!(sent_keys("__sent_keys_test__/c/home").is_empty());
    }

    #[test]
    fn connection_errors_step_back_while_traffic_is_blocked() {
        assert_eq!(connection_error_urgency(false), 2);
        assert_eq!(connection_error_urgency(true), 1);
    }

    // ---- T5: dedup routing (resolve_replaces_id) — hermetic, injected map ----

    #[test]
    fn matching_key_reuses_stored_id() {
        // A stored id under the key → replace that toast.
        let mut map = HashMap::new();
        map.insert("__killswitch_state__".to_string(), 7u32);
        assert_eq!(resolve_replaces_id(&map, "__killswitch_state__"), 7);
    }

    #[test]
    fn no_match_uses_fresh_zero() {
        // No entry → brand-new toast (0).
        let map: HashMap<String, u32> = HashMap::new();
        assert_eq!(resolve_replaces_id(&map, "__bypass_state__"), 0);
    }

    #[test]
    fn stale_id_send_falls_back_fresh() {
        // The TOCTOU (Finding C): the map still holds an id (resolve returns it),
        // but the daemon reaped it — the send fails with a Call error and the
        // retry policy falls back to a fresh toast rather than dropping it.
        let mut map = HashMap::new();
        map.insert("__bypass_state__".to_string(), 5u32);
        let rid = resolve_replaces_id(&map, "__bypass_state__");
        assert_eq!(rid, 5);
        let err = SendError::Call(anyhow::anyhow!("id 5 was reaped"));
        assert_eq!(next_retry_id(&err, rid), Some(0));
    }
}
