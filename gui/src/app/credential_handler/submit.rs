//! Credential submit path — push values to the D-Bus input queue, then act on
//! the outcome.
//!
//! Split out of `mod` so the dialog-construction side stays separate from the
//! submit/outcome side. [`submit_credentials`] is the D-Bus write;
//! [`handle_submit_outcome`] is the three-way branch on its result (persist /
//! re-show prefilled / re-dispatch or notify), which loops back into
//! [`super::ask`] on the partial-input path.

use std::collections::HashMap;
use std::rc::Rc;

use tracing::info;
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

use crate::dbus::session::SessionProxy;

use super::SignInProblem;
use super::keyring::{delete_remembered_credentials, save_remembered_credentials};
use super::slots::CredentialSlot;

/// Resources captured by the credentials-dialog submit callback, bundled so the
/// outcome handler receives them as one value (and stays under the argument-count
/// lint). All owned; moved into whichever submit branch consumes them.
pub(super) struct SubmitContext {
    pub(super) dbus: zbus::Connection,
    pub(super) session_path: String,
    pub(super) config_path: String,
    pub(super) config_name: String,
    pub(super) cred_key: String,
    pub(super) slots: Vec<CredentialSlot>,
    pub(super) prev_snapshot: Rc<HashMap<String, String>>,
}

/// The session doesn't want the values any more that it had asked for.
#[derive(Debug)]
pub(super) struct QueueReset;

impl std::fmt::Display for QueueReset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the session has reset its questions")
    }
}

impl std::error::Error for QueueReset {}

/// Act on the outcome of submitting credentials to D-Bus: all provided (persist), some
/// left out (show the window again with the others), or an error (ask again or notify).
/// The user is left with a session that is under way, a window or a message.
pub(super) async fn handle_submit_outcome(
    outcome: anyhow::Result<bool>,
    values: Vec<(String, String)>,
    remember: bool,
    ctx: SubmitContext,
) {
    match outcome {
        Ok(true) => {
            // All slots provided and Connect() sent — counter is cleared by
            // status_handler when is_connected() fires. Persist only storable
            // credentials (username/password, not OTP).
            let store = crate::credentials::CredentialStore::default();
            if remember {
                save_remembered_credentials(&values, &ctx.slots, &ctx.cred_key, &store).await;
            } else {
                delete_remembered_credentials(&values, &ctx.slots, &ctx.cred_key, &store).await;
            }
        }
        Ok(false) => {
            // Some fields left empty — no slots were consumed, so re-show the
            // same dialog with pre-filled values.
            let merged: HashMap<String, String> = (*ctx.prev_snapshot)
                .clone()
                .into_iter()
                .chain(values.into_iter().filter(|(_, v)| !v.is_empty()))
                .collect();

            if let Err(e) = ask_again(&ctx, &merged).await {
                find_problem(&ctx, e).await.tell(&ctx.config_name);
            }
        }
        Err(e) => {
            if let Err(e) = ask_anew_if_reset(&ctx, e).await {
                find_problem(&ctx, e).await.tell(&ctx.config_name);
            }
        }
    }
}

async fn find_problem(ctx: &SubmitContext, error: anyhow::Error) -> SignInProblem {
    SignInProblem::find(&ctx.dbus, &ctx.session_path, error).await
}

/// If `error` is a [`QueueReset`], ask for what the session wants now. Returns the error
/// that is left, if any: this one, or that the session couldn't be asked.
async fn ask_anew_if_reset(ctx: &SubmitContext, error: anyhow::Error) -> anyhow::Result<()> {
    if !error.is::<QueueReset>() {
        return Err(error);
    }
    info!(
        "Session '{}' queue reset, re-dispatching credentials",
        ctx.config_name
    );
    super::request_credentials(
        &ctx.dbus,
        &ctx.session_path,
        &ctx.config_path,
        &ctx.config_name,
        Default::default(),
    )
    .await
}

/// Show the window again with what was entered so far.
async fn ask_again(ctx: &SubmitContext, entered: &HashMap<String, String>) -> anyhow::Result<()> {
    let session = SessionProxy::builder(&ctx.dbus)
        .path(ctx.session_path.as_str())?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    // It may have ended or connected while the window was open.
    let slots = match super::still_wanted(&ctx.dbus, &session, ctx.slots.clone()).await {
        Ok(Some(slots)) => slots,
        Ok(None) => return Ok(()),
        // No clear answer: rather ask once too often.
        Err(_) => ctx.slots.clone(),
    };
    super::ask(
        &ctx.dbus,
        &session,
        &ctx.config_path,
        &ctx.config_name,
        &slots,
        entered,
    )
    .await;
    Ok(())
}

/// Replace control characters in a peer-controlled string before logging it
/// (#10 / T7, defense-in-depth). Slot labels and error messages come from the
/// D-Bus queue / daemon reply; a `\n`-bearing label would otherwise forge a
/// fresh log line. C0 controls → `?`; tabs/spaces kept verbatim so the value
/// stays readable.
fn sanitize_for_log(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != ' ' { '?' } else { c })
        .collect()
}

/// True iff any slot's required value is empty or absent.
///
/// Pure decision logic extracted from `submit_credentials`'s pre-flight guard.
/// A slot is "skipped" when its label has no submitted value, or that value is
/// empty. Used to short-circuit *before* consuming any D-Bus slots, so the
/// dialog can safely re-show against the still-valid queue.
fn any_required_field_empty(slots: &[CredentialSlot], values: &[(String, String)]) -> bool {
    slots.iter().any(|slot| {
        resolve_slot_value(&slot.label, values)
            .map(str::is_empty)
            .unwrap_or(true)
    })
}

/// Look up the submitted value for a slot label.
///
/// Pure resolver extracted from the repeated `values.iter().find(...)` in
/// `submit_credentials` (used in both the pre-flight guard and the submit
/// loop). Returns the value string, or `None` if the label has no entry.
fn resolve_slot_value<'a>(label: &str, values: &'a [(String, String)]) -> Option<&'a str> {
    values
        .iter()
        .find(|(l, _)| l == label)
        .map(|(_, v)| v.as_str())
}

/// Submit credentials to all input slots by matching labels, then call Ready() + Connect().
/// Returns `Ok(true)` if all slots were provided and connection started.
/// Returns `Ok(false)` if some slots were skipped (empty values) — caller should re-show dialog.
pub(super) async fn submit_credentials(
    dbus: &zbus::Connection,
    session_path: &str,
    slots: &[CredentialSlot],
    values: &[(String, String)],
) -> anyhow::Result<bool> {
    let session_path_obj = OwnedObjectPath::try_from(session_path)?;
    let session = SessionProxy::builder(dbus)
        .path(session_path_obj)?
        .build()
        .await?;

    // Check if all fields are filled before consuming any slots.
    // If any field is empty, return early — no slots are consumed,
    // so the dialog can safely re-show with the same (still-valid) slots.
    if any_required_field_empty(slots, values) {
        return Ok(false);
    }

    // All fields filled — provide values to each slot.
    for slot in slots {
        let label = &slot.label;
        let value = resolve_slot_value(label, values).unwrap_or("");
        match session
            .UserInputProvide(slot.att_type, slot.group, slot.id, value)
            .await
        {
            Ok(()) => {
                info!(
                    "Provided input for slot '{}' on session {}",
                    sanitize_for_log(label),
                    session_path
                );
            }
            Err(e) => {
                // Match on the structured D-Bus error, not a re-formatted Display
                // (#10 / T7): formatting the whole error and substring-matching it
                // could swallow an unrelated error whose Display happens to contain
                // the phrase. Only genuine `MethodError`s from the daemon are
                // inspected, and we read the structured `detail` arg. Anything else
                // is a real failure → propagate.
                if let zbus::Error::MethodError(_name, detail, _reply) = &e {
                    let d = detail.as_deref().unwrap_or("");
                    if d.contains("already-provided") {
                        info!(
                            "Slot '{}' already provided, skipping",
                            sanitize_for_log(label)
                        );
                        continue;
                    } else if d.contains("User input not required") {
                        info!(
                            "Slot '{}' — session queue reset, aborting",
                            sanitize_for_log(label)
                        );
                        return Err(QueueReset.into());
                    }
                }
                return Err(e.into());
            }
        }
    }

    // All slots provided — try to connect
    match session.Ready().await {
        Ok(()) => {
            session.Connect().await?;
            info!("Session connected after credentials: {}", session_path);
            Ok(true)
        }
        Err(e) => {
            // May need dynamic challenge — the StatusChange handler will dispatch
            info!(
                "Session still not ready after credentials (may need more input): {}",
                e
            );
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CredentialSlot, any_required_field_empty, resolve_slot_value, sanitize_for_log};

    fn make_slots(labels: &[&str]) -> Vec<CredentialSlot> {
        labels
            .iter()
            .map(|l| CredentialSlot::named(l, false))
            .collect()
    }

    #[test]
    fn sanitize_for_log_strips_newlines_and_controls() {
        // A peer-controlled label bearing a newline must not forge a log line.
        assert_eq!(
            sanitize_for_log("username\r\n[ERROR] forged"),
            "username??[ERROR] forged"
        );
        assert_eq!(sanitize_for_log("a\tb"), "a?b");
        assert_eq!(sanitize_for_log("normal label"), "normal label");
        // Non-control, non-ASCII stays readable.
        assert_eq!(sanitize_for_log("café"), "café");
    }

    #[test]
    fn any_required_field_empty_false_when_all_filled() {
        let slots = make_slots(&["Username", "Password"]);
        let values = vec![
            ("Username".into(), "alice".into()),
            ("Password".into(), "hunter2".into()),
        ];
        assert!(!any_required_field_empty(&slots, &values));
    }

    #[test]
    fn any_required_field_empty_true_when_one_value_empty() {
        let slots = make_slots(&["Username", "Password"]);
        let values = vec![
            ("Username".into(), "alice".into()),
            ("Password".into(), "".into()),
        ];
        assert!(any_required_field_empty(&slots, &values));
    }

    #[test]
    fn any_required_field_empty_true_when_all_empty() {
        let slots = make_slots(&["Username", "Password"]);
        let values = vec![
            ("Username".into(), "".into()),
            ("Password".into(), "".into()),
        ];
        assert!(any_required_field_empty(&slots, &values));
    }

    #[test]
    fn any_required_field_empty_true_on_label_mismatch() {
        // A slot whose label has no submitted value is treated as skipped —
        // the guard must not assume values cover every slot label (servers
        // use varying labels like "Username" vs "Enter username").
        let slots = make_slots(&["Username", "Password"]);
        let values = vec![("Username".into(), "alice".into())];
        assert!(any_required_field_empty(&slots, &values));
    }

    #[test]
    fn any_required_field_empty_false_with_no_slots() {
        // Vacuous: an empty slot list has nothing to skip.
        assert!(!any_required_field_empty(&[], &[]));
    }

    #[test]
    fn resolve_slot_value_hit() {
        let values = vec![
            ("Username".into(), "alice".into()),
            ("Password".into(), "hunter2".into()),
        ];
        assert_eq!(resolve_slot_value("Password", &values), Some("hunter2"));
        assert_eq!(resolve_slot_value("Username", &values), Some("alice"));
    }

    #[test]
    fn resolve_slot_value_miss_returns_none() {
        let values = vec![("Username".into(), "alice".into())];
        assert_eq!(resolve_slot_value("Password", &values), None);
    }

    #[test]
    fn resolve_slot_value_empty_string_is_some_empty() {
        // An empty value is still a *present* entry — distinct from absent.
        // The emptiness decision belongs to the guard, not the resolver.
        let values = vec![("Password".into(), "".into())];
        assert_eq!(resolve_slot_value("Password", &values), Some(""));
    }
}
