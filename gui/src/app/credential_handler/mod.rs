//! Username / password credential request flow
//!
//! Orchestration + dialog construction. The pure auth-failure counter and its
//! unit tests live in [`retry`], re-exported here so existing
//! `credential_handler::next_attempt` / `CREDENTIAL_ATTEMPTS` /
//! `MAX_CREDENTIAL_ATTEMPTS` call paths stay valid. Label-mapping /
//! storability helpers live in `crate::credentials::policy` with their own
//! unit tests.
//!
//! Sibling modules own the two halves this one dispatches to:
//! - [`keyring`] — open/unlock, read-back, persist (secret-store side).
//! - [`submit`] — push values to the D-Bus input queue and act on the outcome.

mod keyring;
mod retry;
mod slots;
mod submit;

pub(crate) use retry::{
    CREDENTIAL_ATTEMPTS, MAX_CREDENTIAL_ATTEMPTS, active_attempt_total, next_attempt,
    should_retry_auth, should_retry_auth_globally,
};

use std::collections::HashMap;
use std::rc::Rc;

use glib::object::Cast;
use tracing::{info, warn};

use crate::credentials::policy::{display_label_for, is_storable_field};
use crate::dbus::session::SessionProxy;
use crate::dbus::types::ClientAttentionType;

use keyring::{open_and_unlock_keyring, resolve_keyring_values};
use submit::{SubmitContext, handle_submit_outcome, submit_credentials};

// Pure label/slot logic (field_specs, build_labels_to_try, slot_mask,
// label_matches_category, keyring_label_variants) + its unit tests live in the
// `slots` sibling module.
use slots::{CredentialSlot, build_labels_to_try, field_specs, label_matches_category};

/// Fetch credential input slots from D-Bus and show the credentials dialog.
///
/// Reads the D-Bus queue to discover slots, and again once the keyring is unlocked
/// ([`slots_still_open`]), then delegates to `show_credentials_with_slots` for the
/// dialog loop (which never re-queries).
///
/// `prefilled` carries previously entered values (e.g. after an `invalid-input`
/// retry) so the user doesn't have to re-type everything.
///
/// An error means the session couldn't be asked what it wants, so no window was
/// shown.
pub(crate) async fn request_credentials(
    dbus: &zbus::Connection,
    session_path: &str,
    config_path: &str,
    config_name: &str,
    prefilled: HashMap<String, String>,
) -> anyhow::Result<()> {
    let dbus = dbus.clone();
    let session_path = session_path.to_string();
    let config_path = config_path.to_string();
    let config_name = config_name.to_string();

    let session = SessionProxy::builder(&dbus)
        .path(session_path.as_str())?
        .build()
        .await?;
    let type_groups = session.UserInputQueueGetTypeGroup().await?;
    let slots = collect_credential_slots(&session, &type_groups).await;

    if slots.is_empty() {
        warn!(
            "No credential slots found for session {} — showing standard fields",
            session_path
        );
    }

    info!(
        "Found {} credential slots for session {}",
        slots.len(),
        session_path,
    );

    // Resolve keyring values in async context before entering the sync dialog loop.
    // Prefilled values (from a previous attempt) take priority over keyring values.
    // Resolve for actual queue slots, standard field labels, AND common label
    // variants (OpenVPN3 servers use varying labels like "Username" vs
    // "Enter username" — all map to the same keyring attribute).
    //
    // Key the store on the unique config PATH (#2 fix) — not the display name,
    // which two configs may share. config_name is passed to get_with_keyring
    // solely as the legacy key for the read-on-miss migration.
    let cred_key = config_path.clone();
    let cred_store = crate::credentials::CredentialStore::default();
    let mut resolved = prefilled;
    let labels_to_try = build_labels_to_try(&slots);

    // Open ONE keyring handle for the whole resolution and unlock it once.
    // Previously each get_async opened its own Keyring::new() — N labels meant
    // N opens, and none shared unlock state, so a locked collection left every
    // field blank with no signal. Unlock before the loop so the system prompt
    // fires before our dialog, not under it.
    let keyring = open_and_unlock_keyring().await;

    // Read against the single unlocked handle. Classify the outcome instead
    // of the old `.ok().flatten()`, which conflated *locked/error* with
    // *absent* and silently blanked fields.
    resolve_keyring_values(
        &labels_to_try,
        &slots,
        keyring.as_ref(),
        &cred_store,
        &cred_key,
        &config_name,
        &mut resolved,
    )
    .await;

    // The user may have taken long to unlock the keyring, and nothing takes down a
    // window that opens after its session ended.
    if super::leftover_sessions::is_registered(&dbus, &session_path).await == Some(false) {
        info!("Session {} ended before it was signed in to", session_path);
        return Ok(());
    }
    let Some(slots) = slots_still_open(&session, slots).await? else {
        info!("Session {} was signed in to meanwhile", session_path);
        return Ok(());
    };

    // Delegate to the dialog loop — never re-queries D-Bus or keyring
    show_credentials_with_slots(
        dbus,
        session_path,
        config_path,
        config_name,
        &slots,
        &resolved,
    );
    Ok(())
}

/// What `session` still waits for, asked again after `asked` was read and time has
/// passed. `None` if all of it was entered meanwhile, through another window: one
/// more would be for a session that is up, and cancelling it would disconnect that.
///
/// OpenVPN3 lists only what has not been provided yet. A session that asked for
/// nothing to begin with gets the standard fields, as before.
async fn slots_still_open(
    session: &SessionProxy<'_>,
    asked: Vec<CredentialSlot>,
) -> anyhow::Result<Option<Vec<CredentialSlot>>> {
    let type_groups = session.UserInputQueueGetTypeGroup().await?;
    let open = type_groups
        .iter()
        .any(|(kind, _)| *kind == ClientAttentionType::Credentials as u32);
    if !open {
        return Ok(asked.is_empty().then_some(asked));
    }
    // It may want something else by now, e.g. a code after the password.
    let now = collect_credential_slots(session, &type_groups).await;
    Ok(Some(if now.is_empty() { asked } else { now }))
}

/// Collect credential-type slots from the
/// D-Bus input queue.
///
/// Extracted from `request_credentials`'s nested loop. Only the `Credentials`
/// attention type is fetched; non-credential types and fetch errors are skipped
/// (they have no field to show). Impure async glue — no unit surface.
async fn collect_credential_slots(
    session: &SessionProxy<'_>,
    type_groups: &[(u32, u32)],
) -> Vec<CredentialSlot> {
    let mut slots: Vec<CredentialSlot> = Vec::new();
    for (att_type, group) in type_groups {
        if *att_type != ClientAttentionType::Credentials as u32 {
            continue;
        }
        let Ok(ids) = session.UserInputQueueCheck(*att_type, *group).await else {
            continue;
        };
        for id in ids {
            if let Ok((_t, _g, _i, label, description, masked)) =
                session.UserInputQueueFetch(*att_type, *group, id).await
            {
                slots.push(CredentialSlot {
                    att_type: *att_type,
                    group: *group,
                    id,
                    label,
                    description,
                    masked,
                });
            }
        }
    }
    slots
}

/// Show the credentials dialog with a **pre-built** slot list.
///
/// On `Ok(false)` (some fields left empty), re-shows the same dialog with
/// pre-filled values. Safe because `submit_credentials` returns `Ok(false)`
/// *before* consuming any slots.
fn show_credentials_with_slots(
    dbus: zbus::Connection,
    session_path: String,
    config_path: String,
    config_name: String,
    slots: &[CredentialSlot],
    prefilled: &HashMap<String, String>,
) {
    // Key the credential store on the config's unique D-Bus PATH, not its
    // display name: two configs may share a name (verified real-device, S35
    // T1), and keying by name would cross-wipe. `config_name` is kept as the
    // legacy key for the read-on-miss migration from pre-0.3.11 stores.
    let cred_key = config_path.clone();

    // Standard fields with no matching queue slot are silently ignored on submit.
    let fields: Vec<_> = field_specs(slots)
        .into_iter()
        .map(|spec| {
            let saved = prefilled.get(&spec.label).cloned().or_else(|| {
                // Fallback: keyring may have stored under a different label
                // variant that still matches this field category (e.g.
                // "Enter username" → Username field). Not when two fields share
                // the category: the value could belong to the other one.
                prefilled
                    .iter()
                    .find(|(k, _)| spec.sole && label_matches_category(k, spec.category))
                    .map(|(_, v)| v.clone())
            });
            crate::dialogs::CredentialField {
                label: display_label_for(&spec.label),
                prompt: spec.prompt,
                masked: spec.masked,
                can_store: is_storable_field(&spec.label, spec.masked),
                saved_value: saved,
                key: spec.label,
            }
        })
        .collect();

    // Build cancel handler — disconnects session
    let cancel_dbus = dbus.clone();
    let cancel_sp = session_path.clone();
    let cancel_cn = config_name.clone();
    let on_cancel = move || {
        let dbus = cancel_dbus.clone();
        let sp = cancel_sp.clone();
        let cn = cancel_cn.clone();
        glib::spawn_future_local(async move {
            super::session_ops::cancel_sign_in(
                &dbus,
                &sp,
                &format!(
                    "Authentication cancelled for '{}'. Session disconnected.",
                    cn
                ),
            )
            .await;
        });
    };

    let parent = super::dialog_parent();
    crate::dialogs::show_credentials_dialog(
        parent.as_ref().map(|w| w.upcast_ref()),
        &session_path,
        &config_name,
        &fields,
        {
            let dbus = dbus.clone();
            let sp = session_path.clone();
            let cp = config_path.clone();
            let cn = config_name.clone();
            let slots = slots.to_vec();
            let ck = cred_key.clone();
            let prefilled = Rc::new(prefilled.clone());

            move |values, remember| {
                let dbus = dbus.clone();
                let sp = sp.clone();
                let cp = cp.clone();
                let cn = cn.clone();
                let slots = slots.clone();
                let ck = ck.clone();
                let prev_snapshot = prefilled.clone();

                glib::spawn_future_local(async move {
                    let outcome = submit_credentials(&dbus, &sp, &slots, &values).await;
                    handle_submit_outcome(
                        outcome,
                        values,
                        remember,
                        SubmitContext {
                            dbus,
                            session_path: sp,
                            config_path: cp,
                            config_name: cn,
                            cred_key: ck,
                            slots,
                            prev_snapshot,
                        },
                    )
                    .await;
                });
            }
        },
        on_cancel,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const PATH: &str = "/net/openvpn/v3/sessions/ask1";

    /// The input queue of an OpenVPN3 v27 session: every call covers only what has
    /// not been provided yet. `None` if the session is gone.
    type Queue = Arc<Mutex<Option<Vec<(u32, &'static str)>>>>;

    struct FakeSession(Queue);

    impl FakeSession {
        fn open(&self) -> zbus::fdo::Result<Vec<(u32, &'static str)>> {
            let gone = || zbus::fdo::Error::UnknownObject("No such session".into());
            self.0.lock().unwrap().clone().ok_or_else(gone)
        }
    }

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeSession {
        #[zbus(name = "UserInputQueueGetTypeGroup")]
        fn type_groups(&self) -> zbus::fdo::Result<Vec<(u32, u32)>> {
            let mut groups: Vec<_> = self.open()?.iter().map(|(g, _)| (1, *g)).collect();
            groups.dedup();
            Ok(groups)
        }

        #[zbus(name = "UserInputQueueCheck")]
        fn check(&self, _kind: u32, group: u32) -> zbus::fdo::Result<Vec<u32>> {
            let open = self.open()?;
            let ids = (0u32..).zip(&open).filter(|(_, (g, _))| *g == group);
            Ok(ids.map(|(id, _)| id).collect())
        }

        #[zbus(name = "UserInputQueueFetch")]
        fn fetch(
            &self,
            kind: u32,
            group: u32,
            id: u32,
        ) -> zbus::fdo::Result<(u32, u32, u32, String, String, bool)> {
            let name = self.open()?[id as usize].1.to_string();
            Ok((kind, group, id, name, String::new(), true))
        }
    }

    /// Run `test` against a session that waits for `open`.
    fn with_queue(
        open: Option<Vec<(u32, &'static str)>>,
        test: impl AsyncFnOnce(&zbus::Connection, SessionProxy<'_>, Queue),
    ) {
        let queue: Queue = Arc::new(Mutex::new(open));
        crate::dbus::stand_in::with_service(
            |bus| bus.serve_at(PATH, FakeSession(queue.clone())),
            |dbus| {
                let queue = queue.clone();
                async move {
                    let session = SessionProxy::builder(&dbus)
                        .path(PATH)
                        .unwrap()
                        .build()
                        .await
                        .unwrap();
                    test(&dbus, session, queue).await
                }
            },
        );
    }

    fn names(slots: Option<Vec<CredentialSlot>>) -> Option<Vec<String>> {
        slots.map(|s| s.into_iter().map(|slot| slot.label).collect())
    }

    async fn asked(session: &SessionProxy<'_>) -> Vec<CredentialSlot> {
        let groups = session.UserInputQueueGetTypeGroup().await.unwrap();
        collect_credential_slots(session, &groups).await
    }

    #[test]
    fn what_was_entered_in_another_window_is_not_asked_for_again() {
        let login = vec![(1, "username"), (1, "password")];
        with_queue(Some(login), async |_, session, queue| {
            let first = asked(&session).await;
            let still = slots_still_open(&session, first.clone()).await.unwrap();
            assert_eq!(names(still).unwrap(), ["username", "password"]);
            // Signed in, and the server wants a code on top.
            *queue.lock().unwrap() = Some(vec![(5, "dynamic_challenge")]);
            let still = slots_still_open(&session, first.clone()).await.unwrap();
            assert_eq!(names(still).unwrap(), ["dynamic_challenge"]);
            *queue.lock().unwrap() = Some(vec![]);
            assert!(slots_still_open(&session, first).await.unwrap().is_none());
        });
    }

    #[test]
    fn a_session_that_never_said_what_it_wants_still_gets_a_window() {
        with_queue(Some(vec![]), async |_, session, _| {
            let still = slots_still_open(&session, vec![]).await.unwrap();
            assert_eq!(names(still), Some(vec![]));
        });
    }

    #[test]
    fn a_session_that_cannot_be_asked_is_an_error() {
        with_queue(None, async |dbus, session, _| {
            let asked = vec![CredentialSlot::named("password", true)];
            assert!(slots_still_open(&session, asked).await.is_err());
            let request = request_credentials(dbus, PATH, "/c/1", "VPN", HashMap::new());
            assert!(request.await.is_err(), "reported, not swallowed");
        });
    }
}
