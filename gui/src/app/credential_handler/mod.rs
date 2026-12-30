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
//! - [`problem`] — what the user hears if that fails.

mod keyring;
mod problem;
mod retry;
mod slots;
mod submit;

pub(crate) use problem::SignInProblem;

use super::auth_dispatch::{AuthDispatch, dispatch_from_groups};
pub(crate) use retry::{
    CREDENTIAL_ATTEMPTS, MAX_CREDENTIAL_ATTEMPTS, active_attempt_total, next_attempt,
    should_retry_auth, should_retry_auth_globally,
};

use std::collections::HashMap;
use std::rc::Rc;

use glib::object::Cast;
use tracing::{info, warn};
use zbus::proxy::CacheProperties;

use crate::credentials::policy::{display_label_for, is_storable_field};
use crate::dbus::session::SessionProxy;
use crate::dbus::types::{ClientAttentionType, SessionStatus};

use keyring::{open_and_unlock_keyring, resolve_keyring_values};
use submit::{SubmitContext, handle_submit_outcome, submit_credentials};

// Pure label/slot logic (field_specs, build_labels_to_try, slot_mask,
// label_matches_category, keyring_label_variants) + its unit tests live in the
// `slots` sibling module.
use slots::{CredentialSlot, build_labels_to_try, field_specs, saved_value};

/// Fetch credential input slots from D-Bus and show the credentials dialog.
///
/// Reads the D-Bus queue to discover slots, and again once the keyring is unlocked
/// ([`still_wanted`]), then hands over to [`ask`] for the dialog loop.
///
/// `prefilled` carries previously entered values (e.g. after an `invalid-input`
/// retry) so the user doesn't have to re-type everything.
///
/// An error means the session couldn't be asked what it wants, so no window was
/// shown. One that ends after it was asked, while the keyring is being unlocked, is
/// no error: its `SessDestroyed` is what offers to reconnect.
pub(crate) async fn request_credentials(
    dbus: &zbus::Connection,
    session_path: &str,
    config_path: &str,
    config_name: &str,
    prefilled: HashMap<String, String>,
) -> anyhow::Result<()> {
    let session = SessionProxy::builder(dbus)
        .path(session_path)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    let type_groups = session.UserInputQueueGetTypeGroup().await?;
    if dispatch_from_groups(&type_groups) == Some(AuthDispatch::Unsupported) {
        // No field of the window would be of any use.
        let e = anyhow::anyhow!("it asks only for {type_groups:?}");
        let problem = SignInProblem::Unsupported;
        super::auth_handlers::tell_not_asked(dbus, session_path, config_name, e, problem).await;
        return Ok(());
    }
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

    // Open ONE keyring handle for the whole resolution and unlock it once.
    // Previously each get_async opened its own Keyring::new() — N labels meant
    // N opens, and none shared unlock state, so a locked collection left every
    // field blank with no signal. Unlock before the loop so the system prompt
    // fires before our dialog, not under it.
    let keyring = open_and_unlock_keyring().await;

    // The user may have taken long over that, and the session may want something
    // else by now.
    let Some(slots) = still_wanted(dbus, &session, slots).await? else {
        return Ok(());
    };

    // Resolve keyring values in async context before entering the sync dialog loop.
    // Prefilled values (from a previous attempt) take priority over keyring values.
    // Resolve for actual queue slots, standard field labels, AND common label
    // variants (OpenVPN3 servers use varying labels like "Username" vs
    // "Enter username" — all map to the same keyring attribute).
    //
    // Key the store on the unique config PATH (#2 fix) — not the display name,
    // which two configs may share. config_name is passed to get_with_keyring
    // solely as the legacy key for the read-on-miss migration.
    let cred_store = crate::credentials::CredentialStore::default();
    let mut resolved = prefilled;
    let labels_to_try = build_labels_to_try(&slots);

    // Read against the single unlocked handle. Classify the outcome instead
    // of the old `.ok().flatten()`, which conflated *locked/error* with
    // *absent* and silently blanked fields.
    resolve_keyring_values(
        &labels_to_try,
        &slots,
        keyring.as_ref(),
        &cred_store,
        config_path,
        config_name,
        &mut resolved,
    )
    .await;

    ask(dbus, &session, config_path, config_name, &slots, &resolved).await;
    Ok(())
}

/// Show the sign-in window for what `session` waits for, unless that has changed by
/// the time it is there: whatever ends or connects the session takes down only a
/// window that is open already.
async fn ask(
    dbus: &zbus::Connection,
    session: &SessionProxy<'_>,
    config_path: &str,
    config_name: &str,
    slots: &[CredentialSlot],
    prefilled: &HashMap<String, String>,
) {
    let session_path = session.inner().path().as_str();
    show_credentials_with_slots(
        dbus.clone(),
        session_path.to_string(),
        config_path.to_string(),
        config_name.to_string(),
        slots,
        prefilled,
    );
    // Without a clear answer it stays: the session may well need it.
    if let Ok(None) = still_wanted(dbus, session, slots.to_vec()).await {
        crate::dialogs::close_credentials_dialog(session_path);
    }
}

/// [`slots_still_open`], and `None` as well for a session that has ended: its
/// `SessDestroyed` is what offers to reconnect.
async fn still_wanted(
    dbus: &zbus::Connection,
    session: &SessionProxy<'_>,
    asked: Vec<CredentialSlot>,
) -> anyhow::Result<Option<Vec<CredentialSlot>>> {
    let path = session.inner().path().as_str();
    let open = slots_still_open(session, asked).await;
    if let Err(e) = &open
        && super::leftover_sessions::is_registered(dbus, path).await == Some(false)
    {
        info!("Session {} ended before it was signed in to: {}", path, e);
        return Ok(None);
    }
    if let Ok(None) = &open {
        info!("Session {} needs no sign-in any more", path);
    }
    open
}

/// What `session` still waits for, asked again after `asked` was read and time has
/// passed. `None` if nothing: all of it was entered meanwhile, through another
/// window, or the session is under way. Cancelling one more window would disconnect
/// it.
///
/// OpenVPN3 lists only what has not been provided yet, but keeps listing a code
/// when the sign-in was approved in another way. Hence the status. A session that
/// asked for nothing to begin with gets the standard fields.
async fn slots_still_open(
    session: &SessionProxy<'_>,
    asked: Vec<CredentialSlot>,
) -> anyhow::Result<Option<Vec<CredentialSlot>>> {
    let type_groups = session.UserInputQueueGetTypeGroup().await?;
    // It may want something else by now, e.g. a code after the password.
    let now = collect_credential_slots(session, &type_groups).await;
    let (major, minor, _) = session.status().await?;
    if SessionStatus::new(major, minor, String::new()).is_under_way() {
        return Ok(None);
    }
    let open = type_groups
        .iter()
        .any(|(kind, _)| *kind == ClientAttentionType::Credentials as u32);
    if !open {
        return Ok(asked.is_empty().then_some(asked));
    }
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
            let saved = saved_value(&spec, prefilled);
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

    /// An OpenVPN3 v27 session.
    struct State {
        /// Its input queue: every call covers only what has not been provided yet.
        /// `None` if it can't be asked.
        open: Option<Vec<(u32, &'static str)>>,
        status: (u32, u32),
        /// Whether the session manager lists it.
        listed: bool,
    }

    const INPUT_REQUIRED: (u32, u32) = (2, 4);
    const CONNECTED: (u32, u32) = (2, 7);

    type Shared = Arc<Mutex<State>>;

    struct FakeManager(Shared);

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeManager {
        #[zbus(name = "FetchAvailableSessions")]
        fn fetch(&self) -> Vec<zbus::zvariant::OwnedObjectPath> {
            let listed = self.0.lock().unwrap().listed;
            listed
                .then(|| PATH.try_into().unwrap())
                .into_iter()
                .collect()
        }
    }

    struct FakeSession(Shared);

    impl FakeSession {
        fn open(&self) -> zbus::fdo::Result<Vec<(u32, &'static str)>> {
            let gone = || zbus::fdo::Error::UnknownObject("No such session".into());
            self.0.lock().unwrap().open.clone().ok_or_else(gone)
        }
    }

    #[zbus::interface(name = "net.openvpn.v3.sessions")]
    impl FakeSession {
        #[zbus(property, name = "status")]
        fn status(&self) -> (u32, u32, String) {
            let (major, minor) = self.0.lock().unwrap().status;
            (major, minor, String::new())
        }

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

        /// Without questions left it refuses every value.
        #[zbus(name = "UserInputProvide")]
        fn provide(
            &self,
            _kind: u32,
            _group: u32,
            _id: u32,
            _value: &str,
        ) -> zbus::fdo::Result<()> {
            match self.open()?.is_empty() {
                true => Err(zbus::fdo::Error::Failed("User input not required".into())),
                false => Err(zbus::fdo::Error::Failed("Something else".into())),
            }
        }
    }

    /// Run `test` against a session that waits for `open`.
    fn with_queue(
        open: Option<Vec<(u32, &'static str)>>,
        test: impl AsyncFnOnce(&zbus::Connection, SessionProxy<'_>, Shared),
    ) {
        let state: Shared = Arc::new(Mutex::new(State {
            open,
            status: INPUT_REQUIRED,
            listed: true,
        }));
        crate::dbus::stand_in::with_service(
            |bus| {
                bus.serve_at("/net/openvpn/v3/sessions", FakeManager(state.clone()))?
                    .serve_at(PATH, FakeSession(state.clone()))
            },
            |dbus| {
                let state = state.clone();
                async move {
                    let session = SessionProxy::builder(&dbus)
                        .path(PATH)
                        .unwrap()
                        .cache_properties(CacheProperties::No)
                        .build()
                        .await
                        .unwrap();
                    test(&dbus, session, state).await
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
        with_queue(Some(login), async |_, session, state| {
            let first = asked(&session).await;
            let still = slots_still_open(&session, first.clone()).await.unwrap();
            assert_eq!(names(still).unwrap(), ["username", "password"]);
            // Signed in, and the server wants a code on top.
            state.lock().unwrap().open = Some(vec![(5, "dynamic_challenge")]);
            let still = slots_still_open(&session, first.clone()).await.unwrap();
            assert_eq!(names(still).unwrap(), ["dynamic_challenge"]);
            state.lock().unwrap().open = Some(vec![]);
            assert!(slots_still_open(&session, first).await.unwrap().is_none());
        });
    }

    #[test]
    fn a_session_that_is_up_gets_no_window_though_a_code_was_never_entered() {
        // Approved on a phone: v27 leaves the request in the queue.
        with_queue(
            Some(vec![(6, "auth_pending")]),
            async |_, session, state| {
                let first = asked(&session).await;
                state.lock().unwrap().status = CONNECTED;
                let still = slots_still_open(&session, first.clone()).await.unwrap();
                assert!(still.is_none());
                // Asked for something while connected, which changes its status.
                state.lock().unwrap().status = INPUT_REQUIRED;
                let still = slots_still_open(&session, first).await.unwrap();
                assert_eq!(names(still).unwrap(), ["auth_pending"]);
            },
        );
    }

    #[test]
    fn a_session_under_way_gets_no_window_for_an_old_code() {
        // Approved on a phone, then paused and resumed: still in the queue.
        with_queue(
            Some(vec![(6, "auth_pending")]),
            async |dbus, session, state| {
                let first = asked(&session).await;
                // Connecting, reconnecting, pausing, paused, resuming
                for minor in [6, 12, 13, 14, 15] {
                    state.lock().unwrap().status = (2, minor);
                    let still = still_wanted(dbus, &session, first.clone()).await;
                    assert!(still.unwrap().is_none(), "2/{minor}");
                }
                // Asked for something, which the server always announces.
                state.lock().unwrap().status = INPUT_REQUIRED;
                let still = still_wanted(dbus, &session, first).await.unwrap();
                assert_eq!(names(still).unwrap(), ["auth_pending"]);
            },
        );
    }

    #[test]
    fn a_session_that_ended_wants_nothing_but_one_that_cannot_be_asked_is_unknown() {
        with_queue(None, async |dbus, session, state| {
            let first = vec![CredentialSlot::named("password", true)];
            // Listed, so it is there: the window must not be taken for settled.
            assert!(still_wanted(dbus, &session, first.clone()).await.is_err());
            state.lock().unwrap().listed = false;
            let still = still_wanted(dbus, &session, first).await;
            assert!(still.unwrap().is_none());
        });
    }

    #[test]
    fn a_session_that_never_said_what_it_wants_gets_a_window_unless_it_is_up() {
        with_queue(Some(vec![]), async |_, session, state| {
            let still = slots_still_open(&session, vec![]).await.unwrap();
            assert_eq!(names(still), Some(vec![]));
            state.lock().unwrap().status = CONNECTED;
            assert!(slots_still_open(&session, vec![]).await.unwrap().is_none());
        });
    }

    #[test]
    fn a_session_that_never_came_up_is_an_error() {
        // OpenVPN3 failed to set it up: nothing else tells the user.
        with_queue(None, async |dbus, _, state| {
            state.lock().unwrap().listed = false;
            let request = request_credentials(dbus, PATH, "/c/1", "VPN", HashMap::new());
            assert!(request.await.is_err());
        });
    }

    /// Whatever goes wrong, the user is left with a window or a message.
    #[test]
    fn a_sign_in_that_fails_is_told_by_what_is_known_of_the_session() {
        with_queue(None, async |dbus, _, state| {
            for (listed, expected) in [
                (true, SignInProblem::Unknown),
                (false, SignInProblem::Ended),
            ] {
                state.lock().unwrap().listed = listed;
                // The session wanted something else, and then can't be asked what.
                let request = request_credentials(dbus, PATH, "/c/1", "VPN", HashMap::new());
                let error = request.await.unwrap_err();
                let problem = SignInProblem::find(dbus, PATH, error).await;
                assert_eq!(problem, expected);
            }
        });
    }

    /// Only then does it make sense to ask again. Otherwise the user is told.
    #[test]
    fn values_that_are_not_wanted_any_more_are_told_from_other_errors() {
        with_queue(Some(vec![(1, "password")]), async |dbus, session, state| {
            let slots = asked(&session).await;
            let values = [("password".to_string(), "x".to_string())];
            let error = submit_credentials(dbus, PATH, &slots, &values).await;
            assert!(!error.unwrap_err().is::<submit::QueueReset>());
            state.lock().unwrap().open = Some(vec![]);
            let error = submit_credentials(dbus, PATH, &slots, &values).await;
            assert!(error.unwrap_err().is::<submit::QueueReset>());
        });
    }

    /// Or the user would never hear that a session waits for them.
    #[test]
    fn a_session_that_cannot_be_asked_is_told_from_one_that_waits_for_nothing() {
        use crate::app::auth_dispatch::{AuthDispatch, dispatch_for_session};
        with_queue(Some(vec![]), async |dbus, _, state| {
            assert_eq!(dispatch_for_session(dbus, PATH).await.unwrap(), None);
            state.lock().unwrap().open = Some(vec![(5, "dynamic_challenge")]);
            let asked = dispatch_for_session(dbus, PATH).await.unwrap();
            assert_eq!(asked, Some(AuthDispatch::Credentials));
            state.lock().unwrap().open = None;
            assert!(dispatch_for_session(dbus, PATH).await.is_err());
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
