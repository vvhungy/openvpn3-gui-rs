//! Pure credential-slot / label-matching logic for the credentials dialog.
//!
//! Split out of `mod` so the dialog's async D-Bus loop stays separate from the
//! unit-testable label-probing helpers. The D-Bus queue is read
//! into [`CredentialSlot`]s, and these functions decide which keyring labels to
//! probe and how to map queue slots onto the standard dialog fields. No I/O, no
//! tray/D-Bus state: hermetic, unit-tested here.

use std::collections::HashMap;

use crate::credentials::policy::server_prompt;

/// One value the session waits for, as read from its input queue.
#[derive(Debug, Clone)]
pub(super) struct CredentialSlot {
    pub(super) att_type: u32,
    pub(super) group: u32,
    pub(super) id: u32,
    /// OpenVPN3's name for the value, e.g. `password` or `dynamic_challenge`.
    pub(super) label: String,
    /// What it asks for. The server's own words in a challenge.
    pub(super) description: String,
    pub(super) masked: bool,
}

#[cfg(test)]
impl CredentialSlot {
    pub(super) fn named(label: &str, masked: bool) -> Self {
        Self {
            att_type: 1,
            group: 0,
            id: 0,
            label: label.to_string(),
            description: String::new(),
            masked,
        }
    }
}

/// Standard credential field labels — the dialog always shows all 3 regardless
/// of which slots the D-Bus queue currently holds. Extra dialog fields with no
/// matching queue slot are silently ignored on submit. The `bool` is whether
/// the field is masked (password / one-time code).
pub(super) const STANDARD_FIELDS: [(&str, bool); 3] = [
    ("Username", false),
    ("Password", true),
    ("One-Time Code", true),
];

/// Common D-Bus label variants seen from different OpenVPN3 servers. Used to
/// probe the keyring when the actual queue slot label doesn't match the
/// standard field label.
pub(super) fn keyring_label_variants(standard_label: &str) -> &'static [&'static str] {
    match standard_label {
        "Username" => &["username", "Enter Username", "Enter username"],
        "Password" => &[
            "password",
            "Enter Password",
            "Enter password",
            "Your password",
        ],
        "One-Time Code" => &["one-time code", "Authenticator Code", "One Time Password"],
        _ => &[],
    }
}

/// Check whether a D-Bus label belongs to a standard field category.
pub(super) fn label_matches_category(label: &str, standard_label: &str) -> bool {
    let lower = label.to_lowercase();
    match standard_label {
        "Username" => lower.contains("username"),
        "Password" => lower.contains("password"),
        // OTP / challenge: anything that isn't username or password
        _ => !lower.contains("username") && !lower.contains("password"),
    }
}

/// Build the ordered list of labels to probe against the keyring for a set of
/// queue slots. Queue-slot labels come first (the server's actual label wins
/// when it matches a keyring attribute), then each standard field name and its
/// known variants.
pub(super) fn build_labels_to_try(slots: &[CredentialSlot]) -> Vec<String> {
    let mut labels: Vec<String> = slots.iter().map(|s| s.label.clone()).collect();
    for (standard_label, _) in &STANDARD_FIELDS {
        labels.push(standard_label.to_string());
        for variant in keyring_label_variants(standard_label) {
            labels.push(variant.to_string());
        }
    }
    labels
}

/// One field of the credentials dialog.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FieldSpec {
    pub(super) label: String,
    /// What the server asks for, if it says so.
    pub(super) prompt: Option<String>,
    pub(super) masked: bool,
    pub(super) category: &'static str,
    /// The only slot in its category, so a value saved under another spelling
    /// of the category can only be meant for it.
    pub(super) sole: bool,
}

/// The dialog's fields for a set of queue slots: all three standard categories,
/// for a consistent look, with one field per slot where a category has any.
/// Submit needs a value for every slot, so each must have a field.
pub(super) fn field_specs(slots: &[CredentialSlot]) -> Vec<FieldSpec> {
    STANDARD_FIELDS
        .iter()
        .flat_map(|(category, default_mask)| {
            let mut fields: Vec<FieldSpec> = slots
                .iter()
                .filter(|slot| label_matches_category(&slot.label, category))
                .map(|slot| FieldSpec {
                    label: slot.label.clone(),
                    prompt: server_prompt(&slot.label, &slot.description),
                    masked: slot.masked,
                    category,
                    sole: false,
                })
                .collect();
            if fields.is_empty() {
                fields.push(FieldSpec {
                    label: category.to_string(),
                    prompt: None,
                    masked: *default_mask,
                    category,
                    sole: false,
                });
            }
            if let [only] = fields.as_mut_slice() {
                only.sole = true;
            }
            fields
        })
        .collect()
}

/// What to fill into a field: the value kept under its own name, or for the user
/// name and password one kept under another spelling, e.g. "Enter username". Not
/// if two fields share the category, as it could belong to the other one.
///
/// Codes have no other spellings. All the rest falls into their category, so a key
/// passphrase would end up in a challenge and be sent to the server. Pure (I6).
pub(super) fn saved_value(spec: &FieldSpec, known: &HashMap<String, String>) -> Option<String> {
    let respelled = || {
        let any = spec.sole && matches!(spec.category, "Username" | "Password");
        known
            .iter()
            .find(|(label, _)| any && label_matches_category(label, spec.category))
            .map(|(_, value)| value)
    };
    known.get(&spec.label).or_else(respelled).cloned()
}

/// Look up a label's `masked` flag in the queue slots. `false` when the label
/// isn't present (treated as unmasked — the dialog defaults to showing input).
pub(super) fn slot_mask(label: &str, slots: &[CredentialSlot]) -> bool {
    slots
        .iter()
        .find(|slot| slot.label == label)
        .map(|slot| slot.masked)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::{CredentialSlot, build_labels_to_try, field_specs, saved_value, slot_mask};

    fn labels(slots: &[CredentialSlot]) -> Vec<String> {
        field_specs(slots).into_iter().map(|f| f.label).collect()
    }

    #[test]
    fn standard_fields_show_without_slots() {
        assert_eq!(labels(&[]), ["Username", "Password", "One-Time Code"]);
        assert!(field_specs(&[]).iter().all(|f| f.sole));
    }

    #[test]
    fn slot_replaces_its_standard_field() {
        let slots = [CredentialSlot::named("Enter Username", false)];
        assert_eq!(
            labels(&slots),
            ["Enter Username", "Password", "One-Time Code"]
        );
    }

    #[test]
    fn every_slot_of_a_category_gets_a_field() {
        // Submit requires every slot, so one left out made the dialog reopen
        // forever.
        let slots = [
            CredentialSlot::named("Password", true),
            CredentialSlot::named("HTTP proxy password", true),
            CredentialSlot::named("Private key passphrase", true),
            CredentialSlot::named("Response", false),
        ];
        assert_eq!(
            labels(&slots),
            [
                "Username",
                "Password",
                "HTTP proxy password",
                "Private key passphrase",
                "Response"
            ]
        );
        let specs = field_specs(&slots);
        assert!(specs[0].sole && !specs[1].sole && !specs[2].sole);
        assert!(specs[3].masked && !specs[4].masked);
    }

    #[test]
    fn a_challenge_carries_the_servers_words() {
        let mut slots = [
            CredentialSlot::named("password", true),
            CredentialSlot::named("dynamic_challenge", true),
        ];
        slots[0].description = "Auth Password".into();
        slots[1].description = "Enter characters 2 and 5 of your PIN".into();
        let prompts: Vec<_> = field_specs(&slots).into_iter().map(|f| f.prompt).collect();
        let pin = Some("Enter characters 2 and 5 of your PIN".to_string());
        // Username (no slot), password, challenge
        assert_eq!(prompts, [None, None, pin]);
    }

    /// What each field for `slots` is filled with.
    fn filled(slots: &[CredentialSlot], known: &[(&str, &str)]) -> Vec<Option<String>> {
        let known = known
            .iter()
            .map(|(label, value)| (label.to_string(), value.to_string()))
            .collect();
        let specs = field_specs(slots);
        specs.iter().map(|spec| saved_value(spec, &known)).collect()
    }

    #[test]
    fn a_login_saved_under_another_spelling_is_filled_in() {
        let slots = [
            CredentialSlot::named("username", false),
            CredentialSlot::named("password", true),
        ];
        let known = [("Enter username", "me"), ("Your password", "secret")];
        let expected = [Some("me".to_string()), Some("secret".to_string()), None];
        assert_eq!(filled(&slots, &known), expected);
        assert_eq!(filled(&slots, &[]), [None, None, None]);
    }

    #[test]
    fn a_saved_secret_is_never_filled_into_a_challenge() {
        // Username (no slot), password (no slot), and what the server asks
        let known = [("pk_passphrase", "key"), ("http_proxy_pass", "proxy")];
        for label in ["dynamic_challenge", "auth_pending"] {
            let slots = [CredentialSlot::named(label, false)];
            assert_eq!(filled(&slots, &known), [None, None, None], "{label}");
        }
        // Its own field still gets it.
        let slots = [CredentialSlot::named("pk_passphrase", true)];
        assert_eq!(filled(&slots, &known), [None, None, Some("key".into())]);
    }

    #[test]
    fn build_labels_starts_with_slot_labels() {
        // Queue-slot labels are probed before the standard field names so the
        // server's actual label wins when it matches a keyring attribute.
        let slots = vec![CredentialSlot::named("Server User", false)];
        let labels = build_labels_to_try(&slots);
        assert_eq!(labels.first().map(String::as_str), Some("Server User"));
        assert!(labels.contains(&"Username".to_string()));
        assert!(labels.contains(&"Password".to_string()));
        assert!(labels.contains(&"One-Time Code".to_string()));
    }

    #[test]
    fn build_labels_includes_common_variants() {
        // Different OpenVPN3 servers emit varying label prose for the same
        // field; all known variants are appended so the keyring is probed once
        // per spelling.
        let labels = build_labels_to_try(&[]);
        assert!(labels.contains(&"Enter Password".to_string()));
        assert!(labels.contains(&"Your password".to_string()));
        assert!(labels.contains(&"one-time code".to_string()));
    }

    #[test]
    fn slot_mask_finds_masked_label() {
        let slots = vec![CredentialSlot::named("Password", true)];
        assert!(slot_mask("Password", &slots));
    }

    #[test]
    fn slot_mask_unmasked_slot_is_false() {
        let slots = vec![CredentialSlot::named("Username", false)];
        assert!(!slot_mask("Username", &slots));
    }

    #[test]
    fn slot_mask_missing_label_is_false() {
        let slots = vec![CredentialSlot::named("Password", true)];
        assert!(!slot_mask("Username", &slots));
    }
}
