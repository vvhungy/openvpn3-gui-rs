//! Pure policy decisions for credential prompt slots.
//!
//! Separated from the async D-Bus dispatch in `app::credential_handler` so
//! the rules for "which slots are storable in the keyring" and "what label do
//! we show users" can be unit-tested without any GTK or zbus dependencies.

/// Whether a credential slot should be offered for keyring storage.
///
/// Username and password slots, the proxy's too, are always storable; so are other
/// masked slots, e.g. a key passphrase. Unmasked non-credential slots
/// (e.g. plaintext challenges) are not storable.
///
/// **One-time / challenge values are never storable** even when masked: a
/// replayed TOTP, OTP, or challenge response is useless at best (expired) and a
/// credential-reuse hazard at worst, so persisting it across reconnects is
/// never correct regardless of how the server labels the slot. This also
/// closes the old bypass where `mask=true` alone made any masked slot storable.
pub(crate) fn is_storable_field(label: &str, mask: bool) -> bool {
    let lower = label.to_lowercase();
    let is_credential = lower.contains("username")
        || lower.contains("password")
        || lower == "http_proxy_user"
        || mask;
    let is_single_use = lower.contains("one-time")
        || lower.contains("one time")
        || lower.contains("otp")
        || lower.contains("code")
        || lower.contains("challenge")
        || lower == "auth_pending";
    is_credential && !is_single_use
}

/// Label for a value that belongs to neither the VPN login nor a challenge, by
/// OpenVPN3's own name for it.
fn fixed_label(name: &str) -> Option<&'static str> {
    match name {
        "http_proxy_user" => Some("Proxy Username"),
        "http_proxy_pass" => Some("Proxy Password"),
        "pk_passphrase" => Some("Key Passphrase"),
        _ => None,
    }
}

/// User-facing label for a credential slot, normalising upstream variations
/// ("username", "Username", "Enter username") into stable strings.
pub(crate) fn display_label_for(label: &str) -> String {
    if let Some(known) = fixed_label(label) {
        return known.to_string();
    }
    let lower = label.to_lowercase();
    if lower.contains("username") {
        "Auth Username".to_string()
    } else if lower.contains("password") {
        "Auth Password".to_string()
    } else {
        "Authentication Code".to_string()
    }
}

/// Longest server text shown in the sign-in window; it could be of any length.
const MAX_PROMPT_CHARS: usize = 300;

/// Invisible characters that make the text around them display in another order.
/// Text written right to left doesn't need them.
fn changes_direction(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// What to show above a field so the user knows what to enter: a challenge in the
/// server's own words. `None` where our own label says it all. Pure; the server controls the text, so it is cut to a
/// readable length and one line of flowing text, and must be shown as plain text.
pub(crate) fn server_prompt(label: &str, description: &str) -> Option<String> {
    let lower = label.to_lowercase();
    if fixed_label(label).is_some() || lower.contains("username") || lower.contains("password") {
        return None;
    }
    let spaced: String = description
        .chars()
        .filter(|c| !changes_direction(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let text = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return None;
    }
    if text.chars().count() <= MAX_PROMPT_CHARS {
        return Some(text);
    }
    let cut: String = text.chars().take(MAX_PROMPT_CHARS).collect();
    Some(format!("{}…", cut.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- server_prompt ---

    #[test]
    fn prompt_shows_what_our_label_cannot_say() {
        let pin = "Enter characters 2 and 5 of your PIN";
        for label in ["static_challenge", "dynamic_challenge", "auth_pending"] {
            assert_eq!(server_prompt(label, pin).as_deref(), Some(pin));
        }
        assert_eq!(
            server_prompt("pk_passphrase", "Private key passphrase"),
            None
        );
        assert_eq!(server_prompt("username", "Auth User name"), None);
        assert_eq!(server_prompt("password", "Auth Password"), None);
    }

    #[test]
    fn no_prompt_without_text() {
        assert_eq!(server_prompt("dynamic_challenge", ""), None);
        assert_eq!(server_prompt("dynamic_challenge", " \n\t "), None);
    }

    #[test]
    fn prompt_reads_the_way_it_was_sent() {
        let sent = "Enter \u{202E}NIP\u{202C} \u{2066}now\u{2069}\u{200F}";
        assert_eq!(
            server_prompt("auth_pending", sent).as_deref(),
            Some("Enter NIP now")
        );
        // Right-to-left text and joined emoji are left alone.
        for text in ["أدخل الرمز", "Code 👩‍💻"] {
            assert_eq!(server_prompt("auth_pending", text).as_deref(), Some(text));
        }
    }

    #[test]
    fn prompt_is_one_readable_piece_whatever_the_server_sends() {
        let sent = "Code\r\n\n\x1b[31m sent\tto phone";
        let shown = server_prompt("auth_pending", sent).unwrap();
        assert_eq!(shown, "Code [31m sent to phone");
        // Counted in characters: cutting inside one would panic.
        let shown = server_prompt("auth_pending", &"é".repeat(5000)).unwrap();
        assert_eq!(shown.chars().count(), MAX_PROMPT_CHARS + 1);
        assert!(shown.ends_with('…'));
    }

    // --- is_storable_field ---

    #[test]
    fn test_storable_username() {
        assert!(is_storable_field("Username", false));
        assert!(is_storable_field("username", false));
    }

    #[test]
    fn test_storable_password() {
        assert!(is_storable_field("Password", false));
        assert!(is_storable_field("password", false));
    }

    #[test]
    fn test_storable_masked_field() {
        // A masked slot that is neither a username/password nor a single-use
        // value stays storable — e.g. a server-declared "Token" secret.
        assert!(is_storable_field("Token", true));
        assert!(is_storable_field("Private Key", true));
    }

    #[test]
    fn test_single_use_fields_never_storable() {
        // #8: one-time / OTP / code / challenge values must never persist,
        // even when masked, regardless of label casing.
        for label in [
            "One-Time Code",
            "One Time Password",
            "OTP",
            "TOTP",
            "Two-Factor Code",
            "Challenge Response",
            "Verification Code",
            // OpenVPN3's own names
            "static_challenge",
            "dynamic_challenge",
            "auth_pending",
        ] {
            assert!(
                !is_storable_field(label, true),
                "{label} must not be storable"
            );
            assert!(
                !is_storable_field(label, false),
                "{label} must not be storable even when unmasked"
            );
        }
    }

    #[test]
    fn a_proxy_login_and_a_key_passphrase_are_storable() {
        // Masked as OpenVPN3 does it; the user name is of no use without the rest.
        assert!(is_storable_field("http_proxy_user", false));
        assert!(is_storable_field("http_proxy_pass", true));
        assert!(is_storable_field("pk_passphrase", true));
    }

    #[test]
    fn test_not_storable_unmasked_other() {
        assert!(!is_storable_field("Token", false));
        assert!(!is_storable_field("Private Key", false));
    }

    // --- display_label_for ---

    #[test]
    fn test_display_label_username() {
        assert_eq!(display_label_for("Username"), "Auth Username");
        assert_eq!(display_label_for("Enter username"), "Auth Username");
    }

    #[test]
    fn test_display_label_password() {
        assert_eq!(display_label_for("Password"), "Auth Password");
        assert_eq!(display_label_for("Your password"), "Auth Password");
    }

    #[test]
    fn a_proxy_login_and_a_key_passphrase_are_not_called_codes() {
        assert_eq!(display_label_for("http_proxy_user"), "Proxy Username");
        assert_eq!(display_label_for("http_proxy_pass"), "Proxy Password");
        assert_eq!(display_label_for("pk_passphrase"), "Key Passphrase");
    }

    #[test]
    fn test_display_label_fallback() {
        assert_eq!(display_label_for("One-Time Code"), "Authentication Code");
        assert_eq!(display_label_for("challenge"), "Authentication Code");
    }
}
