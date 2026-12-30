//! Authentication and input-request dispatch for StatusChange signals.
//!
//! Centralises the "session needs user input" branches (user-input query,
//! credentials, URL/browser auth) so the main status stream stays readable.
//! Challenge/OTP is now handled by the credentials dialog (always shows 3
//! fields) rather than a separate single-field dialog.
//!
//! The pure surface is the browser sign-in address: [`classify_auth_uri`] gates
//! it before it reaches the default handler, [`is_new_auth_request`] opens it
//! once, and [`loggable_message`] keeps it and challenges out of the log. The dispatch fns
//! themselves are async with no branching logic to unit test.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::{info, warn};

use crate::dbus::types::SessionStatus;
use crate::tray::VpnTray;

use super::auth_dispatch::AuthDispatch;
use super::credential_handler::SignInProblem;

/// Returns `true` if `status` requested auth/input and the corresponding
/// handler was dispatched. Callers should `continue` the signal loop.
pub(super) fn try_handle_auth(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    status: &SessionStatus,
    path: &str,
    message: &str,
) -> bool {
    if status.needs_user_input() {
        handle_user_input_required(conn, tray, path);
        return true;
    }
    if status.needs_credentials() {
        handle_credentials_required(conn, tray, path);
        return true;
    }
    if status.needs_url_auth() {
        handle_url_auth_required(tray, path, message);
        return true;
    }
    if status.needs_challenge() {
        // Challenge/OTP is now routed through credentials dialog (always 3 fields)
        handle_credentials_required(conn, tray, path);
        return true;
    }
    false
}

fn handle_user_input_required(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    path: &str,
) {
    info!("Server requires user input for {}", path);
    let session_path = path.to_string();
    let dbus_conn = conn.clone();
    let (config_name, config_path) = crate::tray::session_config_identity(tray, path);
    glib::spawn_future_local(async move {
        match super::auth_dispatch::dispatch_for_session(&dbus_conn, &session_path).await {
            Ok(Some(AuthDispatch::Credentials)) => {
                ask_for_credentials(&dbus_conn, &session_path, &config_path, &config_name).await;
            }
            Ok(Some(AuthDispatch::Unsupported)) => {
                let e = anyhow::anyhow!("it asks for something the app has no window for");
                let problem = SignInProblem::Unsupported;
                tell_not_asked(&dbus_conn, &session_path, &config_name, e, problem).await;
            }
            // Every signal arrives twice: it may have been answered by now.
            Ok(None) => info!("Session {} waits for nothing", session_path),
            Err(e) => {
                let problem = SignInProblem::Unknown;
                tell_not_asked(&dbus_conn, &session_path, &config_name, e, problem).await;
            }
        }
    });
}

fn handle_credentials_required(
    conn: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    path: &str,
) {
    info!("Session requires credentials (username/password)");
    let session_path = path.to_string();
    let dbus_conn = conn.clone();
    let (config_name, config_path) = crate::tray::session_config_identity(tray, path);
    glib::spawn_future_local(async move {
        ask_for_credentials(&dbus_conn, &session_path, &config_path, &config_name).await;
    });
}

/// Show the sign-in window for a session that has asked for it, or tell the user that it
/// couldn't be shown: the session goes on waiting.
async fn ask_for_credentials(
    dbus: &zbus::Connection,
    session_path: &str,
    config_path: &str,
    config_name: &str,
) {
    let asked = super::credential_handler::request_credentials(
        dbus,
        session_path,
        config_path,
        config_name,
        Default::default(),
    )
    .await;
    if let Err(e) = asked {
        let problem = SignInProblem::Unknown;
        tell_not_asked(dbus, session_path, config_name, e, problem).await;
    }
}

/// Tell the user that a session waits for something that couldn't be asked for: `problem`,
/// if it really does.
pub(super) async fn tell_not_asked(
    dbus: &zbus::Connection,
    session_path: &str,
    config_name: &str,
    error: anyhow::Error,
    problem: SignInProblem,
) {
    let found = SignInProblem::find(dbus, session_path, error).await;
    // The end of a session is reported by whoever was connecting it, or follows from
    // its SessDestroyed.
    if found == SignInProblem::Unknown {
        problem.tell(config_name);
    }
}

/// Repeats of a sign-in request within this time are the same request. OpenVPN3
/// delivers each signal twice, milliseconds apart; a user retrying takes longer.
const AUTH_URL_REPEAT_WINDOW: Duration = Duration::from_secs(5);

/// Outcome of validating the server-supplied browser-authentication URI.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AuthUriVerdict {
    /// No URI supplied — show the generic "finish in your browser" prompt.
    Empty,
    /// An `http`/`https` URI, safe to hand to the default handler.
    Launchable,
    /// Anything else — render as inert text, never launch.
    Blocked,
}

/// Classify the server-controlled "URL" `StatusChange` message.
///
/// The VPN server controls this string, so launching it unconditionally would
/// let a malicious server make the client's `xdg-open` execute `file://`,
/// `javascript:`, or a custom-handler URI. Only `http`/`https` reach the
/// default handler; everything else (including a scheme-less string) is
/// treated as untrusted text.
pub(super) fn classify_auth_uri(message: &str) -> AuthUriVerdict {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return AuthUriVerdict::Empty;
    }
    match glib::Uri::peek_scheme(trimmed) {
        Some(scheme) if matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") => {
            AuthUriVerdict::Launchable
        }
        _ => AuthUriVerdict::Blocked,
    }
}

/// A handled sign-in request: session path, address, and when it arrived.
type AuthUrlRequest = (String, String, Instant);

/// Sign-in requests handled within [`AUTH_URL_REPEAT_WINDOW`].
static RECENT_AUTH_URLS: Mutex<Vec<AuthUrlRequest>> = Mutex::new(Vec::new());

/// Whether this sign-in request still has to be handled; records it if so.
/// Pure over the injected list (I6).
fn is_new_auth_request(
    recent: &mut Vec<AuthUrlRequest>,
    path: &str,
    url: &str,
    now: Instant,
) -> bool {
    recent.retain(|(_, _, at)| now.duration_since(*at) < AUTH_URL_REPEAT_WINDOW);
    if recent.iter().any(|(p, u, _)| p == path && u == url) {
        return false;
    }
    recent.push((path.to_string(), url.to_string(), now));
    true
}

/// The part of a status message that may be logged. The server writes the text
/// of a sign-in request: an address usually carries a one-time token that lets
/// its holder complete the sign-in, a challenge may say anything, over any number
/// of lines. OpenVPN3 writes all other messages itself.
pub(super) fn loggable_message<'a>(status: &SessionStatus, message: &'a str) -> &'a str {
    if status.is_auth_request() && !message.is_empty() {
        "(sign-in request hidden)"
    } else {
        message
    }
}

fn handle_url_auth_required(tray: &ksni::blocking::Handle<VpnTray>, path: &str, message: &str) {
    let url = message.trim().to_string();
    // Poison-tolerant: opening the page twice beats not opening it.
    let is_new = RECENT_AUTH_URLS
        .lock()
        .map(|mut recent| is_new_auth_request(&mut recent, path, &url, Instant::now()))
        .unwrap_or(true);
    if !is_new {
        return;
    }
    info!("Session requires browser authentication");
    let (config_name, _config_path) = crate::tray::session_config_identity(tray, path);
    let verdict = classify_auth_uri(&url);
    let notif_body = match verdict {
        AuthUriVerdict::Empty => "Please complete authentication in your browser.".to_string(),
        AuthUriVerdict::Launchable => format!("Opening browser for authentication:\n{}", url),
        // Show the address so the user can act on it, but as inert text only.
        AuthUriVerdict::Blocked => format!(
            "The VPN server sent an authentication address that is not a web link, so it was not opened:\n{}",
            url
        ),
    };
    crate::dialogs::show_info_notification(
        &format!("{}: Browser Authentication Required", config_name),
        &notif_body,
    );
    match verdict {
        AuthUriVerdict::Launchable => {
            if let Err(e) =
                gio::AppInfo::launch_default_for_uri(&url, None::<&gio::AppLaunchContext>)
            {
                warn!("Failed to open auth URL in browser: {}", e);
            }
        }
        // Not logged in full: it may still carry a token. The toast shows it.
        AuthUriVerdict::Blocked => warn!(
            "Refusing to launch non-http(s) auth URI for {} (scheme: {:?})",
            path,
            glib::Uri::peek_scheme(&url)
        ),
        AuthUriVerdict::Empty => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AUTH_URL_REPEAT_WINDOW, AuthUriVerdict, classify_auth_uri, is_new_auth_request,
        loggable_message,
    };
    use crate::dbus::types::SessionStatus;
    use std::time::{Duration, Instant};

    const URL: &str = "https://vpn.example.com/auth?token=abc";

    #[test]
    fn duplicate_delivery_opens_the_browser_once() {
        // Every StatusChange arrives twice; auth ones skip the general dedup.
        let mut recent = Vec::new();
        let t0 = Instant::now();
        assert!(is_new_auth_request(&mut recent, "/s/a", URL, t0));
        let dup = t0 + Duration::from_millis(5);
        assert!(!is_new_auth_request(&mut recent, "/s/a", URL, dup));
    }

    #[test]
    fn interleaved_sign_ins_are_tracked_separately() {
        let mut recent = Vec::new();
        let now = Instant::now();
        assert!(is_new_auth_request(&mut recent, "/s/a", URL, now));
        assert!(is_new_auth_request(&mut recent, "/s/b", URL, now));
        assert!(!is_new_auth_request(&mut recent, "/s/a", URL, now));
        assert!(!is_new_auth_request(&mut recent, "/s/b", URL, now));
        // A new address for the same session is a new request.
        assert!(is_new_auth_request(
            &mut recent,
            "/s/a",
            "https://x.example/2",
            now
        ));
    }

    #[test]
    fn a_later_request_for_the_same_address_opens_again() {
        let mut recent = Vec::new();
        let t0 = Instant::now();
        assert!(is_new_auth_request(&mut recent, "/s/a", URL, t0));
        let later = t0 + AUTH_URL_REPEAT_WINDOW;
        assert!(is_new_auth_request(&mut recent, "/s/a", URL, later));
        assert_eq!(recent.len(), 1, "expired requests are dropped");
    }

    #[test]
    fn sign_in_requests_are_kept_out_of_the_log() {
        let url_auth = SessionStatus::new(3, 22, String::new());
        assert!(!loggable_message(&url_auth, URL).contains("token"));
        // 2/4 = input required, 3/21 = challenge
        for (major, minor) in [(2, 4), (3, 21)] {
            let status = SessionStatus::new(major, minor, String::new());
            assert!(status.is_auth_request());
            let logged = loggable_message(&status, "Code sent to a@b.c\nERROR forged");
            assert!(!logged.contains("Code"), "{logged}");
            assert_eq!(loggable_message(&status, ""), "");
        }
        let connected = SessionStatus::new(2, 7, String::new());
        assert_eq!(loggable_message(&connected, "hello"), "hello");
    }

    #[test]
    fn auth_uri_allows_http_and_https() {
        assert_eq!(
            classify_auth_uri("https://vpn.example.com/auth?token=abc"),
            AuthUriVerdict::Launchable
        );
        assert_eq!(
            classify_auth_uri("http://vpn.example.com/auth"),
            AuthUriVerdict::Launchable
        );
        // Scheme comparison is case-insensitive per RFC 3986.
        assert_eq!(
            classify_auth_uri("HTTPS://vpn.example.com/auth"),
            AuthUriVerdict::Launchable
        );
        // Surrounding whitespace from the D-Bus message must not defeat the check.
        assert_eq!(
            classify_auth_uri("  https://vpn.example.com/auth\n"),
            AuthUriVerdict::Launchable
        );
    }

    #[test]
    fn auth_uri_blocks_dangerous_schemes() {
        for hostile in [
            "file:///etc/passwd",
            "file://~/.ssh/id_rsa",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "smb://attacker/share",
            "ms-msdt:/id",
            "vnc://attacker:5900",
            "ssh://attacker",
            // Scheme-less strings would be resolved as a relative path.
            "vpn.example.com/auth",
            "/etc/passwd",
        ] {
            assert_eq!(
                classify_auth_uri(hostile),
                AuthUriVerdict::Blocked,
                "{hostile} must not be launched"
            );
        }
    }

    #[test]
    fn auth_uri_empty_message_is_generic_prompt() {
        assert_eq!(classify_auth_uri(""), AuthUriVerdict::Empty);
        assert_eq!(classify_auth_uri("   \n"), AuthUriVerdict::Empty);
    }
}
