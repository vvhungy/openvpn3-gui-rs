//! Credentials dialog
//!
//! Dynamic dialog for collecting VPN credentials from the user.
//! Supports any combination of fields: username, password, OTP, etc.
//!
//! Entry buffers are cleared on submit and cancel (#9) so the secret never
//! lingers in a live GTK widget after the dialog dismisses; the String copies
//! handed to `on_submit` are owned by the callback and freed on its drop.
//! Threading `Zeroizing<String>` through the D-Bus submit + keyring chain is
//! out of scope: `zbus` and `oo7` own those buffers and take `&str` / `&[u8]`.
//!
//! No testable pure surface — GTK widget builder.

use std::cell::Cell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{Box as GtkBox, CheckButton, Entry, Grid, Label, Orientation, PasswordEntry};

use super::layout::{CONTENT_MARGIN, GRID_SPACING, make_button_row};

/// Where the server's text wraps, so that it can't stretch the window.
const PROMPT_WIDTH_CHARS: i32 = 50;

/// A credential field descriptor
#[derive(Debug, Clone)]
pub struct CredentialField {
    /// Original D-Bus label used for slot matching and credential storage
    pub key: String,
    /// Display label shown in the UI (e.g. "Auth Username", "Auth Password")
    pub label: String,
    /// What the server asks for, shown above the field (if it says so)
    pub prompt: Option<String>,
    /// Whether the input should be masked (password-style)
    pub masked: bool,
    /// Whether this field can be stored in the credential store
    pub can_store: bool,
    /// Pre-filled value from credential store (if any)
    pub saved_value: Option<String>,
}

/// Show a dynamic credentials dialog based on the fields required by the VPN.
///
/// `on_submit` receives the list of (label, value, can_store) tuples and the remember flag.
/// `on_cancel` is called if the user cancels.
pub fn show_credentials_dialog<F, C>(
    parent: Option<&gtk4::Window>,
    key: &str,
    config_name: &str,
    fields: &[CredentialField],
    on_submit: F,
    on_cancel: C,
) where
    F: Fn(Vec<(String, String)>, bool) + 'static,
    C: Fn() + 'static,
{
    let parent = parent.cloned();
    let config_name = config_name.to_string();
    let fields = fields.to_vec();
    super::singleton::present_keyed_system(key, move || {
        build_credentials_window(parent.as_ref(), &config_name, &fields, on_submit, on_cancel)
    });
}

/// Take down the dialog for the session at `key`, which has ended or needs no sign-in
/// any more. Unlike closing it by hand this doesn't cancel, i.e. disconnect.
pub fn close_credentials_dialog(key: &str) {
    super::singleton::dismiss_keyed(key);
}

fn build_credentials_window<F, C>(
    parent: Option<&gtk4::Window>,
    config_name: &str,
    fields: &[CredentialField],
    on_submit: F,
    on_cancel: C,
) -> gtk4::Window
where
    F: Fn(Vec<(String, String)>, bool) + 'static,
    C: Fn() + 'static,
{
    let window = gtk4::Window::builder()
        .title("VPN Credentials")
        .modal(true)
        .resizable(false)
        .build();

    if let Some(p) = parent {
        window.set_transient_for(Some(p));
    }

    let vbox = GtkBox::new(Orientation::Vertical, 0);

    let grid = Grid::builder()
        .margin_top(CONTENT_MARGIN)
        .margin_bottom(CONTENT_MARGIN)
        .margin_start(CONTENT_MARGIN)
        .margin_end(CONTENT_MARGIN)
        .row_spacing(GRID_SPACING)
        .column_spacing(GRID_SPACING)
        .build();

    // Config name label
    let config_label = Label::builder()
        .label(format!("Configuration: {}", config_name))
        .halign(gtk4::Align::Start)
        .hexpand(true)
        .build();
    grid.attach(&config_label, 0, 0, 2, 1);

    // Dynamically create entry fields for each credential slot
    let mut entry_getters: Vec<(String, Box<dyn Fn() -> String>)> = Vec::new();
    // #9: a matching clear-callback per entry so the GTK text buffer (which
    // holds the secret in heap memory until the widget drops) is wiped the
    // moment the values are collected — never left populated after submit or
    // cancel. The String copies handed to `on_submit` are owned by that
    // callback and freed on its drop; the widget buffer is the one copy that
    // outlives the value collection, so this is where clearing pays off.
    let mut entry_clearers: Vec<Box<dyn Fn()>> = Vec::new();
    let mut first_empty_entry: Option<gtk4::Widget> = None;
    let has_storable = fields.iter().any(|f| f.can_store);

    let mut row = 0;
    for field in fields {
        row += 1;
        if let Some(prompt) = &field.prompt {
            // The server's words: plain text, never markup.
            let prompt = Label::builder()
                .label(prompt)
                .use_markup(false)
                .halign(gtk4::Align::Start)
                .xalign(0.0)
                .wrap(true)
                .wrap_mode(gtk4::pango::WrapMode::WordChar)
                .max_width_chars(PROMPT_WIDTH_CHARS)
                .build();
            grid.attach(&prompt, 0, row, 2, 1);
            row += 1;
        }

        let label = Label::builder()
            .label(format!("{}:", field.label))
            .halign(gtk4::Align::Start)
            .build();
        grid.attach(&label, 0, row, 1, 1);

        let field_key = field.key.clone();

        if field.masked {
            let entry = PasswordEntry::builder()
                .hexpand(true)
                .placeholder_text(format!("Enter {}", field.label.to_lowercase()))
                .show_peek_icon(true)
                .build();
            if let Some(ref val) = field.saved_value {
                entry.set_text(val);
            }
            if first_empty_entry.is_none() && field.saved_value.is_none() {
                first_empty_entry = Some(entry.clone().upcast());
            }
            grid.attach(&entry, 1, row, 1, 1);
            let entry_clone = entry.clone();
            entry_getters.push((field_key, Box::new(move || entry_clone.text().to_string())));
            let clearer = entry.clone();
            entry_clearers.push(Box::new(move || clearer.set_text("")));
        } else {
            let entry = Entry::builder()
                .hexpand(true)
                .placeholder_text(format!("Enter {}", field.label.to_lowercase()))
                .build();
            if let Some(ref val) = field.saved_value {
                entry.set_text(val);
            }
            if first_empty_entry.is_none() && field.saved_value.is_none() {
                first_empty_entry = Some(entry.clone().upcast());
            }
            grid.attach(&entry, 1, row, 1, 1);
            let entry_clone = entry.clone();
            entry_getters.push((field_key, Box::new(move || entry_clone.text().to_string())));
            let clearer = entry.clone();
            entry_clearers.push(Box::new(move || clearer.set_text("")));
        }
    }

    // Remember checkbox (only if any field supports storage)
    let remember_check = CheckButton::builder()
        .label("Remember credentials")
        .active(has_storable && fields.iter().any(|f| f.saved_value.is_some()))
        .visible(has_storable)
        .build();
    grid.attach(&remember_check, 0, row + 1, 2, 1);

    vbox.append(&grid);

    let on_cancel = Rc::new(on_cancel);

    // Guard against double-fire
    let handled = Rc::new(Cell::new(false));
    let entry_getters = Rc::new(entry_getters);
    let entry_clearers = Rc::new(entry_clearers);

    // Wipe every entry buffer. Called from both submit and cancel so the
    // secret never lingers in a live widget after the dialog dismisses, and on
    // unrealize for `close_credentials_dialog`, which is neither. Not on hide:
    // raising the dialog again hides it for a moment.
    let clear_all = move || entry_clearers.iter().for_each(|clear| clear());
    {
        let clear_all = clear_all.clone();
        window.connect_unrealize(move |_| clear_all());
    }

    // Cancel once, whether by the button or by closing the window; otherwise
    // the session is left waiting for credentials with no way to reopen this.
    let cancel = {
        let handled = handled.clone();
        let clear_all = clear_all.clone();
        move || {
            if !handled.replace(true) {
                clear_all();
                on_cancel();
            }
        }
    };
    {
        let cancel = cancel.clone();
        window.connect_close_request(move |_| {
            cancel();
            glib::Propagation::Proceed
        });
    }

    vbox.append(&make_button_row(
        "Cancel",
        "Connect",
        {
            // Weak: the window owns the button, so it would keep itself alive.
            let window = window.downgrade();
            move || {
                cancel();
                if let Some(window) = window.upgrade() {
                    window.close();
                }
            }
        },
        {
            let window = window.downgrade();
            move || {
                if handled.replace(true) {
                    return;
                }
                let values: Vec<(String, String)> = entry_getters
                    .iter()
                    .map(|(label, getter)| (label.clone(), getter()))
                    .collect();
                // Clear immediately after collecting — the copies in `values`
                // are now the only live representation; the widget buffers are
                // redundant and must not outlive this point.
                clear_all();
                let remember = remember_check.is_active();
                on_submit(values, remember);
                if let Some(window) = window.upgrade() {
                    window.close();
                }
            }
        },
    ));

    // Focus first empty field, or first field
    if let Some(entry) = first_empty_entry {
        entry.grab_focus();
    }

    window.set_child(Some(&vbox));
    window
}
