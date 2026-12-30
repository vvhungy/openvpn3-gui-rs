//! "VPN Disconnected" or "VPN Not Connected" window: Reconnect, or lift the kill-switch
//! block.
//!
//! Opened from the notification that asks the same. Desktops may fold its
//! buttons away or drop it; this window depends on neither.
//!
//! No testable pure surface — GTK widget builder.

use gtk4::prelude::*;
use gtk4::{Box as GtkBox, Label, Orientation};

use super::layout::{CONTENT_MARGIN, make_button_row};
use crate::tray::{ActionSender, NoVpn, TrayAction};

const WINDOW_KEY_PREFIX: &str = "drop-";

fn window_key(config_path: &str) -> String {
    format!("{WINDOW_KEY_PREFIX}{config_path}")
}

/// Ask what to do about the missing VPN `config_name`. Closing the window decides
/// nothing. `blocked`: the kill-switch is holding back all traffic.
pub fn show_drop_dialog(
    parent: Option<&gtk4::Window>,
    config_path: &str,
    config_name: &str,
    why: NoVpn,
    blocked: bool,
    action_tx: ActionSender,
) {
    let parent = parent.cloned();
    let (path, name) = (config_path.to_string(), config_name.to_string());
    super::singleton::present_keyed_system(&window_key(config_path), move || {
        build_drop_window(parent.as_ref(), path, &name, why, blocked, action_tx)
    });
}

/// Withdraw the question about `config_path`, notification and window: it is
/// connected again.
pub fn close_drop_prompts(config_path: &str) {
    super::notification::withdraw_reconnect_notification(config_path);
    super::singleton::dismiss_keyed(&window_key(config_path));
}

/// Withdraw the question about every lost VPN: the block they mention is lifted, or has
/// stopped working.
pub fn close_all_drop_prompts() {
    super::notification::withdraw_all_reconnect_notifications();
    super::singleton::dismiss_with_prefix(WINDOW_KEY_PREFIX);
}

fn build_drop_window(
    parent: Option<&gtk4::Window>,
    config_path: String,
    config_name: &str,
    why: NoVpn,
    blocked: bool,
    action_tx: ActionSender,
) -> gtk4::Window {
    // Not modal: a modal window would capture the tray menu's other actions.
    let window = gtk4::Window::builder()
        .title(match why {
            NoVpn::Lost => "VPN Disconnected",
            NoVpn::NotConnected | NoVpn::GivenUp => "VPN Not Connected",
        })
        .default_width(400)
        .resizable(false)
        .build();
    if let Some(p) = parent {
        window.set_transient_for(Some(p));
    }

    let what = match (why, blocked) {
        (NoVpn::Lost, true) => "was lost",
        (NoVpn::Lost, false) => "disconnected unexpectedly",
        (NoVpn::NotConnected | NoVpn::GivenUp, _) => "could not be connected",
    };
    let (text, release_label) = if blocked {
        (
            format!("'{config_name}' {what}. The kill-switch is blocking all traffic."),
            "Unblock Internet",
        )
    } else {
        (format!("'{config_name}' {what}."), "Dismiss")
    };

    let vbox = GtkBox::new(Orientation::Vertical, 0);
    let label = Label::builder()
        .label(text)
        .halign(gtk4::Align::Start)
        .xalign(0.0)
        .margin_top(CONTENT_MARGIN)
        .margin_bottom(CONTENT_MARGIN)
        .margin_start(CONTENT_MARGIN)
        .margin_end(CONTENT_MARGIN)
        .wrap(true)
        .build();
    vbox.append(&label);

    let send_and_close = |action: TrayAction| {
        // Weak: the window owns the button, so it would keep itself alive.
        let (window, action_tx) = (window.downgrade(), action_tx.clone());
        move || {
            let _ = action_tx.unbounded_send(action.clone());
            if let Some(window) = window.upgrade() {
                window.close();
            }
        }
    };
    vbox.append(&make_button_row(
        release_label,
        "Reconnect",
        send_and_close(TrayAction::DismissDrop(Some(config_path.clone()))),
        send_and_close(TrayAction::Connect(config_path)),
    ));

    window.set_child(Some(&vbox));
    window
}
