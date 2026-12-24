//! Tabbed VPN log viewer window
//!
//! One "View Logs" entry opens a window with one tab per VPN profile.
//! Multiple session attempts for the same profile all feed into the same tab.
//! Logs are populated from the global `LogBuffer` (history) and then live-
//! tailed via a D-Bus `Log` signal subscription.
//!
//! Pure decision logic — tab-name merge, session-path routing, per-tab
//! eviction, and the filtered buffer-text build — is extracted into free
//! functions with their own unit tests (see `mod tests` below). The `format`
//! and `filter` submodules own their own pure surface + tests. The rest of
//! this file is GTK widget builder + async D-Bus stream wiring.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use futures::channel::oneshot;
use gtk4::prelude::*;
use gtk4::{ScrolledWindow, TextView, Window};

use crate::app::log_buffer;
use crate::settings::Settings;

mod export;
mod filter;
mod format;
mod viewer;

use export::show_export_dialog;
use filter::{LoweredQuery, any_passes_filter, level_index_to_min, passes_filter};
use format::format_log_line;

/// Per-tab entry cap (#2, T4). The global `LOG_BUFFER` is bounded, but each
/// open tab mirrors its slice into its own `entries` vec and live-tails new
/// Log signals — without a cap a verbose session made RSS climb for as long
/// as the viewer stayed open. Matches the global bound; eviction mirrors the
/// global buffer's drain-10% style so we don't rebuild on every line.
const MAX_TAB_ENTRIES: usize = 5000;

/// Per-tab state. Holds the full unfiltered entry vec so search/level
/// changes can rebuild the visible buffer without re-fetching from the
/// global log buffer. `level_min` is 0 (all), 5 (warn+), or 6 (error).
struct TabState {
    buffer: gtk4::TextBuffer,
    end_mark: gtk4::TextMark,
    text_view: TextView,
    page: gtk4::Box,
    entries: Rc<RefCell<Vec<log_buffer::LogEntry>>>,
    search_text: Rc<RefCell<String>>,
    level_min: Rc<RefCell<u32>>,
    export_btn: gtk4::Button,
}

/// Pure core of [`rebuild_buffer`]: the filtered, formatted text for a buffer
/// view. Extracted so the filter+format decision (which lines survive the
/// search/level gates and how they render) is unit-testable without GTK.
fn filtered_text(entries: &[log_buffer::LogEntry], search: &str, level_min: u32) -> String {
    let mut text = String::new();
    // Lower the search once per rebuild, not once per entry (passes_filter runs
    // inside the loop). The level gate is unaffected by casing.
    let query = LoweredQuery::new(search);
    for e in entries {
        if passes_filter(e, &query, level_min) {
            text.push_str(&format_log_line(&e.timestamp, e.category, &e.message));
        }
    }
    text
}

/// Merge the config-name lists from active tray sessions and the global log
/// buffer into one sorted, de-duplicated list — the set of tabs to show.
/// Pure so the merge/dedup (and the empty → no-tabs case) is unit-testable.
fn merge_config_names(active: &[String], buffered: &[String]) -> Vec<String> {
    let mut all: Vec<String> = active.to_vec();
    all.extend_from_slice(buffered);
    all.sort();
    all.dedup();
    all
}

/// Build the session_path → config_name reverse-lookup used to route live Log
/// signals to the right tab. Both sources are collected from side effects
/// (tray + global buffer); the *merge* is pure. Tray pairs are inserted first,
/// then buffered overwrite on key collision — matching the pre-extraction
/// order, where an active session's name was the first write but a buffered
/// entry could replace it. Placeholder names are left out so those sessions are
/// looked up again once the tray knows them.
fn build_path_map(
    tray_pairs: &[(String, String)],
    buffered_pairs: &[(String, String)],
) -> HashMap<String, String> {
    tray_pairs
        .iter()
        .chain(buffered_pairs)
        .filter(|(_, name)| name != crate::tray::FALLBACK_NAME)
        .cloned()
        .collect()
}

/// Per-tab mirror eviction decision. Once a tab exceeds `max` entries, return
/// the count of oldest entries to drop (10% of `max`, capped at the live
/// length); otherwise `None`. Extracted from the live-tail handler so the
/// boundary arithmetic is unit-testable at `MAX_TAB_ENTRIES`.
fn drain_count_for(len: usize, max: usize) -> Option<usize> {
    if len > max {
        Some((max / 10).min(len))
    } else {
        None
    }
}

/// Whether the entry at `seq` is already in a tab: history and the live stream
/// overlap. Entries are in arrival order, so comparing with the last is enough.
fn already_shown(entries: &[log_buffer::LogEntry], seq: zbus::message::Sequence) -> bool {
    entries.last().is_some_and(|last| last.seq >= seq)
}

/// Rebuild the visible TextBuffer from the unfiltered entries vec by
/// re-applying the current filter. Called on search/level change.
fn rebuild_buffer(
    buffer: &gtk4::TextBuffer,
    entries: &[log_buffer::LogEntry],
    search: &str,
    level_min: u32,
) {
    buffer.set_text(&filtered_text(entries, search, level_min));
}

/// Show the tabbed log viewer window.
///
/// One tab per config name. All sessions for the same profile feed into
/// the same tab. History comes from `LogBuffer`, then live-tails new entries.
pub fn show_log_viewer(
    parent: Option<&gtk4::Window>,
    tray: &ksni::blocking::Handle<crate::tray::VpnTray>,
    dbus: &zbus::Connection,
) {
    let parent = parent.cloned();
    let tray = tray.clone();
    let dbus = dbus.clone();
    crate::dialogs::singleton::present_global("log_viewer", move || {
        build_log_viewer(parent.as_ref(), &tray, &dbus)
    });
}

fn build_log_viewer(
    parent: Option<&gtk4::Window>,
    tray: &ksni::blocking::Handle<crate::tray::VpnTray>,
    dbus: &zbus::Connection,
) -> gtk4::Window {
    let settings = Settings::new();
    let window = Window::builder()
        .title("VPN Logs")
        .modal(false)
        .default_width(settings.logs_window_width())
        .default_height(settings.logs_window_height())
        .build();

    if let Some(p) = parent {
        window.set_transient_for(Some(p));
    }

    // Open the live stream before reading the history, so nothing logged in
    // between is lost; `already_shown` drops what both deliver.
    let log_stream = zbus::MessageStream::from(dbus);
    let (notebook, tabs, path_to_name, placeholder_page) = viewer::build_tabs(tray);

    // Main layout: notebook + close button
    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    vbox.append(&notebook);

    let notif_note = gtk4::Label::new(Some(
        "Opening this window may suppress notifications on some desktop environments.",
    ));
    notif_note.add_css_class("dim-label");
    let notif_icon = gtk4::Image::from_icon_name("dialog-information-symbolic");
    let notif_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    notif_box.set_margin_top(4);
    notif_box.set_margin_start(8);
    notif_box.set_halign(gtk4::Align::Start);
    notif_box.append(&notif_icon);
    notif_box.append(&notif_note);
    vbox.append(&notif_box);

    let close_btn = gtk4::Button::with_label("Close");
    let btn_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    btn_box.set_halign(gtk4::Align::End);
    btn_box.set_margin_top(8);
    btn_box.set_margin_bottom(8);
    btn_box.set_margin_end(8);
    btn_box.append(&close_btn);
    vbox.append(&btn_box);

    window.set_child(Some(&vbox));

    // Cancellation
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let cancel_tx = Rc::new(RefCell::new(Some(cancel_tx)));

    let cancel_for_btn = cancel_tx.clone();
    let win_for_btn = window.clone();
    close_btn.connect_clicked(move |_| {
        if let Some(tx) = cancel_for_btn.borrow_mut().take() {
            let _ = tx.send(());
        }
        win_for_btn.close();
    });

    let cancel_for_close = cancel_tx;
    let settings_for_close = settings.clone();
    window.connect_close_request(move |w| {
        if let Some(tx) = cancel_for_close.borrow_mut().take() {
            let _ = tx.send(());
        }
        let (width, height) = (w.width(), w.height());
        if width > 0 && height > 0 {
            settings_for_close.set_logs_window_width(width);
            settings_for_close.set_logs_window_height(height);
        }
        glib::Propagation::Proceed
    });

    // Live-tail subscription: route `Log` signals to per-config tabs until the
    // window closes (cancel_rx) or the stream ends. See `viewer::run_live_tail`.
    let subscribed = viewer::add_log_match(dbus);
    let live_tail = viewer::run_live_tail(
        log_stream,
        tray.clone(),
        notebook,
        tabs,
        path_to_name,
        placeholder_page,
        cancel_rx,
    );
    let dbus = dbus.clone();
    glib::spawn_future_local(async move {
        live_tail.await;
        viewer::remove_log_match(&dbus, subscribed).await;
    });

    window
}

/// Create a tab for a config name, populated with all buffered history
/// across all session paths for that config. Tab layout is a vertical
/// box: filter strip on top (search + level dropdown + copy button),
/// scrolled log area below. Filter state is per-tab and independent.
fn create_tab_for_config(config_name: &str) -> TabState {
    let buffer = gtk4::TextBuffer::new(None);

    let buffered_sessions = log_buffer::sessions_with_logs();
    let relevant_paths: Vec<&str> = buffered_sessions
        .iter()
        .filter(|(_, cn)| cn == config_name)
        .map(|(sp, _)| sp.as_str())
        .collect();

    let all_entries = log_buffer::entries_for_sessions(&relevant_paths);

    let entries = Rc::new(RefCell::new(all_entries));
    let search_text = Rc::new(RefCell::new(String::new()));
    let level_min = Rc::new(RefCell::new(0u32));

    // Initial buffer paint — empty filter shows everything; if no history
    // yet, show a listener hint so the tab isn't blank on first open.
    if entries.borrow().is_empty() {
        let header = format!("Listening for log messages from '{}'...\n", config_name);
        buffer.set_text(&header);
    } else {
        rebuild_buffer(&buffer, &entries.borrow(), "", 0);
    }

    let text_view = TextView::builder()
        .buffer(&buffer)
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .wrap_mode(gtk4::WrapMode::WordChar)
        .margin_top(8)
        .margin_bottom(8)
        .margin_start(8)
        .margin_end(8)
        .build();

    let end_mark = buffer.create_mark(Some("log-end"), &buffer.end_iter(), false);

    let scrolled = ScrolledWindow::builder()
        .vexpand(true)
        .hexpand(true)
        .child(&text_view)
        .build();

    text_view.scroll_mark_onscreen(&end_mark);

    // --- Filter strip widgets ---
    let search_entry = gtk4::Entry::builder()
        .placeholder_text("Search log…")
        .hexpand(true)
        .build();

    let level_model = gtk4::StringList::new(&["All levels", "Warn and above", "Error only"]);
    let level_dropdown = gtk4::DropDown::builder().model(&level_model).build();

    let copy_btn = gtk4::Button::builder()
        .label("Copy")
        .tooltip_text("Copy visible (filtered) log to clipboard")
        .build();

    let export_btn = gtk4::Button::builder()
        .label("Export…")
        .tooltip_text("Save visible (filtered) log entries to a file")
        .sensitive(!entries.borrow().is_empty())
        .build();

    let strip = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    strip.set_margin_top(6);
    strip.set_margin_bottom(6);
    strip.set_margin_start(8);
    strip.set_margin_end(8);
    strip.append(&search_entry);
    strip.append(&level_dropdown);
    strip.append(&copy_btn);
    strip.append(&export_btn);

    // --- Wire filter signals ---
    {
        let entries = Rc::clone(&entries);
        let search_text = Rc::clone(&search_text);
        let level_min = Rc::clone(&level_min);
        let buffer = buffer.clone();
        let text_view = text_view.clone();
        let end_mark = end_mark.clone();
        let export_btn = export_btn.clone();
        search_entry.connect_changed(move |e| {
            *search_text.borrow_mut() = e.text().to_string();
            rebuild_buffer(
                &buffer,
                &entries.borrow(),
                &search_text.borrow(),
                *level_min.borrow(),
            );
            text_view.scroll_mark_onscreen(&end_mark);
            export_btn.set_sensitive(any_passes_filter(
                &entries.borrow(),
                &search_text.borrow(),
                *level_min.borrow(),
            ));
        });
    }

    {
        let entries = Rc::clone(&entries);
        let search_text = Rc::clone(&search_text);
        let level_min = Rc::clone(&level_min);
        let buffer = buffer.clone();
        let text_view = text_view.clone();
        let end_mark = end_mark.clone();
        let export_btn = export_btn.clone();
        level_dropdown.connect_selected_notify(move |dd| {
            *level_min.borrow_mut() = level_index_to_min(dd.selected());
            rebuild_buffer(
                &buffer,
                &entries.borrow(),
                &search_text.borrow(),
                *level_min.borrow(),
            );
            text_view.scroll_mark_onscreen(&end_mark);
            export_btn.set_sensitive(any_passes_filter(
                &entries.borrow(),
                &search_text.borrow(),
                *level_min.borrow(),
            ));
        });
    }

    {
        let buffer = buffer.clone();
        let text_view = text_view.clone();
        copy_btn.connect_clicked(move |_| {
            let text = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false);
            text_view.clipboard().set_text(&text);
        });
    }

    {
        let entries = Rc::clone(&entries);
        let search_text = Rc::clone(&search_text);
        let level_min = Rc::clone(&level_min);
        let config_name_owned = config_name.to_string();
        export_btn.connect_clicked(move |btn| {
            let parent = btn.root().and_then(|r| r.downcast::<gtk4::Window>().ok());
            let query = LoweredQuery::new(&search_text.borrow());
            let level = *level_min.borrow();
            let visible: Vec<log_buffer::LogEntry> = entries
                .borrow()
                .iter()
                .filter(|e| passes_filter(e, &query, level))
                .cloned()
                .collect();
            if visible.is_empty() {
                return;
            }
            show_export_dialog(parent.as_ref(), config_name_owned.clone(), visible);
        });
    }

    let page = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    page.append(&strip);
    page.append(&scrolled);

    TabState {
        buffer,
        end_mark,
        text_view,
        page,
        entries,
        search_text,
        level_min,
        export_btn,
    }
}

#[cfg(test)]
mod tests {
    use super::already_shown;
    use super::{build_path_map, drain_count_for, filtered_text, merge_config_names};
    use crate::app::log_buffer;

    fn entry(category: u32, message: &str) -> log_buffer::LogEntry {
        log_buffer::LogEntry {
            seq: Default::default(),
            timestamp: chrono::NaiveTime::from_hms_opt(0, 0, 0).unwrap(),
            session_path: String::new(),
            config_name: String::new(),
            category,
            message: message.to_string(),
        }
    }

    // ---- filtered_text (pure core of rebuild_buffer) ----

    #[test]
    fn filtered_text_empty_entries_is_empty() {
        // Empty/default state (I5): no history → no visible text.
        assert_eq!(filtered_text(&[], "", 0), "");
    }

    #[test]
    fn filtered_text_level_gate_drops_below_threshold() {
        let entries = [entry(6, "boom"), entry(3, "just-info")];
        // level_min 5 = warn+ → only the category-6 line survives.
        let out = filtered_text(&entries, "", 5);
        assert!(out.contains("boom"), "error line kept");
        assert!(!out.contains("just-info"), "below-threshold line dropped");
    }

    #[test]
    fn filtered_text_level_zero_keeps_all() {
        let entries = [entry(6, "boom"), entry(3, "just-info")];
        let out = filtered_text(&entries, "", 0);
        assert!(out.contains("boom") && out.contains("just-info"));
    }

    #[test]
    fn filtered_text_search_gate_is_substring_case_insensitive() {
        let entries = [entry(6, "Connection reset"), entry(3, "all good")];
        let out = filtered_text(&entries, "CONNECTION", 0);
        assert!(out.contains("Connection reset"));
        assert!(!out.contains("all good"));
    }

    // ---- merge_config_names (tab set) ----

    #[test]
    fn merge_config_names_both_empty_is_empty() {
        // Empty/default state (I5): no sessions + no buffered logs → no tabs,
        // which drives the "No Sessions" placeholder.
        assert!(merge_config_names(&[], &[]).is_empty());
    }

    #[test]
    fn entry_from_history_is_not_shown_twice() {
        let seq = zbus::message::Sequence::default();
        assert!(!already_shown(&[], seq));
        assert!(already_shown(&[entry(4, "same signal")], seq));
    }

    #[test]
    fn path_map_leaves_out_placeholder_names() {
        // A session that logged before the tray knew it is looked up again.
        let buffered = [
            ("/s/1".to_string(), crate::tray::FALLBACK_NAME.to_string()),
            ("/s/2".to_string(), "Work".to_string()),
        ];
        let map = build_path_map(&[], &buffered);
        assert_eq!(map.get("/s/1"), None);
        assert_eq!(map.get("/s/2").map(String::as_str), Some("Work"));
    }

    #[test]
    fn placeholder_name_does_not_replace_a_known_one() {
        let tray = [("/s/1".to_string(), "Work".to_string())];
        let buffered = [("/s/1".to_string(), crate::tray::FALLBACK_NAME.to_string())];
        assert_eq!(build_path_map(&tray, &buffered)["/s/1"], "Work");
    }

    #[test]
    fn merge_config_names_dedups_overlap() {
        let active = vec!["work".to_string(), "home".to_string()];
        let buffered = vec!["home".to_string(), "guest".to_string()];
        assert_eq!(
            merge_config_names(&active, &buffered),
            vec!["guest".to_string(), "home".to_string(), "work".to_string()]
        );
    }

    #[test]
    fn merge_config_names_one_side_empty() {
        let active = vec!["only".to_string()];
        assert_eq!(merge_config_names(&active, &[]), vec!["only".to_string()]);
        assert_eq!(merge_config_names(&[], &active), vec!["only".to_string()]);
    }

    // ---- build_path_map (session_path → config_name routing) ----

    #[test]
    fn build_path_map_merges_both_sources() {
        let tray = vec![("/p1".to_string(), "A".to_string())];
        let buffered = vec![("/p2".to_string(), "B".to_string())];
        let map = build_path_map(&tray, &buffered);
        assert_eq!(map.get("/p1"), Some(&"A".to_string()));
        assert_eq!(map.get("/p2"), Some(&"B".to_string()));
    }

    #[test]
    fn build_path_map_buffered_overwrites_tray_on_collision() {
        // Preserves pre-extraction order: tray inserted first, buffered second,
        // so a buffered entry wins on a shared path key.
        let tray = vec![("/shared".to_string(), "tray-name".to_string())];
        let buffered = vec![("/shared".to_string(), "buffered-name".to_string())];
        let map = build_path_map(&tray, &buffered);
        assert_eq!(map.get("/shared"), Some(&"buffered-name".to_string()));
    }

    #[test]
    fn build_path_map_empty_is_empty() {
        assert!(build_path_map(&[], &[]).is_empty());
    }

    // ---- drain_count_for (per-tab eviction at MAX_TAB_ENTRIES) ----

    #[test]
    fn drain_count_none_at_or_below_cap() {
        assert_eq!(drain_count_for(5000, 5000), None);
        assert_eq!(drain_count_for(0, 5000), None);
        assert_eq!(drain_count_for(4999, 5000), None);
    }

    #[test]
    fn drain_count_some_just_over_cap_drops_ten_percent() {
        // 5001 > 5000 → drain 10% of cap = 500.
        assert_eq!(drain_count_for(5001, 5000), Some(500));
    }

    #[test]
    fn drain_count_ten_percent_of_cap() {
        // cap 10, one over → drop 1 (10/10).
        assert_eq!(drain_count_for(11, 10), Some(1));
    }

    #[test]
    fn drain_count_degenerate_zero_cap_with_one_over() {
        // cap 1, len 2: 1/10 = 0 (integer division), min(0, 2) = 0. The guard
        // trips but drains nothing — degenerate, only reachable with a sub-10
        // cap which the real MAX_TAB_ENTRIES never is. Documents the floor.
        assert_eq!(drain_count_for(2, 1), Some(0));
    }

    #[test]
    fn drain_count_zero_max_is_degenerate_none() {
        // A zero cap with zero entries never trips `len > max`, so no eviction.
        assert_eq!(drain_count_for(0, 0), None);
    }
}
