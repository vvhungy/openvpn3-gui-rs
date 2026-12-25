//! GTK construction + live-tail wiring extracted from the log-viewer builder.
//!
//! `build_log_viewer` (in `super`) owns the window lifecycle, layout, and
//! close/cancel handlers; the two cohesive chunks here — initial tab/notebook
//! construction and the D-Bus `Log` signal live-tail loop — were split out so
//! the parent fn reads as window assembly rather than a 290-line wall. No pure
//! decision logic lives here (that stays in `super` + the `filter`/`format`
//! submodules, where it is unit-tested); this file is GTK + async wiring only.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use futures::channel::oneshot;
use futures::{FutureExt, StreamExt};
use gtk4::prelude::*;
use tracing::warn;
use zbus::MessageStream;
use zbus::message::Type as MessageType;

use super::filter::{LoweredQuery, passes_filter};
use super::format::format_log_line;
use super::{
    MAX_TAB_ENTRIES, TabState, already_shown, build_path_map, create_tab_for_config,
    drain_count_for, merge_config_names, rebuild_buffer,
};
use crate::app::log_buffer;

/// Build the notebook populated with one tab per known config name (active
/// sessions ∪ buffered logs), plus the shared mutable maps the live-tail loop
/// mutates: the `tabs` registry, the session-path → config-name reverse lookup,
/// and the "no sessions" placeholder page number (if any).
/// One `#[allow]`: the return is a widget + three shared mutable maps the
/// live-tail loop mutates. Spelled out rather than a struct because each field
/// has a distinct lifetime/owner and a wrapper type would obscure that the
/// maps are handed straight to `run_live_tail`. Mirrors the two existing
/// documented `type_complexity` allows in `dbus/killswitch.rs`.
#[allow(clippy::type_complexity)]
pub(super) fn build_tabs(
    tray: &ksni::blocking::Handle<crate::tray::VpnTray>,
) -> (
    gtk4::Notebook,
    Rc<RefCell<HashMap<String, TabState>>>,
    Rc<RefCell<HashMap<String, String>>>,
    Rc<RefCell<Option<u32>>>,
) {
    let notebook = gtk4::Notebook::builder()
        .vexpand(true)
        .hexpand(true)
        .build();

    // Build a set of config names from both active sessions and buffered logs
    let active_names: Vec<String> = tray
        .update(|t| {
            let mut names: Vec<String> =
                t.sessions.values().map(|s| s.config_name.clone()).collect();
            names.sort();
            names.dedup();
            names
        })
        .unwrap_or_default();

    let buffered_names: Vec<String> = {
        let buffered = log_buffer::sessions_with_logs();
        let mut names: Vec<String> = buffered.iter().map(|(_, cn)| cn.clone()).collect();
        names.sort();
        names.dedup();
        names
    };

    // Merge and deduplicate
    let all_names = merge_config_names(&active_names, &buffered_names);

    // session_path → config_name reverse lookup for live-tail routing.
    // Built from tray + buffer pairs by the pure `build_path_map`.
    let tray_pairs: Vec<(String, String)> = tray
        .update(|t| {
            t.sessions
                .values()
                .map(|s| (s.session_path.clone(), s.config_name.clone()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let path_to_name: Rc<RefCell<HashMap<String, String>>> = Rc::new(RefCell::new(build_path_map(
        &tray_pairs,
        &log_buffer::sessions_with_logs(),
    )));

    // Tabs keyed by config_name
    let tabs: Rc<RefCell<HashMap<String, TabState>>> = Rc::new(RefCell::new(HashMap::new()));

    let placeholder_page: Rc<RefCell<Option<u32>>> = Rc::new(RefCell::new(None));

    if all_names.is_empty() {
        let label = gtk4::Label::new(Some("No VPN sessions to show logs for."));
        label.set_margin_top(24);
        label.set_margin_bottom(24);
        let page_num = notebook.append_page(&label, Some(&gtk4::Label::new(Some("No Sessions"))));
        *placeholder_page.borrow_mut() = Some(page_num);
    } else {
        for config_name in &all_names {
            let tab = create_tab_for_config(config_name);
            notebook.append_page(&tab.page, Some(&gtk4::Label::new(Some(config_name))));
            tabs.borrow_mut().insert(config_name.clone(), tab);
        }
    }

    (notebook, tabs, path_to_name, placeholder_page)
}

const LOG_MATCH_RULE: &str = "type='signal',interface='net.openvpn.v3.backends',member='Log'";

async fn call_bus(dbus: &zbus::Connection, method: &str) -> bool {
    dbus.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        method,
        &LOG_MATCH_RULE,
    )
    .await
    .is_ok()
}

/// Ask the bus for `Log` signals. Runs alongside the live tail, not before it:
/// the connection stalls if an open stream isn't drained while a reply is
/// awaited.
pub(super) fn add_log_match(dbus: &zbus::Connection) -> glib::JoinHandle<bool> {
    let dbus = dbus.clone();
    glib::spawn_future_local(async move {
        let subscribed = call_bus(&dbus, "AddMatch").await;
        if !subscribed {
            warn!("Log viewer: could not subscribe to Log signals");
        }
        subscribed
    })
}

/// Undo [`add_log_match`], once the live tail's stream is gone. Only if it
/// succeeded: the log buffer relies on an identical rule.
pub(super) async fn remove_log_match(dbus: &zbus::Connection, subscribed: glib::JoinHandle<bool>) {
    if subscribed.await.unwrap_or(false) {
        call_bus(dbus, "RemoveMatch").await;
    }
}

/// Live-tail `Log` signals from the OpenVPN3 backend, routing each line to the
/// tab for its config name (creating one on first sighting, evicting the
/// placeholder if present). `stream` must have been opened before the history in
/// `tabs` was read. Runs until `cancel_rx` fires or the stream ends. Spawned on the GTK main loop by the
/// caller via `glib::spawn_future_local`.
pub(super) async fn run_live_tail(
    stream: MessageStream,
    tray: ksni::blocking::Handle<crate::tray::VpnTray>,
    notebook_rc: gtk4::Notebook,
    tabs: Rc<RefCell<HashMap<String, TabState>>>,
    path_to_name: Rc<RefCell<HashMap<String, String>>>,
    placeholder_page: Rc<RefCell<Option<u32>>>,
    cancel_rx: oneshot::Receiver<()>,
) {
    let mut stream = stream.fuse();
    let mut cancel = cancel_rx.fuse();

    loop {
        futures::select! {
            msg_result = stream.next() => {
                let msg = match msg_result {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => {
                        warn!("Log viewer stream error: {}", e);
                        continue;
                    }
                    None => break,
                };

                if msg.message_type() != MessageType::Signal {
                    continue;
                }
                let header = msg.header();
                if header.interface().map(|i| i.as_str())
                    != Some("net.openvpn.v3.backends")
                {
                    continue;
                }
                if header.member().map(|m| m.as_str()) != Some("Log") {
                    continue;
                }

                let session_path = header
                    .path()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_default();

                if let Ok((_group, category, message)) =
                    msg.body().deserialize::<(u32, u32, &str)>()
                {
                    let timestamp = chrono::Local::now().time();
                    let line = format_log_line(&timestamp, category, message);

                    // Resolve config_name from session_path
                    let known = path_to_name.borrow().get(&session_path).cloned();
                    let config_name = known.unwrap_or_else(|| {
                        let found = tray
                            .update(|t| {
                                t.sessions
                                    .get(&session_path)
                                    .map(|s| s.config_name.clone())
                            })
                            .flatten()
                            .filter(|name| name != crate::tray::FALLBACK_NAME);
                        match found {
                            Some(name) => {
                                path_to_name
                                    .borrow_mut()
                                    .insert(session_path.clone(), name.clone());
                                name
                            }
                            // Not remembered: a new session can log before the
                            // tray knows its name.
                            None => crate::tray::FALLBACK_NAME.to_string(),
                        }
                    });

                    // Find or create tab by config_name
                    let mut tabs_map = tabs.borrow_mut();
                    if !tabs_map.contains_key(&config_name) {
                        if let Some(page_num) = placeholder_page.borrow_mut().take() {
                            notebook_rc.remove_page(Some(page_num));
                        }
                        let tab = create_tab_for_config(&config_name);
                        notebook_rc.append_page(
                            &tab.page,
                            Some(&gtk4::Label::new(Some(&config_name))),
                        );
                        tabs_map.insert(config_name.clone(), tab);
                    }

                    let seq = msg.recv_position();
                    // Its own statement, so the borrow ends before the
                    // `borrow_mut` below.
                    let shown = tabs_map
                        .get(&config_name)
                        .is_some_and(|tab| already_shown(&tab.entries.borrow(), seq));
                    if shown {
                        continue;
                    }
                    if let Some(tab) = tabs_map.get(&config_name) {
                        let entry = log_buffer::LogEntry {
                            seq,
                            timestamp,
                            session_path: session_path.clone(),
                            config_name: config_name.clone(),
                            category,
                            message: message.to_string(),
                        };
                        // Cap the per-tab mirror (#2, T4): once full, drain
                        // the oldest 10% (mirrors the global buffer) so a
                        // verbose session can't grow RSS while the viewer is
                        // open. Scoped borrow so the rebuild below can take
                        // a fresh immutable borrow.
                        let evicted = {
                            let mut entries = tab.entries.borrow_mut();
                            entries.push(entry.clone());
                            match drain_count_for(entries.len(), MAX_TAB_ENTRIES) {
                                Some(count) => {
                                    entries.drain(..count);
                                    true
                                }
                                None => false,
                            }
                        };
                        let search = tab.search_text.borrow();
                        let query = LoweredQuery::new(&search);
                        let level_min = *tab.level_min.borrow();
                        let visible = passes_filter(&entry, &query, level_min);
                        if evicted {
                            // The TextBuffer still holds the evicted lines;
                            // re-render from the capped model so the view
                            // and the vec agree.
                            let entries_ref = tab.entries.borrow();
                            rebuild_buffer(&tab.buffer, &entries_ref, &search, level_min);
                        }
                        if visible {
                            if !evicted {
                                let mut end_iter = tab.buffer.end_iter();
                                tab.buffer.insert(&mut end_iter, &line);
                            }
                            tab.text_view.scroll_mark_onscreen(&tab.end_mark);
                            tab.export_btn.set_sensitive(true);
                        }
                    }
                }
            }
            _ = cancel => break,
        }
    }
}
