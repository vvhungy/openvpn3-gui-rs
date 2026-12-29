//! Reacts to the network changing while a VPN is up.
//!
//! GLib reports a change several times, and also those we make to our own routing
//! table. So nothing is decided here: once it has been quiet for a moment, the helper
//! is asked to compare. The stats poller asks as well, for changes that aren't reported.
//!
//! No testable pure surface: a signal handler and a timer.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gtk4::gio;
use gtk4::gio::prelude::NetworkMonitorExt;

use crate::tray::VpnTray;

/// A change of Wi-Fi took about 0.6 s here from the first signal to the last, and the
/// IPv6 address came a second later.
const QUIET: Duration = Duration::from_secs(2);

/// Whether the network has just changed and what follows from it is still to come.
static SETTLING: AtomicBool = AtomicBool::new(false);

/// Whether the network is changing right now: what is read may be only half of the
/// new one, e.g. without its IPv6.
pub(super) fn is_settling() -> bool {
    SETTLING.load(Ordering::Relaxed)
}

/// Watch the network for as long as the app runs.
pub(super) fn setup(tray: &ksni::blocking::Handle<VpnTray>) {
    let tray = tray.clone();
    let latest = Rc::new(Cell::new(0u64));
    gio::NetworkMonitor::default().connect_network_changed(move |_, _| {
        let this = latest.get().wrapping_add(1);
        latest.set(this);
        SETTLING.store(true, Ordering::Relaxed);
        let (tray, latest) = (tray.clone(), Rc::clone(&latest));
        glib::spawn_future_local(async move {
            glib::timeout_future(QUIET).await;
            // Otherwise a later one takes care of it.
            if latest.get() == this {
                SETTLING.store(false, Ordering::Relaxed);
                super::bypass_apply::refresh_bypass(&tray).await;
            }
        });
    });
}
