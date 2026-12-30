//! Reacts to the network changing while a VPN is up.
//!
//! GLib reports a change several times, and also those we make to our own routing
//! table. So only once it has been quiet for a moment:
//! - a VPN whose way out is gone ([`Uplinks`]) is restarted, if the user wants that.
//!   OpenVPN 3 reaches its server by a route through the router it started with, and
//!   notices only by a timeout that this one is gone;
//! - the helper is asked to compare the split-tunnel routes, and renews them if
//!   needed.
//!
//! The stats poller does the same, for changes that aren't reported.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gtk4::gio;
use gtk4::gio::prelude::NetworkMonitorExt;
use tracing::{info, warn};

use crate::tray::{SessionInfo, VpnTray};

/// A change of Wi-Fi took about 0.6 s here from the first signal to the last, and the
/// IPv6 address came a second later.
const QUIET: Duration = Duration::from_secs(2);

/// The kernel's list of IPv4 routes. A network with IPv6 only counts as none.
const ROUTES: &str = "/proc/net/route";

/// Where a default route leads outside of any VPN: interface and router.
type Uplink = (String, String);

/// Follows the default routes, to tell which VPN has lost the one it came up with.
///
/// Only a loss counts. Which one is preferred can change while all of them work: a
/// cable is plugged in, or NetworkManager raises the metric of one whose connectivity
/// check the kill-switch blocks. A VPN stays with the one it has then.
///
/// Limit: that is taken to be the one preferred when it became connected (or when the
/// app started). If another came up during its sign-in, that is the wrong one, until
/// the next reconnect.
#[derive(Default)]
struct Uplinks {
    /// Those there are, the preferred one first.
    here: Vec<Uplink>,
    /// Which one was preferred from when on. Grows by one short entry with every change.
    preferred: Vec<(Instant, Option<Uplink>)>,
    /// Those that went away, until that has been dealt with. Also if they are back: the
    /// same router may be another network, and even in the same one the VPN's route to
    /// its server is gone.
    lost: Vec<(Uplink, Instant)>,
}

impl Uplinks {
    fn saw(&mut self, uplinks: Vec<Uplink>, at: Instant) {
        let before = std::mem::replace(&mut self.here, uplinks);
        let gone = before.into_iter().filter(|up| !self.here.contains(up));
        self.lost.extend(gone.map(|up| (up, at)));
        let first = self.here.first();
        if self
            .preferred
            .last()
            .is_none_or(|(_, up)| up.as_ref() != first)
        {
            self.preferred.push((at, first.cloned()));
        }
    }

    /// The losses to deal with now. While there is no network they have to wait.
    fn settled(&mut self) -> Vec<(Uplink, Instant)> {
        if self.here.is_empty() {
            return vec![];
        }
        std::mem::take(&mut self.lost)
    }

    /// The one preferred at `then`; the first one known, if that was before.
    fn preferred_at(&self, then: Instant) -> Option<&Uplink> {
        let known = self.preferred.iter().rfind(|(from, _)| *from <= then);
        known.or(self.preferred.first())?.1.as_ref()
    }
}

/// The default routes in `/proc/net/route`, the one with the lowest metric first.
/// Pure (I6).
fn parse_uplinks(routes: &str, is_vpn: impl Fn(&str) -> bool) -> Vec<Uplink> {
    let defaults = routes.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [iface, target, router, _, _, _, metric, mask, ..] = fields[..] else {
            return None;
        };
        let is_default = target == "00000000" && mask == "00000000" && !is_vpn(iface);
        let metric: u32 = metric.parse().ok()?;
        is_default.then(|| (metric, (iface.to_string(), router.to_string())))
    });
    let mut defaults: Vec<_> = defaults.collect();
    defaults.sort_by_key(|(metric, _)| *metric);
    defaults.into_iter().map(|(_, uplink)| uplink).collect()
}

/// Whether the interface with this folder in `/sys/class/net` is a VPN's, or gone.
fn is_vpn_or_gone(iface: &Path) -> bool {
    // ARPHRD_NONE: tun, WireGuard and OpenVPN in the kernel. Mobile modems can have it,
    // too, but they have a device. A tap looks like Ethernet.
    let kind = std::fs::read_to_string(iface.join("type"));
    let no_link_layer = kind.is_ok_and(|kind| kind.trim() == "65534");
    !iface.exists()
        || iface.join("tun_flags").exists()
        || (no_link_layer && !iface.join("device").exists())
}

/// Take in what default routes there are now. Also just before a VPN counts as
/// connected, so that what was lost until then is dated before it.
pub(super) fn look() {
    match std::fs::read_to_string(ROUTES) {
        Ok(routes) => {
            let is_vpn = |iface: &str| is_vpn_or_gone(&Path::new("/sys/class/net").join(iface));
            let uplinks = parse_uplinks(&routes, is_vpn);
            UPLINKS.with_borrow_mut(|known| known.saw(uplinks, Instant::now()));
        }
        // Says nothing about the network (I3).
        Err(e) => warn!("Could not read {}: {}", ROUTES, e),
    }
}

/// Whether this VPN came up with an uplink that has been lost since. One that has
/// already reconnected uses the new one, and a paused one does when it is resumed.
/// Pure (I6).
fn needs_restart(session: &SessionInfo, uplinks: &Uplinks, lost: &[(Uplink, Instant)]) -> bool {
    let Some(since) = session.up_since.filter(|_| session.status.is_connected()) else {
        return false;
    };
    let used = uplinks.preferred_at(since);
    lost.iter()
        .any(|(uplink, at)| Some(uplink) == used && since < *at)
}

thread_local! {
    /// Only used on the GTK main thread.
    static UPLINKS: RefCell<Uplinks> = RefCell::default();
}

/// Whether the network has just changed and what follows from it is still to come.
static SETTLING: AtomicBool = AtomicBool::new(false);

/// Whether the network is changing right now: what is read may be only half of the
/// new one, e.g. without its IPv6.
pub(super) fn is_settling() -> bool {
    SETTLING.load(Ordering::Relaxed)
}

/// Watch the network for as long as the app runs.
pub(super) fn setup(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    let (dbus, tray) = (dbus.clone(), tray.clone());
    let latest = Rc::new(Cell::new(0u64));
    look();
    gio::NetworkMonitor::default().connect_network_changed(move |_, _| {
        // At once, or a network that is back within the quiet time goes unnoticed.
        look();
        let this = latest.get().wrapping_add(1);
        latest.set(this);
        SETTLING.store(true, Ordering::Relaxed);
        let (dbus, tray, latest) = (dbus.clone(), tray.clone(), Rc::clone(&latest));
        glib::spawn_future_local(async move {
            glib::timeout_future(QUIET).await;
            // Otherwise a later one takes care of it.
            if latest.get() == this {
                SETTLING.store(false, Ordering::Relaxed);
                check(&dbus, &tray).await;
            }
        });
    });
}

/// Do what follows from the network as it is now. Changes nothing if all is well.
pub(super) async fn check(dbus: &zbus::Connection, tray: &ksni::blocking::Handle<VpnTray>) {
    look();
    let lost = UPLINKS.with_borrow_mut(Uplinks::settled);
    if !lost.is_empty() {
        info!("A default route was lost: {:?}", lost);
        if crate::settings::Settings::new().restart_on_network_change() {
            restart_sessions(dbus, tray, &lost).await;
        }
    }
    super::bypass_apply::settle_bypass(dbus, tray, super::bypass_apply::Why::Check).await;
}

/// Restart every VPN that has `lost` its uplink. Impure (D-Bus).
async fn restart_sessions(
    dbus: &zbus::Connection,
    tray: &ksni::blocking::Handle<VpnTray>,
    lost: &[(Uplink, Instant)],
) {
    let paths: Vec<String> = tray
        .update(|t| t.sessions.keys().cloned().collect())
        .unwrap_or_default();
    for path in paths {
        // Looked at one by one: the restart before may have taken a while.
        let affected = UPLINKS.with_borrow(|uplinks| {
            tray.update(|t| {
                let session = t.sessions.get(&path)?;
                needs_restart(session, uplinks, lost).then(|| session.config_name.clone())
            })
        });
        let Some(name) = affected.flatten() else {
            continue;
        };
        info!("Restarting '{}' because the network has changed", name);
        let restarted = super::session_ops::session_action(dbus, &path, "restart")
            .await
            .or_else(|e| super::session_ops::unless_ended_on_purpose(&path, e));
        if let Err(e) = restarted {
            warn!("Could not restart '{}': {}", name, e);
            crate::dialogs::show_connection_error_notification(
                "Restart Failed",
                &format!("The network has changed, but '{name}' could not be restarted."),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::types::SessionStatus;

    // Printed by Linux 7.3 with a VPN up: it takes two halves, not the default route.
    const ROUTES_WITH_VPN: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
tun0\t00000000\t81F1280A\t0003\t0\t0\t0\t00000080\t0\t0\t0
wlp0s20f3\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlp0s20f3\t3D444576\t0100A8C0\t0007\t0\t0\t0\tFFFFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";

    fn up(iface: &str, router: &str) -> Uplink {
        (iface.into(), router.into())
    }

    #[test]
    fn the_ways_out_are_the_default_routes_outside_the_vpn() {
        let vpn = |iface: &str| iface.starts_with("tun");
        let wifi = || up("wlp0s20f3", "0100A8C0");
        assert_eq!(parse_uplinks(ROUTES_WITH_VPN, vpn), [wifi()]);
        // The half counts for nothing, even if it isn't known for a VPN's.
        assert_eq!(parse_uplinks(ROUTES_WITH_VPN, |_| false), [wifi()]);
        // Cable is preferred by its metric, whatever the order.
        let cable = "enp0s31f6\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        let both = format!("{ROUTES_WITH_VPN}{cable}");
        let expected = [up("enp0s31f6", "0101A8C0"), wifi()];
        assert_eq!(parse_uplinks(&both, vpn), expected);
        // A VPN that does take the default route.
        let all = "tun1\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";
        let all = format!("{ROUTES_WITH_VPN}{all}");
        assert_eq!(parse_uplinks(&all, vpn), [wifi()]);
    }

    #[test]
    fn no_default_route_is_no_network() {
        let header = ROUTES_WITH_VPN.lines().next().unwrap();
        for routes in ["", header, "nonsense\nmore nonsense"] {
            assert!(parse_uplinks(routes, |_| false).is_empty(), "{routes}");
        }
    }

    /// The files as Linux 7.3 has them.
    #[test]
    fn a_vpn_is_told_by_its_interface() {
        let base = std::env::temp_dir().join(format!("ovpn3-gui-net-{}", std::process::id()));
        let is_vpn = |name: &str, kind: &str, marks: &[&str]| {
            let iface = base.join(name);
            std::fs::create_dir_all(&iface).unwrap();
            std::fs::write(iface.join("type"), format!("{kind}\n")).unwrap();
            for mark in marks {
                std::fs::write(iface.join(mark), "").unwrap();
            }
            is_vpn_or_gone(&iface)
        };
        let found = [
            is_vpn("tun0", "65534", &["tun_flags"]),
            is_vpn("tap0", "1", &["tun_flags"]),
            is_vpn("wg0", "65534", &[]),
            is_vpn("wlan0", "1", &["device"]),
            is_vpn("br0", "1", &[]),
            is_vpn("ppp0", "512", &[]),
            is_vpn("wwan0", "65534", &["device"]),
            is_vpn_or_gone(&base.join("unplugged")),
        ];
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(found, [true, true, true, false, false, false, false, true]);
    }

    fn session(minor: u32, up_since: Option<Instant>) -> SessionInfo {
        SessionInfo {
            session_path: "/s/1".into(),
            config_path: "/c/1".into(),
            config_name: "Work".into(),
            status: SessionStatus::new(2, minor, String::new()),
            connected_at: None,
            up_since,
            bytes_in: 0,
            bytes_out: 0,
            last_bytes_in: 0,
            last_bytes_out: 0,
            idle_started_at: None,
            idle_since: None,
            kill_switch_active: false,
        }
    }

    /// Which looks, one a second, restart a VPN that came up at second `up_at`. It is
    /// quiet after each, and a restart takes no time.
    fn restarts(up_at: u64, looks: &[&[(&str, &str)]]) -> Vec<usize> {
        let start = Instant::now();
        let second = |n: u64| start + Duration::from_secs(n);
        let mut uplinks = Uplinks::default();
        let mut vpn = session(7, Some(second(up_at) + Duration::from_millis(500)));
        let mut restarted = vec![];
        for (n, look) in looks.iter().enumerate() {
            let now = second(n as u64);
            uplinks.saw(look.iter().map(|(i, r)| up(i, r)).collect(), now);
            let lost = uplinks.settled();
            if needs_restart(&vpn, &uplinks, &lost) {
                restarted.push(n);
                vpn.up_since = Some(now + Duration::from_millis(500));
            }
        }
        restarted
    }

    const WIFI: (&str, &str) = ("wifi", "A");
    const OTHER: (&str, &str) = ("wifi", "B");
    const CABLE: (&str, &str) = ("eth", "A");

    #[test]
    fn a_vpn_is_restarted_once_there_is_a_network_again() {
        // Our own routes are reported, too.
        assert!(restarts(0, &[&[WIFI], &[WIFI], &[WIFI]]).is_empty());
        assert_eq!(restarts(0, &[&[WIFI], &[OTHER], &[OTHER], &[WIFI]]), [1, 3]);
        // Asleep, and awake in the same network; or in one that looks the same.
        assert_eq!(restarts(0, &[&[WIFI], &[], &[], &[WIFI], &[WIFI]]), [3]);
        assert_eq!(restarts(0, &[&[WIFI], &[], &[CABLE]]), [2]);
    }

    #[test]
    fn a_vpn_that_came_back_by_itself_is_left_alone() {
        // On the new network, before it was quiet: it lost the old one at 1.
        assert!(restarts(2, &[&[WIFI], &[], &[OTHER], &[OTHER]]).is_empty());
        // The next change is one again.
        assert_eq!(restarts(2, &[&[WIFI], &[], &[OTHER], &[WIFI]]), [3]);
    }

    /// NetworkManager raises the metric of one, then of the other, and back.
    #[test]
    fn another_order_of_preference_is_no_reason() {
        let (cable, wifi): (&[_], &[_]) = (&[CABLE, WIFI], &[WIFI, CABLE]);
        for up_at in 0..4 {
            assert!(restarts(up_at, &[cable, wifi, cable, wifi, cable]).is_empty());
        }
    }

    #[test]
    fn only_the_uplink_in_use_matters() {
        // The cable is plugged in later: the VPN stays with Wi-Fi.
        let later: [&[_]; 4] = [&[WIFI], &[CABLE, WIFI], &[WIFI], &[WIFI]];
        assert!(restarts(0, &later).is_empty());
        let wifi_off: [&[_]; 3] = [&[WIFI], &[CABLE, WIFI], &[CABLE]];
        assert_eq!(restarts(0, &wifi_off), [2]);
        // It came up with the cable.
        assert!(restarts(1, &wifi_off).is_empty());
        assert_eq!(restarts(1, &later), [2]);
    }

    #[test]
    fn a_short_loss_counts_though_all_looks_the_same_when_it_is_quiet() {
        let start = Instant::now();
        let at = |n| start + Duration::from_millis(n);
        let mut uplinks = Uplinks::default();
        uplinks.saw(vec![up("wifi", "A")], at(0));
        uplinks.saw(vec![], at(1000));
        uplinks.saw(vec![up("wifi", "A")], at(1500));
        let lost = uplinks.settled();
        assert_eq!(lost, [(up("wifi", "A"), at(1000))]);
        assert!(uplinks.settled().is_empty(), "once");
        assert!(needs_restart(&session(7, Some(at(500))), &uplinks, &lost));
        assert!(!needs_restart(&session(7, Some(at(1600))), &uplinks, &lost));
        // Up since before the app looked for the first time.
        let long_ago = start.checked_sub(Duration::from_secs(60)).unwrap();
        assert!(needs_restart(&session(7, Some(long_ago)), &uplinks, &lost));
        // Waiting for a sign-in, connecting, disconnected, reconnecting, pausing,
        // paused, resuming
        for minor in [4, 6, 9, 12, 13, 14, 15] {
            let session = session(minor, Some(at(500)));
            assert!(!needs_restart(&session, &uplinks, &lost), "{minor}");
        }
    }
}
