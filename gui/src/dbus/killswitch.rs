//! D-Bus proxy for the privileged kill-switch helper.
//!
//! The helper runs as a system D-Bus service (`net.openvpn.v3.killswitch`)
//! and applies/removes nftables rules on behalf of the GUI. This module
//! exposes thin async wrappers that the GUI calls on the connect/disconnect
//! lifecycle and on user actions in the unexpected-disconnect notification.
//!
//! When the helper package is not installed the bus name is not
//! activatable — the wrappers log a single warning and return without
//! an error so the GUI keeps working without firewall enforcement.
//!
//! A persistent system-bus connection is kept alive for the GUI process
//! lifetime so the helper's watcher does not auto-clean rules prematurely.

use super::killswitch_rules::rules;
pub use super::killswitch_rules::{
    RulesCheck, helper_may_run, refresh_rules, rules_active, rules_to_keep,
};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::OnceCell;
use tracing::{debug, info, warn};
use zbus::fdo;
use zbus::proxy::CacheProperties;

pub(super) const BUS_NAME: &str = "net.openvpn.v3.killswitch";
pub(super) const OBJECT_PATH: &str = "/net/openvpn/v3/killswitch";

/// Persistent system-bus connection shared across all kill-switch calls.
/// Kept alive for the GUI process lifetime so the helper's watcher sees
/// our sender name persist until `RemoveRules` is called or the GUI exits.
///
/// `get_or_try_init` is used (not `get_or_init`) deliberately: it caches
/// only the `Ok` connection and leaves the cell empty on `Err`, so a
/// transient bus outage at the first call (boot race, dbus restart) is
/// retried on the next call rather than permanently caching "absent" and
/// silently disabling kill-switch enforcement until the GUI restarts.
static SYSTEM_BUS: OnceCell<zbus::Connection> = OnceCell::const_new();

pub(super) async fn system_bus() -> Option<&'static zbus::Connection> {
    match SYSTEM_BUS
        .get_or_try_init(|| async { zbus::Connection::system().await })
        .await
    {
        Ok(conn) => Some(conn),
        Err(e) => {
            warn!("kill-switch: cannot connect to system bus: {}", e);
            None
        }
    }
}

/// What the helper did, the networks bypassed, and `(network, reason)` for the others.
type RefreshReply = (String, Vec<String>, Vec<(String, String)>);

#[zbus::proxy(
    interface = "net.openvpn.v3.killswitch",
    default_service = "net.openvpn.v3.killswitch",
    default_path = "/net/openvpn/v3/killswitch"
)]
pub trait KillSwitch {
    fn AddRules(
        &self,
        interface: &str,
        vpn_server_ips: Vec<String>,
        allow_lan: bool,
    ) -> zbus::Result<()>;

    /// Multi-tunnel form of `AddRules`; helpers before 0.4.8 lack it.
    fn ApplyRules(
        &self,
        interfaces: Vec<String>,
        vpn_server_ips: Vec<String>,
        allow_lan: bool,
    ) -> zbus::Result<()>;

    /// Returns what it did. Helpers before 0.5.1 lack it.
    fn RefreshRules(&self) -> zbus::Result<String>;

    fn RemoveRules(&self) -> zbus::Result<()>;

    fn SetBypassCidrs(&self, cidrs: Vec<String>) -> zbus::Result<()>;

    fn ClearBypassCidrs(&self) -> zbus::Result<()>;

    fn ValidateBypassCidrs(&self, cidrs: Vec<String>) -> zbus::Result<Vec<String>>;

    // The (applied, failed[(cidr, reason)]) return mirrors the helper's D-Bus
    // signature `asaa{ss}` — a named struct would diverge from the wire
    // contract, so the clippy lint is silenced intentionally here.
    #[allow(clippy::type_complexity)]
    fn ApplyBypassRoutes(&self) -> zbus::Result<(Vec<String>, Vec<(String, String)>)>;

    /// Returns what it did and, if that was `renewed`, the same as
    /// `ApplyBypassRoutes`. Helpers before 0.5.1 lack it.
    fn RefreshBypassRoutes(&self) -> zbus::Result<RefreshReply>;

    fn RemoveBypassRoutes(&self) -> zbus::Result<()>;

    // The 3-tuple return (v4_missing, v6_missing, extra) is dictated by the
    // D-Bus method signature `aaa{s}` → (Vec, Vec, Vec); it can't be a named
    // struct without diverging from the wire contract, so the clippy lint is
    // silenced intentionally here.
    #[allow(clippy::type_complexity)]
    fn VerifyBypassSet(
        &self,
        desired_v4: Vec<String>,
        desired_v6: Vec<String>,
    ) -> zbus::Result<(Vec<String>, Vec<String>, Vec<String>)>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;
}

pub(super) async fn build_proxy(conn: &zbus::Connection) -> zbus::Result<KillSwitchProxy<'_>> {
    KillSwitchProxy::builder(conn)
        .destination(BUS_NAME)?
        .path(OBJECT_PATH)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// Whether the last [`helper_missing`] got no answer, which has been logged then.
static LOOKUP_FAILED: AtomicBool = AtomicBool::new(false);

/// True only when dbus-daemon answers that it can't start the helper — i.e. no
/// `.service` file is installed for `BUS_NAME`. We deliberately use
/// `ListActivatableNames` rather than `NameHasOwner` because the helper
/// is auto-activated on demand and is not running before the first call.
///
/// If the daemon can't be asked the helper is not taken for missing (I3): the
/// caller goes on, and the call to the helper succeeds or reports its own error.
pub async fn helper_missing(conn: &zbus::Connection) -> bool {
    let names = match fdo::DBusProxy::new(conn).await {
        Ok(dbus) => dbus.list_activatable_names().await,
        Err(e) => Err(e.into()),
    };
    match names {
        Ok(names) => {
            LOOKUP_FAILED.store(false, Ordering::Relaxed);
            !names.iter().any(|n| n.as_str() == BUS_NAME)
        }
        Err(e) => {
            // Also asked with every poll: say it once, until it works again.
            if !LOOKUP_FAILED.swap(true, Ordering::Relaxed) {
                warn!(
                    "kill-switch: could not ask whether the helper is installed: {}",
                    e
                );
            }
            false
        }
    }
}

/// Ask the helper to apply kill-switch rules covering the given tunnel
/// interfaces and VPN server IPs. Idempotent — the helper replaces any existing
/// rules, so pass every tunnel that should keep working.
///
/// Returns `Ok(true)` only when the helper confirmed the rules are in place,
/// `Ok(false)` when the helper package is not installed (bus name not
/// activatable), and `Err` when the rules could not be applied — the caller
/// must surface that, since the user is unprotected.
pub async fn add_rules(
    interfaces: Vec<String>,
    vpn_server_ips: Vec<String>,
    allow_lan: bool,
) -> anyhow::Result<bool> {
    let conn = system_bus()
        .await
        .ok_or_else(|| anyhow::anyhow!("system bus unavailable"))?;
    if helper_missing(conn).await {
        warn!(
            "kill-switch: helper not installed (bus name '{}' is not activatable; \
             check that the helper package is installed and `systemctl reload dbus` \
             has been run) — rules NOT applied",
            BUS_NAME
        );
        return Ok(false);
    }
    // From now on these are the ones that should be up, even if loading them fails.
    rules().wanted((interfaces.clone(), vpn_server_ips.clone(), allow_lan));
    let proxy = build_proxy(conn).await?;
    let mut reply = proxy
        .ApplyRules(interfaces.clone(), vpn_server_ips.clone(), allow_lan)
        .await;
    if reply.as_ref().is_err_and(is_unknown_method)
        && let Some(interface) = interfaces.last()
    {
        if interfaces.len() > 1 {
            warn!("kill-switch: helper is outdated and can only protect one VPN at a time");
        }
        reply = proxy.AddRules(interface, vpn_server_ips, allow_lan).await;
    }
    let applied = add_rules_outcome(reply)?;
    rules().loaded();
    info!(?interfaces, "kill-switch: rules applied");
    Ok(applied)
}

/// True when the helper predates the called method.
fn is_unknown_method(err: &zbus::Error) -> bool {
    match err {
        zbus::Error::MethodError(name, _, _) => is_unknown_method_name(name.as_str()),
        zbus::Error::FDO(e) => matches!(**e, fdo::Error::UnknownMethod(_)),
        _ => false,
    }
}

fn is_unknown_method_name(name: &str) -> bool {
    name == "org.freedesktop.DBus.Error.UnknownMethod"
}

/// Map the `AddRules` reply to the [`add_rules`] outcome. Pure (I6).
fn add_rules_outcome(reply: zbus::Result<()>) -> anyhow::Result<bool> {
    reply.map_err(|e| anyhow::anyhow!("AddRules failed: {e}"))?;
    Ok(true)
}

/// Probe the helper's `Version` property. Returns `None` when the helper
/// is not installed (bus name not activatable) or the property fetch
/// fails. Informational — never blocks GUI startup.
pub async fn probe_version() -> Option<String> {
    let conn = system_bus().await?;
    if helper_missing(conn).await {
        return None;
    }
    let proxy = build_proxy(conn).await.ok()?;
    proxy.version().await.ok()
}

/// Whether the last removal failed, which has been logged then.
static REMOVAL_FAILED: AtomicBool = AtomicBool::new(false);

/// Ask the helper to tear down kill-switch rules. Idempotent — safe to call
/// even if no rules are currently in place. Returns `false` when they may still
/// be up, which leaves the user's traffic blocked.
pub async fn remove_rules() -> bool {
    // First: whatever comes of it, they mustn't be loaded again.
    rules().unwanted();
    let Some(conn) = system_bus().await else {
        return !rules_active();
    };
    if helper_missing(conn).await {
        return !rules_active();
    }
    let reply = match build_proxy(conn).await {
        Ok(proxy) => proxy.RemoveRules().await,
        Err(e) => Err(e),
    };
    match reply {
        Ok(()) => {
            rules().removed();
            REMOVAL_FAILED.store(false, Ordering::Relaxed);
            info!("kill-switch: rules removed");
            true
        }
        Err(e) => {
            // Tried again with every poll: say it once, until it works again.
            if !REMOVAL_FAILED.swap(true, Ordering::Relaxed) {
                warn!("kill-switch: RemoveRules failed: {}", e);
            }
            false
        }
    }
}

/// Whether the last `SetBypassCidrs` failed, which has been logged then.
static SET_FAILED: AtomicBool = AtomicBool::new(false);

/// Ask the helper to replace its bypass CIDR list with `cidrs` (replace-all
/// semantics per S22 T4 D3). The helper canonicalises and validates each
/// entry at the trust boundary — invalid entries cause the whole call to
/// fail with `InvalidArgs` and the prior list is preserved.
///
/// Returns `false` when the helper package is not installed or the call
/// fails; `true` when the helper accepted the list.
pub async fn set_bypass_cidrs(cidrs: Vec<String>) -> bool {
    let Some(conn) = system_bus().await else {
        return false;
    };
    if helper_missing(conn).await {
        warn!("kill-switch: helper not installed — bypass CIDR list NOT applied");
        return false;
    }
    let proxy = match build_proxy(conn).await {
        Ok(p) => p,
        Err(e) => {
            warn!("kill-switch: proxy build failed: {}", e);
            return false;
        }
    };
    match proxy.SetBypassCidrs(cidrs).await {
        Ok(()) => {
            SET_FAILED.store(false, Ordering::Relaxed);
            info!("kill-switch: bypass CIDR list set");
            true
        }
        Err(e) => {
            // Tried again with every poll: say it once, until it works again.
            if !SET_FAILED.swap(true, Ordering::Relaxed) {
                warn!("kill-switch: SetBypassCidrs failed: {}", e);
            }
            false
        }
    }
}

/// Ask the helper to dry-run validate `cidrs` — same rules `SetBypassCidrs`
/// applies (loopback / multicast / link-local / unspecified / `/0`
/// rejection, host-bit masking, dedup after canonicalization, max-count
/// ceiling) but with NO state mutation. The helper's canonical form (or
/// helper-side rejection message) is what the GUI shows the user before
/// they commit the list via Save.
///
/// Returns `Ok(canonical_list)` on accept, `Err(diagnostic)` on reject.
/// When the helper package is not installed, returns
/// `Err("helper not installed")` — the GUI's "Helper not installed" hint
/// label is the user-facing surface for that state; this string is just
/// a fallback so live validation does not silently accept invalid input
/// when helper validation cannot run.
pub async fn validate_bypass_cidrs(cidrs: Vec<String>) -> Result<Vec<String>, String> {
    let Some(conn) = system_bus().await else {
        return Err("system bus unavailable".to_string());
    };
    if helper_missing(conn).await {
        return Err("helper not installed".to_string());
    }
    let proxy = build_proxy(conn)
        .await
        .map_err(|e| format!("proxy build failed: {e}"))?;
    proxy
        .ValidateBypassCidrs(cidrs)
        .await
        .map_err(|e| extract_diagnostic(&e))
}

/// Strip zbus's "InvalidArgs: " prefix from helper's diagnostic message
/// so the UI shows the same text the helper logs would show on a real
/// `SetBypassCidrs` reject. Falls back to the raw zbus Display on any
/// other error kind.
fn extract_diagnostic(err: &zbus::Error) -> String {
    let raw = err.to_string();
    raw.strip_prefix("InvalidArgs: ")
        .map(str::to_string)
        .unwrap_or(raw)
}

/// Ask the helper to clear its bypass CIDR list. Idempotent — safe to call
/// even if the list is already empty. No-op when the helper isn't installed.
pub async fn clear_bypass_cidrs() {
    let Some(conn) = system_bus().await else {
        return;
    };
    if helper_missing(conn).await {
        return;
    }
    let proxy = match build_proxy(conn).await {
        Ok(p) => p,
        Err(e) => {
            warn!("kill-switch: proxy build failed: {}", e);
            return;
        }
    };
    match proxy.ClearBypassCidrs().await {
        Ok(()) => info!("kill-switch: bypass CIDR list cleared"),
        Err(e) => warn!("kill-switch: ClearBypassCidrs failed: {}", e),
    }
}

/// Per-CIDR outcome of an `ApplyBypassRoutes` call. `applied` lists CIDRs
/// for which `ip rule add` succeeded; `failed` carries `(cidr, reason)` for
/// ones that did not. System-wide apply failures (helper missing, gateway
/// capture, rp_filter, table populate) surface as `None` from the wrapper —
/// the caller renders those as `BypassState::Failed`.
#[derive(Debug, Clone)]
pub struct BypassApplyOutcome {
    pub applied: Vec<String>,
    pub failed: Vec<(String, String)>,
}

/// Whether bypass routes may be up: the helper was asked for some, and hasn't said since
/// that they are gone.
static ROUTES_MAYBE_UP: AtomicBool = AtomicBool::new(false);

/// Ask the helper to install bypass routing (ip rules + secondary table +
/// conntrack flush). The helper captures the pre-VPN gateway at apply-time
/// (ephemeral, network-bound TTL). Must be preceded by `set_bypass_cidrs`
/// so the helper has a CIDR list to route.
///
/// Returns `None` when the helper is absent, the proxy fails, or the call
/// fails entirely (system-wide apply error). Returns `Some` with per-CIDR
/// granularity for partial-success cases.
pub async fn apply_bypass_routes() -> Option<BypassApplyOutcome> {
    let conn = system_bus().await?;
    if helper_missing(conn).await {
        warn!("kill-switch: helper not installed — bypass routes NOT applied");
        return None;
    }
    let proxy = match build_proxy(conn).await {
        Ok(p) => p,
        Err(e) => {
            warn!("kill-switch: proxy build failed: {}", e);
            return None;
        }
    };
    // First: also after an error some may be left.
    ROUTES_MAYBE_UP.store(true, Ordering::Relaxed);
    match proxy.ApplyBypassRoutes().await {
        Ok((applied, failed)) => {
            info!(
                applied = applied.len(),
                failed = failed.len(),
                "kill-switch: bypass routes applied"
            );
            Some(BypassApplyOutcome { applied, failed })
        }
        Err(e) => {
            warn!("kill-switch: ApplyBypassRoutes failed: {}", e);
            None
        }
    }
}

/// What came of [`refresh_bypass_routes`].
#[derive(Debug, Clone)]
pub enum BypassRefresh {
    /// Nothing was done: the routes are right, or it can't be told right now.
    Nothing,
    /// The routes were made again.
    Renewed(BypassApplyOutcome),
    /// They had to be made again, but that failed: there may be none now.
    Failed,
    /// The helper knows of no routes: it has started since they were applied.
    Forgotten,
}

/// Whether the last `RefreshBypassRoutes` failed, which has been logged then.
static REFRESH_FAILED: AtomicBool = AtomicBool::new(false);

/// Ask the helper to renew the bypass routes if the network has changed or if they
/// are gone. Harmless at any time.
pub async fn refresh_bypass_routes() -> BypassRefresh {
    let Some(conn) = system_bus().await else {
        return BypassRefresh::Nothing;
    };
    if helper_missing(conn).await {
        return BypassRefresh::Nothing;
    }
    let reply = match build_proxy(conn).await {
        Ok(proxy) => proxy.RefreshBypassRoutes().await,
        Err(e) => Err(e),
    };
    // Asked with every poll: say it once, until it works again.
    let first = reply.is_err() && !REFRESH_FAILED.load(Ordering::Relaxed);
    REFRESH_FAILED.store(reply.is_err(), Ordering::Relaxed);
    if let Err(e) = &reply
        && first
    {
        warn!("kill-switch: RefreshBypassRoutes failed: {}", e);
    }
    refresh_outcome(reply)
}

/// Pure (I6).
fn refresh_outcome(reply: zbus::Result<RefreshReply>) -> BypassRefresh {
    match reply {
        Ok((what, applied, failed)) if what == "renewed" => {
            BypassRefresh::Renewed(BypassApplyOutcome { applied, failed })
        }
        Ok((what, _, _)) if what == "none" => BypassRefresh::Forgotten,
        // `unchanged`, `unknown`, or a word this app doesn't know.
        Ok(_) => BypassRefresh::Nothing,
        // The helper's own error for a renewal that failed. Any other, e.g. from a
        // helper that is too old or gone, says nothing about the routes.
        Err(e) if is_helper_failure(&e) => BypassRefresh::Failed,
        Err(_) => BypassRefresh::Nothing,
    }
}

/// True for the error the helper itself returns if it couldn't do what was asked.
pub(super) fn is_helper_failure(err: &zbus::Error) -> bool {
    match err {
        zbus::Error::MethodError(name, _, _) => *name == "org.freedesktop.DBus.Error.Failed",
        zbus::Error::FDO(e) => matches!(**e, fdo::Error::Failed(_)),
        _ => false,
    }
}

/// Drift between the desired bypass CIDR list and the live nft sets, as
/// reported by `VerifyBypassSet`. `v4_missing`/`v6_missing` = desired-but-
/// not-live (the leak); `extra` = live-but-not-desired (tamper-add). Empty
/// vectors across the board means the live sets match exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BypassDriftReport {
    pub v4_missing: Vec<String>,
    pub v6_missing: Vec<String>,
    pub extra: Vec<String>,
}

impl BypassDriftReport {
    /// True when no leak and no tamper — the live sets match the desired list.
    pub fn is_clean(&self) -> bool {
        self.v4_missing.is_empty() && self.v6_missing.is_empty() && self.extra.is_empty()
    }
}

/// Whether the last `VerifyBypassSet` failed, which has been logged then.
static VERIFY_FAILED: AtomicBool = AtomicBool::new(false);

/// Ask the helper to diff the live nft bypass sets against the desired lists
/// and return the drift. Read-only — does not re-apply or mutate state.
///
/// Returns `None` when the helper is absent, the proxy fails, or the call
/// errors (treated as "verify unavailable this cycle — skip, don't alarm").
/// The GUI polls this periodically while connected + bypass-on; a `Some`
/// report with `missing_count() > 0` surfaces drift to the tray + a
/// persistent notification. Old helpers pre-S38 lack the method → the call
/// errors → we log once (graceful no-op).
pub async fn verify_bypass_set(
    desired_v4: Vec<String>,
    desired_v6: Vec<String>,
) -> Option<BypassDriftReport> {
    let conn = system_bus().await?;
    if helper_missing(conn).await {
        return None;
    }
    let proxy = build_proxy(conn).await.ok()?;
    match proxy.VerifyBypassSet(desired_v4, desired_v6).await {
        Ok((v4_missing, v6_missing, extra)) => {
            VERIFY_FAILED.store(false, Ordering::Relaxed);
            let report = BypassDriftReport {
                v4_missing,
                v6_missing,
                extra,
            };
            if !report.is_clean() {
                // Repeats with every poll; the poller reports the change.
                debug!(
                    v4_missing = report.v4_missing.len(),
                    v6_missing = report.v6_missing.len(),
                    extra = report.extra.len(),
                    "kill-switch: bypass-set drift detected"
                );
            }
            Some(report)
        }
        Err(e) => {
            // Asked with every poll: say it once, until it works again.
            if !VERIFY_FAILED.swap(true, Ordering::Relaxed) {
                warn!("kill-switch: VerifyBypassSet failed: {}", e);
            }
            None
        }
    }
}

/// Whether the last removal of the routes failed, which has been logged then.
static ROUTE_REMOVAL_FAILED: AtomicBool = AtomicBool::new(false);

/// Ask the helper to tear down bypass routing (ip rules + secondary table).
/// Idempotent — safe to call even if no routes are installed. Returns `false` when
/// some may still be up: those networks then go around the VPN.
pub async fn remove_bypass_routes() -> bool {
    let nothing_up = || !ROUTES_MAYBE_UP.load(Ordering::Relaxed);
    let Some(conn) = system_bus().await else {
        return nothing_up();
    };
    if helper_missing(conn).await {
        return nothing_up();
    }
    let reply = match build_proxy(conn).await {
        Ok(proxy) => proxy.RemoveBypassRoutes().await,
        Err(e) => Err(e),
    };
    match reply {
        Ok(()) => {
            ROUTES_MAYBE_UP.store(false, Ordering::Relaxed);
            ROUTE_REMOVAL_FAILED.store(false, Ordering::Relaxed);
            info!("kill-switch: bypass routes removed");
            true
        }
        Err(e) => {
            // Tried again with every poll: say it once, until it works again.
            if !ROUTE_REMOVAL_FAILED.swap(true, Ordering::Relaxed) {
                warn!("kill-switch: RemoveBypassRoutes failed: {}", e);
            }
            nothing_up()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for dbus-daemon; `None` makes it fail.
    struct FakeDaemon(Option<Vec<String>>);

    #[zbus::interface(name = "org.freedesktop.DBus")]
    impl FakeDaemon {
        fn list_activatable_names(&self) -> fdo::Result<Vec<String>> {
            self.0
                .clone()
                .ok_or_else(|| fdo::Error::LimitsExceeded("busy".into()))
        }
    }

    fn missing_according_to(daemon: FakeDaemon) -> bool {
        crate::dbus::stand_in::with_service(
            |bus| bus.serve_at("/org/freedesktop/DBus", daemon),
            |conn| async move { helper_missing(&conn).await },
        )
    }

    #[test]
    fn helper_is_missing_only_if_the_bus_says_so() {
        let names = |n: &[&str]| FakeDaemon(Some(n.iter().map(|s| s.to_string()).collect()));
        assert!(!missing_according_to(names(&["org.a", BUS_NAME])));
        assert!(missing_according_to(names(&["org.a"])));
        assert!(missing_according_to(names(&[])));
        // No answer is not "missing": the rules must still be tried.
        assert!(!missing_according_to(FakeDaemon(None)));
    }

    /// Compile-time sanity: const strings match the helper's published interface.
    /// (Helper-side definitions live in helper/src/main.rs.)
    #[test]
    fn bus_name_and_path_match_helper() {
        assert_eq!(BUS_NAME, "net.openvpn.v3.killswitch");
        assert_eq!(OBJECT_PATH, "/net/openvpn/v3/killswitch");
    }

    #[test]
    fn only_a_missing_method_triggers_the_old_helper_fallback() {
        assert!(is_unknown_method_name(
            "org.freedesktop.DBus.Error.UnknownMethod"
        ));
        for name in ["Failed", "AccessDenied", "InvalidArgs", "UnknownObject"] {
            assert!(!is_unknown_method_name(&format!(
                "org.freedesktop.DBus.Error.{name}"
            )));
        }
        assert!(!is_unknown_method(&zbus::Error::Failure(
            "UnknownMethod".into()
        )));
    }

    /// Stands in for the helper.
    struct FakeHelper(fdo::Result<RefreshReply>);

    #[zbus::interface(name = "net.openvpn.v3.killswitch")]
    impl FakeHelper {
        #[zbus(name = "RefreshBypassRoutes")]
        fn refresh(&self) -> fdo::Result<RefreshReply> {
            self.0.clone()
        }
    }

    struct OldHelper;

    #[zbus::interface(name = "net.openvpn.v3.killswitch")]
    impl OldHelper {
        #[zbus(name = "RemoveBypassRoutes")]
        fn remove(&self) {}
    }

    fn refreshed_by(helper: impl zbus::object_server::Interface) -> BypassRefresh {
        crate::dbus::stand_in::with_service(
            |bus| bus.serve_at(OBJECT_PATH, helper),
            |conn| async move {
                let proxy = build_proxy(&conn).await.unwrap();
                refresh_outcome(proxy.RefreshBypassRoutes().await)
            },
        )
    }

    #[test]
    fn only_a_failed_renewal_means_that_the_routes_are_gone() {
        let answer = |what: &str| FakeHelper(Ok((what.into(), vec![], vec![])));
        for nothing in ["unchanged", "unknown", "something new"] {
            assert!(matches!(
                refreshed_by(answer(nothing)),
                BypassRefresh::Nothing
            ));
        }
        let none = refreshed_by(answer("none"));
        assert!(matches!(none, BypassRefresh::Forgotten));
        let failed = FakeHelper(Err(fdo::Error::Failed("gateway capture".into())));
        assert!(matches!(refreshed_by(failed), BypassRefresh::Failed));
        assert!(matches!(refreshed_by(OldHelper), BypassRefresh::Nothing));
        let denied = FakeHelper(Err(fdo::Error::AccessDenied("no".into())));
        assert!(matches!(refreshed_by(denied), BypassRefresh::Nothing));
    }

    #[test]
    fn a_renewal_says_what_is_bypassed_and_what_is_not() {
        let failed = vec![("2001:db8::/32".to_string(), "no IPv6".to_string())];
        let reply = ("renewed".into(), vec!["10.0.0.0/8".into()], failed.clone());
        let BypassRefresh::Renewed(outcome) = refreshed_by(FakeHelper(Ok(reply))) else {
            panic!("not renewed");
        };
        assert_eq!(outcome.applied, ["10.0.0.0/8"]);
        assert_eq!(outcome.failed, failed);
    }

    #[test]
    fn accepted_add_rules_reply_is_applied() {
        assert!(add_rules_outcome(Ok(())).unwrap());
    }

    #[test]
    fn rejected_add_rules_reply_is_an_error_not_applied() {
        // Reporting this as applied shows "Kill-Switch Active" with no firewall.
        let reply = Err(zbus::Error::Failure("nft add: exit 1".into()));
        assert!(add_rules_outcome(reply).is_err());
    }
}
