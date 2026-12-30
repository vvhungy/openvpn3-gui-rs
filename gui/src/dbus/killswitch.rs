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

pub use super::killswitch_bypass::{
    BypassApplyOutcome, BypassDriftReport, BypassRefresh, apply_bypass_routes,
    refresh_bypass_routes, remove_bypass_routes, set_bypass_cidrs, validate_bypass_cidrs,
    verify_bypass_set,
};
use super::killswitch_rules::rules;
pub use super::killswitch_rules::{
    RulesCheck, helper_may_run, refresh_rules, rules_active, rules_to_keep,
};
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::OnceCell;
use tracing::{info, warn};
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
pub(super) type RefreshReply = (String, Vec<String>, Vec<(String, String)>);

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

/// Whether the last [`lookup`] got no answer, which has been logged then.
static LOOKUP_FAILED: AtomicBool = AtomicBool::new(false);

/// True only when dbus-daemon answers that it can't start the helper — i.e. no
/// `.service` file is installed for `BUS_NAME`. We deliberately use
/// `ListActivatableNames` rather than `NameHasOwner` because the helper
/// is auto-activated on demand and is not running before the first call.
///
/// If the daemon can't be asked the helper is not taken for missing (I3): the
/// caller goes on, and the call to the helper succeeds or reports its own error.
pub async fn helper_missing(conn: &zbus::Connection) -> bool {
    lookup(conn).await.unwrap_or(false)
}

/// The same for whoever only wants to know. `None`: the daemon can't be asked.
pub async fn is_helper_missing() -> Option<bool> {
    lookup(system_bus().await?).await
}

async fn lookup(conn: &zbus::Connection) -> Option<bool> {
    let names = match fdo::DBusProxy::new(conn).await {
        Ok(dbus) => dbus.list_activatable_names().await,
        Err(e) => Err(e.into()),
    };
    match names {
        Ok(names) => {
            LOOKUP_FAILED.store(false, Ordering::Relaxed);
            Some(!names.iter().any(|n| n.as_str() == BUS_NAME))
        }
        Err(e) => {
            // Also asked with every poll: say it once, until it works again.
            if !LOOKUP_FAILED.swap(true, Ordering::Relaxed) {
                warn!(
                    "kill-switch: could not ask whether the helper is installed: {}",
                    e
                );
            }
            None
        }
    }
}

/// Whether the last [`add_rules`] found no helper, which has been logged then.
static ADD_FOUND_NONE: AtomicBool = AtomicBool::new(false);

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
        // Perhaps with every poll: say it once, until it is there again.
        if !ADD_FOUND_NONE.swap(true, Ordering::Relaxed) {
            warn!(
                "kill-switch: helper not installed (bus name '{}' is not activatable; \
                 check that the helper package is installed and `systemctl reload dbus` \
                 has been run) — rules NOT applied",
                BUS_NAME
            );
        }
        return Ok(false);
    }
    ADD_FOUND_NONE.store(false, Ordering::Relaxed);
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

/// Which helper it is, by its unique name on the bus: another one after each start, and it
/// knows nothing of what the one before was told. `None`: none is running.
pub type HelperId = Option<String>;

/// Ask the bus which helper is running. Doesn't start one.
pub async fn helper_id() -> anyhow::Result<HelperId> {
    let conn = system_bus()
        .await
        .ok_or_else(|| anyhow::anyhow!("system bus unavailable"))?;
    owner(conn).await
}

/// Body of [`helper_id`].
pub(super) async fn owner(conn: &zbus::Connection) -> anyhow::Result<HelperId> {
    let bus = fdo::DBusProxy::new(conn).await?;
    match bus.get_name_owner(BUS_NAME.try_into()?).await {
        Ok(name) => Ok(Some(name.to_string())),
        Err(fdo::Error::NameHasNoOwner(_)) => Ok(None),
        Err(e) => Err(e.into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for the bus daemon, which knows who owns a name.
    struct Daemon(fdo::Result<String>);

    #[zbus::interface(name = "org.freedesktop.DBus")]
    impl Daemon {
        fn get_name_owner(&self, name: &str) -> fdo::Result<String> {
            assert_eq!(name, BUS_NAME);
            self.0.clone()
        }
    }

    #[test]
    fn a_helper_that_does_not_run_is_told_from_no_answer() {
        let owner_by = |daemon| {
            crate::dbus::stand_in::with_service(
                |bus| bus.serve_at("/org/freedesktop/DBus", daemon),
                |conn| async move { owner(&conn).await },
            )
        };
        let runs = owner_by(Daemon(Ok(":1.42".into())));
        assert_eq!(runs.unwrap().as_deref(), Some(":1.42"));
        let gone = fdo::Error::NameHasNoOwner("no".into());
        assert_eq!(owner_by(Daemon(Err(gone))).unwrap(), None);
        let denied = fdo::Error::AccessDenied("no".into());
        assert!(owner_by(Daemon(Err(denied))).is_err());
    }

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

    /// For those that need the helper, and for the one that only wants to know.
    fn missing_according_to(daemon: FakeDaemon) -> (bool, Option<bool>) {
        crate::dbus::stand_in::with_service(
            |bus| bus.serve_at("/org/freedesktop/DBus", daemon),
            |conn| async move { (helper_missing(&conn).await, lookup(&conn).await) },
        )
    }

    #[test]
    fn helper_is_missing_only_if_the_bus_says_so() {
        let names = |n: &[&str]| FakeDaemon(Some(n.iter().map(|s| s.to_string()).collect()));
        let there = missing_according_to(names(&["org.a", BUS_NAME]));
        assert_eq!(there, (false, Some(false)));
        for without in [&["org.a"][..], &[]] {
            assert_eq!(missing_according_to(names(without)), (true, Some(true)));
        }
        // No answer is not "missing": the rules must still be tried.
        assert_eq!(missing_according_to(FakeDaemon(None)), (false, None));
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
