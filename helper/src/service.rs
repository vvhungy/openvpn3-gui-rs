//! D-Bus interface implementation. Exposes the `net.openvpn.v3.killswitch`
//! interface (rule application, bypass list, routing-layer orchestration).
//!
//! Input validation lives in [`crate::validation`]. Changes are made by
//! [`crate::firewall`] and [`crate::routes`], and undone by [`crate::installed`]
//! when the client leaves. This module is async D-Bus glue with no unit-testable
//! pure surface.

use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::{debug, info, warn};
use zbus::Connection;
use zbus::fdo;
use zbus::interface;

use crate::firewall;
use crate::installed::Installed;
use crate::routes::Refreshed;
use crate::system::{Kernel, System};
use crate::validation::{
    collapse_contained, split_ips, validate_bypass_cidrs, validate_interfaces,
};
use crate::{bypass, nft, watcher};

/// How long a shutdown waits for a route change that is still running. Only one
/// that hangs should take this long, and the helper has to clean up before the
/// system loses patience and kills it.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

pub struct KillSwitch {
    installed: Arc<Installed>,
}

/// What the live service has installed, for the SIGTERM/SIGINT handler in `main`:
/// zbus owns the `KillSwitch` after `serve_at`. Set once at startup.
static SHARED: OnceLock<Arc<Installed>> = OnceLock::new();

impl KillSwitch {
    /// Construct the service and register its state in `SHARED`, without which
    /// `cleanup_rules` can't restore what was changed.
    pub fn new() -> Self {
        let installed = Arc::<Installed>::default();
        // `new` is called exactly once at startup; a set failure means a
        // second construction, which is a programming error — surface it.
        if SHARED.set(Arc::clone(&installed)).is_err() {
            warn!("SHARED already set — KillSwitch::new called twice?");
        }
        Self { installed }
    }

    /// Load the kill-switch table for a set of tunnels. Replace semantics.
    async fn load_rules(
        &self,
        hdr: &zbus::message::Header<'_>,
        conn: &Connection,
        interfaces: &[String],
        vpn_server_ips: &[String],
        allow_lan: bool,
    ) -> fdo::Result<()> {
        validate_interfaces(interfaces).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let (v4, v6) =
            split_ips(vpn_server_ips).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let sender = caller(hdr)?;
        let interface_refs: Vec<&str> = interfaces.iter().map(String::as_str).collect();
        let v4_refs: Vec<&str> = v4.iter().map(String::as_str).collect();
        let v6_refs: Vec<&str> = v6.iter().map(String::as_str).collect();

        let bypass_cidrs = self.installed.routes.cidrs();
        // nft rejects overlapping elements, which would leave no firewall at all.
        let (bypass_v4, bypass_v6) = bypass::split_by_family(&collapse_contained(&bypass_cidrs))
            .map_err(|e| fdo::Error::Failed(format!("bypass split: {e}")))?;
        let bypass_v4_refs: Vec<&str> = bypass_v4.iter().map(String::as_str).collect();
        let bypass_v6_refs: Vec<&str> = bypass_v6.iter().map(String::as_str).collect();

        let script = nft::add_rules_script(
            &interface_refs,
            &v4_refs,
            &v6_refs,
            allow_lan,
            &bypass_v4_refs,
            &bypass_v6_refs,
        );

        // Atomic replace: the script itself tears down any prior table and
        // rebuilds in one nft transaction (no no-enforcement window). On
        // first apply the embedded teardown is a no-op (ensure-exists guard).
        let loaded = self
            .installed
            .firewall
            .load(&Kernel, &sender, &script)
            .await;
        self.watch_client(conn, &sender);
        loaded.map_err(|e| fdo::Error::Failed(format!("nft add: {e:#}")))?;

        info!(
            ?interfaces,
            ipv4_count = v4.len(),
            ipv6_count = v6.len(),
            allow_lan,
            "kill-switch rules applied"
        );
        Ok(())
    }

    /// Have everything installed for `client` removed when it leaves the bus. After
    /// each change, as [`Installed::clean_up_after`] asks for.
    fn watch_client(&self, conn: &Connection, client: &str) {
        let (conn, name) = (conn.clone(), client.to_string());
        let gone = move || {
            let (conn, name) = (conn.clone(), name.clone());
            async move { watcher::wait_for_disappearance(&conn, &name).await }
        };
        if let Some(cleanup) = self.installed.clean_up_after(client, Kernel, gone) {
            tokio::spawn(cleanup);
        }
    }
}

#[interface(name = "net.openvpn.v3.killswitch")]
impl KillSwitch {
    /// Helper crate version, exposed as the `Version` D-Bus property.
    /// GUI reads this on cold-start to log a compat warning if the
    /// installed helper predates the GUI's minimum supported version.
    #[zbus(property)]
    async fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Apply kill-switch rules for one tunnel. Kept for GUIs that predate
    /// `ApplyRules`; replace semantics, so it covers that tunnel only.
    async fn add_rules(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &Connection,
        interface: &str,
        vpn_server_ips: Vec<String>,
        allow_lan: bool,
    ) -> fdo::Result<()> {
        self.load_rules(
            &hdr,
            conn,
            &[interface.to_string()],
            &vpn_server_ips,
            allow_lan,
        )
        .await
    }

    /// Apply kill-switch rules covering every given tunnel. Replace semantics —
    /// any existing rules are torn down in the same transaction.
    async fn apply_rules(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &Connection,
        interfaces: Vec<String>,
        vpn_server_ips: Vec<String>,
        allow_lan: bool,
    ) -> fdo::Result<()> {
        self.load_rules(&hdr, conn, &interfaces, &vpn_server_ips, allow_lan)
            .await
    }

    /// Remove kill-switch nftables rules. Idempotent; an error means they may
    /// still be up, in which case they stay recorded for their client.
    async fn remove_rules(&self) -> fdo::Result<()> {
        self.installed
            .firewall
            .remove(&Kernel)
            .await
            .map_err(|e| fdo::Error::Failed(format!("nft remove: {e:#}")))?;
        info!("kill-switch rules removed");
        Ok(())
    }

    /// Load the caller's kill-switch rules again if something else has removed or
    /// changed them. Meant to be called often: it changes nothing if they are right,
    /// or if they aren't the caller's. An error means that they had to be loaded, but that
    /// failed. Returns what it did:
    ///   - `unchanged`
    ///   - `none`: nobody has loaded rules with this helper
    ///   - `unknown`: they can't be read or compared; nothing was changed
    ///   - `restored`
    async fn refresh_rules(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<&'static str> {
        // The caller is watched since it loaded them.
        let sender = caller(&hdr)?;
        match self.installed.firewall.refresh(&Kernel, &sender).await {
            Ok(firewall::Refreshed::Unchanged) => Ok("unchanged"),
            Ok(firewall::Refreshed::NoneWanted) => Ok("none"),
            Ok(firewall::Refreshed::Unknown(reason)) => {
                debug!(reason, "can't tell whether the kill-switch rules are right");
                Ok("unknown")
            }
            Ok(firewall::Refreshed::Restored) => {
                info!("kill-switch rules restored");
                Ok("restored")
            }
            Err(e) => {
                warn!(err = ?e, "kill-switch rules can't be restored");
                Err(fdo::Error::Failed(format!("nft add: {e:#}")))
            }
        }
    }

    /// Set the bypass CIDR list. Replace-all semantics per T4 D3.
    /// Validates input at the trust boundary; rejects loopback, multicast,
    /// link-local, unspecified, and `/0` prefixes. Stores only: the
    /// next `ApplyBypassRoutes` and `AddRules` use it.
    async fn set_bypass_cidrs(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        cidrs: Vec<String>,
    ) -> fdo::Result<()> {
        let canonical =
            validate_bypass_cidrs(&cidrs).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let count = canonical.len();
        self.installed.routes.set_cidrs(canonical);
        info!(count, caller = ?hdr.sender(), "bypass CIDR list set");
        Ok(())
    }

    /// Clear the bypass CIDR list. Idempotent. Fail-closed cleanup per T4 D3.
    async fn clear_bypass_cidrs(&self) -> fdo::Result<()> {
        let prior = self.installed.routes.set_cidrs(Vec::new());
        info!(removed = prior, "bypass CIDR list cleared");
        Ok(())
    }

    /// Dry-run validation — applies the same canonicalization and rejection
    /// rules as `SetBypassCidrs` but does NOT mutate state. Returns the
    /// canonical list on success (host bits masked, duplicates removed) so
    /// the GUI can show the user what would be stored, or `InvalidArgs`
    /// carrying the same diagnostic message `SetBypassCidrs` would emit.
    async fn validate_bypass_cidrs(&self, cidrs: Vec<String>) -> fdo::Result<Vec<String>> {
        validate_bypass_cidrs(&cidrs).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))
    }

    /// Verify the live nft bypass sets against the caller-supplied desired
    /// lists and return the drift. S38 T2 — read-only detection of external
    /// tamper / partial teardown between applies. Returns `(v4_missing,
    /// v6_missing, extra)`:
    ///   - `*_missing` = desired-but-not-live → the leak (bypassed traffic to
    ///     those CIDRs hits `policy drop` instead of escaping).
    ///   - `extra` = live-but-not-desired → tamper-add (visibility only).
    ///
    /// The caller (GUI) owns the desired list in GSettings; the helper stays
    /// stateless here to avoid a second source of truth that could itself
    /// drift from the stored bypass list. Input is validated at the trust
    /// boundary (`validate_bypass_cidrs`) so untrusted CIDR strings never
    /// reach the comparison.
    ///
    /// A missing table is an error, not drift: that is for `RefreshRules`.
    async fn verify_bypass_set(
        &self,
        desired_v4: Vec<String>,
        desired_v6: Vec<String>,
    ) -> fdo::Result<(Vec<String>, Vec<String>, Vec<String>)> {
        // Canonicalize so the comparison uses the same string form the live
        // sets were built from (host bits masked). Reject on invalid input.
        let desired_v4 = validate_bypass_cidrs(&desired_v4)
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let desired_v6 = validate_bypass_cidrs(&desired_v6)
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        // Same collapse `add_rules` applied to the live sets, or a contained
        // network would read as permanently missing.
        let desired_v4 = collapse_contained(&desired_v4);
        let desired_v6 = collapse_contained(&desired_v6);
        let dv4: Vec<&str> = desired_v4.iter().map(|s| s.as_str()).collect();
        let dv6: Vec<&str> = desired_v6.iter().map(|s| s.as_str()).collect();

        let live_json = Kernel
            .nft_table()
            .await
            .map_err(|e| fdo::Error::Failed(format!("{e:#}")))?
            .ok_or_else(|| fdo::Error::Failed("no kill-switch table".into()))?;
        let report = nft::diff_bypass_set((dv4.as_slice(), dv6.as_slice()), &live_json);
        Ok((report.v4_missing, report.v6_missing, report.extra))
    }

    /// Apply the routing-layer split-tunnel: priority-100 ip-rule per CIDR
    /// (symmetric v4+v6), secondary table 100 pointing at the captured
    /// pre-VPN gateway, rp_filter set to loose on the physical iface, and a
    /// scoped conntrack flush per bypass CIDR. Independent of kill-switch
    /// state per S22 D4. Replace-all semantics per D3 — any prior routing
    /// state is torn down first. No-op success when bypass list is empty.
    ///
    /// Returns `(applied, failed)` where `applied` is the CIDRs whose
    /// `ip rule add` succeeded and `failed` carries `(cidr, reason)` for ones
    /// that did not. System-wide steps (gateway capture, rp_filter, table)
    /// still fail fast — only per-CIDR failures are collected (S28 T3).
    ///
    /// The caller is watched from here on, so the routes go when it does even
    /// if the kill-switch was never on.
    async fn apply_bypass_routes(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<(Vec<String>, Vec<(String, String)>)> {
        let sender = caller(&hdr)?;
        let applied = self.installed.routes.apply(&Kernel, &sender).await;
        self.watch_client(conn, &sender);
        applied.map_err(|e| fdo::Error::Failed(format!("{e:#}")))
    }

    /// Renew the caller's bypass routes if the network has changed or they are gone.
    /// Meant to be called often: it changes nothing if they are right, or if the
    /// caller has none. Returns the outcome and, if they were renewed, the same as
    /// `ApplyBypassRoutes`:
    ///   - `unchanged`
    ///   - `none`: nobody has asked this helper for routes, so there are none
    ///   - `unknown`: the network or the routes can't be read; nothing was changed
    ///   - `renewed`
    async fn refresh_bypass_routes(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<(&'static str, Vec<String>, Vec<(String, String)>)> {
        let sender = caller(&hdr)?;
        let refreshed = self.installed.routes.refresh(&Kernel, &sender).await;
        // Otherwise there is nothing new to clean up after.
        if matches!(refreshed, Ok(Refreshed::Renewed(_)) | Err(_)) {
            self.watch_client(conn, &sender);
        }
        match refreshed.map_err(|e| fdo::Error::Failed(format!("{e:#}")))? {
            Refreshed::Unchanged => Ok(("unchanged", vec![], vec![])),
            Refreshed::NoneWanted => Ok(("none", vec![], vec![])),
            Refreshed::Unknown(reason) => {
                debug!(reason, "can't tell whether the bypass routes are right");
                Ok(("unknown", vec![], vec![]))
            }
            Refreshed::Renewed((applied, failed)) => Ok(("renewed", applied, failed)),
        }
    }

    /// Tear down the routing-layer split-tunnel: delete every ip-rule at our
    /// priority (both families), flush table 100, restore rp_filter. Idempotent
    /// — safe to call when nothing is applied. Does NOT touch nft state per
    /// D4 (the firewall layer is the responsibility of `remove_rules`).
    async fn remove_bypass_routes(&self) -> fdo::Result<()> {
        self.installed
            .routes
            .remove(&Kernel)
            .await
            .map_err(|e| fdo::Error::Failed(format!("bypass teardown: {e:#}")))?;
        info!("bypass routes removed");
        Ok(())
    }
}

/// Best-effort cleanup of firewall *and* routing state, called from the
/// SIGTERM/SIGINT handler in `main`.
pub async fn cleanup_rules() {
    let installed = SHARED.get().cloned().unwrap_or_default();
    // Starts to count when it is first waited for, not while the firewall goes.
    let give_up = async { tokio::time::sleep(SHUTDOWN_WAIT).await };
    installed.shut_down(&Kernel, give_up).await;
}

/// Unique bus name of the caller, which the watcher tracks.
fn caller(hdr: &zbus::message::Header<'_>) -> fdo::Result<String> {
    hdr.sender()
        .map(ToString::to_string)
        .ok_or_else(|| fdo::Error::Failed("missing sender".into()))
}
