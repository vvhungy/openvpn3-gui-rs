//! D-Bus interface implementation. Exposes the `net.openvpn.v3.killswitch`
//! interface (rule application, bypass list, routing-layer orchestration)
//! and shells out to `nft -f -` to apply rule scripts. Spawns a watcher
//! task per active client; if the client disappears, rules are auto-
//! removed so the user is never locked out.
//!
//! Input validation lives in [`crate::validation`], the order of the steps that
//! change routes in [`crate::routes`]; this module is mostly async D-Bus glue.

use anyhow::{Context, Result, bail};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use zbus::Connection;
use zbus::fdo;
use zbus::interface;

use crate::routes::{Kernel, Routes};
use crate::validation::{
    collapse_contained, split_ips, validate_bypass_cidrs, validate_interfaces,
};
use crate::{bypass, nft, watcher};

// Absolute path — a root system service must not trust ambient `PATH`.
// `/usr/sbin/nft` is the install location on all target distros (Debian,
// Fedora/RPM, Arch); `/sbin` is a symlink to `/usr/sbin` under usr-merge.
const NFT_BIN: &str = "/usr/sbin/nft";

/// How long a shutdown waits for a route change that is still running. Only one
/// that hangs should take this long, and the helper has to clean up before the
/// system loses patience and kills it.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    sender: Option<String>,
    watcher: Option<JoinHandle<()>>,
    /// True while the kill-switch table is loaded.
    rules_applied: bool,
}

pub struct KillSwitch {
    state: Arc<Mutex<State>>,
    routes: Arc<Routes>,
}

/// The live service's routes, for the SIGTERM/SIGINT handler in `main`: zbus owns
/// the `KillSwitch` after `serve_at`. Set once at startup.
static SHARED_ROUTES: OnceLock<Arc<Routes>> = OnceLock::new();

impl KillSwitch {
    /// Construct the service and register its routes in `SHARED_ROUTES`, without
    /// which `cleanup_rules` can't restore what was changed.
    pub fn new() -> Self {
        let routes = Arc::<Routes>::default();
        // `new` is called exactly once at startup; a set failure means a
        // second construction, which is a programming error — surface it.
        if SHARED_ROUTES.set(Arc::clone(&routes)).is_err() {
            warn!("SHARED_ROUTES already set — KillSwitch::new called twice?");
        }
        Self {
            state: Arc::default(),
            routes,
        }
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

        let bypass_cidrs = self.routes.cidrs();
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
        run_nft(&script)
            .await
            .map_err(|e| fdo::Error::Failed(format!("nft add: {e}")))?;

        self.state
            .lock()
            .expect("state mutex poisoned")
            .rules_applied = true;
        self.watch_client(conn, sender);

        info!(
            ?interfaces,
            ipv4_count = v4.len(),
            ipv6_count = v6.len(),
            allow_lan,
            "kill-switch rules applied"
        );
        Ok(())
    }

    /// Remove everything installed for `sender` if it leaves the bus. Replaces
    /// any watcher already running.
    fn watch_client(&self, conn: &Connection, sender: String) {
        let handle = tokio::spawn(watch_and_cleanup(
            conn.clone(),
            sender.clone(),
            Arc::clone(&self.state),
            Arc::clone(&self.routes),
        ));
        let mut state = self.state.lock().expect("state mutex poisoned");
        state.sender = Some(sender);
        if let Some(prev) = state.watcher.replace(handle) {
            prev.abort();
        }
    }

    /// Stop watching the client once nothing it installed is left. Looks at the
    /// routes with the state locked: an apply records them before it starts its
    /// watcher, so a watcher that is still needed can't be the one stopped.
    fn stop_watching_if_idle(&self) {
        let mut state = self.state.lock().expect("state mutex poisoned");
        if needs_watcher(state.rules_applied, self.routes.applied()) {
            return;
        }
        state.sender = None;
        if let Some(h) = state.watcher.take() {
            h.abort();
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
    /// still be up, in which case the client stays watched.
    async fn remove_rules(&self) -> fdo::Result<()> {
        run_nft(nft::remove_rules_script())
            .await
            .map_err(|e| fdo::Error::Failed(format!("nft remove: {e}")))?;
        self.state
            .lock()
            .expect("state mutex poisoned")
            .rules_applied = false;
        self.stop_watching_if_idle();
        info!("kill-switch rules removed");
        Ok(())
    }

    /// Set the bypass CIDR list. Replace-all semantics per T4 D3.
    /// Validates input at the trust boundary; rejects loopback, multicast,
    /// link-local, unspecified, and `/0` prefixes. Stores only — actual rule
    /// installation lands in Sprint 23 T2.
    async fn set_bypass_cidrs(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        cidrs: Vec<String>,
    ) -> fdo::Result<()> {
        let canonical =
            validate_bypass_cidrs(&cidrs).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let count = canonical.len();
        self.routes.set_cidrs(canonical);
        info!(count, caller = ?hdr.sender(), "bypass CIDR list set");
        Ok(())
    }

    /// Clear the bypass CIDR list. Idempotent. Fail-closed cleanup per T4 D3.
    async fn clear_bypass_cidrs(&self) -> fdo::Result<()> {
        let prior = self.routes.set_cidrs(Vec::new());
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
    /// A missing/unparseable table is reported as "everything missing"
    /// (absent table ⇒ no live sets ⇒ every desired CIDR is missing). The GUI
    /// poller only runs this while the kill-switch is already `Active`/
    /// `Drifted`, so it never reaches the table-gone branch through normal
    /// polling — and it treats any non-clean report as drift unconditionally
    /// (no "all-missing ⇒ kill-switch-off" special case). A torn-down table
    /// surfacing here would read as drift, but that path is not exercised in
    /// practice because the poll is gated on a live kill-switch state.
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

        let live_json = run_nft_list()
            .await
            .map_err(|e| fdo::Error::Failed(format!("nft list: {e}")))?;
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
        self.routes
            .apply(&Kernel, || self.watch_client(conn, sender))
            .await
            .map_err(|e| fdo::Error::Failed(format!("{e:#}")))
    }

    /// Tear down the routing-layer split-tunnel: delete every ip-rule at our
    /// priority (both families), flush table 100, restore rp_filter. Idempotent
    /// — safe to call when nothing is applied. Does NOT touch nft state per
    /// D4 (the firewall layer is the responsibility of `remove_rules`).
    async fn remove_bypass_routes(&self) -> fdo::Result<()> {
        self.routes
            .remove(&Kernel, || true)
            .await
            .map_err(|e| fdo::Error::Failed(format!("bypass teardown: {e:#}")))?;
        self.stop_watching_if_idle();
        info!("bypass routes removed");
        Ok(())
    }
}

/// Best-effort cleanup of firewall *and* routing state, called from the
/// SIGTERM/SIGINT handler in `main`. The firewall goes first and waits for nothing.
pub async fn cleanup_rules() {
    if let Err(e) = run_nft(nft::remove_rules_script()).await {
        warn!(err = ?e, "shutdown cleanup nft failed");
    }
    let routes = SHARED_ROUTES.get().cloned().unwrap_or_default();
    let give_up = tokio::time::sleep(SHUTDOWN_WAIT);
    if let Err(e) = routes.shut_down(&Kernel, give_up).await {
        warn!(err = ?e, "shutdown cleanup bypass routing failed");
    }
    // Calls are still served, so the firewall may have been loaded meanwhile, and
    // nobody would be left to remove it.
    if let Err(e) = run_nft(nft::remove_rules_script()).await {
        warn!(err = ?e, "second shutdown cleanup nft failed");
    }
}

/// Spawned per active client by `watch_client`: block until the client's D-Bus
/// name disappears, then tear down firewall + routing state so a GUI crash
/// never leaves the user locked out. The firewall goes first and waits for nothing.
async fn watch_and_cleanup(
    conn: Connection,
    sender: String,
    state: Arc<Mutex<State>>,
    routes: Arc<Routes>,
) {
    match watcher::wait_for_disappearance(&conn, &sender).await {
        Ok(()) => {
            warn!(sender = %sender, "GUI vanished — removing rules");
            match run_nft(nft::remove_rules_script()).await {
                Ok(()) => {
                    firewall_removed_for(&mut state.lock().expect("state mutex poisoned"), &sender)
                }
                Err(e) => error!(err = ?e, "auto-cleanup nft failed"),
            }
            let still_ours =
                || release_client(&mut state.lock().expect("state mutex poisoned"), &sender);
            if let Err(e) = routes.remove(&Kernel, still_ours).await {
                error!(err = ?e, "auto-cleanup bypass routing failed");
            }
        }
        Err(e) => error!(err = ?e, "watcher errored"),
    }
}

/// Record that the rules of the client `gone` were removed. Another client may take
/// over while the routes wait for their turn, and must not inherit the flag.
fn firewall_removed_for(state: &mut State, gone: &str) {
    if state.sender.as_deref() == Some(gone) {
        state.rules_applied = false;
    }
}

/// Forget the client `gone`, unless another one has taken over: then what is
/// installed belongs to that one, and so does the watcher. Dropping the handle of
/// our own watcher lets the cleanup finish, as nobody can abort it any more.
fn release_client(state: &mut State, gone: &str) -> bool {
    let ours = state.sender.as_deref() == Some(gone);
    if ours {
        *state = State::default();
    }
    ours
}

/// Whether the client watcher must keep running: something this service
/// installed is still up, and only the watcher removes it if the GUI dies.
/// Pure (I6).
fn needs_watcher(rules_applied: bool, bypass_routes_applied: bool) -> bool {
    rules_applied || bypass_routes_applied
}

/// Unique bus name of the caller, which the watcher tracks.
fn caller(hdr: &zbus::message::Header<'_>) -> fdo::Result<String> {
    hdr.sender()
        .map(ToString::to_string)
        .ok_or_else(|| fdo::Error::Failed("missing sender".into()))
}

async fn run_nft(script: &str) -> Result<()> {
    let mut child = Command::new(NFT_BIN)
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {NFT_BIN}"))?;

    {
        let mut stdin = child
            .stdin
            .take()
            .context("nft stdin closed unexpectedly")?;
        stdin
            .write_all(script.as_bytes())
            .await
            .context("write nft stdin")?;
    }

    let output = child.wait_with_output().await.context("wait for nft")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft exit {}: {}", output.status, stderr.trim());
    }
    Ok(())
}

/// Capture the live kill-switch nft table as JSON (`nft -j list table inet
/// openvpn3_killswitch`). Used by `VerifyBypassSet` to diff against the desired
/// bypass list. Empty stdout (exit 0) means the table is absent — the caller
/// treats that as kill-switch-off, not drift. A non-zero exit (e.g. table
/// deleted between the check and the list) is surfaced as an error so the GUI
/// skips this poll rather than reporting a false clean.
async fn run_nft_list() -> Result<String> {
    let output = Command::new(NFT_BIN)
        .args(["-j", "list", "table", "inet", nft::TABLE])
        .output()
        .await
        .with_context(|| format!("spawn {NFT_BIN}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft list exit {}: {}", output.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watcher_runs_while_either_layer_is_up() {
        assert!(needs_watcher(true, false));
        assert!(needs_watcher(false, true), "bypass-only leaked on GUI exit");
        assert!(needs_watcher(true, true));
        assert!(!needs_watcher(false, false));
    }

    #[test]
    fn a_client_that_left_is_forgotten() {
        let mut state = State {
            sender: Some(":1.7".into()),
            watcher: None,
            rules_applied: true,
        };
        assert!(release_client(&mut state, ":1.7"));
        assert_eq!(state.sender, None);
        assert!(!state.rules_applied);
    }

    #[test]
    fn removed_rules_are_not_passed_on_to_the_next_client() {
        let mut state = State {
            sender: Some(":1.7".into()),
            watcher: None,
            rules_applied: true,
        };
        firewall_removed_for(&mut state, ":1.8");
        assert!(state.rules_applied, "someone else's");
        firewall_removed_for(&mut state, ":1.7");
        assert!(!state.rules_applied);
        assert_eq!(state.sender.as_deref(), Some(":1.7"), "routes are still up");
    }

    #[test]
    fn a_client_that_took_over_is_kept() {
        let mut state = State {
            sender: Some(":1.8".into()),
            watcher: None,
            rules_applied: true,
        };
        assert!(!release_client(&mut state, ":1.7"));
        assert_eq!(state.sender.as_deref(), Some(":1.8"));
        assert!(state.rules_applied);
        // All its calls so far were undone again.
        assert!(!release_client(&mut State::default(), ":1.7"));
    }
}
