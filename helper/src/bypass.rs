//! Split-tunnel routing layer. Owns all `ip`/`sysctl`/`conntrack` shell-outs
//! for bypass CIDR routing (priority 100 rule + secondary table 100).
//!
//! Per Sprint 22 T4 D2 the routing layer is independent from the kill-switch
//! firewall layer — this module ships symmetric v4+v6 rule install (closing
//! the T5 PoC IPv6-leak finding), atomic teardown that matches on structural
//! identifiers (table number) per CLAUDE.md, and `rp_filter` access.
//!
//! Single steps only: their order, and what is undone when one fails, is up to
//! [`crate::routes`]. All commands are spawned via `tokio::process::Command`.

use crate::ip;
use crate::tool::{self, TOOL_TIMEOUT};
use crate::uplink::{self, CapturedNet, Hop, NoHop};
use crate::validation::MAX_BYPASS_CIDRS;
use anyhow::{Context, Result, bail};
use std::net::IpAddr;
use tokio::process::Command;
use tokio::time::error::Elapsed;
use tracing::{info, warn};

pub const TABLE_ID: u32 = 100;
pub const TABLE_NAME: &str = "openvpn3-bypass";
pub const RULE_PRIORITY: u32 = 100;
pub const RT_TABLES_FILE: &str = "/etc/iproute2/rt_tables.d/openvpn3-bypass.conf";

// Absolute path: see `ip::IP_BIN`.
const CONNTRACK_BIN: &str = "/usr/sbin/conntrack";

/// Idempotently register `<TABLE_ID> <TABLE_NAME>` in rt_tables.d so the
/// table name resolves in `ip route ... table <name>`. Helper runs as root,
/// so the write is allowed.
pub async fn ensure_rt_tables_entry() -> Result<()> {
    let want = format!("{TABLE_ID} {TABLE_NAME}\n");
    match tokio::fs::read_to_string(RT_TABLES_FILE).await {
        Ok(existing) if existing == want => return Ok(()),
        Ok(_) | Err(_) => {}
    }
    if let Some(parent) = std::path::Path::new(RT_TABLES_FILE).parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create_dir_all {}", parent.display()))?;
    }
    tokio::fs::write(RT_TABLES_FILE, want)
        .await
        .with_context(|| format!("write {RT_TABLES_FILE}"))?;
    info!("registered routing table '{TABLE_NAME}' (id {TABLE_ID})");
    Ok(())
}

pub async fn read_rp_filter(iface: &str) -> Result<String> {
    let path = rp_filter_path(iface);
    let value = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("read {path}"))?;
    Ok(value.trim().to_string())
}

pub async fn write_rp_filter(iface: &str, value: &str) -> Result<()> {
    let path = rp_filter_path(iface);
    tokio::fs::write(&path, format!("{value}\n"))
        .await
        .with_context(|| format!("write {path}"))
}

fn rp_filter_path(iface: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter")
}

/// Install `ip rule` entries for every CIDR — v4 CIDRs get `ip rule`, v6 get
/// `ip -6 rule`. Both fire `lookup <TABLE_ID> priority <RULE_PRIORITY>`.
///
/// Closes the T5 IPv6 leak: a v6 CIDR now actually installs an `ip -6 rule`,
/// where the PoC silently dropped it.
///
/// Partial-failure semantics (S28 T3): one bad CIDR no longer aborts the rest.
/// Returns `(applied, failed)` — `applied` lists CIDRs whose `ip rule add`
/// succeeded; `failed` carries `(cidr, reason)` for ones that did not. Caller
/// surfaces granular status; the all-or-nothing system-wide steps
/// (gateway capture, rp_filter, table populate) still fail fast upstream.
/// Once `ip` hangs, the remaining CIDRs fail without being tried.
pub async fn install_rules(cidrs: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    let mut applied = Vec::new();
    let mut failed = Vec::new();
    let mut hangs = false;
    for cidr in cidrs {
        if hangs {
            failed.push((cidr.clone(), "not tried: ip hangs".to_string()));
            continue;
        }
        match cidr_is_v6(cidr) {
            Ok(v6) => match ip_rule_add(cidr, v6).await {
                Ok(()) => applied.push(cidr.clone()),
                Err(e) => {
                    hangs = e.is::<Elapsed>();
                    failed.push((cidr.clone(), format!("{e:#}")));
                }
            },
            Err(e) => failed.push((cidr.clone(), format!("classify: {e:#}"))),
        }
    }
    (applied, failed)
}

async fn ip_rule_add(cidr: &str, v6: bool) -> Result<()> {
    let mut cmd = ip::command(v6);
    cmd.args([
        "rule",
        "add",
        "to",
        cidr,
        "lookup",
        &TABLE_ID.to_string(),
        "priority",
        &RULE_PRIORITY.to_string(),
    ]);
    ip::run(cmd, &format!("ip rule add to {cidr}")).await
}

/// Populate table `<TABLE_ID>` with the default routes captured before. If only the
/// IPv6 one can't be added, that becomes the reason in `net.v6`.
pub async fn populate_table(net: &mut CapturedNet) -> Result<()> {
    add_default_route(false, &net.v4).await?;
    if let Ok(Some(hop)) = &net.v6
        && let Err(e) = add_default_route(true, hop).await
    {
        net.v6 = Err(NoHop::Unusable(format!("{e:#}")));
    }
    Ok(())
}

async fn add_default_route(v6: bool, hop: &Hop) -> Result<()> {
    let mut cmd = ip::command(v6);
    cmd.args(["route", "add", "default"]);
    if let Some(gateway) = &hop.gateway {
        cmd.args(["via", gateway]);
    }
    cmd.args(["dev", &hop.iface, "table", &TABLE_ID.to_string()]);
    if hop.onlink {
        cmd.arg("onlink");
    }
    ip::run(cmd, &format!("ip route add default (IPv6: {v6})")).await
}

const NO_IPV6: &str = "no IPv6 default route outside the VPN";

/// Split off the CIDRs that can't be bypassed on `net`, with the reason. Pure (I6).
pub fn without_route(cidrs: &[String], net: &CapturedNet) -> (Vec<String>, Vec<(String, String)>) {
    let reason = match &net.v6 {
        Ok(Some(_)) => return (cidrs.to_vec(), Vec::new()),
        Ok(None) => NO_IPV6.to_string(),
        Err(reason) => reason.to_string(),
    };
    let (v6, rest): (Vec<_>, Vec<_>) = cidrs
        .iter()
        .cloned()
        .partition(|cidr| cidr_is_v6(cidr).unwrap_or(false));
    (rest, v6.into_iter().map(|c| (c, reason.clone())).collect())
}

/// Scoped conntrack flush per D2 failure mode #4. We call `conntrack -D -d
/// <cidr>` once per entry; the tool prints "0 flow entries have been
/// deleted" on a no-op, which is fine. We swallow non-zero exit because
/// conntrack may be unavailable on minimal systems — defence-in-depth
/// failure here should not block route apply.
///
/// `-d` accepts a CIDR prefix directly: conntrack-tools implies `--mask-dst`
/// when the argument is in CIDR notation (verified against v1.4.8, the
/// version on all current target distros), so a `/N` prefix matches every
/// flow whose destination falls in that range. No per-host expansion needed.
pub async fn flush_conntrack_scoped(cidrs: &[String]) {
    for cidr in cidrs {
        let mut cmd = Command::new(CONNTRACK_BIN);
        cmd.args(["-D", "-d", cidr]);
        match tool::run(cmd, "conntrack -D", "", TOOL_TIMEOUT).await {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                if !stderr.contains("0 flow entries") {
                    warn!(cidr, stderr = %stderr.trim(), "conntrack -D non-zero exit");
                }
            }
            Err(e) if e.is::<Elapsed>() => {
                warn!(cidr, err = %e, "conntrack hangs; skipping the rest");
                return;
            }
            Err(e) => warn!(cidr, err = ?e, "conntrack failed (tool missing?)"),
        }
    }
}

/// Idempotent teardown. Delete every rule at our priority then flush table.
/// We match on `priority <RULE_PRIORITY>` + `lookup <TABLE_ID>` (structural
/// identifiers) rather than the CIDR text, per CLAUDE.md — `ip rule show`
/// strips `/32` on v4 host routes which would break string matching.
///
/// A step that fails doesn't keep the others from being tried, unless `ip` hangs.
/// The first error is returned.
pub async fn teardown_routing() -> Result<()> {
    // Rules first: without them nothing uses the table.
    let steps = [(true, false), (true, true), (false, false), (false, true)];
    try_all(steps, async |(rules, v6)| {
        if rules {
            delete_rules(v6).await
        } else {
            flush_table(v6).await
        }
    })
    .await
}

/// Run `step` for each item even if one fails, and return the first error. Stops at
/// one that hangs, as the others would too.
async fn try_all<T>(
    items: impl IntoIterator<Item = T>,
    step: impl AsyncFn(T) -> Result<()>,
) -> Result<()> {
    let mut result = Ok(());
    for item in items {
        let done = step(item).await;
        let hangs = done.as_ref().is_err_and(|e| e.is::<Elapsed>());
        result = result.and(done);
        if hangs {
            break;
        }
    }
    result
}

/// Delete all our rules of one address family.
async fn delete_rules(v6: bool) -> Result<()> {
    // Repeated `ip rule del` removes one rule at a time; loop until exit
    // status is non-zero ("No such rule"). Cap at MAX_BYPASS_CIDRS*2 so
    // we don't spin forever if `ip` ever changes its semantics.
    //
    // Cap invariant: `install_rules` emits exactly one rule per bypass
    // CIDR (classified v4 or v6 via `cidr_is_v6`, never both), so the max
    // rules per family is MAX_BYPASS_CIDRS. The per-family cap here is
    // MAX_BYPASS_CIDRS*2 (2× headroom) — always ≥ the most rules any apply
    // could have created, so teardown never truncates and leaves orphans.
    // If a future change makes one CIDR create >1 rule per family, raise
    // this cap to match.
    for _ in 0..(MAX_BYPASS_CIDRS * 2) {
        let mut cmd = ip::command(v6);
        cmd.args([
            "rule",
            "del",
            "priority",
            &RULE_PRIORITY.to_string(),
            "lookup",
            &TABLE_ID.to_string(),
        ]);
        let output = tool::run(cmd, "ip rule del", "", TOOL_TIMEOUT).await?;
        if !output.status.success() {
            break;
        }
    }
    // The failure can also mean that a rule is there and couldn't be deleted.
    if v6 && !ip::has_ipv6() {
        return Ok(());
    }
    match rules_left(v6).await? {
        0 => Ok(()),
        left => bail!("{left} bypass rule(s) could not be deleted (IPv6: {v6})"),
    }
}

/// Empty our table for one address family.
async fn flush_table(v6: bool) -> Result<()> {
    let table = TABLE_ID.to_string();
    let mut cmd = ip::command(v6);
    cmd.args(["route", "flush", "table", &table]);
    // Fails on a clean system too: there is no such table then.
    tool::run(cmd, "ip route flush", "", TOOL_TIMEOUT).await?;

    let mut cmd = ip::command(v6);
    cmd.args(["-j", "route", "show", "table", &table]);
    let output = tool::run(cmd, "ip route show", "", TOOL_TIMEOUT).await?;
    match routes_left(
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
    ) {
        Ok(0) => Ok(()),
        Ok(left) => bail!("{left} bypass route(s) could not be deleted (IPv6: {v6})"),
        // Not worth failing an apply for: without rules nothing uses the table, and
        // adding a route that is still there fails by itself.
        Err(e) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!(v6, err = ?e, stderr = %stderr.trim(), "can't tell whether the bypass table is empty");
            Ok(())
        }
    }
}

/// What the kernel has of our routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routing {
    /// The default routes in our table.
    pub v4: Option<Hop>,
    pub v6: Option<Hop>,
    /// How many rules lead there, for IPv4 and IPv6.
    pub rules: [usize; 2],
}

impl Routing {
    /// What there should be once `cidrs` have rules and `net` its routes. Pure (I6).
    pub fn expected(cidrs: &[String], net: &CapturedNet) -> Self {
        let v6 = cidrs.iter().filter(|c| cidr_is_v6(c).unwrap_or(false));
        let v6 = v6.count();
        Self {
            v4: Some(net.v4.clone()),
            v6: net.v6.clone().ok().flatten(),
            rules: [cidrs.len() - v6, v6],
        }
    }
}

/// Read our routes and rules back.
pub async fn routing() -> Result<Routing> {
    let (v6, v6_rules) = if ip::has_ipv6() {
        (table_route(true).await?, rules_left(true).await?)
    } else {
        (None, 0)
    };
    Ok(Routing {
        v4: table_route(false).await?,
        v6,
        rules: [rules_left(false).await?, v6_rules],
    })
}

/// The default route in our table.
async fn table_route(v6: bool) -> Result<Option<Hop>> {
    let mut cmd = ip::command(v6);
    cmd.args(["-j", "route", "show", "table", &TABLE_ID.to_string()]);
    let output = tool::run(cmd, "ip route show", "", TOOL_TIMEOUT).await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Tells an empty table from no answer.
    routes_left(output.status.success(), &stdout)?;
    uplink::parse_default_route(&stdout, &[])
}

/// How many routes `ip -j route show table` lists. It also fails if there is no such
/// table, but prints an empty list then. Pure (I6).
fn routes_left(success: bool, stdout: &str) -> Result<usize> {
    if !success && stdout.trim().is_empty() {
        bail!("ip route show failed");
    }
    Ok(ip::json_list(stdout)?.len())
}

/// How many of our rules the kernel still has.
pub async fn rules_left(v6: bool) -> Result<usize> {
    let mut cmd = ip::command(v6);
    // -N: another file may give our table a different name.
    cmd.args([
        "-N",
        "-j",
        "rule",
        "show",
        "priority",
        &RULE_PRIORITY.to_string(),
    ]);
    let output = tool::run(cmd, "ip rule show", "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("ip rule show failed: {}", stderr.trim());
    }
    count_our_rules(&String::from_utf8_lossy(&output.stdout))
}

/// Count the rules for our table in `ip -j rule show`. Others may use the same
/// priority. Pure (I6).
fn count_our_rules(json: &str) -> Result<usize> {
    let rules = ip::json_list(json)?;
    // Older versions of `ip` may print the name in spite of -N.
    let number = TABLE_ID.to_string();
    let ours = |rule: &&serde_json::Value| {
        let table = rule.get("table").and_then(|t| t.as_str());
        table == Some(TABLE_NAME) || table == Some(number.as_str())
    };
    Ok(rules.iter().filter(ours).count())
}

/// Classify a canonical CIDR by family. Parses locally (only the address
/// family is needed, not a full host-bit-mask canonicalization) rather than
/// calling `validation::canonicalize_cidr`.
fn cidr_is_v6(cidr: &str) -> Result<bool> {
    let (addr_str, _) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("CIDR missing '/' — '{cidr}'"))?;
    let addr: IpAddr = addr_str
        .parse()
        .with_context(|| format!("invalid IP in '{cidr}'"))?;
    Ok(matches!(addr, IpAddr::V6(_)))
}

/// Partition a canonical CIDR list by address family. Used by the kill-switch
/// nft script builder to emit the v4 and v6 bypass named sets separately.
///
/// Mirrors `gui/src/settings/mod.rs::split_v4_v6` (same address-family
/// partition of canonical CIDRs). Keep the two in sync on canonicalization
/// changes — a divergence would split a CIDR into the wrong family here vs.
/// in the GUI, making the GUI's drift-detection poll flag a correct set as
/// drifted. Difference: this fn is fallible (rejects malformed CIDRs, since
/// the helper is the trust boundary); the GUI variant drops them silently.
pub fn split_by_family(cidrs: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for c in cidrs {
        if cidr_is_v6(c)? {
            v6.push(c.clone());
        } else {
            v4.push(c.clone());
        }
    }
    Ok((v4, v6))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Printed by iproute2 6.19.0.
    const RULES_V4: &str = r#"[{"priority":100,"src":"all","dst":"10.9.0.0","dstlen":16,"table":"openvpn3-bypass"},{"priority":100,"src":"all","dst":"1.2.3.4","table":"200"}]"#;
    const RULES_V6: &str = r#"[{"priority":100,"src":"all","dst":"2001:db8::","dstlen":32,"table":"openvpn3-bypass"}]"#;
    const RULES_OF_OTHERS: &str = r#"[{"priority":100,"src":"all","dst":"1.2.3.4","table":"200"}]"#;

    #[test]
    fn rules_left_behind_are_seen() {
        assert_eq!(count_our_rules(RULES_V4).unwrap(), 1);
        assert_eq!(count_our_rules(RULES_V6).unwrap(), 1);
        // As it prints a table that has no name.
        let unnamed = RULES_V6.replace(TABLE_NAME, "100");
        assert_eq!(count_our_rules(&unnamed).unwrap(), 1);
    }

    #[test]
    fn no_rules_or_only_those_of_others_are_none_of_ours() {
        assert_eq!(count_our_rules("[]\n").unwrap(), 0);
        assert_eq!(count_our_rules("").unwrap(), 0);
        assert_eq!(count_our_rules(RULES_OF_OTHERS).unwrap(), 0);
    }

    #[test]
    fn routes_left_behind_are_seen() {
        let left = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"wifi0","flags":[]}]"#;
        assert_eq!(routes_left(true, left).unwrap(), 1);
        assert_eq!(routes_left(true, "[]\n").unwrap(), 0, "empty table");
        assert_eq!(routes_left(false, "[]\n").unwrap(), 0, "no such table");
        assert!(routes_left(false, "").is_err(), "no answer at all");
    }

    /// Which steps `try_all` runs, and what it returns, if they end like this.
    async fn tried(ends: &[&str]) -> (usize, String) {
        let count = std::sync::atomic::AtomicUsize::new(0);
        let result = try_all(ends, async |end| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match *end {
                "ok" => Ok(()),
                "hangs" => {
                    let never = std::future::pending::<()>();
                    let limit = std::time::Duration::from_millis(1);
                    tokio::time::timeout(limit, never).await.context("hangs")
                }
                other => bail!("{other}"),
            }
        });
        let result = result
            .await
            .map_or_else(|e| e.to_string(), |()| "ok".into());
        (count.into_inner(), result)
    }

    #[tokio::test]
    async fn a_step_that_fails_does_not_stop_the_others_unless_it_hangs() {
        assert_eq!(tried(&["ok", "ok", "ok"]).await, (3, "ok".into()));
        assert_eq!(tried(&["v4", "v6", "ok"]).await, (3, "v4".into()));
        assert_eq!(tried(&["hangs", "ok"]).await, (1, "hangs".into()));
        // Also after another error, which is still the one returned.
        assert_eq!(tried(&["v4", "hangs", "ok"]).await, (2, "v4".into()));
    }

    #[test]
    fn an_answer_that_makes_no_sense_is_not_none() {
        assert!(count_our_rules("RTNETLINK answers: ...").is_err());
        assert!(count_our_rules("{}").is_err());
    }

    #[test]
    fn split_by_family_partitions_v4_and_v6() {
        let cidrs = vec![
            "10.0.0.0/8".to_string(),
            "2001:db8::/32".to_string(),
            "192.168.1.0/24".to_string(),
            "fd00::/8".to_string(),
        ];
        let (v4, v6) = split_by_family(&cidrs).unwrap();
        assert_eq!(v4, vec!["10.0.0.0/8", "192.168.1.0/24"]);
        assert_eq!(v6, vec!["2001:db8::/32", "fd00::/8"]);
    }

    #[test]
    fn split_by_family_empty_input() {
        let (v4, v6) = split_by_family(&[]).unwrap();
        assert!(v4.is_empty());
        assert!(v6.is_empty());
    }

    #[test]
    fn split_by_family_v4_only() {
        let cidrs = vec!["10.0.0.0/8".to_string(), "172.16.0.0/12".to_string()];
        let (v4, v6) = split_by_family(&cidrs).unwrap();
        assert_eq!(v4.len(), 2);
        assert!(v6.is_empty());
    }

    #[test]
    fn split_by_family_v6_only() {
        let cidrs = vec!["2001:db8::/32".to_string()];
        let (v4, v6) = split_by_family(&cidrs).unwrap();
        assert!(v4.is_empty());
        assert_eq!(v6.len(), 1);
    }

    #[test]
    fn split_by_family_rejects_malformed() {
        let cidrs = vec!["not-a-cidr".to_string()];
        assert!(split_by_family(&cidrs).is_err());
    }

    #[test]
    fn cidr_is_v6_classifies_v4() {
        assert!(!cidr_is_v6("10.0.0.0/8").unwrap());
    }

    #[test]
    fn cidr_is_v6_classifies_v6() {
        assert!(cidr_is_v6("2001:db8::/32").unwrap());
    }

    #[test]
    fn cidr_is_v6_missing_slash_is_error() {
        // No prefix — the classifier rejects rather than guessing a family, so
        // a bare host address can't sneak through as a /32-ish bypass.
        assert!(cidr_is_v6("10.0.0.0").is_err());
        assert!(cidr_is_v6("2001:db8::").is_err());
    }

    #[test]
    fn cidr_is_v6_invalid_ip_is_error() {
        assert!(cidr_is_v6("999.999.999.999/24").is_err());
        assert!(cidr_is_v6("not-an-ip/8").is_err());
    }

    #[test]
    fn cidr_is_v6_ipv4_mapped_ipv6_is_v6() {
        // Valid-but-superficially-similar input (CLAUDE.md L55): looks v4 but
        // is a legal v6 address. Misclassifying it lands the bypass rule in the
        // v4 set — wrong family installed = potential leak.
        assert!(cidr_is_v6("::ffff:10.0.0.1/128").unwrap());
    }

    #[test]
    fn split_by_family_rejects_batch_with_any_invalid() {
        // Security: the helper is the trust boundary. One malformed entry in a
        // batch must fail the *whole* call rather than silently dropping the bad
        // one and installing rules for the survivors (partial install = leak).
        let cidrs = vec![
            "10.0.0.0/8".to_string(),
            "not-a-cidr".to_string(),
            "2001:db8::/32".to_string(),
        ];
        assert!(split_by_family(&cidrs).is_err());
    }

    #[test]
    fn rp_filter_path_format() {
        assert_eq!(
            rp_filter_path("wlan0"),
            "/proc/sys/net/ipv4/conf/wlan0/rp_filter"
        );
    }

    fn hop(gateway: Option<&str>, iface: &str) -> Hop {
        Hop {
            gateway: gateway.map(Into::into),
            iface: iface.into(),
            onlink: false,
        }
    }

    #[test]
    fn an_ipv6_problem_only_concerns_ipv6_networks() {
        let cidrs = ["10.0.0.0/8", "2001:db8::/32", "192.168.7.0/24"].map(String::from);
        let mut net = CapturedNet {
            v4: hop(Some("192.168.1.1"), "wlan0"),
            v6: Err(NoHop::Unreadable("no idea".into())),
        };
        let (usable, failed) = without_route(&cidrs, &net);
        assert_eq!(usable, ["10.0.0.0/8", "192.168.7.0/24"]);
        assert_eq!(failed, [("2001:db8::/32".into(), "no idea".into())]);
        net.v6 = Ok(Some(hop(None, "ppp0")));
        assert_eq!(without_route(&cidrs, &net), (cidrs.to_vec(), vec![]));
    }

    #[test]
    fn ipv6_networks_are_not_bypassed_on_a_network_without_ipv6() {
        let cidrs = ["10.0.0.0/8", "2001:db8::/32"].map(String::from);
        let net = CapturedNet {
            v4: hop(Some("192.168.1.1"), "wlan0"),
            v6: Ok(None),
        };
        let (usable, failed) = without_route(&cidrs, &net);
        assert_eq!(usable, ["10.0.0.0/8"]);
        assert_eq!(failed, [("2001:db8::/32".into(), NO_IPV6.into())]);
        // An IPv4-only list has nothing to report there.
        assert_eq!(without_route(&usable, &net), (usable.clone(), vec![]));
    }

    #[tokio::test]
    async fn install_rules_partitions_invalid_cidr() {
        // Malformed CIDRs fail classify rather than reaching `ip rule add`.
        // Doesn't need root since classify is pure parsing.
        let cidrs = vec!["10.0.0.0/8".to_string(), "not-a-cidr".to_string()];
        let (_applied, failed) = install_rules(&cidrs).await;
        assert!(failed.iter().any(|(c, _)| c == "not-a-cidr"));
    }

    #[tokio::test]
    async fn install_rules_empty_input_returns_empty_pair() {
        let (applied, failed) = install_rules(&[]).await;
        assert!(applied.is_empty());
        assert!(failed.is_empty());
    }

    #[tokio::test]
    async fn install_rules_reason_includes_input_cidr() {
        let cidrs = vec!["bogus".to_string()];
        let (_applied, failed) = install_rules(&cidrs).await;
        assert_eq!(failed.len(), 1);
        // Reason text should mention either "classify" or the bad input — used
        // by the GUI to render a per-CIDR diagnostic in the notification body.
        let (cidr, reason) = &failed[0];
        assert_eq!(cidr, "bogus");
        assert!(reason.contains("classify") || reason.contains("bogus"));
    }

    #[test]
    fn constants_match_poc() {
        assert_eq!(TABLE_ID, 100);
        assert_eq!(RULE_PRIORITY, 100);
        assert_eq!(TABLE_NAME, "openvpn3-bypass");
    }
}
