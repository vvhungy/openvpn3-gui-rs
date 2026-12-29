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

use crate::tool::{self, TOOL_TIMEOUT};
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

// Absolute tool paths — a root service must not trust ambient `PATH` (matches
// `NFT_BIN` in system.rs). `/usr/sbin` is the install location on all target
// distros (Debian ≥bookworm, Fedora, Arch): under usr-merge `/sbin` is a
// symlink to `/usr/sbin`, so `/usr/sbin/{ip,conntrack}` resolves everywhere
// supported. Debian bullseye (non-usr-merge) keeps `ip` at `/sbin/ip` and is
// unsupported (EOL June 2026). If a future target is non-usr-merge, these
// constants need a runtime path probe — do not hardcode a second path.
const IP_BIN: &str = "/usr/sbin/ip";
const CONNTRACK_BIN: &str = "/usr/sbin/conntrack";

/// Where a default route leads. Links such as PPP have no gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub gateway: Option<String>,
    pub iface: String,
    /// The gateway is on this link although its address doesn't look like it.
    pub onlink: bool,
}

/// The network attachment without the VPN. IPv4 and IPv6 can use different
/// interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedNet {
    pub v4: Hop,
    /// `None` on a network without IPv6. That and an error, with its reason, only concern
    /// the IPv6 networks to bypass: they are reported as failed.
    pub v6: Result<Option<Hop>, String>,
}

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

/// Capture where the default routes lead, for both families. The IPv4 one is
/// required.
pub async fn capture_default_gateway() -> Result<CapturedNet> {
    let vpns = vpn_interfaces().await.context("list interfaces")?;
    let v4 = capture_default_one_family(false, &vpns)
        .await
        .context("capture v4 default route")?
        .context("no IPv4 default route on this system")?;
    let v6 = capture_default_one_family(true, &vpns)
        .await
        .map_err(|e| format!("IPv6 default route: {e:#}"));
    Ok(CapturedNet { v4, v6 })
}

async fn vpn_interfaces() -> Result<Vec<String>> {
    let mut cmd = Command::new(IP_BIN);
    cmd.args(["-d", "-j", "link", "show"]);
    let output = tool::run(cmd, "ip link show", "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("ip link show failed: {}", stderr.trim());
    }
    parse_vpn_interfaces(&String::from_utf8_lossy(&output.stdout))
}

/// The interfaces in `ip -d -j link show` that belong to a VPN. Pure (I6).
fn parse_vpn_interfaces(json: &str) -> Result<Vec<String>> {
    let is_vpn = |link: &serde_json::Value| {
        let kind = link.pointer("/linkinfo/info_kind").and_then(|k| k.as_str());
        // `ovpn…` is OpenVPN in the kernel, under several names.
        kind.is_some_and(|k| k == "tun" || k == "wireguard" || k.starts_with("ovpn"))
    };
    let links = json_list(json)?;
    let vpns = links.iter().filter(|link| is_vpn(link));
    vpns.map(|link| {
        let name = link.get("ifname").and_then(|n| n.as_str());
        Ok(name.context("interface without a name")?.to_string())
    })
    .collect()
}

async fn capture_default_one_family(v6: bool, vpns: &[String]) -> Result<Option<Hop>> {
    if v6 && !std::path::Path::new(IPV6_PRESENT).exists() {
        return Ok(None);
    }
    let mut cmd = ip(v6);
    cmd.args(["-j", "route", "show", "default"]);
    let output = tool::run(cmd, "ip route show default", "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        // ip prints to stderr only when the syntax is wrong; an empty
        // default-route set returns success with `[]` stdout.
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("ip route show default failed: {}", stderr.trim());
    }
    parse_default_route(&String::from_utf8_lossy(&output.stdout), vpns)
}

/// The first default route in `ip -j route show default` that leads out of here other
/// than through one of `vpns`: what is bypassed must not end up in a VPN. Pure (I6).
fn parse_default_route(json: &str, vpns: &[String]) -> Result<Option<Hop>> {
    let leads_out = |route: &serde_json::Value| {
        let field = |name| route.get(name).and_then(|f| f.as_str());
        // `unreachable default dev lo` and the like say that there is none.
        field("type").is_none_or(|kind| kind == "unicast")
            && !field("dev").is_some_and(|dev| vpns.iter().any(|vpn| vpn == dev))
    };
    let Some(route) = json_list(json)?.into_iter().find(leads_out) else {
        return Ok(None);
    };
    // A gateway of the other family is under "via", several under "nexthops".
    if route.get("via").is_some() || route.get("nexthops").is_some() {
        bail!("this kind of default route is not supported: {route}");
    }
    let field = |name| Some(route.get(name)?.as_str()?.to_string());
    let flags = route.get("flags").and_then(|f| f.as_array());
    Ok(Some(Hop {
        gateway: field("gateway"),
        iface: field("dev").context("default route missing 'dev' field")?,
        onlink: flags.is_some_and(|flags| flags.iter().any(|f| f == "onlink")),
    }))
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
    let mut cmd = ip(v6);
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
    run_ip(cmd, &format!("ip rule add to {cidr}")).await
}

/// Populate table `<TABLE_ID>` with the default routes captured before. If only the
/// IPv6 one can't be added, that becomes the reason in `net.v6`.
pub async fn populate_table(net: &mut CapturedNet) -> Result<()> {
    add_default_route(false, &net.v4).await?;
    if let Ok(Some(hop)) = &net.v6
        && let Err(e) = add_default_route(true, hop).await
    {
        net.v6 = Err(format!("{e:#}"));
    }
    Ok(())
}

async fn add_default_route(v6: bool, hop: &Hop) -> Result<()> {
    let mut cmd = ip(v6);
    cmd.args(["route", "add", "default"]);
    if let Some(gateway) = &hop.gateway {
        cmd.args(["via", gateway]);
    }
    cmd.args(["dev", &hop.iface, "table", &TABLE_ID.to_string()]);
    if hop.onlink {
        cmd.arg("onlink");
    }
    run_ip(cmd, &format!("ip route add default (IPv6: {v6})")).await
}

const NO_IPV6: &str = "no IPv6 default route outside the VPN";

/// Split off the CIDRs that can't be bypassed on `net`, with the reason. Pure (I6).
pub fn without_route(cidrs: &[String], net: &CapturedNet) -> (Vec<String>, Vec<(String, String)>) {
    let reason = match &net.v6 {
        Ok(Some(_)) => return (cidrs.to_vec(), Vec::new()),
        Ok(None) => NO_IPV6,
        Err(reason) => reason,
    };
    let (v6, rest): (Vec<_>, Vec<_>) = cidrs
        .iter()
        .cloned()
        .partition(|cidr| cidr_is_v6(cidr).unwrap_or(false));
    (
        rest,
        v6.into_iter().map(|c| (c, reason.to_string())).collect(),
    )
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
        let mut cmd = ip(v6);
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
    if v6 && !std::path::Path::new(IPV6_PRESENT).exists() {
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
    let mut cmd = ip(v6);
    cmd.args(["route", "flush", "table", &table]);
    // Fails on a clean system too: there is no such table then.
    tool::run(cmd, "ip route flush", "", TOOL_TIMEOUT).await?;

    let mut cmd = ip(v6);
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

/// How many routes `ip -j route show table` lists. It also fails if there is no such
/// table, but prints an empty list then. Pure (I6).
fn routes_left(success: bool, stdout: &str) -> Result<usize> {
    if !success && stdout.trim().is_empty() {
        bail!("ip route show failed");
    }
    Ok(json_list(stdout)?.len())
}

fn ip(v6: bool) -> Command {
    let mut cmd = Command::new(IP_BIN);
    if v6 {
        cmd.arg("-6");
    }
    cmd
}

/// The entries of a list printed by `ip -j`; none if it printed nothing.
fn json_list(json: &str) -> Result<Vec<serde_json::Value>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).context("parse the output of ip -j")
}

/// Missing if the kernel runs without IPv6. Then there are no rules either, and `ip`
/// can't list any.
const IPV6_PRESENT: &str = "/proc/net/if_inet6";

/// How many of our rules the kernel still has.
pub async fn rules_left(v6: bool) -> Result<usize> {
    let mut cmd = ip(v6);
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
    let rules = json_list(json)?;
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

async fn run_ip(cmd: Command, ctx: &str) -> Result<()> {
    let output = tool::run(cmd, ctx, "", TOOL_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{ctx} failed ({}): {}", output.status, stderr.trim());
    }
    Ok(())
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
    fn default_route_with_and_without_a_gateway() {
        let v4 = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"wifi0","flags":[]}]"#;
        let expected = hop(Some("192.168.1.1"), "wifi0");
        assert_eq!(parse_default_route(v4, &[]).unwrap(), Some(expected));
        let ppp = r#"[{"dst":"default","dev":"ppp0","scope":"link","flags":[]}]"#;
        assert_eq!(
            parse_default_route(ppp, &[]).unwrap(),
            Some(hop(None, "ppp0"))
        );
        assert_eq!(parse_default_route("[]\n", &[]).unwrap(), None);
    }

    #[test]
    fn a_route_that_leads_nowhere_is_not_the_default() {
        let none =
            r#"{"type":"unreachable","dst":"default","dev":"lo","metric":4294967295,"flags":[]}"#;
        assert_eq!(
            parse_default_route(&format!("[{none}]"), &[]).unwrap(),
            None
        );
        let real = r#"{"dst":"default","gateway":"fe80::1","dev":"wlan0","flags":[]}"#;
        let found = parse_default_route(&format!("[{none},{real}]"), &[]).unwrap();
        assert_eq!(found, Some(hop(Some("fe80::1"), "wlan0")));
    }

    #[test]
    fn a_vpn_is_not_the_way_around_the_vpn() {
        // Printed by iproute2 6.19.0, shortened.
        let links = r#"[{"ifindex":1,"ifname":"lo","link_type":"loopback"},{"ifindex":2,"ifname":"tun0","link_type":"none","linkinfo":{"info_kind":"tun","info_data":{"type":"tun","pi":false}}},{"ifindex":3,"ifname":"wg0","link_type":"none","linkinfo":{"info_kind":"wireguard"}},{"ifindex":4,"ifname":"eth9","link_type":"ether","linkinfo":{"info_kind":"dummy"}}]"#;
        let vpns = parse_vpn_interfaces(links).unwrap();
        assert_eq!(vpns, ["tun0", "wg0"]);
        let vpn =
            r#"{"dst":"default","dev":"tun0","scope":"link","metric":50,"flags":["linkdown"]}"#;
        let real =
            r#"{"dst":"default","gateway":"192.168.1.1","dev":"eth9","metric":600,"flags":[]}"#;
        let found = parse_default_route(&format!("[{vpn},{real}]"), &vpns).unwrap();
        assert_eq!(found, Some(hop(Some("192.168.1.1"), "eth9")));
        assert_eq!(
            parse_default_route(&format!("[{vpn}]"), &vpns).unwrap(),
            None
        );
    }

    #[test]
    fn a_gateway_that_is_not_understood_is_not_taken_for_none() {
        let via = r#"[{"dst":"default","via":{"family":"inet6","host":"fe80::1"},"dev":"wlan0"}]"#;
        assert!(parse_default_route(via, &[]).is_err());
        let several = r#"[{"dst":"default","nexthops":[{"gateway":"fe80::1","dev":"a"},{"gateway":"fe80::2","dev":"b"}]}]"#;
        assert!(parse_default_route(several, &[]).is_err());
        assert!(parse_default_route(r#"[{"dst":"default"}]"#, &[]).is_err());
        assert!(parse_default_route("no JSON", &[]).is_err());
    }

    #[test]
    fn an_ipv6_problem_only_concerns_ipv6_networks() {
        let cidrs = ["10.0.0.0/8", "2001:db8::/32", "192.168.7.0/24"].map(String::from);
        let mut net = CapturedNet {
            v4: hop(Some("192.168.1.1"), "wlan0"),
            v6: Err("no idea".into()),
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
