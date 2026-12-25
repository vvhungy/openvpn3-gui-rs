//! Pure input validation and canonicalization at the D-Bus trust
//! boundary. All public fns are called from [`crate::service`] and
//! reject untrusted input before it reaches `nft` or `ip` invocations.
//! No async, no I/O — fully unit-testable.

use anyhow::{Context, Result, bail};
use std::net::IpAddr;

const IFNAMSIZ_MAX: usize = 15; // Linux IFNAMSIZ - 1 (NUL terminator)

/// Helper-enforced absolute ceiling on bypass CIDR list size.
/// The GUI-side GSettings limit (default 32, scheduled for Sprint 23 T3)
/// caps user-visible list length in the Preferences editor; this constant
/// is defence-in-depth at the trust boundary. Kept well below the kernel
/// `ip rule` O(n)-per-packet cost knee.
pub const MAX_BYPASS_CIDRS: usize = 128;

/// Helper-enforced ceiling on the `vpn_server_ips` list accepted by
/// `AddRules`. Every element is inlined into the nft `ip daddr { … }` accept
/// set, so an unbounded list means an unbounded generated ruleset from a
/// single call. Mirrors [`MAX_BYPASS_CIDRS`] — the sibling list argument on
/// the trust boundary was already capped, this one was not. A real VPN has a
/// handful of server IPs; 128 is far above any legitimate use.
pub const MAX_SERVER_IPS: usize = 128;

pub(crate) fn validate_interface(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("interface name empty");
    }
    if name.len() > IFNAMSIZ_MAX {
        bail!("interface name too long ({} > {IFNAMSIZ_MAX})", name.len());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        bail!("interface name contains invalid characters");
    }
    Ok(())
}

/// Ceiling on the tunnel interfaces accepted by `ApplyRules` — one nft rule
/// each. Far above any real number of simultaneous VPNs.
pub const MAX_INTERFACES: usize = 16;

pub(crate) fn validate_interfaces(names: &[String]) -> Result<()> {
    if names.is_empty() {
        bail!("no tunnel interface given");
    }
    if names.len() > MAX_INTERFACES {
        bail!(
            "too many tunnel interfaces: {} (max {MAX_INTERFACES})",
            names.len()
        );
    }
    names.iter().try_for_each(|n| validate_interface(n))
}

pub(crate) fn split_ips(ips: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    if ips.len() > MAX_SERVER_IPS {
        bail!(
            "VPN server IP list too long: {} entries (max {})",
            ips.len(),
            MAX_SERVER_IPS
        );
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        let parsed: IpAddr = ip.parse().with_context(|| format!("invalid IP '{ip}'"))?;
        match parsed {
            IpAddr::V4(_) => v4.push(ip.clone()),
            IpAddr::V6(_) => v6.push(ip.clone()),
        }
    }
    Ok((v4, v6))
}

/// Parse and validate a bypass CIDR list at the D-Bus trust boundary.
/// Returns canonicalized strings (host bits masked off) ready for storage.
///
/// Rejects: list size > [`MAX_BYPASS_CIDRS`], missing `/` prefix, invalid
/// address, prefix out of range, prefix `/0` (bypass everything is not a
/// meaningful rule), loopback, multicast, link-local (v4 169.254.0.0/16
/// and v6 fe80::/10), unspecified, and duplicates after canonicalization.
pub(crate) fn validate_bypass_cidrs(cidrs: &[String]) -> Result<Vec<String>> {
    if cidrs.len() > MAX_BYPASS_CIDRS {
        bail!(
            "bypass CIDR list too long: {} entries (max {})",
            cidrs.len(),
            MAX_BYPASS_CIDRS
        );
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(cidrs.len());
    for entry in cidrs {
        let canonical =
            canonicalize_cidr(entry).with_context(|| format!("invalid bypass CIDR '{entry}'"))?;
        if !seen.insert(canonical.clone()) {
            bail!(
                "duplicate bypass CIDR after canonicalization: '{}'",
                canonical
            );
        }
        out.push(canonical);
    }
    Ok(out)
}

/// Drop every CIDR that lies inside another one on the list. nft refuses a
/// `flags interval` set whose elements overlap, so `10.0.0.0/8` next to
/// `10.1.0.0/16` would make the whole kill-switch script fail to load. The
/// accepted address range is unchanged — a contained network adds nothing to
/// the one containing it. Pure (I6).
///
/// Expects the canonical, duplicate-free output of [`validate_bypass_cidrs`];
/// an unparseable entry is kept so the caller's own parsing still reports it.
pub(crate) fn collapse_contained(cidrs: &[String]) -> Vec<String> {
    let nets: Vec<Option<Net>> = cidrs.iter().map(|c| Net::parse(c)).collect();
    cidrs
        .iter()
        .zip(&nets)
        .filter(|(_, inner)| {
            !inner
                .as_ref()
                .is_some_and(|inner| nets.iter().flatten().any(|outer| outer.contains(inner)))
        })
        .map(|(cidr, _)| cidr.clone())
        .collect()
}

/// A network with its address left-aligned in 128 bits, so one prefix
/// comparison serves both families.
struct Net {
    is_v6: bool,
    bits: u128,
    prefix: u32,
}

impl Net {
    fn parse(cidr: &str) -> Option<Self> {
        let (addr, prefix) = cidr.split_once('/')?;
        let prefix = prefix.parse().ok()?;
        let (is_v6, bits) = match addr.parse().ok()? {
            IpAddr::V4(v4) => (false, u128::from(u32::from(v4)) << 96),
            IpAddr::V6(v6) => (true, u128::from(v6)),
        };
        Some(Self {
            is_v6,
            bits,
            prefix,
        })
    }

    /// True when `inner` is a strictly smaller network inside `self`.
    fn contains(&self, inner: &Self) -> bool {
        let host_bits = 128u32.saturating_sub(self.prefix);
        self.is_v6 == inner.is_v6
            && self.prefix < inner.prefix
            && (self.bits ^ inner.bits).checked_shr(host_bits).unwrap_or(0) == 0
    }
}

fn canonicalize_cidr(s: &str) -> Result<String> {
    let (addr_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("missing '/' prefix length"))?;
    if addr_str.is_empty() || prefix_str.is_empty() {
        bail!("empty address or prefix");
    }
    let addr: IpAddr = addr_str
        .parse()
        .with_context(|| format!("invalid IP address '{addr_str}'"))?;
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid prefix length '{prefix_str}'"))?;

    let canonical = check_and_mask(addr, prefix)?;
    // Masking can land on an address that isn't allowed (1.2.3.4/1 becomes
    // 0.0.0.0/1). Check the result too, or it is accepted now and refused when
    // the stored form comes back at connect.
    let network = canonical
        .split_once('/')
        .and_then(|(net, _)| net.parse().ok())
        .context("unreadable canonical form")?;
    check_and_mask(network, prefix)
}

fn check_and_mask(addr: IpAddr, prefix: u8) -> Result<String> {
    reject_special_address(&addr, prefix)?;
    match addr {
        IpAddr::V4(v4) => normalize_v4(v4, prefix),
        IpAddr::V6(v6) => normalize_v6(v6, prefix),
    }
}

/// Reject addresses/prefixes invalid for *any* family: /0 would exempt the
/// whole internet, and the loopback / multicast / unspecified ranges must
/// never reach the bypass set. Family-specific guards (prefix upper bound,
/// link-local) live in the `normalize_v*` fns. Pure (I6).
fn reject_special_address(addr: &IpAddr, prefix: u8) -> Result<()> {
    if prefix == 0 {
        bail!("prefix /0 not allowed (would bypass entire internet)");
    }
    if addr.is_loopback() {
        bail!("loopback address not allowed in bypass list");
    }
    if addr.is_multicast() {
        bail!("multicast address not allowed in bypass list");
    }
    if addr.is_unspecified() {
        bail!("unspecified address (0.0.0.0 or ::) not allowed in bypass list");
    }
    Ok(())
}

/// Canonicalize an IPv4 CIDR: enforce the /32 bound, reject link-local
/// (169.254.0.0/16), then mask host bits to the network address. Pure (I6).
fn normalize_v4(v4: std::net::Ipv4Addr, prefix: u8) -> Result<String> {
    if prefix > 32 {
        bail!("IPv4 prefix /{prefix} exceeds /32");
    }
    let oct = v4.octets();
    if oct[0] == 169 && oct[1] == 254 {
        bail!("link-local IPv4 (169.254.0.0/16) not allowed in bypass list");
    }
    let bits = u32::from_be_bytes(oct);
    let mask: u32 = u32::MAX << (32 - prefix);
    let net = bits & mask;
    let net_addr = std::net::Ipv4Addr::from(net.to_be_bytes());
    Ok(format!("{net_addr}/{prefix}"))
}

/// Canonicalize an IPv6 CIDR: enforce the /128 bound, reject link-local
/// (fe80::/10), then mask host bits to the network address. Pure (I6).
fn normalize_v6(v6: std::net::Ipv6Addr, prefix: u8) -> Result<String> {
    if prefix > 128 {
        bail!("IPv6 prefix /{prefix} exceeds /128");
    }
    let seg = v6.segments();
    if seg[0] & 0xffc0 == 0xfe80 {
        bail!("link-local IPv6 (fe80::/10) not allowed in bypass list");
    }
    let bits = u128::from_be_bytes(v6.octets());
    let mask: u128 = u128::MAX << (128 - prefix);
    let net = bits & mask;
    let net_addr = std::net::Ipv6Addr::from(net.to_be_bytes());
    Ok(format!("{net_addr}/{prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_simple_tunnel_name() {
        assert!(validate_interface("tun0").is_ok());
    }

    #[test]
    fn validate_accepts_dash_underscore_dot_colon() {
        // 11 chars, exercises all 4 allowed special characters (- _ . :)
        assert!(validate_interface("vpn-1_a.b:c").is_ok());
    }

    #[test]
    fn validate_rejects_empty() {
        assert!(validate_interface("").is_err());
    }

    #[test]
    fn validate_rejects_too_long() {
        // 16 chars exceeds IFNAMSIZ-1
        assert!(validate_interface("aaaaaaaaaaaaaaaa").is_err());
    }

    #[test]
    fn validate_rejects_shell_injection_attempt() {
        assert!(validate_interface("tun0; rm -rf /").is_err());
        assert!(validate_interface("tun0\"; nft drop").is_err());
        assert!(validate_interface("tun 0").is_err()); // space
    }

    #[test]
    fn interface_list_must_be_non_empty_and_bounded() {
        let list = |n: usize| (0..n).map(|i| format!("tun{i}")).collect::<Vec<_>>();
        // No interface would block every tunnel.
        assert!(validate_interfaces(&[]).is_err());
        assert!(validate_interfaces(&list(MAX_INTERFACES)).is_ok());
        assert!(validate_interfaces(&list(MAX_INTERFACES + 1)).is_err());
    }

    #[test]
    fn interface_list_rejects_any_invalid_name() {
        assert!(validate_interfaces(&["tun0".into(), "x\" accept".into()]).is_err());
    }

    #[test]
    fn split_ips_v4_only() {
        let (v4, v6) = split_ips(&["1.2.3.4".into()]).unwrap();
        assert_eq!(v4, vec!["1.2.3.4"]);
        assert!(v6.is_empty());
    }

    #[test]
    fn split_ips_v6_only() {
        let (v4, v6) = split_ips(&["2001:db8::1".into()]).unwrap();
        assert!(v4.is_empty());
        assert_eq!(v6, vec!["2001:db8::1"]);
    }

    #[test]
    fn split_ips_preserves_order_within_family() {
        let (v4, v6) = split_ips(&[
            "1.2.3.4".into(),
            "2001:db8::1".into(),
            "5.6.7.8".into(),
            "2001:db8::2".into(),
        ])
        .unwrap();
        assert_eq!(v4, vec!["1.2.3.4", "5.6.7.8"]);
        assert_eq!(v6, vec!["2001:db8::1", "2001:db8::2"]);
    }

    #[test]
    fn split_ips_accepts_list_at_the_cap() {
        // Boundary: exactly MAX_SERVER_IPS is allowed — the guard is `>`, not
        // `>=`. A false rejection here would break a legitimate multi-server
        // profile.
        let at_cap: Vec<String> = (0..MAX_SERVER_IPS)
            .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
            .collect();
        assert!(split_ips(&at_cap).is_ok());
    }

    #[test]
    fn split_ips_rejects_list_over_the_cap() {
        // Every element is inlined into the nft `ip daddr { … }` set, so an
        // unbounded list is an unbounded ruleset from one D-Bus call. Mirrors
        // the MAX_BYPASS_CIDRS guard on the sibling list argument.
        let over_cap: Vec<String> = (0..(MAX_SERVER_IPS + 1))
            .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
            .collect();
        assert!(split_ips(&over_cap).is_err());
    }

    #[test]
    fn split_ips_rejects_malformed() {
        assert!(split_ips(&["not-an-ip".into()]).is_err());
        assert!(split_ips(&["1.2.3.4".into(), "garbage".into()]).is_err());
        assert!(split_ips(&["256.0.0.1".into()]).is_err()); // out-of-range octet
    }

    // === bypass CIDR validation tests (Sprint 23 T1) ===

    #[test]
    fn validate_bypass_cidrs_accepts_ipv4() {
        let r = validate_bypass_cidrs(&["10.0.0.0/8".into(), "192.168.1.0/24".into()]).unwrap();
        assert_eq!(r, vec!["10.0.0.0/8", "192.168.1.0/24"]);
    }

    #[test]
    fn validate_bypass_cidrs_accepts_ipv6() {
        let r = validate_bypass_cidrs(&["2001:db8::/32".into()]).unwrap();
        assert_eq!(r, vec!["2001:db8::/32"]);
    }

    #[test]
    fn validate_bypass_cidrs_canonicalizes_host_bits_v4() {
        // 10.0.0.1/8 has host bits set — canonical form is 10.0.0.0/8.
        let r = validate_bypass_cidrs(&["10.0.0.1/8".into()]).unwrap();
        assert_eq!(r, vec!["10.0.0.0/8"]);
    }

    #[test]
    fn validate_bypass_cidrs_canonicalizes_host_bits_v6() {
        let r = validate_bypass_cidrs(&["2001:db8:1234::5/32".into()]).unwrap();
        assert_eq!(r, vec!["2001:db8::/32"]);
    }

    #[test]
    fn validate_bypass_cidrs_rejects_missing_prefix() {
        assert!(validate_bypass_cidrs(&["10.0.0.0".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_oversize_prefix() {
        assert!(validate_bypass_cidrs(&["10.0.0.0/33".into()]).is_err());
        assert!(validate_bypass_cidrs(&["2001:db8::/129".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_prefix_zero() {
        assert!(validate_bypass_cidrs(&["1.2.3.4/0".into()]).is_err());
        assert!(validate_bypass_cidrs(&["2001:db8::/0".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_loopback_v4() {
        assert!(validate_bypass_cidrs(&["127.0.0.1/8".into()]).is_err());
        assert!(validate_bypass_cidrs(&["127.0.0.0/8".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_loopback_v6() {
        assert!(validate_bypass_cidrs(&["::1/128".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_multicast_v4() {
        assert!(validate_bypass_cidrs(&["224.0.0.1/24".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_multicast_v6() {
        assert!(validate_bypass_cidrs(&["ff02::1/16".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_link_local_v4() {
        assert!(validate_bypass_cidrs(&["169.254.1.1/16".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_link_local_v6() {
        assert!(validate_bypass_cidrs(&["fe80::1/10".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_unspecified() {
        assert!(validate_bypass_cidrs(&["0.0.0.0/8".into()]).is_err());
        assert!(validate_bypass_cidrs(&["::/64".into()]).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_exceeds_max_count() {
        let many: Vec<String> = (0..(MAX_BYPASS_CIDRS + 1))
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        assert!(validate_bypass_cidrs(&many).is_err());
    }

    #[test]
    fn validate_bypass_cidrs_rejects_duplicate_after_canonicalize() {
        // Both 10.0.0.1/8 and 10.255.255.255/8 canonicalize to 10.0.0.0/8.
        let r = validate_bypass_cidrs(&["10.0.0.1/8".into(), "10.255.255.255/8".into()]);
        assert!(
            r.is_err(),
            "expected duplicate-after-canonicalize error, got {r:?}"
        );
    }

    #[test]
    fn validate_bypass_cidrs_accepts_empty_list() {
        let r = validate_bypass_cidrs(&[]).unwrap();
        assert!(r.is_empty());
    }

    // --- collapse_contained: nft interval sets reject overlapping elements. ---

    fn collapse(cidrs: &[&str]) -> Vec<String> {
        let owned: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        collapse_contained(&owned)
    }

    #[test]
    fn collapse_drops_v4_network_inside_a_wider_one() {
        assert_eq!(collapse(&["10.0.0.0/8", "10.1.0.0/16"]), ["10.0.0.0/8"]);
    }

    #[test]
    fn collapse_is_independent_of_list_order() {
        assert_eq!(
            collapse(&["10.1.2.3/32", "10.1.0.0/16", "10.0.0.0/8"]),
            ["10.0.0.0/8"]
        );
    }

    #[test]
    fn collapse_drops_v6_network_inside_a_wider_one() {
        assert_eq!(
            collapse(&["2001:db8:1::/48", "2001:db8::/32"]),
            ["2001:db8::/32"]
        );
    }

    #[test]
    fn collapse_keeps_adjacent_and_disjoint_networks() {
        let disjoint = ["10.0.0.0/9", "10.128.0.0/9", "192.168.1.0/24"];
        assert_eq!(collapse(&disjoint), disjoint);
    }

    #[test]
    fn collapse_never_mixes_address_families() {
        // a00::/8 has the same leading bits as 10.0.0.0/8.
        let mixed = ["a00::/8", "10.1.0.0/16"];
        assert_eq!(collapse(&mixed), mixed);
    }

    // --- canonicalize_cidr accept/normalize round-trip (T2: the masking
    //     logic was previously exercised only obliquely via the duplicate
    //     reject test; these pin the host-bit-masking directly, I4). ---

    #[test]
    fn canonicalize_masks_v4_host_bits() {
        assert_eq!(canonicalize_cidr("10.0.0.1/8").unwrap(), "10.0.0.0/8");
        assert_eq!(
            canonicalize_cidr("192.168.1.255/24").unwrap(),
            "192.168.1.0/24"
        );
        // Already-network is idempotent.
        assert_eq!(canonicalize_cidr("10.0.0.0/8").unwrap(), "10.0.0.0/8");
    }

    #[test]
    fn canonicalize_v4_host_prefix_is_identity() {
        // /32 has no host bits to mask — the literal passes through.
        assert_eq!(
            canonicalize_cidr("203.0.113.5/32").unwrap(),
            "203.0.113.5/32"
        );
    }

    #[test]
    fn canonicalize_masks_v6_host_bits() {
        assert_eq!(
            canonicalize_cidr("2001:db8::abcd/32").unwrap(),
            "2001:db8::/32"
        );
        assert_eq!(
            canonicalize_cidr("2001:db8:1234:5678::1/48").unwrap(),
            "2001:db8:1234::/48"
        );
        // /128 is identity.
        assert_eq!(
            canonicalize_cidr("2001:db8::1/128").unwrap(),
            "2001:db8::1/128"
        );
    }

    #[test]
    fn canonicalize_rejects_what_masking_turns_into_a_special_address() {
        // Accepted on Add but refused on connect, failing the whole list.
        assert!(canonicalize_cidr("1.2.3.4/1").is_err()); // 0.0.0.0/1
        assert!(canonicalize_cidr("::5/64").is_err()); // ::/64
        assert!(canonicalize_cidr("169.255.0.1/15").is_err()); // 169.254.0.0/15
    }

    #[test]
    fn canonical_output_is_accepted_again_unchanged() {
        for cidr in ["10.1.2.3/8", "168.0.0.1/7", "2001:db8::1/32", "9.9.9.9/32"] {
            let once = canonicalize_cidr(cidr).unwrap();
            assert_eq!(canonicalize_cidr(&once).unwrap(), once);
        }
    }

    #[test]
    fn canonicalize_rejects_missing_slash_and_empty_parts() {
        assert!(canonicalize_cidr("10.0.0.1").is_err());
        assert!(canonicalize_cidr("10.0.0.1/").is_err());
        assert!(canonicalize_cidr("/8").is_err());
    }

    #[test]
    fn canonicalize_rejects_bad_ip_and_prefix() {
        assert!(canonicalize_cidr("not.an.ip/24").is_err());
        assert!(canonicalize_cidr("10.0.0.0/abc").is_err());
    }

    // --- reject_special_address: direct leaf tests pinning the taxonomy. ---

    #[test]
    fn reject_special_address_rejects_prefix_zero() {
        assert!(reject_special_address(&"10.0.0.1".parse().unwrap(), 0).is_err());
        assert!(reject_special_address(&"2001:db8::1".parse().unwrap(), 0).is_err());
    }

    #[test]
    fn reject_special_address_rejects_loopback() {
        assert!(reject_special_address(&"127.0.0.1".parse().unwrap(), 8).is_err());
        assert!(reject_special_address(&"::1".parse().unwrap(), 128).is_err());
    }

    #[test]
    fn reject_special_address_rejects_multicast_and_unspecified() {
        assert!(reject_special_address(&"224.0.0.1".parse().unwrap(), 4).is_err());
        assert!(reject_special_address(&"ff02::1".parse().unwrap(), 16).is_err());
        assert!(reject_special_address(&"0.0.0.0".parse().unwrap(), 8).is_err());
        assert!(reject_special_address(&"::".parse().unwrap(), 64).is_err());
    }

    #[test]
    fn reject_special_address_accepts_normal() {
        assert!(reject_special_address(&"10.0.0.1".parse().unwrap(), 8).is_ok());
        assert!(reject_special_address(&"2001:db8::1".parse().unwrap(), 32).is_ok());
    }

    // --- normalize_v* : family-specific guards + masking at the leaf. ---

    #[test]
    fn normalize_v4_rejects_prefix_over_32_and_link_local() {
        assert!(normalize_v4("10.0.0.1".parse().unwrap(), 33).is_err());
        assert!(normalize_v4("169.254.1.1".parse().unwrap(), 16).is_err());
    }

    #[test]
    fn normalize_v6_rejects_prefix_over_128_and_link_local() {
        assert!(normalize_v6("2001:db8::1".parse().unwrap(), 129).is_err());
        assert!(normalize_v6("fe80::1".parse().unwrap(), 10).is_err());
        // febf:: is the top of the fe80::/10 link-local range.
        assert!(normalize_v6("febf::1".parse().unwrap(), 10).is_err());
        // fec0:: is just outside — accepted.
        assert!(normalize_v6("fec0::1".parse().unwrap(), 10).is_ok());
    }
}
