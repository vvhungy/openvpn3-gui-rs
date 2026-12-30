//! Where the default routes lead without the VPN, which is where bypassed traffic
//! goes. Only reads; [`crate::bypass`] makes the routes from it.

use anyhow::{Context, Result, bail};

use crate::ip;
use crate::tool::{self, TOOL_TIMEOUT};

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
    /// `None` on a network without IPv6. That and an error only concern the IPv6
    /// networks to bypass: they are reported as failed.
    pub v6: Result<Option<Hop>, NoHop>,
}

/// Why it isn't known where IPv6 leads, or why it can't be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoHop {
    /// Says nothing about the network.
    Unreadable(String),
    /// The reason is the same for as long as the network is: networks are compared.
    Unusable(String),
}

impl std::fmt::Display for NoHop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unreadable(reason) | Self::Unusable(reason)) = self;
        f.write_str(reason)
    }
}

/// A default route we can't make a copy of. Without the route itself, which can hold
/// a countdown (`expires`).
#[derive(Debug, PartialEq, Eq)]
struct Unsupported(&'static str);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a default route with {} is not supported", self.0)
    }
}

impl std::error::Error for Unsupported {}

/// Capture where the default routes lead, for both families. The IPv4 one is
/// required.
pub async fn capture() -> Result<CapturedNet> {
    let vpns = vpn_interfaces().await.context("list interfaces")?;
    let v4 = capture_default_one_family(false, &vpns)
        .await
        .context("capture v4 default route")?
        .context("no IPv4 default route on this system")?;
    let v6 = capture_default_one_family(true, &vpns).await.map_err(|e| {
        let reason = format!("IPv6 default route: {e:#}");
        if e.is::<Unsupported>() {
            NoHop::Unusable(reason)
        } else {
            NoHop::Unreadable(reason)
        }
    });
    Ok(CapturedNet { v4, v6 })
}

async fn vpn_interfaces() -> Result<Vec<String>> {
    let mut cmd = ip::command(false);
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
    let links = ip::json_list(json)?;
    let vpns = links.iter().filter(|link| is_vpn(link));
    vpns.map(|link| {
        let name = link.get("ifname").and_then(|n| n.as_str());
        Ok(name.context("interface without a name")?.to_string())
    })
    .collect()
}

async fn capture_default_one_family(v6: bool, vpns: &[String]) -> Result<Option<Hop>> {
    if v6 && !ip::has_ipv6() {
        return Ok(None);
    }
    let mut cmd = ip::command(v6);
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
pub fn parse_default_route(json: &str, vpns: &[String]) -> Result<Option<Hop>> {
    let leads_out = |route: &serde_json::Value| {
        let field = |name| route.get(name).and_then(|f| f.as_str());
        // `unreachable default dev lo` and the like say that there is none.
        field("type").is_none_or(|kind| kind == "unicast")
            && !field("dev").is_some_and(|dev| vpns.iter().any(|vpn| vpn == dev))
    };
    let Some(route) = ip::json_list(json)?.into_iter().find(leads_out) else {
        return Ok(None);
    };
    if route.get("via").is_some() {
        bail!(Unsupported("a gateway of the other family"));
    }
    if route.get("nexthops").is_some() {
        bail!(Unsupported("several gateways"));
    }
    let field = |name| Some(route.get(name)?.as_str()?.to_string());
    let flags = route.get("flags").and_then(|f| f.as_array());
    Ok(Some(Hop {
        gateway: field("gateway"),
        iface: field("dev").context("default route missing 'dev' field")?,
        onlink: flags.is_some_and(|flags| flags.iter().any(|f| f == "onlink")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            parse_default_route(via, &[])
                .unwrap_err()
                .is::<Unsupported>()
        );
        for unreadable in [r#"[{"dst":"default"}]"#, "no JSON"] {
            let e = parse_default_route(unreadable, &[]).unwrap_err();
            assert!(!e.is::<Unsupported>(), "{unreadable}");
        }
    }

    /// Or the routes would be made again with every look at the same network.
    #[test]
    fn a_route_that_is_not_supported_is_so_for_the_same_reason_every_time() {
        let reason = |expires: u32| {
            let route = format!(
                r#"[{{"dst":"default","protocol":"ra","metric":1024,"expires":{expires},"nexthops":[{{"gateway":"fe80::1","dev":"a"}},{{"gateway":"fe80::2","dev":"a"}}]}}]"#
            );
            let e = parse_default_route(&route, &[]).unwrap_err();
            assert!(e.is::<Unsupported>());
            format!("{e:#}")
        };
        assert_eq!(reason(1800), reason(1790));
    }
}
