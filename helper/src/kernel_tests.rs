//! What the helper does to the network, checked on a real kernel with the real `ip`
//! and `nft`. Run by `tests/helper_kernel_test.sh`, which gives each test a private
//! network namespace. That needs no root and leaves the network of the machine alone.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
use std::process::{Child, Command};
use std::time::Duration;

use crate::bypass::{self, Routing};
use crate::firewall::{Firewall, Refreshed};
use crate::nft;
use crate::system::{Kernel, NFT_BIN, System};
use crate::uplink::{self, Hop};

/// Stop rather than change the real network.
fn private_network() {
    let outside = std::env::var("OUTER_NETNS").expect("run tests/helper_kernel_test.sh");
    assert_ne!(outside, namespace("self"), "not in a private network");
}

fn namespace(process: &str) -> String {
    let link = std::fs::read_link(format!("/proc/{process}/ns/net")).unwrap();
    link.to_string_lossy().into_owned()
}

/// Run shell commands, all of which must work, and return what they print.
fn sh(commands: &str) -> String {
    let output = Command::new("sh").args(["-ec", commands]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{commands}\n{stderr}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn cidrs(list: &[&str]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

// ---- bypass routes ----

/// IPv4 by Wi-Fi with a router, IPv6 by a link without one, and a VPN that takes all
/// traffic the way OpenVPN 3 does.
fn two_uplinks_and_a_vpn() {
    private_network();
    sh("
        ip link set lo up
        for dev in wifi0 link6 tun0; do ip link add $dev type dummy; ip link set $dev up; done
        ip addr add 192.168.1.5/24 dev wifi0
        ip -6 addr add 2001:db8:1::5/64 dev link6 nodad
        ip addr add 10.8.0.2/24 dev tun0
        ip -6 addr add fd00:8::2/64 dev tun0 nodad
        ip route add default via 192.168.1.1 dev wifi0
        ip route add 0.0.0.0/1 dev tun0
        ip route add 128.0.0.0/1 dev tun0
        ip -6 route add default dev link6
        ip -6 route add 2000::/3 dev tun0
    ");
}

#[track_caller]
fn goes_through(address: &str, iface: &str) {
    let route = sh(&format!("ip route get {address}"));
    assert!(
        route.contains(&format!("dev {iface} ")),
        "{address}: {route}"
    );
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn bypassed_networks_leave_by_the_interface_of_their_family() {
    two_uplinks_and_a_vpn();
    goes_through("10.9.0.1", "tun0");
    goes_through("2001:db8:9::1", "tun0");

    let mut net = uplink::capture().await.unwrap();
    let (applied, failed) =
        bypass::install_rules(&cidrs(&["10.9.0.0/16", "2001:db8:9::/48"])).await;
    assert_eq!((applied.len(), failed), (2, vec![]));
    bypass::populate_table(&mut net).await.unwrap();
    goes_through("10.9.0.1", "wifi0");
    goes_through("2001:db8:9::1", "link6");
    goes_through("10.10.0.1", "tun0");
    goes_through("2001:db8:10::1", "tun0");

    bypass::teardown_routing().await.unwrap();
    goes_through("10.9.0.1", "tun0");
    goes_through("2001:db8:9::1", "tun0");
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn only_our_own_rules_are_counted_and_deleted() {
    two_uplinks_and_a_vpn();
    sh("ip rule add to 1.2.3.4/32 lookup 200 priority 100");
    let ours = cidrs(&["10.9.0.0/16", "10.7.0.1/32", "2001:db8:9::/48"]);
    // One that is malformed doesn't stop those after it.
    let list = [cidrs(&["not-a-cidr"]), ours.clone()].concat();
    let (applied, failed) = bypass::install_rules(&list).await;
    assert_eq!(applied, ours);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(bypass::rules_left(false).await.unwrap(), 2);
    assert_eq!(bypass::rules_left(true).await.unwrap(), 1);

    bypass::teardown_routing().await.unwrap();
    assert_eq!(bypass::rules_left(false).await.unwrap(), 0);
    assert_eq!(bypass::rules_left(true).await.unwrap(), 0);
    let others = sh("ip rule show priority 100");
    assert!(others.contains("1.2.3.4"), "{others}");
    // Also with nothing to remove.
    bypass::teardown_routing().await.unwrap();
}

/// The VPN's own default route comes first, as with a server that pushes one.
#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn a_vpn_is_not_taken_for_the_uplink() {
    private_network();
    sh("
        ip link add wifi0 type dummy; ip link set wifi0 up
        ip addr add 192.168.1.5/24 dev wifi0
        ip tuntap add tun0 mode tun; ip link set tun0 up
        ip addr add 10.8.0.2/24 dev tun0
        ip route add default dev tun0 metric 50
        ip route add default via 192.168.1.1 dev wifi0 metric 600
        ip -6 route add default dev tun0 metric 50
    ");
    let net = uplink::capture().await.unwrap();
    assert_eq!(net.v4.iface, "wifi0");
    assert_eq!(net.v6, Ok(None));
}

/// As on some rented servers and with some providers.
#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn a_gateway_outside_the_network_of_its_interface_works() {
    two_uplinks_and_a_vpn();
    sh("
        ip route del default
        ip route add default via 203.0.113.1 dev wifi0 onlink
        ip -6 route del default
        ip -6 route add default via 2001:db8:ffff::1 dev link6 onlink
    ");
    let mut net = uplink::capture().await.unwrap();
    bypass::populate_table(&mut net).await.unwrap();
    assert!(matches!(net.v6, Ok(Some(_))), "{:?}", net.v6);
    bypass::install_rules(&cidrs(&["10.9.0.0/16", "2001:db8:9::/48"])).await;
    goes_through("10.9.0.1", "wifi0");
    goes_through("2001:db8:9::1", "link6");
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn an_ipv6_route_that_is_refused_leaves_ipv4_alone() {
    two_uplinks_and_a_vpn();
    let mut net = uplink::capture().await.unwrap();
    // Or the gateway below could be reached.
    sh("ip -6 route del default");
    net.v6 = Ok(Some(Hop {
        gateway: Some("2001:db8:ffff::1".into()),
        iface: "link6".into(),
        onlink: false,
    }));
    bypass::populate_table(&mut net).await.unwrap();
    assert!(net.v6.is_err());
    let list = cidrs(&["10.9.0.0/16", "2001:db8:9::/48"]);
    let (usable, failed) = bypass::without_route(&list, &net);
    assert_eq!((usable.len(), failed.len()), (1, 1));
    bypass::install_rules(&usable).await;
    goes_through("10.9.0.1", "wifi0");
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn without_ipv6_only_the_ipv4_networks_are_bypassed() {
    two_uplinks_and_a_vpn();
    sh("ip -6 route del default");
    let mut net = uplink::capture().await.unwrap();
    bypass::populate_table(&mut net).await.unwrap();
    let list = cidrs(&["10.9.0.0/16", "2001:db8:9::/48"]);
    let (usable, failed) = bypass::without_route(&list, &net);
    assert_eq!((usable.len(), failed.len()), (1, 1));
    assert_eq!(failed[0].0, "2001:db8:9::/48");
    bypass::install_rules(&usable).await;
    goes_through("10.9.0.1", "wifi0");
    // Why it is a failure: it goes through the VPN all the same.
    goes_through("2001:db8:9::1", "tun0");
}

/// What is read back is what was asked for, or every refresh would renew the routes.
#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn routes_read_back_as_they_were_made() {
    two_uplinks_and_a_vpn();
    // IPv6 without a gateway, as set up; then both with one; then not on the link.
    for change in [
        "true",
        "ip -6 route del default; ip -6 route add default via fe80::1 dev link6 metric 600",
        "ip route replace default via 203.0.113.1 dev wifi0 onlink
         ip -6 route del default; ip -6 route add default via 2001:db8:ffff::1 dev link6 onlink",
        "ip -6 route del default",
    ] {
        sh(change);
        let mut net = uplink::capture().await.unwrap();
        bypass::populate_table(&mut net).await.unwrap();
        let list = cidrs(&["10.9.0.0/16", "10.7.0.1/32", "2001:db8:9::/48"]);
        let (usable, _) = bypass::without_route(&list, &net);
        let (applied, failed) = bypass::install_rules(&usable).await;
        assert_eq!(failed, vec![]);
        let expected = Routing::expected(&applied, &net);
        assert_eq!(bypass::routing().await.unwrap(), expected, "{change}");
        assert_eq!(expected.rules[0], 2);

        bypass::teardown_routing().await.unwrap();
        let none = Routing {
            v4: None,
            v6: None,
            rules: [0, 0],
        };
        assert_eq!(bypass::routing().await.unwrap(), none, "{change}");
    }
}

/// Another Wi-Fi, or the same after a while: the kernel takes our route away with the
/// address, and says nothing.
#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn a_lost_address_takes_the_route_along_and_that_is_seen() {
    two_uplinks_and_a_vpn();
    let mut net = uplink::capture().await.unwrap();
    bypass::populate_table(&mut net).await.unwrap();
    let (applied, _) = bypass::install_rules(&cidrs(&["10.9.0.0/16"])).await;
    let expected = Routing::expected(&applied, &net);
    goes_through("10.9.0.1", "wifi0");

    // Between two networks.
    sh("ip addr flush dev wifi0");
    assert!(uplink::capture().await.is_err());
    goes_through("10.9.0.1", "tun0");
    // Back as it was, except for our route.
    sh("
        ip addr add 192.168.1.5/24 dev wifi0
        ip route add default via 192.168.1.1 dev wifi0
    ");
    assert_eq!(uplink::capture().await.unwrap(), net);
    let left = bypass::routing().await.unwrap();
    assert_ne!(left, expected);
    assert_eq!((left.v4, left.rules), (None, [1, 0]));
}

/// `ip` is asked for numbers, as another file may give table 100 another name.
#[test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
fn ip_prints_the_number_of_a_table() {
    two_uplinks_and_a_vpn();
    // It has a name on every system: `main`.
    let rules = sh("ip -N -j rule show");
    assert!(rules.contains(r#""table":"254""#), "{rules}");
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn default_routes_are_read_as_the_kernel_has_them() {
    two_uplinks_and_a_vpn();
    let net = uplink::capture().await.unwrap();
    let hop = |gateway: Option<&str>, iface: &str| Hop {
        gateway: gateway.map(Into::into),
        iface: iface.into(),
        onlink: false,
    };
    assert_eq!(net.v4, hop(Some("192.168.1.1"), "wifi0"));
    assert_eq!(net.v6, Ok(Some(hop(None, "link6"))));

    sh("ip -6 route del default; ip -6 route add unreachable default");
    let net = uplink::capture().await.unwrap();
    assert_eq!(net.v6, Ok(None));

    // Several gateways: not supported, and no reason to give up on IPv4.
    sh("
        ip -6 route del unreachable default
        ip -6 route add default nexthop via 2001:db8:1::1 dev link6 \
            nexthop via 2001:db8:1::2 dev link6
    ");
    let net = uplink::capture().await.unwrap();
    assert_eq!(net.v4, hop(Some("192.168.1.1"), "wifi0"));
    assert!(net.v6.is_err(), "{:?}", net.v6);
}

// ---- firewall ----

const FAR_V4: &str = "192.168.1.2";
const FAR_LOCAL: &str = "fd00:1::2";
const FAR_GLOBAL: &str = "2001:db8:1::2";

/// Another computer on the same network, for as long as this exists.
struct FarSide(Child);

impl FarSide {
    fn new() -> Self {
        private_network();
        let sleep = Command::new("unshare")
            .args(["-n", "sleep", "60"])
            .spawn()
            .unwrap();
        // From here on it is stopped even if the rest fails.
        let far = Self(sleep);
        let pid = far.0.id().to_string();
        while namespace(&pid) == namespace("self") {
            std::thread::sleep(Duration::from_millis(10));
        }
        sh(&format!(
            "
            ip link set lo up
            ip link add wifi0 type veth peer name far0 netns {pid}
            ip addr add 192.168.1.5/24 dev wifi0
            ip -6 addr add fd00:1::5/64 dev wifi0 nodad
            ip -6 addr add 2001:db8:1::5/64 dev wifi0 nodad
            ip link set wifi0 up
            far='nsenter -t {pid} -n ip'
            $far addr add {FAR_V4}/24 dev far0
            $far -6 addr add {FAR_LOCAL}/64 dev far0 nodad
            $far -6 addr add {FAR_GLOBAL}/64 dev far0 nodad
            $far link set far0 up
            "
        ));
        // The link needs a moment.
        let up = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            reaches(FAR_LOCAL) && reaches(FAR_GLOBAL) && reaches(FAR_V4)
        });
        assert!(up, "the far side can't be reached even without a firewall");
        far
    }
}

impl Drop for FarSide {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether the far side answers. Nothing listens there, so it refuses, which only
/// arrives if packets get through both ways. All it learned about its neighbours is
/// forgotten first.
fn reaches(address: &str) -> bool {
    sh("ip neigh flush dev wifi0; ip -6 neigh flush dev wifi0");
    let address = SocketAddr::new(address.parse::<IpAddr>().unwrap(), 9);
    match TcpStream::connect_timeout(&address, Duration::from_secs(2)) {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::ConnectionRefused,
    }
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn a_server_is_reached_over_ipv6_after_its_neighbour_entry_is_gone() {
    let _far = FarSide::new();
    let script = nft::add_rules_script(&["tun0"], &[], &[FAR_GLOBAL], false, &[], &[]);
    Kernel.run_nft(&script).await.unwrap();
    assert!(reaches(FAR_GLOBAL));
    assert!(!reaches(FAR_LOCAL), "not a server");
    assert!(!reaches(FAR_V4), "not a server");

    // As it was before: the test has to notice.
    let without: Vec<_> = script.lines().filter(|l| !l.contains("icmpv6")).collect();
    Kernel.run_nft(&without.join("\n")).await.unwrap();
    assert!(!reaches(FAR_GLOBAL), "reached without neighbour discovery");

    Kernel.run_nft(nft::remove_rules_script()).await.unwrap();
    assert!(reaches(FAR_LOCAL) && reaches(FAR_V4));
}

/// Whether a packet from port 546 to the DHCPv6 servers and this port may leave.
fn may_ask_dhcpv6(port: u16) -> bool {
    let index = sh("ip -o link show wifi0 | cut -d: -f1")
        .trim()
        .parse()
        .unwrap();
    let servers = SocketAddrV6::new("ff02::1:2".parse().unwrap(), port, 0, index);
    let socket = UdpSocket::bind("[::]:546").unwrap();
    match socket.send_to(b"solicit", servers) {
        Ok(_) => true,
        // How a packet that the firewall drops comes back to its sender.
        Err(e) if e.kind() == ErrorKind::PermissionDenied => false,
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn an_address_can_be_renewed_by_dhcpv6() {
    let _far = FarSide::new();
    let script = nft::add_rules_script(&["tun0"], &[], &[], false, &[], &[]);
    Kernel.run_nft(&script).await.unwrap();
    assert!(may_ask_dhcpv6(547));
    assert!(!may_ask_dhcpv6(548), "only DHCPv6");
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn allow_lan_covers_ipv4_and_ipv6_but_no_public_address() {
    let _far = FarSide::new();
    for allow in [true, false] {
        let script = nft::add_rules_script(&["tun0"], &[], &[], allow, &[], &[]);
        Kernel.run_nft(&script).await.unwrap();
        assert_eq!(reaches(FAR_V4), allow);
        assert_eq!(reaches(FAR_LOCAL), allow);
        assert!(!reaches(FAR_GLOBAL));
    }
}

#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn nft_takes_the_script_with_everything_in_it() {
    private_network();
    let script = nft::add_rules_script(
        &["tun0", "tun1"],
        &["1.2.3.4", "5.6.7.8"],
        &["2001:db8::1", "2001:db8::2"],
        true,
        &["10.9.0.0/16", "10.7.0.1/32"],
        &["2001:db8:9::/48"],
    );
    // Also in place of rules that are up.
    for _ in 0..2 {
        Kernel.run_nft(&script).await.unwrap();
    }
    let rules = sh("nft list table inet openvpn3_killswitch");
    assert!(rules.contains("policy drop"), "{rules}");
    assert!(rules.contains("nd-neighbor-solicit"), "{rules}");
    Kernel.run_nft(nft::remove_rules_script()).await.unwrap();
    assert_eq!(sh("nft list tables"), "");
}

/// Whatever another program does to our table, and only that.
#[tokio::test]
#[ignore = "needs a private network: tests/helper_kernel_test.sh"]
async fn rules_that_others_remove_or_change_are_restored() {
    private_network();
    let firewall = Firewall::default();
    let script = nft::add_rules_script(
        &["tun0"],
        &["203.0.113.1"],
        &[],
        true,
        &["10.9.0.0/16", "10.7.0.1/32"],
        &["2001:db8:9::/48"],
    );
    assert_eq!(Kernel.nft_table().await.unwrap(), None);
    firewall.load(&Kernel, "A", &script).await.unwrap();
    let refresh = async || firewall.refresh(&Kernel, "A").await.unwrap();
    assert_eq!(refresh().await, Refreshed::Unchanged);
    // Tables of others don't matter.
    sh(&format!("{NFT_BIN} add table inet other"));
    assert_eq!(refresh().await, Refreshed::Unchanged);

    let table = nft::TABLE;
    for change in [
        "flush ruleset".to_string(),
        format!("delete table inet {table}"),
        format!("flush chain inet {table} output"),
        format!("insert rule inet {table} output accept"),
        format!("add chain inet {table} output '{{ policy accept; }}'"),
        format!("delete element inet {table} bypass_set '{{ 10.9.0.0/16 }}'"),
    ] {
        sh(&format!("{NFT_BIN} {change}"));
        assert_eq!(refresh().await, Refreshed::Restored, "{change}");
        assert_eq!(refresh().await, Refreshed::Unchanged, "{change}");
        let rules = sh(&format!("{NFT_BIN} list table inet {table}"));
        for part in ["policy drop", "203.0.113.1", "10.9.0.0/16", "tun0"] {
            assert!(rules.contains(part), "{change}: no {part} in {rules}");
        }
    }

    firewall.remove(&Kernel).await.unwrap();
    assert_eq!(refresh().await, Refreshed::NoneWanted);
    assert_eq!(Kernel.nft_table().await.unwrap(), None);
}
