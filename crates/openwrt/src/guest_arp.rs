// SPDX-License-Identifier: GPL-2.0-or-later

//! What the AP knows of its LAN, and the rules that bind a guest on br-lan to
//! the address that a DHCP server gave it.

use crate::actions::valid_mac;
use crate::collect::parse_fdb;
use crate::guest::{nft_elements, Prefix};
use crate::guest_vlan::{guest_gate_script, vlan_bridge_ok};
use base::net::{ifname_ok, is_global_unicast};
use base::text::hex;
use base::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::Ipv4Addr;
use translate::MGMT_BRIDGE;

/// The rules are loaded, but guests on the shared LAN stay cut off because its
/// gateway is not known yet. Call set_guest again later.
pub const ERR_GUEST_GATEWAY: &str = "The gateway of br-lan is not known (no default route through it, no address of the AP in its subnet, or no neighbour entry or bridge port for it)";

/// The lifetime of a guest's MAC/IP binding, as nft timeouts. It ends after
/// GUEST_LEASE_IDLE without an IPv4 packet from the guest, and at the latest
/// GUEST_LEASE_CAP after the last DHCP ACK.
pub(crate) const GUEST_LEASE_IDLE: &str = "24h";
pub(crate) const GUEST_LEASE_CAP: &str = "4d";

/// Only the native LAN shares the management gateway. Under bridge VLAN
/// filtering the L3 device is br-lan.1 but nft still sees the br-lan bridge.
/// The bridge knows the gateway's port only while it has seen a frame from it
/// in the last minutes. A gateway may drop pings, so when the first ping did
/// not bring one the neighbour entry is flushed: The next ping then has to ask
/// by ARP, and the gateway's ARP reply teaches the bridge the port.
pub(crate) const GUEST_LAN_SCRIPT: &str = concat!(
    r#"L=br-lan
[ ! -d /sys/class/net/br-oxmgmt/bridge ] || { L=br-oxmgmt; echo "own $L"; }
fdb() { hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' /sys/class/net/$L/brforward 2>/dev/null; }
sed -n 's/^nameserver \([0-9.]*\)$/dns \1/p' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null
echo "mac $(cat /sys/class/net/$L/address)"
echo "ip $({ ip -4 addr show $L.1 2>/dev/null; ip -4 addr show $L; } | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -1)"
{ ip -4 addr show $L.1 2>/dev/null; ip -4 addr show $L; } | sed -n 's/.*inet \([0-9./]*\).*/net \1/p'
ip -4 route show default | awk -v l=$L '$1=="default" && $2=="via" && $4=="dev" && ($5==l || $5==l ".1") {print $3, $5; exit}' |
while read -r gw dev; do
  neigh() { awk -v gw="$gw" -v dev="$dev" '$1==gw && $3 ~ /^0x[26]$/ && $6==dev {print "gateway", gw, $4; exit}' /proc/net/arp; }
  ping -c 1 -W 1 "$gw" >/dev/null 2>&1 </dev/null
  mac=$(neigh)
  if ! fdb | grep -q "^$(echo "${mac##* }" | tr -d :) "; then
    ip neigh flush to "$gw" dev "$dev" >/dev/null 2>&1
    ping -c 2 -W 1 "$gw" >/dev/null 2>&1 </dev/null
  fi
  neigh
done
for port in /sys/class/net/$L/brif/*; do
  [ -e "$port/port_no" ] || continue
  echo "port ${port##*/} $(cat "$port/port_no")"
done
fdb
nft list table bridge unifi_guest 2>/dev/null | awk '$1 == "chain" && $2 ~ /^guest_policy_/ { print "marker", $2 }'
"#,
    guest_gate_script!(),
    r#"
nft list set bridge unifi_guest guest_ifs 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' | sed 's/^/covered /'
for i in /sys/class/net/*; do echo "live ${i##*/}"; done
for br in /sys/class/net/br-uow[0-9]* /sys/class/net/br-lan; do
  [ -d "$br/bridge" ] && [ "${br##*/}" != $L ] || continue
  echo vlan "${br##*/}" $(ls "$br/brif" 2>/dev/null)
done"#
);

#[derive(Clone, Debug, Default)]
pub(crate) struct GuestLAN {
    /// The AP has its address on MGMT_BRIDGE. br-lan is one of `vlans` then.
    pub moved: bool,
    /// The first address of br-lan, the one nft redirect sends to. The kernel
    /// asks for a guest's MAC from the address in the guest's subnet, `local`.
    /// They differ when br-lan has more than one subnet.
    pub ip: Option<Ipv4Addr>,
    pub local: Option<Ipv4Addr>,
    /// all addresses of the AP on br-lan
    pub addrs: Vec<Ipv4Addr>,
    pub mac: String,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: String,
    pub uplink: String,
    pub marker: String,
    /// of br-lan, the one that holds the gateway
    pub subnet: Option<Prefix>,
    /// the VLAN bridges
    pub vlans: Vec<String>,
    /// VLAN bridge -> MAC, where the portal's rules let guests in now
    pub gate: BTreeMap<String, String>,
    /// the portal is on, and those in gate are let in one by one (guest_vlans)
    pub gated: bool,
    /// a guest interface is on br-lan, not on a VLAN bridge
    pub shared: bool,
    /// a guest interface exists that the present rules do not name
    pub uncovered: bool,
}

/// A number as the kernel writes it: 0x3, 017, 3.
pub(crate) fn parse_number(s: &str) -> Option<u32> {
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None if s.len() > 1 && s.starts_with('0') => (s, 8),
        None => (s, 10),
    };
    u32::from_str_radix(digits, radix).ok().filter(|_| !digits.starts_with('+'))
}

/// The LAN and its DNS servers.
pub(crate) fn parse_guest_lan(out: &str, ifnames: &[String]) -> (GuestLAN, Vec<Ipv4Addr>) {
    let mut lan = GuestLAN::default();
    let mut dns: Vec<Ipv4Addr> = Vec::new();
    let mut ports: BTreeMap<i64, &str> = BTreeMap::new();
    let (mut tagged, mut live, mut covered) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut nets: Vec<Prefix> = Vec::new();
    for line in out.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [what, value, more @ ..] = f.as_slice() else { continue };
        let ip = value.parse().ok().filter(|a| is_global_unicast(*a));
        match (*what, more) {
            ("port", [n]) if ifname_ok(value) => {
                if let Some(n) = parse_number(n).filter(|n| *n > 0) {
                    ports.insert(n.into(), value);
                }
            }
            ("live", _) => _ = live.insert(*value),
            ("covered", _) => _ = covered.insert(*value),
            ("marker", _) => lan.marker = value.to_string(),
            ("own", _) => lan.moved = *value == MGMT_BRIDGE,
            ("mac", _) if valid_mac(value) => lan.mac = value.to_string(),
            ("ip", _) if ip.is_some() => lan.ip = ip,
            ("net", _) => {
                let Some(p) = Prefix::parse(value) else { continue };
                if !lan.addrs.contains(&p.addr()) {
                    lan.addrs.push(p.addr());
                }
                if p.bits() >= 8 {
                    nets.push(p);
                }
            }
            ("gateway", [mac]) if ip.is_some() && valid_mac(mac) => {
                (lan.gateway, lan.gateway_mac) = (ip, mac.to_string());
            }
            ("dns", _) => dns.extend(ip.filter(|ip| !dns.contains(ip))),
            ("gate", [mac]) if vlan_bridge_ok(value) && valid_mac(mac) => {
                lan.gate.insert(value.to_string(), mac.to_string());
            }
            ("vlan", _) => {
                let id = value.strip_prefix("br-uow").and_then(|v| v.parse::<u32>().ok());
                let tag = id.is_some_and(|id| id > 1 && id <= 4094 && *value == format!("br-uow{id}"));
                if tag || lan.moved && *value == "br-lan" {
                    lan.vlans.push(value.to_string());
                    tagged.extend(more.iter().copied());
                }
            }
            _ => {}
        }
    }
    for e in parse_fdb(out) {
        // A guest that sends from the gateway's MAC moves the entry to its
        // own port. That port is never the way to the gateway.
        let p = ports.get(&e.port).copied().unwrap_or_default();
        if e.mac == lan.gateway_mac && !e.local && !ifnames.iter().any(|i| i == p) {
            lan.uplink = p.to_string();
            break;
        }
    }
    if let Some(gw) = lan.gateway {
        for p in nets {
            if p.contains(gw) && lan.subnet.is_none_or(|s| p.bits() > s.bits()) {
                (lan.subnet, lan.local) = (Some(p.masked()), Some(p.addr()));
            }
        }
        // Last, whatever the order of the servers
        if !dns.contains(&gw) {
            dns.push(gw);
        }
    }
    lan.uncovered = ifnames.iter().any(|i| live.contains(i.as_str()) && !covered.contains(i.as_str()));
    lan.shared = ifnames.iter().any(|i| !tagged.contains(i.as_str()));
    (lan, dns)
}

/// A rule against guests that send from the gateway's MAC. The bridge learns
/// the port of an ordinary frame after prerouting, so there it cannot move the
/// gateway to a guest port, which hides the uplink and makes the next sync clear
/// all bindings. It does not depend on the uplink, as it is needed most when the
/// gateway is on a guest port already. A frame to 01:80:c2:00:00:0e is learned
/// before any hook and can still move it.
pub(crate) fn gateway_drop(bridge: &str, mac: &str) -> String {
    if mac.is_empty() {
        return String::new();
    }
    format!("\t\tiifname @guest_ifs meta ibrname \"{bridge}\" ether saddr {mac} drop\n")
}

/// Writes an IPv4 address as the number that a raw nft match takes.
fn ip_hex(a: Ipv4Addr) -> String {
    format!("0x{:08x}", u32::from(a))
}

fn join(ips: &[Ipv4Addr], f: impl Fn(Ipv4Addr) -> String) -> String {
    ips.iter().copied().map(f).collect::<Vec<_>>().join(", ")
}

/// What the rules for br-lan need to know of its gateway, all of it.
struct Gateway<'a> {
    ip: Ipv4Addr,
    mac: &'a str,
    subnet: Prefix,
}

impl GuestLAN {
    /// The bridge with the AP's own address.
    pub(crate) fn own_bridge(&self) -> &'static str {
        if self.moved {
            MGMT_BRIDGE
        } else {
            "br-lan"
        }
    }

    fn known_gateway(&self) -> Option<Gateway<'_>> {
        let known = !self.gateway_mac.is_empty() && !self.uplink.is_empty();
        let (ip, subnet) = (self.gateway?, self.subnet?);
        known.then_some(Gateway { ip, mac: &self.gateway_mac, subnet })
    }

    pub(crate) fn gateway_known(&self) -> bool {
        self.known_gateway().is_some()
    }

    /// Tells the caller of set_guest that guests on br-lan are still cut off.
    /// Guests on VLAN bridges do not need the gateway of br-lan.
    pub(crate) fn pending(&self) -> Result<()> {
        if self.shared && !self.gateway_known() {
            return Err(Error::mark(ERR_GUEST_GATEWAY));
        }
        Ok(())
    }

    /// Keep what was learned while the rules it depends on stay the same. A
    /// changed gateway, bridge, server or rule replaces the entire table, as on
    /// first install. `base` is `rules` without the parts that do not count: The
    /// interfaces, as a binding names none and a Wi-Fi reload can rename them,
    /// the gateway's port, as the same gateway moves to another one when the AP
    /// loses its cable and uplinks over Wi-Fi, and the restricted and
    /// pre-allowed ranges, as no rule that learns or checks a binding reads
    /// them. The servers count: No guest may hold the address of one. When a
    /// guest interface was there without rules, its guests could have put
    /// something in the learned sets.
    pub(crate) fn retain_leases(&self, rules: &str, base: &str) -> String {
        let marker = format!("guest_policy_{}", hex(&Sha256::digest(base)));
        let mut rules = rules.to_string();
        if marker == self.marker && !self.uncovered {
            let mut reset = String::from("flush table bridge unifi_guest\n");
            let sets = [
                "guest_ifs",
                "restricted",
                "pre_allow",
                "dns",
                "authorized",
                "gateway_port",
                "arp_requests",
                "dhcp_requests",
            ];
            for set in sets {
                _ = writeln!(reset, "delete set bridge unifi_guest {set}");
            }
            if base.contains("set guest_web {") {
                reset.push_str("delete set bridge unifi_guest guest_web\n");
            }
            if self.gated {
                reset.push_str("delete set bridge unifi_guest guest_vlans\ndelete map bridge unifi_guest guest_vlan_mac\n");
            }
            rules = rules.replacen("delete table bridge unifi_guest\n", &reset, 1);
        }
        let head = "table bridge unifi_guest {\n";
        rules.replacen(head, &format!("{head}\tchain {marker} {{ }}\n"), 1)
    }

    /// Only deliver ARP replies for a recent question on that guest port, in
    /// either direction. Keep VLANs on their own bridge, where the AP has no
    /// default route, and an IPv4 address only for the portal. The servers are
    /// the hosts of the LAN that guests may use (DNS, portal). A DHCP server
    /// joins them with its first ACK. Their set holds plain numbers, as nft
    /// compares yiaddr with nothing else.
    /// A packet of one guest that the AP as the router sends to another one leaves
    /// by the output hook alone. It has the mark of guest_ap.
    /// Guest frames of any other type are dropped on arrival: A frame tagged
    /// with VLAN 0 would pass the checks on ARP and IPv4 unseen, and a bridge
    /// that filters VLANs then removes the tag.
    pub(crate) fn arp_rules(&self, servers: &[Ipv4Addr]) -> String {
        let servers = nft_elements(&join(servers, ip_hex));
        let (mut arp_in, mut arp_out, mut pre, mut fwd) =
            (String::new(), String::new(), String::new(), String::new());
        let (mut src, mut dst, mut dhcp, mut req) =
            (String::new(), String::new(), String::new(), String::new());
        let vlans = if self.gated {
            // The rules name a set, so that a change there leaves other guests alone
            vec!["@guest_vlans".to_string()]
        } else {
            self.vlans.iter().map(|br| format!("\"{br}\"")).collect()
        };
        for br in vlans {
            _ = writeln!(arp_in, "\t\tmeta ibrname {br} goto arp_from_guest");
            // A host whose ARP arrives from outside the guest ports is in the
            // guests' own network. guest_in lets them use it for DNS. An ARP
            // probe has no sender address and teaches nothing.
            _ = writeln!(arp_out, "\t\tmeta obrname {br} iifname != @guest_ifs arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp saddr ip != 0.0.0.0 update @vlan_hosts {{ meta obrname . ether saddr . arp saddr ip }}");
            _ = writeln!(arp_out, "\t\tmeta obrname {br} goto arp_to_guest");
            _ = writeln!(src, "\t\tmeta ibrname {br} return");
            _ = writeln!(dst, "\t\tmeta obrname {br} return");
        }
        let bridge = self.own_bridge();
        pre.push_str(&gateway_drop(bridge, &self.gateway_mac));
        if let Some(gw) = self.known_gateway() {
            // The gateway and the AP are never servers in the rules below. They
            // have rules of their own, bound to their MAC.
            let owners: Vec<Ipv4Addr> = std::iter::once(gw.ip).chain(self.addrs.iter().copied()).collect();
            let (own, own_hex) = (join(&owners, |a| a.to_string()), join(&owners, ip_hex));
            let (subnet, gw_mac) = (gw.subnet, gw.mac);
            // Any host of the subnet that is not a guest may serve DHCP, the AP
            // included. Its ACK to a recent request establishes the guest's
            // MAC/IP binding. A reply that was routed here teaches nothing: The
            // guest may have asked a server of its own on the internet. No reply
            // can hand a guest the address of the gateway, the AP or a server.
            // An ACK without an address (DHCPINFORM) passes and binds nothing.
            // Offsets in bits from the UDP header: BOOTP op/htype/hlen (64),
            // xid (96), yiaddr (192), chaddr (288), cookie and message type
            // (1952). The lifetime of a binding is fixed, as nft cannot use DHCP
            // option 51 as a timeout. Only an ACK writes guest_lease_caps, and a
            // binding counts only while it is in both sets. The server stays known
            // as long, so that the guest can ask for its MAC at a renewal.
            _ = writeln!(
                dst,
                r#"		iifname != @guest_ifs udp sport 67 udp dport 68 jump guest_dhcp
		udp sport 67 udp dport 68 drop
		meta obrname "{bridge}" @ll,0,48 . @nh,128,32 @guest_leases @ll,0,48 . @nh,128,32 @guest_lease_caps return"#
            );
            _ = writeln!(
                dhcp,
                r#"		ip saddr != {subnet} drop
		@th,192,32 {{ {own_hex} }} drop
		@th,192,32 @guest_servers drop
		meta obrname "{bridge}" @th,64,24 0x020106 @th,1952,56 0x63825363350105 @th,192,32 != 0 oifname . @th,288,48 . @th,96,32 @dhcp_requests update @guest_lease_caps {{ @th,288,48 . @th,192,32 }} update @guest_leases {{ @th,288,48 . @th,192,32 }} update @guest_servers {{ @nh,96,32 timeout {GUEST_LEASE_CAP} }}
		meta obrname "{bridge}" @th,64,24 0x020106 oifname . @th,288,48 . @th,96,32 @dhcp_requests accept"#
            );
            // A renewal sent to a server behind a relay would get its answer from
            // outside the subnet. Without one the client asks by broadcast.
            _ = writeln!(
                req,
                r#"		meta ibrname "{bridge}" udp sport 68 udp dport 67 ip daddr != {{ 255.255.255.255, {subnet} }} drop"#
            );
            // Limit forwarding to the learned gateway port (gateway_port) even if the
            // bridge later floods an unknown unicast. AP-directed ARP stays local.
            // A server may be on any port.
            _ = writeln!(
                fwd,
                r#"		iifname @guest_ifs meta ibrname "{bridge}" ether type arp arp daddr ip != {{ {own} }} @nh,192,32 @guest_servers accept
		iifname @guest_ifs meta ibrname "{bridge}" ether type arp oifname != @gateway_port drop
		iifname @guest_ifs meta ibrname "{bridge}" ether type arp ether daddr != {gw_mac} drop"#
            );
            // The guest's own packets keep its binding from going idle. An update
            // adds a missing element, so both sets have to match before it.
            _ = writeln!(
                src,
                r#"		meta ibrname "{bridge}" @ll,48,48 . @nh,96,32 @guest_leases @ll,48,48 . @nh,96,32 @guest_lease_caps update @guest_leases {{ @ll,48,48 . @nh,96,32 }} return"#
            );
            for (ip, mac) in [(Some(gw.ip), gw.mac), (self.local, self.mac.as_str())] {
                let Some(ip) = ip.filter(|_| !mac.is_empty()) else { continue };
                // Turn broadcasts into unicast before the bridge selects ports.
                _ = writeln!(
                    pre,
                    r#"		iifname @guest_ifs meta ibrname "{bridge}" arp operation request arp daddr ip {ip} ether daddr ff:ff:ff:ff:ff:ff ether daddr set {mac}"#
                );
                _ = writeln!(
                    arp_in,
                    r#"		meta ibrname "{bridge}" ether daddr {mac} arp daddr ip {ip} @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest"#
                );
                _ = writeln!(
                    arp_out,
                    r#"		meta obrname "{bridge}" ether saddr {mac} arp saddr ether {mac} arp saddr ip {ip} goto arp_to_guest"#
                );
            }
            _ = writeln!(
                arp_in,
                r#"		meta ibrname "{bridge}" arp daddr ip != {{ {own} }} @nh,192,32 @guest_servers @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest"#
            );
            _ = writeln!(
                arp_out,
                r#"		meta obrname "{bridge}" arp saddr ip != {{ {own} }} @nh,112,32 @guest_servers goto arp_to_guest"#
            );
        }
        format!(
            r#"	set guest_leases {{ typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout {GUEST_LEASE_IDLE}; size 4096; }}
	set guest_lease_caps {{ typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout {GUEST_LEASE_CAP}; size 4096; }}
	set dhcp_requests {{ typeof iifname . @ll,48,48 . @th,96,32; flags dynamic,timeout; timeout 1m; size 4096; }}
	set guest_servers {{ typeof @nh,96,32; flags dynamic,timeout; size 256;{servers} }}
	set vlan_hosts {{ type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 1h; size 4096; }}
	set arp_requests {{ type ifname . ether_addr . ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 10s; size 4096; }}
	chain guest_source {{
		udp sport 67 udp dport 68 drop
{req}		meta ibrname "{bridge}" udp sport 68 udp dport 67 @th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests {{ iifname . @ll,48,48 . @th,96,32 }} return
{src}		drop
	}}
	chain guest_dhcp {{
{dhcp}	}}
	chain guest_destination {{
{dst}		drop
	}}
	chain guest_arp_pre {{ type filter hook prerouting priority -310; policy accept;
		iifname @guest_ifs ether type != {{ ip, arp, 0x888e }} drop
		iifname @guest_ifs ether type ip jump guest_source
{pre}	}}
	chain guest_arp_forward {{ type filter hook forward priority -10; policy accept;
{fwd}	}}
	chain guest_arp {{
{arp_in}		drop
	}}
	chain guest_arp_out {{
{arp_out}		drop
	}}
	chain arp_from_guest {{
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation request update @arp_requests {{ iifname . ether saddr . arp saddr ip . arp daddr ip }} accept
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation reply iifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests iifname . arp daddr ether . arp daddr ip . arp saddr ip @arp_requests accept
		drop
	}}
	chain arp_to_guest {{
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation request update @arp_requests {{ oifname . ether saddr . arp saddr ip . arp daddr ip }} accept
		arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation reply oifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests oifname . arp daddr ether . arp daddr ip . arp saddr ip @arp_requests accept
		drop
	}}
	chain guest_arp_output {{ type filter hook output priority 0; policy accept;
		oifname @guest_ifs meta mark & 0x30000000 == 0x20000000 drop
		oifname @guest_ifs ether type arp jump guest_arp_out
		oifname @guest_ifs meta obrname "{bridge}" ether type ip udp sport 67 udp dport 68 jump guest_dhcp
		oifname @guest_ifs meta obrname "{bridge}" ether type ip udp sport 67 udp dport 68 drop
	}}
"#
        )
    }
}

#[cfg(test)]
#[path = "guest_arp_tests.rs"]
mod tests;
