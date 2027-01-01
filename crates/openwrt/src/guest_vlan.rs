// SPDX-License-Identifier: GPL-2.0-or-later

//! The guest portal on a VLAN (docs/internals.md). nft redirect drops what
//! arrives on an interface without an IPv4 address, so the AP needs one on the
//! VLAN's bridge. Everybody on that VLAN can then talk to the AP, also over the
//! cable, where the rules for the guest interfaces do not see them. So the order
//! is: Rules that keep the VLAN away from the AP (guest_vlan_rules), then a DHCP
//! client, then the address, and the guests last, when all of it has been read
//! back. All of this is gone after a restart of the AP and never in UCI.

use crate::actions::mac_ok;
use crate::apply::RUN_DIR_SCRIPT;
use crate::client::sh_quote;
use crate::guest::{Prefix, GUEST_DNS_PORT, PORTAL_MARK, PORTAL_VLAN_PORT, REDIRECT_MARK};
use crate::Client;
use base::net::is_global_unicast;
use base::text::{cut, hex};
use base::{err, quote, Error, Result, StrMap};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use translate::Guest;

/// The state of a tagged guest network while the portal is on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestVLAN {
    pub id: String,
    /// the AP's address there
    pub addr: Option<Prefix>,
    /// why its guests are cut off, "" = they are not
    pub problem: String,
}

/// The AP does not have the rules of the last set_guest, which has to follow.
pub const ERR_GUEST_RULES: &str = "The guest rules are not on the AP";

/// What the AP sends from its address on a guest VLAN uses a routing table of
/// its own, one for each VLAN, as two of them can have the same network. The
/// rules that lead there have the priority guest_vlan_pref!. busybox ip takes
/// numbers up to 1023.
macro_rules! guest_vlan_pref {
    () => {
        "990"
    };
}
pub(crate) const GUEST_VLAN_PREF: &str = guest_vlan_pref!();
const GUEST_VLAN_TABLES: std::ops::Range<u32> = 990..1022;

macro_rules! guest_vlan_dir {
    () => {
        "/var/run/oxidair/guest-vlan"
    };
}
#[cfg(test)]
pub(crate) const GUEST_VLAN_DIR: &str = guest_vlan_dir!();

/// One to four digits, the first not 0.
pub(crate) fn vlan_id_ok(id: &str) -> bool {
    (1..=4).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) && !id.starts_with('0')
}

pub(crate) fn vlan_bridge_ok(name: &str) -> bool {
    name.strip_prefix("br-uow").is_some_and(vlan_id_ok)
}

/// An address of the AP on a guest VLAN's bridge, with the host part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestVLANLink {
    pub bridge: String,
    pub addr: Prefix,
}

/// Applies only to the AP's side of a bridge. The portal bridges have their own
/// rules in the same transaction.
pub(crate) fn vlan_local_rules(portal: &[String]) -> String {
    let (mut marker, mut in_, mut out) = ("", String::new(), String::new());
    if !portal.is_empty() {
        marker = "\tchain portal { }\n";
        let except = format!(" != {{ \"{}\" }} ", portal.join("\", \""));
        (in_, out) = (format!("meta ibrname{except}"), format!("meta obrname{except}"));
    }
    format!(
        r#"table bridge unifi_vlan
delete table bridge unifi_vlan
table bridge unifi_vlan {{
{marker}	chain input {{ type filter hook input priority -10; policy accept;
		{in_}meta ibrname "br-uow*" ether type {{ ip, ip6, arp, 0x8100, 0x88a8 }} drop
	}}
	chain output {{ type filter hook output priority -10; policy accept;
		{out}meta obrname "br-uow*" ether type {{ ip, ip6, arp, 0x8100, 0x88a8 }} drop
	}}
}}
"#
    )
}

/// Keeps bridges away from the AP: Nothing that arrives there reaches a service
/// of the AP on any of its addresses, IPv6 included, or is routed, and the AP
/// sends nothing there but answers. The exceptions are the portal's two ports
/// and the DNS forwarder, only for packets that the guest rules have marked, and
/// the DHCP client. The marks are set on this AP for guest interfaces alone, so a
/// host on the cable cannot have one.
///
/// Any host there can fill the AP's neighbour table, which br-lan shares: By
/// asking for the AP's address from made-up ones, or by a request from them.
/// Both are limited, so that the kernel can clean up in time.
///
/// Returns the rules and their marker.
pub(crate) fn guest_vlan_rules(bridges: &[String], links: &[GuestVLANLink]) -> (String, String) {
    let names = bridges.join("\", \"");
    let (mut in_, mut out, mut arp) = (String::new(), String::new(), String::new());
    // The kernel takes a tag for VLAN 0 off after the rules for ARP have looked
    _ = writeln!(arp, "\t\tmeta ibrname {{ \"{names}\" }} ether type {{ 0x8100, 0x88a8 }} drop");
    for l in links {
        let (br, net, own) = (&l.bridge, l.addr.masked(), l.addr.addr());
        let from = format!("iifname \"{br}\" ip saddr {net} ip daddr {own}");
        for service in [
            format!("meta mark . tcp dport {{ {REDIRECT_MARK:#x} . {PORTAL_VLAN_PORT}, {PORTAL_MARK:#x} . 8882 }}"),
            format!("meta mark 0x40000000 meta l4proto {{ tcp, udp }} th dport {GUEST_DNS_PORT}"),
        ] {
            _ = writeln!(in_, "\t\t{from} {service} ct state established accept");
            _ = writeln!(in_, "\t\t{from} {service} ct state new limit rate 50/second burst 100 packets accept");
        }
        _ = writeln!(out, "\t\toifname \"{br}\" ip saddr {own} ip daddr {net} meta l4proto {{ tcp, udp }} th sport {{ {GUEST_DNS_PORT}, {PORTAL_VLAN_PORT}, 8882 }} ct state established accept");
        _ = writeln!(arp, "\t\tmeta ibrname \"{br}\" arp operation request arp daddr ip {own} arp saddr ip != {{ 0.0.0.0, {net} }} drop");
        _ = writeln!(arp, "\t\tmeta ibrname \"{br}\" arp operation request arp daddr ip {own} limit rate over 10/second burst 20 packets drop");
    }
    let mut body = format!(
        r#"	set bridges {{ type ifname; elements = {{ "{names}" }}; }}
	chain input {{ type filter hook input priority -10; policy accept;
{in_}		iifname @bridges udp sport 67 udp dport 68 ct state established accept
		iifname @bridges drop
	}}
	chain forward {{ type filter hook forward priority -10; policy accept;
		iifname @bridges drop
		oifname @bridges drop
	}}
	chain output {{ type filter hook output priority -10; policy accept;
{out}		oifname @bridges udp sport 68 udp dport 67 accept
		oifname @bridges drop
	}}
}}
table bridge unifi_guest_vlan
delete table bridge unifi_guest_vlan
table bridge unifi_guest_vlan {{
	chain input {{ type filter hook input priority -10; policy accept;
{arp}	}}
}}
"#
    );
    body += &vlan_local_rules(bridges);
    let marker = format!("policy_{}", hex(&Sha256::digest(&body)));
    let rules = format!("table inet unifi_guest_vlan\ndelete table inet unifi_guest_vlan\ntable inet unifi_guest_vlan {{\n\tchain {marker} {{ }}\n{body}");
    (rules, marker)
}

/// What udhcpc runs. What the DHCP server sent is only written down here, and
/// used when the daemon has checked it (lease_problem). An address whose lease
/// ends goes at once, and its guests are cut off, also without a daemon.
macro_rules! guest_vlan_event {
    () => {
        concat!(
            r"#!/bin/sh
cd ",
            guest_vlan_dir!(),
            r#" || exit 1
case "$1" in
deconfig)
  rm -f "$interface.lease"
  nft delete element bridge unifi_guest guest_vlans "{ \"$interface\" }" 2>/dev/null
  ip -4 addr flush dev "$interface" ;;
bound|renew)
  echo "$ip $subnet" > "$interface.new" && mv "$interface.new" "$interface.lease" ;;
esac
"#
        )
    };
}

/// The steps that plan_guest_vlans puts together. The pid may be stale and
/// belong to another program by now, which must not be stopped. A step that
/// fails for one VLAN (see try) does not keep the others from theirs. The next
/// reading shows what is missing.
pub(crate) fn guest_vlan_shell() -> String {
    [
        concat!(
            r"set -e
D=",
            guest_vlan_dir!(),
            r#"
ours() { [ -f "$D/$1.pid" ] && tr '\0' ' ' < "/proc/$(cat "$D/$1.pid")/cmdline" 2>/dev/null | grep -q "udhcpc .*-i $1 "; }
stop() {
  if [ -f "$D/$1.dns" ] && tr '\0' ' ' < "/proc/$(cat "$D/$1.dns")/cmdline" 2>/dev/null | grep -q "dnsmasq .*--interface=$1 "; then
    kill "$(cat "$D/$1.dns")" || true
  fi
  if ours "$1"; then
    p=$(cat "$D/$1.pid")
    kill "$p" || true
    for n in 1 2 3; do ours "$1" || break; sleep 1; done
    if ours "$1"; then kill -9 "$p" || true; fi
  fi
  rm -f "$D/$1.pid" "$D/$1.link" "$D/$1.lease" "$D/$1.new" "$D/$1.dns"
  [ ! -e "/sys/class/net/$1" ] || ip -4 addr flush dev "$1"
}
start() {
  "#
        ),
        RUN_DIR_SCRIPT,
        concat!(
            r#" && mkdir -p "$D" && cat > "$D/event.new" <<'EVENT' && chmod 700 "$D/event.new" && mv "$D/event.new" "$D/event" && echo "$2" > "$D/$1.link" || return 1
"#,
            guest_vlan_event!(),
            r#"EVENT
  udhcpc -f -i "$1" -s "$D/event" -t 3 -T 3 -A 20 -R -o -O subnet </dev/null >/dev/null 2>&1 &
  echo $! > "$D/$1.pid"
}
dns() {
  dnsmasq -k --conf-file=/dev/null --port="#
        ),
        &GUEST_DNS_PORT.to_string(),
        concat!(
            r#" --interface="$1" --except-interface=lo --bind-dynamic --no-hosts --resolv-file=/tmp/resolv.conf.d/resolv.conf.auto --pid-file= --user=dnsmasq --group=dnsmasq --cache-size=150 </dev/null >/dev/null 2>&1 &
  echo $! > "$D/$1.dns"
}
address() {
  ip -4 addr flush dev "$1" &&
  ip -4 addr add "$2/32" dev "$1" noprefixroute &&
  { ip -4 route flush table "$4" 2>/dev/null || true; } &&
  ip -4 route add unreachable default table "$4" &&
  ip -4 route add "$3" dev "$1" src "$2" table "$4" &&
  ip rule add from "$2" table "$4" pref "#,
            guest_vlan_pref!(),
            r#"
}
try() { "$@" || echo "failed: $*" >&2; }
"#
        ),
    ]
    .concat()
}

/// Prints whether the loaded guest rules know VLAN bridges, and those whose
/// guests they let in: Both the set and the map have to name one.
macro_rules! guest_gate_script {
    () => {
        r#"if g=$(nft list set bridge unifi_guest guest_vlans 2>/dev/null && nft list map bridge unifi_guest guest_vlan_mac); then
  echo gates
  echo "$g" | grep -o '"[^"]*"\( : [0-9a-f:]*\)\{0,1\}' | tr -d '"' | awk 'NF==1 {open[$1]=1} NF==3 && open[$1] {print "gate", $1, $3}'
fi"#
    };
}
pub(crate) use guest_gate_script;

/// Reads what is there. It changes nothing.
pub(crate) const GUEST_VLAN_STATUS: &str = concat!(
    r#"for l in /sys/class/net/br-uow[0-9]*; do
  [ -d "$l/bridge" ] && [ $(($(cat "$l/flags") & 1)) = 1 ] && echo "link ${l##*/} $(cat "$l/ifindex") $(cat "$l/address")"
done
for i in /sys/class/net/br-oxmgmt/brif/*.[0-9]*; do [ -e "$i" ] && [ ! -e "/sys/class/net/${i##*/}/phy80211" ] && echo "mgmt ${i##*.}"; done
D="#,
    guest_vlan_dir!(),
    r#"
for f in "$D"/*.pid; do
  [ -f "$f" ] || continue
  b="${f##*/}"; b="${b%.pid}"
  echo "known $b"
  tr '\0' ' ' < "/proc/$(cat "$f")/cmdline" 2>/dev/null | grep -q "udhcpc .*-i $b " && echo "client $b $(cat "$D/$b.link")"
  [ -f "$D/$b.lease" ] && echo "lease $b $(cat "$D/$b.lease")"
  [ -f "$D/$b.dns" ] && tr '\0' ' ' < "/proc/$(cat "$D/$b.dns")/cmdline" 2>/dev/null | grep -q "dnsmasq .*--interface=$b " && echo "dns $b"
done
ip -4 -o addr show | awk '{print "addr", $2, $4}'
ip rule show | awk '$1==""#,
    guest_vlan_pref!(),
    r#":" && $2=="from" {print "rule", $3, $5}'
ip -4 route show table all | awk '{for (i=2; i<NF; i++) if ($i=="table") print "route", $(i+1), $1, $1=="unreachable" ? $2 : $3}'
ip -4 route show default | awk '{for (i=1; i<NF; i++) if ($i=="via") print "host", $(i+1)}'
sed -n 's/^nameserver \([0-9.]*\)$/host \1/p' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null
nft list table inet unifi_guest_vlan 2>/dev/null | awk '$1=="chain" && $2 ~ /^policy_/ {print "marker", $2}'
nft list table bridge unifi_guest_vlan >/dev/null 2>&1 && echo arp
nft list chain bridge unifi_vlan portal >/dev/null 2>&1 && echo portal
"#,
    guest_gate_script!(),
    r#"
nft -a list chain inet fw4 input 2>/dev/null | awk '$1=="chain" {print "fw4"} /"unifi_guest_vlan"/ {print "fw4rule", $NF}'
true"#
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestVLANRule {
    pub from: String,
    pub table: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GuestVLANFacts {
    /// The VLAN with the AP's own address, "" = none. Its guests are served like
    /// those on br-lan otherwise.
    pub own: String,
    /// bridge -> ifindex and MAC
    pub links: BTreeMap<String, String>,
    /// bridge -> the same when its DHCP client started
    pub clients: BTreeMap<String, String>,
    /// bridges that a client was started for
    pub known: Vec<String>,
    /// bridge -> address and netmask
    pub leases: BTreeMap<String, String>,
    /// bridges with a DNS forwarder
    pub dns: Vec<String>,
    /// all addresses of the AP, on any interface
    pub addrs: Vec<GuestVLANLink>,
    /// the source addresses with a routing table of ours
    pub rules: Vec<GuestVLANRule>,
    /// our routing tables: What is in it
    pub routes: BTreeMap<String, String>,
    /// the AP's gateways and DNS servers
    pub hosts: Vec<String>,
    /// of the protection
    pub marker: String,
    /// its second table is there
    pub arp: bool,
    /// the local rules name the portal bridges
    pub portal: bool,
    /// the guest rules are loaded and know VLAN bridges
    pub gates: bool,
    /// bridge -> MAC, where guests are let in
    pub gate: BTreeMap<String, String>,
    /// OpenWrt's firewall is on
    pub fw4: bool,
    /// of the portal's rule there
    pub fw4_handle: String,
}

fn our_tables() -> impl Iterator<Item = String> {
    GUEST_VLAN_TABLES.map(|t| t.to_string())
}

/// What `address` puts into a table, as parse_guest_vlans reads it.
fn table_routes(bridge: &str, addr: Prefix) -> String {
    format!("unreachable default\n{} {bridge}\n", addr.masked())
}

pub(crate) fn parse_guest_vlans(out: &str) -> GuestVLANFacts {
    let mut f = GuestVLANFacts::default();
    for line in out.split('\n') {
        let w: Vec<&str> = line.split_whitespace().collect();
        let (what, name, more) = match w.as_slice() {
            [word] => {
                match *word {
                    "portal" => f.portal = true,
                    "arp" => f.arp = true,
                    "gates" => f.gates = true,
                    "fw4" => f.fw4 = true,
                    _ => {}
                }
                continue;
            }
            [what, name, more @ ..] => (*what, *name, more),
            [] => continue,
        };
        let (name_, rest, vlan) = (name.to_string(), more.join(" "), vlan_bridge_ok(name));
        let ours = |t: &str| our_tables().any(|o| o == t);
        match (what, more) {
            ("link", [_, mac]) if vlan && mac_ok(mac) => f.links.extend([(name_, rest)]),
            ("known", _) if vlan => f.known.push(name_),
            ("client", _) if vlan => f.clients.extend([(name_, rest)]),
            ("lease", _) if vlan => f.leases.extend([(name_, rest)]),
            ("dns", _) if vlan => f.dns.push(name_),
            ("addr", [a]) => {
                f.addrs.extend(Prefix::parse(a).map(|addr| GuestVLANLink { bridge: name_, addr }));
            }
            ("rule", [table]) if name.parse::<Ipv4Addr>().is_ok() && ours(table) => {
                f.rules.push(GuestVLANRule { from: name_, table: table.to_string() });
            }
            ("route", _) if ours(name) => {
                let r = f.routes.entry(name_).or_default();
                r.push_str(&rest);
                r.push('\n');
            }
            ("host", _) => f.hosts.push(name_),
            ("marker", _) => f.marker = name_,
            ("mgmt", _) if vlan_id_ok(name) => f.own = name_,
            ("gate", _) if vlan => f.gate.extend([(name_, rest)]),
            ("fw4rule", _) if name.bytes().all(|b| b.is_ascii_digit()) => f.fw4_handle = name_,
            _ => {}
        }
    }
    f
}

impl GuestVLANFacts {
    /// The addresses of one interface.
    pub(crate) fn on(&self, dev: &str) -> Vec<Prefix> {
        self.addrs.iter().filter(|a| a.bridge == dev).map(|a| a.addr).collect()
    }

    /// The lease of a bridge is on it, and nothing else. Without the netmask:
    /// The kernel would add a route for the broadcast address of the network,
    /// which can be the address of a host that the AP needs.
    fn placed(&self, bridge: &str, lease: Option<Prefix>) -> bool {
        lease.is_some_and(|l| self.on(bridge) == [Prefix::single(l.addr())])
    }
}

/// Reads "<address> <netmask>", as udhcpc writes them.
pub(crate) fn parse_lease(s: &str) -> Option<Prefix> {
    let mut w = s.split_whitespace();
    let (Some(addr), Some(mask), None) = (w.next(), w.next(), w.next()) else { return None };
    let IpAddr::V4(mask) = mask.parse::<IpAddr>().ok()?.to_canonical() else { return None };
    let mask = u32::from(mask);
    let bits = mask.leading_ones();
    if mask.checked_shl(bits).unwrap_or(0) != 0 {
        return None; // a mask with holes
    }
    Prefix::new(addr.parse().ok()?, u8::try_from(bits).ok()?)
}

/// Says why the AP does not take an address from a guest VLAN's DHCP server,
/// which can be any host there. The address of another host would cut the AP off
/// from it, and guests in the AP's own LAN could not be told from its hosts.
/// `taken` are the AP's addresses on other interfaces than those of guest VLANs,
/// `hosts` those of the hosts it needs.
pub(crate) fn lease_problem(p: Option<Prefix>, taken: &[&GuestVLANLink], hosts: &[String]) -> String {
    let usable = |p: &Prefix| {
        let first = p.addr().octets()[0];
        (8..=30).contains(&p.bits())
            && is_global_unicast(p.addr())
            && (1..224).contains(&first)
            && p.is_host()
    };
    let Some(p) = p.filter(usable) else {
        return "The DHCP server offers no usable address".into();
    };
    if let Some(t) = taken.iter().find(|t| t.addr.overlaps(p)) {
        return format!("The DHCP server offers {p}, and the AP is in that network on {} already", t.bridge);
    }
    let a = p.addr().to_string();
    if hosts.contains(&a) {
        return format!("The DHCP server offers {a}, which is the address of a host that the AP needs");
    }
    String::new()
}

/// One line of the script.
macro_rules! step {
    ($steps:expr, $($t:tt)*) => { _ = writeln!($steps, $($t)*) };
}

/// Compares what is there with what `vids` need. The script is the next step, ""
/// when there is none. Guests of a VLAN are let in only by a step that found
/// everything else for it in place, and are cut off by the first step after
/// something has changed.
pub(crate) fn plan_guest_vlans(
    vids: &[String],
    hosts: &[String],
    f: &GuestVLANFacts,
) -> (Vec<GuestVLAN>, String) {
    /// A VLAN of the plan, in the order of vids.
    struct Vlan {
        bridge: String,
        lease: Option<Prefix>,
        state: GuestVLAN,
        /// its routing table is in place
        fits: bool,
    }
    let hosts: Vec<String> = hosts.iter().chain(&f.hosts).cloned().collect();
    let mut vlans: Vec<Vlan> = vids
        .iter()
        .map(|id| {
            let bridge = format!("br-uow{id}");
            let link = f.links.s(&bridge);
            let running = !link.is_empty() && f.clients.s(&bridge) == link;
            let lease = parse_lease(f.leases.s(&bridge)).filter(|_| running);
            Vlan { bridge, lease, state: GuestVLAN { id: id.clone(), ..GuestVLAN::default() }, fits: false }
        })
        .collect();
    let bridges: Vec<String> = vlans.iter().map(|v| v.bridge.clone()).collect();
    let taken: Vec<&GuestVLANLink> = f.addrs.iter().filter(|a| !bridges.contains(&a.bridge)).collect();
    let mut steps = String::new();
    let mut keep = bridges.clone(); // under the protection: Also those that still have something
    for br in f.known.iter().filter(|br| !bridges.contains(br)) {
        keep.push(br.clone());
        step!(steps, "try stop {br}");
    }
    for a in &taken {
        // Ours too, with the client's files gone
        let (br, own) = (&a.bridge, a.addr.addr().to_string());
        if vlan_bridge_ok(br) && f.rules.iter().any(|r| r.from == own) && !keep.contains(br) {
            keep.push(br.clone());
            step!(steps, "try ip -4 addr flush dev {br}");
        }
    }
    let mut links: Vec<GuestVLANLink> = Vec::new();
    // Those with their address in place first: They keep it
    let mut order: Vec<&mut Vlan> = vlans.iter_mut().collect();
    order.sort_by_key(|v| !f.placed(&v.bridge, v.lease));
    for v in order {
        let (br, link) = (&v.bridge, f.links.s(&v.bridge));
        v.state.problem = if link.is_empty() {
            format!("The bridge {br} is not there, or down")
        } else if f.clients.s(br) != link {
            // No client yet, or the bridge was made again or has another MAC
            v.state.problem = "The AP has no address there yet".into();
            step!(steps, "try stop {br}\ntry start {br} {}", sh_quote(link));
            continue;
        } else if !f.leases.contains_key(br) {
            "The AP has no address there yet (no answer from a DHCP server)".into()
        } else {
            let problem = lease_problem(v.lease, &taken, &hosts);
            let own = v.lease.map(Prefix::addr);
            match links.iter().find(|l| Some(l.addr.addr()) == own) {
                Some(l) if problem.is_empty() => {
                    format!(
                        "The DHCP server offers {}, which the AP has on {} already",
                        l.addr.addr(),
                        l.bridge
                    )
                }
                _ => problem,
            }
        };
        let Some(lease) = v.lease.filter(|_| v.state.problem.is_empty()) else {
            if !link.is_empty() && !f.on(br).is_empty() {
                step!(steps, "try ip -4 addr flush dev {br}");
            } else if link.is_empty() && f.known.contains(br) {
                step!(steps, "try stop {br}");
            }
            continue;
        };
        links.push(GuestVLANLink { bridge: br.clone(), addr: lease });
        v.state.addr = Some(lease);
    }
    links.sort_by(|a, b| a.bridge.cmp(&b.bridge));

    // What fits keeps its routing table. The rest starts anew in a free one
    let mut used: BTreeSet<String> = BTreeSet::new();
    for r in &f.rules {
        let of_rule = |v: &&mut Vlan| {
            v.state.problem.is_empty() && v.state.addr.is_some_and(|a| a.addr().to_string() == r.from)
        };
        let v = vlans.iter_mut().find(of_rule).filter(|v| {
            let routed = v.lease.is_some_and(|l| f.routes.s(&r.table) == table_routes(&v.bridge, l));
            !v.fits && f.placed(&v.bridge, v.lease) && routed
        });
        if let Some(v) = v {
            used.insert(r.table.clone());
            v.fits = true;
        } else {
            step!(steps, "try ip rule del from {} table {}", r.from, r.table);
        }
    }
    for t in our_tables() {
        if !f.routes.s(&t).is_empty() && !used.contains(&t) {
            step!(steps, "try ip -4 route flush table {t}");
        }
    }
    for v in vlans.iter_mut().filter(|v| v.state.problem.is_empty() && !v.fits) {
        let Some(addr) = v.state.addr else { continue };
        v.state.problem = format!("The address of {} is not in place yet", v.bridge);
        if let Some(t) = our_tables().find(|t| !used.contains(t)) {
            step!(steps, "try address {} {} {} {t}", v.bridge, addr.addr(), addr.masked());
            used.insert(t);
        }
    }
    const FW4: &str = "inet fw4 input";
    if !vids.is_empty() && f.fw4 && f.fw4_handle.is_empty() {
        // OpenWrt's firewall refuses what comes from an interface without a
        // zone. A reload of it removes this rule.
        step!(steps, "try nft insert rule {FW4} iifname '\"br-uow*\"' meta mark '{{ 0x40000000, {REDIRECT_MARK:#x}, {PORTAL_MARK:#x} }}' accept comment '\"unifi_guest_vlan\"'");
    } else if vids.is_empty() && !f.fw4_handle.is_empty() {
        step!(steps, "try nft delete rule {FW4} handle {}", f.fw4_handle);
    }

    // First what must not wait: The protection, and the guests' way in
    let (rules, marker) = if keep.is_empty() { Default::default() } else { guest_vlan_rules(&keep, &links) };
    let wanted = !marker.is_empty();
    let covered = f.marker == marker && f.arp == wanted && f.portal == wanted;
    let mut gate: BTreeMap<String, String> = BTreeMap::new();
    for v in vlans.iter_mut().filter(|v| v.state.problem.is_empty()) {
        if !covered {
            v.state.problem = "The rules that protect the AP there are not in place yet".into();
        } else if f.fw4 && f.fw4_handle.is_empty() {
            v.state.problem = "OpenWrt's firewall does not let the portal in yet".into();
        } else if !f.gates {
            v.state.problem = "The guest rules are not loaded".into();
        } else {
            gate.insert(v.bridge.clone(), cut(f.links.s(&v.bridge), " ").1.to_string());
        }
    }
    let mut first = String::new();
    if f.gates && gate != f.gate {
        first.push_str(
            "flush set bridge unifi_guest guest_vlans\nflush map bridge unifi_guest guest_vlan_mac\n",
        );
        first.push_str(&guest_gate_elements(&gate));
    }
    if wanted && !covered {
        first.push_str(&rules);
    } else if !covered && steps.is_empty() {
        // the last portal address has gone
        first.push_str(&vlan_local_rules(&[]));
        for (there, family) in [(!f.marker.is_empty(), "inet"), (f.arp, "bridge")] {
            if there {
                step!(first, "delete table {family} unifi_guest_vlan");
            }
        }
    }
    if !first.is_empty() {
        first = format!("nft -f - <<'NFT'\n{first}NFT\n");
    }
    let state = vlans.into_iter().map(|v| v.state).collect();
    if first.is_empty() && steps.is_empty() {
        return (state, String::new());
    }
    (state, guest_vlan_shell() + &first + &steps)
}

/// Lets the guests of these bridges in.
pub(crate) fn guest_gate_elements(gate: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (br, mac) in gate {
        _ = writeln!(out, "add element bridge unifi_guest guest_vlans {{ \"{br}\" }}\nadd element bridge unifi_guest guest_vlan_mac {{ \"{br}\" : {mac} }}");
    }
    out
}

/// With Network Override the AP has its address in a VLAN, and the kernel would
/// take packets for it on br-lan too, around the router between the two. These
/// rules hold for br-lan whatever it is: As soon as the AP has an address there,
/// that one passes. So they need not be removed on the way back, when nobody may
/// be there to do it.
pub(crate) const LAN_RULES: &str = r#"table inet unifi_lan
delete table inet unifi_lan
table inet unifi_lan {
	chain input { type filter hook input priority -10; policy accept;
		iifname { "br-lan", "br-lan.1" } fib daddr . iif type != { local, broadcast, multicast } drop
	}
}
"#;

impl Client {
    /// Installs the initial rules before a VLAN is created or when the table is
    /// gone. Without a bridge the wildcard is idle until reboot.
    pub fn check_vlans(&self, planned: bool) -> Result<()> {
        let check = if planned {
            ""
        } else {
            r#"set -- /sys/class/net/br-uow[0-9]*
[ -d "$1/bridge" ] || exit 0
"#
        };
        self.run(&format!(
            "if [ -d /sys/class/net/br-oxmgmt/bridge ] && ! nft list table inet unifi_lan >/dev/null 2>&1; then\nnft -f - <<'NFT' || logger -t oxidair 'VLAN: the rules for the untagged network did not load'\n{LAN_RULES}NFT\nfi\n{check}nft list table bridge unifi_vlan >/dev/null 2>&1 || nft -f - <<'NFT'\n{}NFT\n",
            vlan_local_rules(&[])
        ))?;
        Ok(())
    }

    /// Brings the AP's side of the guest portal in line on the VLANs of `g`: The
    /// protection of the AP, its address there, and whether guests are let in.
    /// Without the portal, or without a guest WLAN on a VLAN, it removes all of
    /// it. Runtime only. Call it after set_guest, and every now and then: A
    /// lease can end, and a network reload can make the bridge again.
    /// `controller` is an address that the AP must not take, "" for none.
    pub fn guest_vlans(&self, g: &Guest, controller: &str) -> (Vec<GuestVLAN>, Result<()>) {
        let vids: &[String] = if g.portal { &g.vlans } else { &[] };
        if let Some(id) = vids.iter().find(|id| !vlan_id_ok(id)) {
            return (Vec::new(), Err(err!("bad VLAN {}", quote(id))));
        }
        let mut hosts = g.hosts.clone();
        hosts.extend([g.portal_host.clone(), controller.to_string()]);
        let mut state = Vec::new();
        // Protection and client or address, then the way in, then nothing is left
        for _ in 0..5 {
            let out = match self.run(GUEST_VLAN_STATUS) {
                Ok(out) => out,
                Err(e) => return (state, Err(e.into())),
            };
            let f = parse_guest_vlans(&String::from_utf8_lossy(&out));
            let mut vids = vids.to_vec();
            vids.retain(|id| *id != f.own);
            let script;
            (state, script) = plan_guest_vlans(&vids, &hosts, &f);
            if script.is_empty() {
                if !vids.is_empty() && !f.gates {
                    return (state, Err(Error::mark(ERR_GUEST_RULES)));
                }
                // Not a reason to keep guests out: Most ask a server of their own
                // network. One that does not start is tried again with the next call
                let mut dns = String::new();
                for s in state.iter().filter(|s| s.problem.is_empty()) {
                    let br = format!("br-uow{}", s.id);
                    if !f.dns.contains(&br) {
                        step!(dns, "try dns {br}");
                    }
                }
                let mut r = Ok(());
                if !dns.is_empty() {
                    let script = guest_vlan_shell() + &dns;
                    r = self.run(&format!("sh -c {}", sh_quote(&script))).map(drop).map_err(Error::from);
                }
                return (state, r);
            }
            if let Err(e) = self.run(&format!("sh -c {}", sh_quote(&script))) {
                let out = String::from_utf8_lossy(&e.out);
                let e = err!("guest VLANs: {e} ({})", out.trim());
                return (state, Err(e));
            }
        }
        (state, Err(err!("guest VLANs: The settings do not stay")))
    }
}

#[cfg(test)]
#[path = "guest_vlan_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "guest_vlan_net_tests.rs"]
mod net_tests;
