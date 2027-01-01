// SPDX-License-Identifier: GPL-2.0-or-later

//! The nftables rules that keep guests away from the home network and the
//! router, and the captive portal's redirect on the AP.

use crate::actions::mac_ok;
use crate::apply::RUN_DIR_SCRIPT;
use crate::client::{sh_quote, PUT};
use crate::guest_arp::{gateway_drop, parse_guest_lan, GuestLAN, GUEST_LAN_SCRIPT};
use crate::guest_vlan::{guest_gate_elements, guest_vlan_rules, vlan_id_ok};
use crate::{CfgInfo, Client, Snapshot};
use base::error::Kind;
use base::net::{ifname_ok, is_global_unicast, Url};
use base::{bail, err, quote, Error, Result, StrMap};
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use translate::Guest;

impl Snapshot {
    /// Maps the controller's VAP devnames (wifi0ap5) to the AP's interfaces
    /// (phy0-ap2), through system_cfg's ssid|radio -> devname.
    pub fn ifnames_by_devname(&self, info: &CfgInfo) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for (i, r) in self.radios.iter().enumerate() {
            for v in &r.vaps {
                let d = info.dev_name.s(&format!("{}|wifi{i}", v.ssid));
                if !d.is_empty() && v.mode == "Master" && ifname_ok(&v.iface) {
                    m.insert(d.to_string(), v.iface.clone());
                }
            }
        }
        m
    }
}

/// An IPv4 address with the length of its network. The address keeps its host
/// part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    addr: Ipv4Addr,
    bits: u8,
}

impl Prefix {
    /// None for more than 32 bits.
    pub fn new(addr: Ipv4Addr, bits: u8) -> Option<Prefix> {
        (bits <= 32).then_some(Prefix { addr, bits })
    }
    pub fn single(addr: Ipv4Addr) -> Prefix {
        Prefix { addr, bits: 32 }
    }
    /// `192.0.2.1/24`, without a sign or a leading zero.
    pub fn parse(s: &str) -> Option<Prefix> {
        let (addr, bits) = s.rsplit_once('/')?;
        let plain = bits.bytes().all(|b| b.is_ascii_digit()) && (bits.len() == 1 || !bits.starts_with('0'));
        Prefix::new(addr.parse().ok()?, bits.parse().ok().filter(|_| plain)?)
    }
    pub fn addr(self) -> Ipv4Addr {
        self.addr
    }
    pub fn bits(self) -> u8 {
        self.bits
    }
    fn mask(self) -> u32 {
        u32::MAX.checked_shl(32u32.saturating_sub(self.bits.into())).unwrap_or(0)
    }
    /// The network, without the host part.
    pub fn masked(self) -> Prefix {
        Prefix { addr: Ipv4Addr::from(u32::from(self.addr) & self.mask()), ..self }
    }
    /// The address is neither the first nor the last one of the network.
    pub(crate) fn is_host(self) -> bool {
        let n = u32::from(self.addr) & !self.mask();
        n != 0 && n != !self.mask()
    }
    pub fn contains(self, a: Ipv4Addr) -> bool {
        (u32::from(self.addr) ^ u32::from(a)) & self.mask() == 0
    }
    pub fn overlaps(self, o: Prefix) -> bool {
        (u32::from(self.addr) ^ u32::from(o.addr)) & self.mask() & o.mask() == 0
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

pub(crate) fn nft_elements(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    format!(" elements = {{ {s} }};")
}

/// Reads IPv4 addresses and prefixes. An address becomes a /32. IPv4 only: An
/// IPv6 address may carry a zone of any text, which would go into the ruleset
/// as it is.
pub(crate) fn parse_ranges<S: AsRef<str>>(vs: &[S]) -> Result<Vec<Prefix>> {
    vs.iter()
        .map(|v| {
            let v = v.as_ref();
            Prefix::parse(v)
                .or_else(|| v.parse().ok().map(Prefix::single))
                .ok_or_else(|| err!("bad address {}", quote(v)))
        })
        .collect()
}

/// Sorts `ps` and leaves out each range that lies inside another one, as nft
/// refuses a set with overlapping ranges and the whole ruleset with it.
pub(crate) fn disjoint_ranges(ps: &[Prefix]) -> Vec<Prefix> {
    let mut ps: Vec<Prefix> = ps.iter().map(|p| p.masked()).collect();
    ps.sort_unstable();
    // Prefixes nest or are apart, and one that holds others comes before them
    let mut out: Vec<Prefix> = Vec::new();
    for p in ps {
        if !out.last().is_some_and(|l| l.contains(p.addr)) {
            out.push(p);
        }
    }
    out
}

/// Writes `ps` as set elements, a /32 as a plain address.
pub(crate) fn nft_ranges(ps: &[Prefix]) -> String {
    let out: Vec<String> =
        ps.iter().map(|p| if p.bits == 32 { p.addr.to_string() } else { p.to_string() }).collect();
    out.join(", ")
}

fn portal_port(url: &str) -> Result<u16> {
    // One colon at most
    let plain = |u: &Url| !u.host.ends_with(':') && u.host.matches(':').count() < 2;
    let Some(u) = Url::parse(url).ok().filter(|u| portal_url_ok(url) && plain(u)) else {
        bail!("invalid portal URL");
    };
    match u.port() {
        "" if u.scheme == "https" => Ok(443),
        "" => Ok(80),
        p => p.parse().ok().filter(|p| *p != 0 && *p != 8882).ok_or_else(|| err!("invalid portal port")),
    }
}

/// Keeps each port with its own address. Older settings without GUESTIN rules
/// use the standard console ports for a UniFi URL.
fn portal_destinations(g: &Guest, hosts: &[IpAddr]) -> Result<Vec<(Ipv4Addr, u16)>> {
    let port = portal_port(&g.portal_url)?;
    let ports: &[u16] = match port {
        8880 | 8843 if g.portal_tcp.is_empty() => &[8880, 8843, 8881, 8444],
        _ => &[port],
    };
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let own = hosts.iter().flat_map(|ip| ports.iter().map(|p| SocketAddr::new(*ip, *p)));
    let mut out = g
        .portal_tcp
        .iter()
        .copied()
        .chain(own)
        .map(|d| match d.ip() {
            IpAddr::V4(a) if is_global_unicast(a) && d.port() != 0 => Ok((a, d.port())),
            _ => Err(err!("invalid portal destination")),
        })
        .collect::<Result<Vec<_>>>()?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The parts of the ruleset that its marker covers.
#[derive(Default)]
struct Parts {
    /// with the AP's own address
    bridge: &'static str,
    dns: String,
    redirect: String,
    arp: String,
    portal_allow: String,
    /// the hosts with a name that guests reach before the login
    web_allow: &'static str,
    portal_tail: &'static str,
    gateway_drop: String,
    sets: &'static str,
    /// there is a set for hosts that guests reach before the login
    web: bool,
    vlan_dhcp: &'static str,
}

impl Parts {
    /// guest_in is the way past the AP, guest_ap the one to the AP itself. What
    /// the controller does not restrict is open to guests on the first, but the
    /// AP's own services never are, whatever addresses it has: Only the portal,
    /// the DNS forwarder and a DHCP server. An AP whose DHCP server names it as
    /// the router passes packets on, so the rest gets a mark here, and
    /// GUEST_PORT_RULES drop what has it and is not routed.
    ///
    /// Nothing goes to all hosts at once but DHCP and ARP (guest_arp), by the MAC
    /// or by the IPv4 address, and nothing to addresses that no router takes: Hosts
    /// of the home network listen on those, and the controller's ranges do not name
    /// them. EAPOL is between the guest and the AP.
    fn render(&self, ifs: &str, restricted: &str, pre: &str, web: &str, uplink: &str) -> String {
        let mut sets = self.sets.to_string();
        if self.web {
            _ = writeln!(sets, "\tset guest_web {{ type ipv4_addr;{} }}", nft_elements(web));
        }
        let (ifs, restricted, pre) = (nft_elements(ifs), nft_elements(restricted), nft_elements(pre));
        let (dns, uplink) = (nft_elements(&self.dns), nft_elements(uplink));
        let Parts {
            bridge,
            redirect,
            arp,
            portal_allow,
            web_allow,
            portal_tail,
            gateway_drop,
            vlan_dhcp,
            ..
        } = self;
        format!(
            r#"table bridge unifi_guest
delete table bridge unifi_guest
table bridge unifi_guest {{
	set guest_ifs {{ type ifname;{ifs} }}
	set restricted {{ type ipv4_addr; flags interval;{restricted} }}
	set pre_allow {{ type ipv4_addr; flags interval;{pre} }}
	set dns {{ type ipv4_addr; flags interval;{dns} }}
	set authorized {{ type ifname . ether_addr . ipv4_addr; flags timeout; }}
	set gateway_port {{ type ifname;{uplink} }}
{sets}{arp}	chain guest_in {{
		ether type arp jump guest_arp
		ether type != ip drop
{vlan_dhcp}		udp sport 68 udp dport 67 accept
		ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 drop
		ip daddr {{ 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 }} drop
		ip daddr @dns meta l4proto {{ tcp, udp }} th dport 53 accept
		meta ibrname . ether daddr . ip daddr @vlan_hosts meta l4proto {{ tcp, udp }} th dport 53 update @vlan_hosts {{ meta ibrname . ether daddr . ip daddr }} accept
		ip daddr @pre_allow accept
{portal_allow}{web_allow}		ip daddr @restricted drop
{portal_tail}	}}
	chain guest_ap {{
		ether type arp jump guest_arp
		ether type 0x888e accept
		ether type != ip drop
		meta mark & 0xc0000000 == 0x40000000 accept
		meta mark & 0x30000000 == 0x10000000 accept
		meta ibrname "{bridge}" tcp dport 8882 accept
		udp sport 68 udp dport 67 accept
		ip daddr @dns meta l4proto {{ tcp, udp }} th dport 53 accept
{portal_allow}		meta mark set 0x20000000 jump guest_in
	}}
	chain guest_out {{
		ether type arp jump guest_arp_out
		ether type 0x888e accept
		ether type ip jump guest_destination
		ether type ip udp sport 67 udp dport 68 accept
		ether type ip ct state established,related accept
		drop
	}}
{redirect}	chain forward_hook {{ type filter hook forward priority 0; policy accept;
		iifname @guest_ifs oifname @guest_ifs drop
		iifname @guest_ifs jump guest_in
		oifname @guest_ifs jump guest_out
	}}
	chain input_hook {{ type filter hook input priority 0; policy accept;
{gateway_drop}		iifname @guest_ifs jump guest_ap
	}}
}}
"#
        )
    }
}

fn quoted(names: &[String]) -> Result<String> {
    if let Some(n) = names.iter().find(|n| !ifname_ok(n)) {
        bail!("bad interface name {}", quote(n));
    }
    Ok(names.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", "))
}

/// Renders the nftables bridge table for guest interfaces.
pub(crate) fn guest_ruleset(
    ifnames: &[String],
    g: &Guest,
    dns: &[Ipv4Addr],
    mut lan: GuestLAN,
) -> Result<String> {
    let ifs = quoted(ifnames)?;
    let nets = |vs: &[String]| Ok::<_, Error>(nft_ranges(&disjoint_ranges(&parse_ranges(vs)?)));
    let (restricted, pre) = (nets(&g.restricted)?, nets(&g.pre_allow)?);
    // The servers are single addresses, each listed once (parse_guest_lan).
    // Their order stays: It is part of the marker (retain_leases).
    let bridge = lan.own_bridge();
    let mut p = Parts {
        bridge,
        dns: dns.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", "),
        ..Parts::default()
    };
    // guest DNS -> the AP's own forwarder (UniFi GUEST_DNS/REDIRECT_DNS): hand
    // the frame to the AP's IP stack, marked; ip nat redirects it to :5300.
    // On a VLAN bridge guests ask their own network's server, see below.
    let mut redirect = String::new();
    let br_mac = lan.mac.clone();
    if !br_mac.is_empty() {
        if !mac_ok(&br_mac) {
            bail!("bad bridge MAC {}", quote(&br_mac));
        }
        _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname \"{bridge}\" meta l4proto {{ tcp, udp }} th dport 53 meta mark set 0x40000000 meta pkttype set host ether daddr set {br_mac}");
    }
    // captive portal: the portal ports on the console pass; authorized stations
    // pass; everyone else's web traffic was redirected in prerouting, and
    // the rest is dropped (the controller's GUESTIN policy DROP)
    let mut servers = dns.to_vec();
    let mut skip_http = "ip daddr != @pre_allow ".to_string();
    let mut web: Vec<String> = Vec::new();
    if g.portal {
        // Without rules of its own a VLAN bridge is closed
        lan.vlans.clear();
        lan.gated = !g.vlans.is_empty();
        let Some(hosts) = g.portal_addresses() else { bail!("invalid portal address") };
        for (ip, port) in portal_destinations(g, &hosts)? {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
            _ = writeln!(p.portal_allow, "\t\tip daddr {ip} tcp dport {port} accept");
            if port == 80 {
                _ = write!(skip_http, "ip daddr != {ip} ");
            }
        }
        if !g.pre_names.is_empty() {
            for ip in &g.pre_ips {
                let IpAddr::V4(ip) = *ip else { bail!("invalid guest web address") };
                if !is_global_unicast(ip) {
                    bail!("invalid guest web address");
                }
                web.push(ip.to_string());
                if lan.subnet.is_some_and(|s| s.contains(ip)) && !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
            skip_http.push_str("ip daddr != @guest_web ");
            // Not for the AP itself (guest_ap): Whoever has the name can give it
            // the AP's address
            p.web_allow = "\t\tip daddr @guest_web tcp dport { 80, 443 } accept\n";
            p.web = true;
        }
        p.portal_tail = "\t\tiifname . ether saddr . ip saddr @authorized accept\n\t\tdrop\n";
        // after a portal login the controller sends the browser to
        // <some host>:8882/redirect?ec=...: the AP takes it, whatever the host
        if !br_mac.is_empty() {
            _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname \"{bridge}\" iifname . ether saddr . ip saddr != @authorized {skip_http}tcp dport 80 meta mark set 0x10000000 meta pkttype set host ether daddr set {br_mac}");
            _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname \"{bridge}\" ether type ip tcp dport 8882 meta mark set {PORTAL_MARK:#x} meta pkttype set host ether daddr set {br_mac}");
        }
    }
    if lan.gated {
        // The same on the VLAN bridges. A bridge without a MAC in the map ends
        // the rule before the mark, which would let the frame through.
        const OWN: &str =
            "ether daddr set meta ibrname map @guest_vlan_mac meta pkttype set host meta mark set";
        _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname @guest_vlans iifname . ether saddr . ip saddr != @authorized {skip_http}tcp dport 80 {OWN} 0x10000000");
        // Any other DNS server than one of the guests' own network: Before the
        // login the AP answers in its place. Port 53 of a public server would
        // be a way out, and without DNS there is no login page.
        _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname @guest_vlans iifname . ether saddr . ip saddr != @authorized meta l4proto {{ tcp, udp }} th dport 53 meta ibrname . ether daddr . ip daddr != @vlan_hosts {OWN} 0x40000000");
        _ = writeln!(redirect, "\t\tiifname @guest_ifs meta ibrname @guest_vlans ether type ip tcp dport 8882 {OWN} {PORTAL_MARK:#x}");
        // A guest without a login reaches no DHCP server but by broadcast, and
        // for a renewal the hosts of its own network. br-lan has guest_source.
        p.vlan_dhcp = "\t\tmeta ibrname @guest_vlans udp sport 68 udp dport 67 ip daddr != 255.255.255.255 meta ibrname . ether daddr . ip daddr != @vlan_hosts drop\n";
        p.sets = "\tset guest_vlans { type ifname; }\n\tmap guest_vlan_mac { type ifname : ether_addr; }\n";
    }
    if !redirect.is_empty() {
        p.redirect = format!("\tchain prerouting_hook {{ type filter hook prerouting priority -300; policy accept;\n{redirect}\t}}\n");
    }
    p.arp = lan.arp_rules(&servers);
    p.gateway_drop = gateway_drop(bridge, &lan.gateway_mac);
    let mut uplink = String::new();
    if !lan.uplink.is_empty() {
        uplink = quoted(std::slice::from_ref(&lan.uplink))?;
    }
    let mut rules = lan.retain_leases(
        &p.render(&ifs, &restricted, &pre, &web.join(", "), &uplink),
        &p.render("", "", "", "", ""),
    );
    if lan.gated {
        // Guests of a VLAN that were let in stay so. guest_vlans checks it next
        lan.gate.retain(|br, _| g.vlans.iter().any(|id| br.strip_prefix("br-uow") == Some(id)));
        rules.push_str(&guest_gate_elements(&lan.gate));
    }
    Ok(rules)
}

/// Where the AP's guest DNS forwarder listens. It is not port 53, so the AP is
/// no DNS server for the LAN; only redirected guest DNS reaches it.
pub const GUEST_DNS_PORT: u16 = 5300;

/// Starts the forwarder on `ip` unless it runs there. One that listens on an
/// address that the AP had before goes: Nobody would get an answer.
pub(crate) fn guest_dns_start(ip: Ipv4Addr) -> String {
    format!(
        r#"c=; [ ! -f /var/run/unifi-guest-dns.pid ] || c=$(tr '\0' ' ' < /proc/$(cat /var/run/unifi-guest-dns.pid)/cmdline 2>/dev/null) || c=
case $c in
*' --listen-address={ip} '*) ;;
*dnsmasq*' --port={GUEST_DNS_PORT} '*) kill $(cat /var/run/unifi-guest-dns.pid) 2>/dev/null || true; c= ;;
*) c= ;;
esac
if [ -z "$c" ]; then
  dnsmasq --conf-file=/dev/null --port={GUEST_DNS_PORT} --listen-address={ip} --bind-interfaces --no-hosts --resolv-file=/tmp/resolv.conf.d/resolv.conf.auto --pid-file=/var/run/unifi-guest-dns.pid --user=dnsmasq --group=dnsmasq --cache-size=150 || exit 3
fi
"#
    )
}

pub(crate) const GUEST_DNS_STOP: &str = r"[ -f /var/run/unifi-guest-dns.pid ] && kill $(cat /var/run/unifi-guest-dns.pid) 2>/dev/null; rm -f /var/run/unifi-guest-dns.pid
nft list table ip unifi_guest_nat >/dev/null 2>&1 && nft delete table ip unifi_guest_nat; true";

/// The gateway is not known.
pub(crate) const NO_GATEWAY: (&str, &str) = ("", "");

/// What `guest_table` finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestTable {
    /// The rules only cut the interfaces off (guest_closed), as at the start of the AP.
    pub closed: bool,
    /// the interfaces that they name
    pub ifnames: Vec<String>,
}

impl Client {
    /// Installs (or, with no interfaces, removes) the guest rules and the guest
    /// DNS forwarder. Runtime only: call again after an AP reboot.
    /// ERR_GUEST_GATEWAY means that the rules are in place and still closed for
    /// guests on br-lan. With the portal on, those for guests on a VLAN are
    /// closed until guest_vlans opens them.
    /// The first result, cleared: The rules start without the bindings there
    /// were, or are the first ones. Guests that are associated then need
    /// kick_guests.
    pub fn set_guest(&self, ifnames: &[String], g: &Guest) -> (bool, Result<()>) {
        if ifnames.is_empty() {
            let stop = format!("nft list table bridge unifi_guest >/dev/null 2>&1 && nft delete table bridge unifi_guest; nft list table inet unifi_guest_port >/dev/null 2>&1 && nft delete table inet unifi_guest_port; {GUEST_DNS_STOP}\n{PORTAL_STOP}");
            return (false, self.run(&stop).map(drop).map_err(Error::from));
        }
        // the LAN's DNS servers and gateway as the AP learnt them; the bridge
        // MAC and address (for the DNS redirect)
        let (mut lan, dns) = match self.read_guest_lan(ifnames) {
            Ok(r) => r,
            Err(e) => return (false, Err(self.close_after(ifnames, NO_GATEWAY, &e))),
        };
        // forwarder: DNS only (no dhcp-range = no DHCP), on the AP's address,
        // side port, upstream = the LAN's DNS
        let vlans = g.portal && !g.vlans.is_empty();
        let portal = if g.portal { portal_start(&g.portal_url) } else { PORTAL_STOP.into() };
        let nat = format!("nft -f - <<'NAT'\n{}\nNAT\n{portal}", guest_nat(vlans, lan.own_bridge()));
        let mut fwd = String::new();
        if let Some(ip) = lan.ip.filter(|_| !lan.mac.is_empty()) {
            fwd = guest_dns_start(ip) + &nat;
        } else {
            lan.mac.clear(); // no forwarder: guests use the LAN's DNS directly
            if vlans {
                fwd = nat;
            }
        }
        let loaded = guest_ruleset(ifnames, g, &dns, lan.clone())
            .and_then(|rs| self.load_guest_rules(&format!("set -e\n{fwd}"), &rs).map(|()| rs));
        match loaded {
            Ok(rs) => (rs.contains("\ndelete table bridge unifi_guest\n"), lan.pending()),
            Err(e) => (false, Err(self.close_after(ifnames, (lan.own_bridge(), &lan.gateway_mac), &e))),
        }
    }

    /// The guest rules on the AP, None without any. On an error nothing is known.
    pub fn guest_table(&self) -> Result<Option<GuestTable>> {
        let out = self.run(
            r#"t=$(nft list tables bridge) || exit 1
echo "$t" | grep -q 'table bridge unifi_guest$' || exit 0
rules=$(nft -t list table bridge unifi_guest) || exit 1
echo table; case "$rules" in *"chain guest_policy_"*) echo rules ;; *) echo closed ;; esac
nft list set bridge unifi_guest guest_ifs | grep -o '"[^"]*"' | tr -d '"'; true"#,
        )?;
        let out = String::from_utf8_lossy(&out);
        let mut f = out.split_whitespace().skip(1);
        let Some(state) = f.next() else { return Ok(None) };
        Ok(Some(GuestTable { closed: state == "closed", ifnames: f.map(String::from).collect() }))
    }

    /// Looks for the gateway again and changes no rules. The error is
    /// ERR_GUEST_GATEWAY while guests on br-lan have to stay cut off.
    pub fn guest_gateway(&self, ifnames: &[String]) -> Result<()> {
        self.read_guest_lan(ifnames)?.0.pending()
    }

    fn read_guest_lan(&self, ifnames: &[String]) -> Result<(GuestLAN, Vec<Ipv4Addr>)> {
        let out = self.run(GUEST_LAN_SCRIPT)?;
        Ok(parse_guest_lan(&String::from_utf8_lossy(&out), ifnames))
    }

    /// Whether the AP has kmod-nft-bridge, or could not be asked. Without the
    /// package the guest rules can never be loaded.
    pub fn guest_bridge(&self) -> bool {
        let out = self.run(r"if [ -d /sys/module/nft_meta_bridge ] || ls /lib/modules/*/nft_meta_bridge.ko >/dev/null 2>&1; then echo yes; fi");
        out.map_or(true, |o| o.trim_ascii() == b"yes")
    }

    /// Cuts the guests off because `e` kept their settings from being applied.
    /// The guest WLAN is on the air all the same: Without rules its clients
    /// would be ordinary clients of the LAN. `gateway` is its bridge and
    /// MAC address.
    fn close_after(&self, ifnames: &[String], gateway: (&str, &str), e: &Error) -> Error {
        match self.close_guest_with(ifnames, gateway) {
            Err(closing) => err!("{e}; {ERR_GUEST_OPEN}: {closing}").with_kind(Kind::Mark(ERR_GUEST_OPEN)),
            Ok(()) => err!("{e}: guests are cut off until the guest settings can be applied"),
        }
    }

    /// Cuts the guest interfaces off (guest_closed).
    pub fn close_guest(&self, ifnames: &[String]) -> Result<()> {
        self.close_guest_with(ifnames, NO_GATEWAY)
    }

    fn close_guest_with(&self, ifnames: &[String], gateway: (&str, &str)) -> Result<()> {
        self.load_guest_rules("set -e\n", &guest_closed(ifnames, gateway)?)
    }

    /// Writes the rules of GUEST_BOOT_FILE for the next start of the AP, or
    /// removes them without interfaces. With the portal on they protect the AP
    /// on the guest VLANs too (guest_vlan_rules). The flash is written only when
    /// they change.
    pub fn save_guest_boot(&self, ifnames: &[String], g: &Guest) -> Result<()> {
        if ifnames.is_empty() {
            self.run(&format!("rm -f {GUEST_BOOT_FILE}"))?;
            return Ok(());
        }
        let mut rs = guest_closed(ifnames, NO_GATEWAY)? + GUEST_PORT_RULES;
        if g.portal && !g.vlans.is_empty() {
            if let Some(id) = g.vlans.iter().find(|id| !vlan_id_ok(id)) {
                bail!("bad VLAN {}", quote(id));
            }
            let bridges: Vec<String> = g.vlans.iter().map(|id| format!("br-uow{id}")).collect();
            rs.push_str(&guest_vlan_rules(&bridges, &[]).0);
        }
        let script = format!(
            "umask 077; {PUT}f={GUEST_BOOT_FILE}{}",
            r#"; new=$(cat)
printf '%s\n' "$new" | cmp -s - "$f" && exit 0
mkdir -p "${f%/*}" && printf '%s\n' "$new" | put "$f" 600"#
        );
        self.run_stdin(&script, rs.as_bytes())?;
        Ok(())
    }

    /// Loads the rules of `GUEST_BOOT_FILE` when the AP has no guest rules at all,
    /// and returns whether it did. For the start of the daemon: Its first reading
    /// and plan take a while, and only then come the rules of the settings.
    pub fn load_guest_boot(&self) -> Result<bool> {
        let out = self.run(&format!(
            "nft list table bridge unifi_guest >/dev/null 2>&1 && exit 0; f={GUEST_BOOT_FILE}; [ -s \"$f\" ] || exit 0; nft -f \"$f\" && echo loaded"
        ))?;
        Ok(out.trim_ascii() == b"loaded")
    }

    /// Runs `pre` and loads the ruleset `rs`.
    fn load_guest_rules(&self, pre: &str, rs: &str) -> Result<()> {
        let rs = [rs, GUEST_PORT_RULES].concat();
        self.run_stdin(&format!("{RUN_DIR_SCRIPT} && cat > /var/run/oxidair/guest.nft"), rs.as_bytes())
            .map_err(|e| err!("guest rules: {e}"))?;
        let script = format!("{pre}nft -f /var/run/oxidair/guest.nft\nrm -f /var/run/oxidair/guest.nft\n");
        self.run(&format!("sh -c {}", sh_quote(&script)))
            .map_err(|e| err!("guest rules: {e} ({})", String::from_utf8_lossy(&e.out).trim()))?;
        Ok(())
    }
}

/// What the rules for the bridge are not asked for. The kernel takes frames to
/// 01:80:c2:00:00:0e, the address of LLDP, from the port itself. No IP packet is
/// sent there by right. And only here is known whether a packet is for the AP or
/// goes on (guest_ap has marked it). The rules replace only themselves, so they
/// can be loaded at any time.
pub(crate) const GUEST_PORT_RULES: &str = r#"table inet unifi_guest_port
flush table inet unifi_guest_port
table inet unifi_guest_port {
	chain prerouting { type filter hook prerouting priority -310; policy accept;
		ether daddr & ff:ff:ff:ff:ff:f0 == 01:80:c2:00:00:00 drop
	}
	chain input { type filter hook input priority -310; policy accept;
		iifname "br-*" meta mark & 0x30000000 == 0x20000000 drop
	}
}
"#;

/// Neither the guest rules nor the closed ones could be loaded.
pub const ERR_GUEST_OPEN: &str = "cutting the guests off failed too";

/// Rules that cut the guest interfaces off. The init script oxidair-early
/// loads them before the network and the Wi-Fi start: The daemon comes last and
/// needs a while for its first reading.
pub(crate) const GUEST_BOOT_FILE: &str = "/etc/oxidair/guest-boot.nft";

/// The ruleset for guest interfaces whose settings could not be applied:
/// Nothing of theirs is forwarded or reaches the AP. The sets the rest of the
/// daemon adds to are kept, empty.
pub(crate) fn guest_closed(ifnames: &[String], gateway: (&str, &str)) -> Result<String> {
    let table = guest_closed_table(ifnames, gateway)?;
    Ok(format!("table bridge unifi_guest\ndelete table bridge unifi_guest\n{table}"))
}

pub(crate) fn guest_closed_table(ifnames: &[String], gateway: (&str, &str)) -> Result<String> {
    let (ifs, drop) = (quoted(ifnames)?, gateway_drop(gateway.0, gateway.1));
    Ok(format!(
        r"table bridge unifi_guest {{
	set guest_ifs {{ type ifname; elements = {{ {ifs} }}; }}
	set authorized {{ type ifname . ether_addr . ipv4_addr; flags timeout; }}
	chain guest_arp_pre {{ type filter hook prerouting priority -310; policy accept;
{drop}	}}
	chain forward_hook {{ type filter hook forward priority 0; policy accept;
		iifname @guest_ifs drop
		oifname @guest_ifs drop
	}}
	chain input_hook {{ type filter hook input priority 0; policy accept;
{drop}		iifname @guest_ifs ether type 0x888e accept
		iifname @guest_ifs drop
	}}
}}
"
    ))
}

/// Sends the marked packets to the AP's services. `vlans`: Guests on a VLAN have
/// a redirector of their own, in the daemon (PORTAL_VLAN_PORT).
pub(crate) fn guest_nat(vlans: bool, bridge: &str) -> String {
    let mut vlan = String::new();
    if vlans {
        vlan = format!("\t\tiifname \"br-uow*\" meta mark & 0x30000000 == 0x10000000 tcp dport 80 redirect to :{PORTAL_VLAN_PORT}\n");
    }
    format!(
        r#"table ip unifi_guest_nat
delete table ip unifi_guest_nat
table ip unifi_guest_nat {{
	chain forward {{ type filter hook forward priority -10; policy accept;
		iifname {{ "{bridge}", "{bridge}.1" }} meta mark {{ {REDIRECT_MARK:#x}, {PORTAL_MARK:#x}, 0x40000000 }} drop
	}}
	chain prerouting {{ type nat hook prerouting priority dstnat; policy accept;
		meta mark & 0xc0000000 == 0x40000000 meta l4proto {{ tcp, udp }} th dport 53 redirect to :{GUEST_DNS_PORT}
{vlan}		meta mark & 0x30000000 == 0x10000000 tcp dport 80 redirect to :{PORTAL_PORT}
		meta mark {PORTAL_MARK:#x} tcp dport 8882 redirect to :8882
	}}
}}"#
    )
}

/// Identifies the IPv4 guest callback path on the AP. The portal socket checks
/// the full mark, including the callback-specific low bit.
pub const PORTAL_MARK: u32 = 0x10000001;

/// The AP-side redirector for unauthorized guests' HTTP (a separate uhttpd
/// instance; LuCI's stays on 80/443).
pub const PORTAL_PORT: u16 = 8085;

/// The same for guests on a VLAN, in the daemon. There any host can forge the
/// AP's neighbour table, from which the redirect CGI takes the client's MAC,
/// and the controller lets in the MAC that the redirect names. The daemon takes
/// it from the connection (sender_mac).
pub const PORTAL_VLAN_PORT: u16 = 8086;

/// On the packets for the redirectors.
pub const REDIRECT_MARK: u32 = 0x10000000;

/// The pid file names a running redirector of ours. The pid may be stale and
/// belong to another program by now, which must not be stopped. One started
/// before the package was called Oxidair serves the same directory.
macro_rules! portal_ours {
    () => {
        r#"[ -f /var/run/unifi-portal.pid ] && [ -r /proc/$(cat /var/run/unifi-portal.pid)/cmdline ] && tr '\0' ' ' < /proc/$(cat /var/run/unifi-portal.pid)/cmdline | grep -q "oxidair/portal \|unifi-openwrt/portal \|/tmp/unifi-portal ""#
    };
}

pub(crate) const PORTAL_STOP: &str = concat!(
    "if ",
    portal_ours!(),
    r"; then kill $(cat /var/run/unifi-portal.pid) 2>/dev/null || true; fi; rm -f /var/run/unifi-portal.pid
"
);

/// The characters of a portal URL. It becomes part of a shell script (the
/// redirect CGI), inside double quotes, so nothing that the shell expands there
/// may be in it. `^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/%:@?&=+,-]*)?$`
fn portal_url_ok(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~/%:@?&=+,-".contains(&b))
}

/// Starts the AP's parameters after any of the portal's own.
pub fn portal_query(raw: &str) -> String {
    let sep = match raw {
        _ if !raw.contains('?') => "?",
        _ if raw.ends_with(['?', '&']) => "",
        _ => "&",
    };
    format!("{raw}{sep}")
}

/// Writes the redirect CGI and starts the redirector. The CGI answers every
/// request with a 302 to the controller's portal, with the parameters a UniFi
/// AP adds: id (client MAC), ap (AP MAC), t, url, ssid.
pub(crate) fn portal_start(portal_url: &str) -> String {
    [
        RUN_DIR_SCRIPT,
        r"
P=/var/run/oxidair/portal
mkdir -p $P/cgi-bin
cat > $P/cgi-bin/r <<'CGI'
",
        r#"#!/bin/sh
ip="$REMOTE_ADDR"
dev=$(ip -4 -o addr show | awk -v a="$SERVER_ADDR" '{split($4, n, "/")} n[1]==a {print $2; exit}')
mac=$(awk -v ip="$ip" -v dev="$dev" '$1==ip && $6==dev {print $4; exit}' /proc/net/arp)
ap=$(cat /sys/class/net/br-lan/address)
ssid=""
for o in $(ubus list 'hostapd.*'); do
  ubus call $o get_clients 2>/dev/null | grep -qi "\"$mac\"" && { ssid=$(ubus call $o get_status | jsonfilter -e @.ssid); break; }
done
enc() { printf '%s' "$1" | sed -e 's/%/%25/g' -e 's/ /%20/g' -e 's/&/%26/g' -e 's/?/%3F/g' -e 's/=/%3D/g' -e 's/#/%23/g' -e 's/+/%2B/g' -e 's/"/%22/g'; }
orig="http://$HTTP_HOST$REQUEST_URI"
loc=""#,
        &portal_query(portal_url),
        r#"id=$mac&ap=$ap&t=$(date +%s)&url=$(enc "$orig")&ssid=$(enc "$ssid")"
printf 'Status: 302 Found\r\nLocation: %s\r\nCache-Control: no-cache\r\nContent-Type: text/html\r\n\r\n<a href="%s">Login</a>\n' "$loc" "$loc"
"#,
        r#"CGI
chmod 755 $P/cgi-bin/r
# a redirector of an older version serves a directory under /tmp: replace it
# (only a process that names that directory is stopped: the pid may be stale)
if [ -f /var/run/unifi-portal.pid ] && [ -r /proc/$(cat /var/run/unifi-portal.pid)/cmdline ] && tr '\0' ' ' < /proc/$(cat /var/run/unifi-portal.pid)/cmdline | grep -q " /tmp/unifi-portal "; then
  kill $(cat /var/run/unifi-portal.pid) 2>/dev/null || true
  rm -f /var/run/unifi-portal.pid; rm -rf /tmp/unifi-portal
fi
if ! { "#,
        portal_ours!(),
        r"; }; then
  uhttpd -f -p 0.0.0.0:",
        &PORTAL_PORT.to_string(),
        r" -h $P -x /cgi-bin -E /cgi-bin/r -D -t 10 -T 5 -A 0 -N 50 </dev/null >/dev/null 2>&1 &
  echo $! > /var/run/unifi-portal.pid
fi
",
    ]
    .concat()
}

#[cfg(test)]
#[path = "guest_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "portal_cycle_linux_tests.rs"]
mod portal_cycle_tests;
