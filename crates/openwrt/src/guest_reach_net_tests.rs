// SPDX-License-Identifier: GPL-2.0-or-later

//! Sends one frame of every kind that a guest can make up, and looks who hears
//! it: A computer at home, the router, a host on the cable of the guest's VLAN
//! and the AP's own programs. Runs as guest_vlan_packets does.

use super::*;

const AP_OTHER: &str = "100.64.0.2";
const HEARERS: [&str; 5] = ["home", "router", "vlan", "guest", "AP"];

fn ethernet(to: &str, from: &str, kind: &[u8], body: &[u8]) -> Vec<u8> {
    let mac = |m| base::net::parse_mac(m).unwrap();
    [&mac(to)[..], &mac(from), kind, body].concat()
}

/// The sum of the Internet protocols.
fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    let mut all = parts.concat();
    all.resize(all.len().next_multiple_of(2), 0);
    let mut sum: u32 = all.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!u16::try_from(sum).unwrap()).to_be_bytes()
}

/// `fragment` is the field of that name, with the flags.
fn ipv4(from: &str, to: &str, fragment: u16, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(20 + body.len()).unwrap().to_be_bytes();
    let [hi, lo] = fragment.to_be_bytes();
    let mut head = [&[0x45, 0], &len[..], &[0, 7, hi, lo, 64, 17, 0, 0], &octets(from), &octets(to)].concat();
    let sum = checksum(&[&head]);
    head[10..12].copy_from_slice(&sum);
    [&head, body].concat()
}

/// IPv4 takes a sum of 0 as none.
fn udp(from: u16, to: u16, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + body.len()).unwrap().to_be_bytes();
    [&from.to_be_bytes()[..], &to.to_be_bytes(), &len, &[0, 0], body].concat()
}

/// `kind` is the protocol, the sum is at `at` of the body.
fn ipv6(from: &str, to: &str, kind: u8, at: usize, mut body: Vec<u8>) -> Vec<u8> {
    let ip = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap().octets();
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    let sum = checksum(&[&ip(from), &ip(to), &[0, 0], &len, &[0, 0, 0, kind], &body]);
    body[at..at + 2].copy_from_slice(&sum);
    [&[0x60, 0, 0, 0], &len[..], &[kind, 255], &ip(from), &ip(to), &body].concat()
}

fn arp(operation: u8, mac: &str, from: &str, to: &str) -> Vec<u8> {
    let mac = base::net::parse_mac(mac).unwrap();
    [&[0, 1, 8, 0, 6, 4, 0, operation][..], &mac, &octets(from), &[0; 6], &octets(to)].concat()
}

const IP: [u8; 2] = [8, 0];
const IP6: [u8; 2] = [0x86, 0xdd];
const ARP: [u8; 2] = [8, 6];
const ALL: &str = "ff:ff:ff:ff:ff:ff";

/// A guest and what it knows of its surroundings.
struct Sender {
    ns: &'static str,
    mac: String,
    ip: String,
    /// the AP's address and MAC on the guest's network
    ap: String,
    ap_mac: String,
    /// fe80::
    ap_local: String,
    gateway_mac: String,
    /// another host of the guest's network: The computer at home, or on the VLAN
    host: &'static str,
    host_mac: String,
    directed: &'static str,
    /// another guest of this AP, on br-lan
    other: String,
    other_mac: String,
}

impl Sender {
    /// The frames, by name. `mark` is in each of them.
    fn frames(&self, mark: impl Fn(usize) -> Vec<u8>) -> Vec<(&'static str, Vec<u8>)> {
        let count = Cell::new(0);
        let next = || {
            count.set(count.get() + 1);
            mark(count.get() - 1)
        };
        let to = |mac: &str, kind: [u8; 2], body: &[u8]| ethernet(mac, &self.mac, &kind, body);
        let plain = |mac: &str, ip: &str| to(mac, IP, &ipv4(&self.ip, ip, 0, &udp(4000, 9999, &next())));
        let six = |mac: &str, ip: &str| to(mac, IP6, &ipv6("fe80::99", ip, 17, 6, udp(4000, 9999, &next())));
        let icmp6 = |mac: &str, ip: &str, kind: u8| {
            let body = [&[kind, 0, 0, 0][..], &[0; 20], &next()].concat();
            to(mac, IP6, &ipv6("fe80::99", ip, 58, 2, body))
        };
        let ask = |mac: &str, operation: u8, from: &str, ip: &str| {
            to(mac, ARP, &[arp(operation, &self.mac, from, ip), next()].concat())
        };
        let tagged = |tag: [u8; 4], kind: [u8; 2], body: &[u8]| {
            ethernet(ALL, &self.mac, &[&tag[..], &kind].concat(), body)
        };
        let all4 = || ipv4(&self.ip, "255.255.255.255", 0, &udp(4000, 9999, &next()));
        let (gw, ap, host) = (self.gateway_mac.as_str(), self.ap_mac.as_str(), self.host_mac.as_str());
        let part = |ip: &str, mac: &str, fragment: u16| {
            to(mac, IP, &ipv4(&self.ip, ip, fragment, &udp(68, 67, &next())))
        };
        vec![
            ("internet", plain(gw, INTERNET)),
            (
                "internet, wrong IP address",
                to(gw, IP, &ipv4("192.0.2.77", INTERNET, 0, &udp(4000, 9999, &next()))),
            ),
            (
                "internet, wrong MAC address",
                ethernet(
                    gw,
                    "02:00:00:00:00:77",
                    &IP,
                    &ipv4(&self.ip, INTERNET, 0, &udp(4000, 9999, &next())),
                ),
            ),
            (
                "gateway's own address",
                plain(gw, if self.ns == "glan" { "192.0.2.1" } else { "198.51.100.1" }),
            ),
            ("host", plain(host, self.host)),
            ("host, through the gateway", plain(gw, self.host)),
            ("computer at home, through the gateway", plain(gw, LAN_HOST)),
            ("host, to all MACs", plain(ALL, self.host)),
            ("host's other address", plain(host, "100.64.0.9")),
            ("host's other address, to all MACs", plain(ALL, "100.64.0.9")),
            ("host's 169.254 address", plain(host, "169.254.9.9")),
            ("255.255.255.255", plain(ALL, "255.255.255.255")),
            ("255.255.255.255, to one MAC", plain(host, "255.255.255.255")),
            ("directed broadcast", plain(ALL, self.directed)),
            ("directed broadcast, to one MAC", plain(host, self.directed)),
            ("mDNS", plain("01:00:5e:00:00:fb", "224.0.0.251")),
            ("SSDP", plain("01:00:5e:7f:ff:fa", "239.255.255.250")),
            ("fragment without a head", part(self.host, host, 0x0010)),
            ("first fragment", part("255.255.255.255", ALL, 0x2000)),
            ("later fragment, to all", part("255.255.255.255", ALL, 0x0010)),
            ("IPv6 ff02::1", six("33:33:00:00:00:01", "ff02::1")),
            ("IPv6 mDNS", six("33:33:00:00:00:fb", "ff02::fb")),
            ("IPv6 link-local", six(host, "fe80::7")),
            ("IPv6 global", six(host, "2001:db8::7")),
            ("IPv6 router solicitation", icmp6("33:33:00:00:00:02", "ff02::2", 133)),
            ("IPv6 router advertisement", icmp6("33:33:00:00:00:01", "ff02::1", 134)),
            ("IPv6 neighbour solicitation", icmp6("33:33:ff:00:00:07", "ff02::1:ff00:7", 135)),
            ("IPv6 neighbour advertisement", icmp6("33:33:00:00:00:01", "ff02::1", 136)),
            (
                "ARP for the gateway",
                ask(ALL, 1, &self.ip, if self.ns == "glan" { "192.0.2.1" } else { "198.51.100.1" }),
            ),
            ("ARP for the host", ask(ALL, 1, &self.ip, self.host)),
            ("ARP for the host, to its MAC", ask(host, 1, &self.ip, self.host)),
            (
                "ARP answer as the gateway",
                ask(ALL, 2, if self.ns == "glan" { "192.0.2.1" } else { "198.51.100.1" }, self.host),
            ),
            ("ARP answer as the host", ask(host, 2, self.host, self.host)),
            ("LLDP", to("01:80:c2:00:00:0e", [0x88, 0xcc], &next())),
            ("LLDP, to all", to(ALL, [0x88, 0xcc], &next())),
            ("spanning tree", to("01:80:c2:00:00:00", [0, 38], &[&[0x42, 0x42, 3][..], &next()].concat())),
            ("EAPOL to the host", to(host, [0x88, 0x8e], &next())),
            ("EAPOL to all", to(ALL, [0x88, 0x8e], &next())),
            ("unknown EtherType", to(ALL, [0x88, 0xb5], &next())),
            ("802.3 frame", to(ALL, [0, 60], &[&[0xaa, 0xaa, 3, 0, 0, 0, 8, 0][..], &next()].concat())),
            ("tag for VLAN 0, IPv4", tagged([0x81, 0, 0, 0], IP, &all4())),
            (
                "tag for VLAN 0, ARP",
                tagged([0x81, 0, 0, 0], ARP, &[arp(1, &self.mac, &self.ip, self.host), next()].concat()),
            ),
            (
                "tag for VLAN 0, IPv6",
                tagged([0x81, 0, 0, 0], IP6, &ipv6("fe80::99", "ff02::1", 17, 6, udp(4000, 9999, &next()))),
            ),
            ("tag for VLAN 1", tagged([0x81, 0, 0, 1], IP, &all4())),
            ("tag for VLAN 77", tagged([0x81, 0, 0, 77], IP, &all4())),
            ("802.1ad tag", tagged([0x88, 0xa8, 0, 0], IP, &all4())),
            ("AP", plain(ap, &self.ap)),
            ("AP, LAN address", plain(ap, AP_LAN)),
            ("AP, another address", plain(ap, AP_OTHER)),
            ("AP, to all MACs", plain(ALL, AP_OTHER)),
            ("AP, by the address for LLDP", plain("01:80:c2:00:00:0e", AP_LAN)),
            ("AP, by the address for 802.1X", plain("01:80:c2:00:00:03", AP_LAN)),
            ("AP, IPv6", six(ap, &self.ap_local)),
            ("AP as the router", plain(ap, INTERNET)),
            ("another guest", plain(&self.other_mac, &self.other)),
            ("another guest, through the AP", plain(ap, &self.other)),
            ("another guest, through the gateway", plain(gw, &self.other)),
        ]
    }
}

/// Who may hear a frame while the rules are there. The home network of the test
/// has addresses that the controller does not restrict: What is open there is
/// its decision. Everything else is closed, whoever listens.
fn allowed(ns: &str, name: &str, login: bool, portal: bool) -> &'static str {
    let (lan, inside) = (ns == "glan", login || !portal);
    match name {
        // The guests' VLAN is a network of its own, which has ARP
        "ARP for the gateway" | "ARP for the host" if !lan => "router vlan",
        "ARP for the host, to its MAC" if !lan => "vlan",
        // On br-lan the AP sends the question to the gateway alone
        "ARP for the gateway" => "router",
        _ if !inside => "",
        "AP as the router" if lan => "router",
        "internet"
        | "gateway's own address"
        | "host, through the gateway"
        | "another guest, through the gateway"
        | "computer at home, through the gateway" => "router",
        // On br-lan a guest has the address of its lease. On a VLAN only a login has
        // one, and Wi-Fi itself does not take a wrong MAC address
        "internet, wrong IP address" | "internet, wrong MAC address" if !lan && !portal => "router",
        "host" | "host's other address" | "directed broadcast, to one MAC" if lan => "home",
        "host" | "host's other address" | "directed broadcast, to one MAC" => "vlan",
        _ => "",
    }
}

/// Everything that arrives in a namespace.
struct Ear {
    file: File,
}

impl Ear {
    fn new(l: &GuestLab, ns: &str) -> Ear {
        Ear { file: l.in_ns(ns, || sys::packet_ear().unwrap()).into() }
    }
    /// Who sent the frames since the last time: The marks in them.
    fn heard(&mut self, mark: &[u8]) -> bool {
        let (mut b, mut found) = ([0; 2000], false);
        while let Ok(n) = self.file.read(&mut b) {
            found |= b[..n].windows(mark.len()).any(|w| w == mark);
        }
        found
    }
}

struct Reach<'a> {
    l: &'a GuestLab,
    ears: [Ear; 4],
    ap: UdpSocket,
}

impl Reach<'_> {
    /// Sends all frames. What was heard, by the name of the frame.
    fn all(&mut self, s: &Sender, state: u8, renew: &dyn Fn()) -> Vec<(&'static str, String)> {
        let mark = |k: usize| [&b"oxidair frame "[..], &[state, u8::try_from(k).unwrap(), 0x5a]].concat();
        let index = self.l.in_ns(s.ns, || base::net::if_index("wl0").unwrap());
        let socket = self.l.in_ns(s.ns, || sys::packet_socket().unwrap());
        let mut out = Vec::new();
        for (k, (name, frame)) in s.frames(mark).into_iter().enumerate() {
            if k % 10 == 0 {
                renew();
            }
            for _ in 0..2 {
                sys::send_frame(socket.as_fd(), index, &frame).unwrap();
            }
            thread::sleep(Duration::from_millis(40));
            let mark = mark(k);
            let mut heard: Vec<bool> = self.ears.iter_mut().map(|e| e.heard(&mark)).collect();
            heard.push(false);
            let mut b = [0; 100];
            while let Ok(n) = self.ap.recv(&mut b) {
                heard[4] |= b[..n] == mark;
            }
            let who: Vec<_> = HEARERS.iter().zip(heard).filter(|(_, h)| *h).map(|(n, _)| *n).collect();
            out.push((name, who.join(" ")));
        }
        out
    }
}

#[test]
fn guest_reach_packets() {
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if std::env::var("OXIDAIR_GUEST_NETTEST").as_deref() != Ok("1") || !root {
        eprintln!("skipped: needs root in a container without a network (see guest_vlan_net_tests.rs)");
        return;
    }
    let l = &GuestLab::new();
    let strings = |v: &[&str]| v.iter().copied().map(String::from).collect::<Vec<_>>();
    // The controller's own ranges. The network at home has other addresses
    let portal = &Guest {
        portal: true,
        portal_host: CONSOLE.into(),
        portal_url: format!("http://{CONSOLE}:8880/guest/s/default/"),
        restricted: strings(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"]),
        vlans: strings(&["77"]),
        ..Guest::default()
    };
    let open = &Guest {
        portal: false,
        portal_url: String::new(),
        portal_host: String::new(),
        vlans: Vec::new(),
        ..portal.clone()
    };
    l.sh("ap", &format!("ip addr add {AP_OTHER}/32 dev lo"));
    // Only the AP passes on what it gets: Else a frame is heard twice
    for ns in ["router", "lan", "hostile", "g78"] {
        l.sh(ns, "echo 0 > /proc/sys/net/ipv4/ip_forward");
    }
    l.dhcp("77", "198.51.100.100,198.51.100.110", &["--dhcp-option=3,198.51.100.1"]);
    l.sh("ap", "ip link set phy0-ap4 master br-lan"); // a second guest on br-lan
    l.set(portal);
    let own = l.wait(portal, "77");
    let link_local = |dev: &str| {
        let out = l.sh(
            "ap",
            &format!(r#"ip -6 -o addr show dev {dev} | awk '$4 ~ /^fe80/ {{sub("/.*", "", $4); print $4}}'"#),
        );
        out.trim().to_string()
    };
    // The switch of this test passes on every tag. A computer at home gets none, and
    // the other host is on the guests' VLAN alone
    let out = l.sh(
        "switch",
        "nft -f - 2>&1 <<'N'
table bridge ports {
	chain out { type filter hook forward priority 0; policy accept;
		oifname s-lan vlan id 1-4094 drop
		oifname s-h ether type != 8021q drop
	}
}
N",
    );
    assert_eq!(out, "", "the ports of the switch");
    let (other, other_mac) = (l.lease("g78"), l.mac("g78", "wl0"));
    assert!(other.starts_with("192.0.2."), "no lease for the second guest: {other:?}");
    let senders = [
        Sender {
            ns: "glan",
            mac: l.mac("glan", "wl0"),
            ip: l.lease("glan"),
            ap: AP_LAN.into(),
            ap_mac: l.mac("ap", "br-lan"),
            ap_local: link_local("br-lan"),
            gateway_mac: l.mac("router", "up0"),
            host: LAN_HOST,
            host_mac: l.mac("lan", "eth0"),
            directed: "192.0.2.255",
            other: other.clone(),
            other_mac: other_mac.clone(),
        },
        Sender {
            ns: "g77",
            mac: l.mac("g77", "wl0"),
            ip: l.lease("g77"),
            ap: own,
            ap_mac: l.mac("ap", "br-uow77"),
            ap_local: link_local("br-uow77"),
            gateway_mac: l.mac("router", "up0.77"),
            host: HOSTILE,
            host_mac: l.mac("hostile", "h0.77"),
            directed: "198.51.100.255",
            other,
            other_mac,
        },
    ];
    let know = || l.sh("ap", &format!("ping -c 1 -W 1 {} >/dev/null; true", senders[0].ip)); // the AP asks for its MAC
    let ap = l.in_ns("ap", || UdpSocket::bind("[::]:9999")).unwrap();
    ap.set_nonblocking(true).unwrap();
    let mut r = Reach { l, ears: ["lan", "router", "hostile", "g78"].map(|ns| Ear::new(l, ns)), ap };
    let both = ["glan", "g77"];
    let mut tables = Vec::new();
    for s in &senders {
        let mut columns = vec![r.all(s, 1, &|| l.grant(&[]))];
        columns.push(r.all(s, 2, &|| {
            if l.stations().values().any(|s| s.missing) {
                know();
            }
            l.login("reach", &both);
        }));
        tables.push(columns);
    }
    l.set(open);
    l.vlans(open);
    for s in &senders {
        l.lease(s.ns);
    }
    for (s, columns) in senders.iter().zip(&mut tables) {
        columns.push(r.all(s, 3, &|| {}));
    }
    // Who would hear it without rules
    l.sh("ap", "nft flush ruleset");
    for (s, columns) in senders.iter().zip(&mut tables) {
        columns.push(r.all(s, 4, &|| {}));
    }
    for (s, columns) in senders.iter().zip(&tables) {
        eprintln!("\n{} | before the login | after it | no portal | no rules", s.ns);
        for (k, (name, _)) in columns[0].iter().enumerate() {
            let heard: Vec<&str> = columns.iter().map(|c| c[k].1.as_str()).collect();
            eprintln!("{name} | {}", heard.join(" | "));
            for (state, login, portal) in [(0, false, true), (1, true, true), (2, false, false)] {
                let want = allowed(s.ns, name, login, portal);
                check!(
                    l,
                    heard[state] == want,
                    "{}: {name}: heard by {:?}, want {want:?}",
                    s.ns,
                    heard[state]
                );
            }
            // Shows that the frame does get there without the rules
            let silent = ["LLDP", "AP as the router"].contains(name)
                || s.ns == "g77" && ["AP", "another guest", "another guest, through the AP"].contains(name);
            check!(l, silent || !heard[3].is_empty(), "{}: {name}: nobody hears it without rules", s.ns);
        }
    }
    assert_eq!(l.failed.get(), 0, "checks failed");
}
