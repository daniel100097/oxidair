// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::guest_testutil::*;
use std::process::Command;

fn prefix(s: &str) -> Prefix {
    Prefix::parse(s).unwrap()
}
fn link(bridge: &str, addr: &str) -> GuestVLANLink {
    GuestVLANLink { bridge: bridge.into(), addr: prefix(addr) }
}

// Any host on a guest VLAN can answer the AP's DHCP request. What it offers must
// not cut the AP off from a host that it needs, or put it into its own LAN.
#[test]
fn problems_of_a_lease() {
    let taken = [
        link("lo", "127.0.0.1/8"),
        link("br-lan", "192.0.2.2/24"),
        link("br-other", "203.0.113.9/25"),
        link("br-test", "10.0.2.2/24"),
    ];
    let taken: Vec<_> = taken.iter().collect();
    let hosts = names(&["192.0.2.1", "198.51.100.7", "", "controller"]);
    const UNUSABLE: &str = "no usable address";
    for (lease, want) in [
        ("198.51.100.9 255.255.255.0", ""),
        ("198.51.100.9 255.255.255.252", ""),
        ("198.51.100.9 255.0.0.0", ""),
        ("203.0.113.129 255.255.255.128", ""),
        // the AP's own networks, also a part of one, or one around it
        ("192.0.2.9 255.255.255.0", "on br-lan already"),
        ("192.0.2.201 255.255.255.252", "on br-lan already"),
        ("10.0.3.9 255.255.254.0", "on br-test already"),
        ("192.168.0.9 255.0.0.0", "on br-lan already"),
        ("203.0.113.10 255.255.255.0", "on br-other already"),
        ("127.0.0.9 255.255.255.0", UNUSABLE),
        // a host that the AP needs, behind the router
        ("198.51.100.7 255.255.255.0", "which is the address of a host that the AP needs"),
        // no address for a host
        ("198.51.100.0 255.255.255.0", UNUSABLE),
        ("198.51.100.255 255.255.255.0", UNUSABLE),
        ("198.51.100.9 255.255.255.255", UNUSABLE),
        ("198.51.100.9 255.255.255.254", UNUSABLE),
        ("198.51.100.9 0.0.0.0", UNUSABLE),
        ("198.51.100.9 254.0.0.0", UNUSABLE),
        ("198.51.100.9 255.0.255.0", UNUSABLE),
        ("0.0.0.0 255.255.255.0", UNUSABLE),
        ("0.1.2.3 255.255.255.0", UNUSABLE),
        ("169.254.1.1 255.255.0.0", UNUSABLE),
        ("224.0.0.1 255.255.255.0", UNUSABLE),
        ("240.0.0.1 255.255.255.0", UNUSABLE),
        ("255.255.255.255 255.0.0.0", UNUSABLE),
        // not what udhcpc writes
        ("198.51.100.9", UNUSABLE),
        ("", UNUSABLE),
        ("198.51.100.9 255.255.255.0 x", UNUSABLE),
        ("198.51.100.9 24", UNUSABLE),
        ("$(reboot) 255.255.255.0", UNUSABLE),
        ("198.51.100.9;reboot 255.255.255.0", UNUSABLE),
        ("fe80::1 ffff:ffff:ffff:ffff::", UNUSABLE),
        ("::ffff:198.51.100.9 255.255.255.0", UNUSABLE),
        ("198.51.100.9 ::ffff:255.255.255.0 reboot", UNUSABLE),
    ] {
        let got = lease_problem(parse_lease(lease), &taken, &hosts);
        assert!(got.contains(want) && got.is_empty() == want.is_empty(), "{lease:?}: {got:?}, want {want:?}");
    }
}

// Nothing passes from or to a guest VLAN's bridge but the marked packets of the
// portal, their answers and the DHCP client.
#[test]
fn protection() {
    let links = [link("br-uow77", "198.51.100.9/24")];
    let bridges = names(&["br-uow77", "br-uow78"]);
    let (rs, marker) = guest_vlan_rules(&bridges, &links);
    let (inet, bridge) = rs.split_once("table bridge unifi_guest_vlan\n").unwrap();
    for want in [
        &format!("table inet unifi_guest_vlan\ndelete table inet unifi_guest_vlan\ntable inet unifi_guest_vlan {{\n\tchain {marker} {{ }}\n"),
        "\tset bridges { type ifname; elements = { \"br-uow77\", \"br-uow78\" }; }\n",
        "\tchain forward { type filter hook forward priority -10; policy accept;\n\t\tiifname @bridges drop\n\t\toifname @bridges drop\n\t}\n",
    ] {
        assert!(inet.contains(want), "missing {want:?} in\n{rs}");
    }
    for (chain, ways) in [
        (
            "input",
            &[
                r#"iifname "br-uow77" ip saddr 198.51.100.0/24 ip daddr 198.51.100.9 meta mark . tcp dport { 0x10000000 . 8086, 0x10000001 . 8882 } ct state established accept"#,
                r#"iifname "br-uow77" ip saddr 198.51.100.0/24 ip daddr 198.51.100.9 meta mark . tcp dport { 0x10000000 . 8086, 0x10000001 . 8882 } ct state new limit rate 50/second burst 100 packets accept"#,
                r#"iifname "br-uow77" ip saddr 198.51.100.0/24 ip daddr 198.51.100.9 meta mark 0x40000000 meta l4proto { tcp, udp } th dport 5300 ct state established accept"#,
                r#"iifname "br-uow77" ip saddr 198.51.100.0/24 ip daddr 198.51.100.9 meta mark 0x40000000 meta l4proto { tcp, udp } th dport 5300 ct state new limit rate 50/second burst 100 packets accept"#,
                "iifname @bridges udp sport 67 udp dport 68 ct state established accept",
                "iifname @bridges drop",
            ][..],
        ),
        (
            "output",
            &[
                r#"oifname "br-uow77" ip saddr 198.51.100.9 ip daddr 198.51.100.0/24 meta l4proto { tcp, udp } th sport { 5300, 8086, 8882 } ct state established accept"#,
                "oifname @bridges udp sport 68 udp dport 67 accept",
                "oifname @bridges drop",
            ],
        ),
    ] {
        let got: Vec<&str> = chain_of(inet, chain).lines().skip(1).map(str::trim).collect();
        assert_eq!(got, ways, "{chain}");
    }
    // First the tags that hide an ARP packet from the rules after them
    let arp = chain_of(bridge, "input");
    assert!(arp.starts_with(" type filter hook input priority -10; policy accept;\n\t\tmeta ibrname { \"br-uow77\", \"br-uow78\" } ether type { 0x8100, 0x88a8 } drop\n") && !arp.contains("accept\n"), "{bridge}");
    assert_eq!(bridge.matches("arp operation request arp daddr ip 198.51.100.9").count(), 2, "{bridge}");
    // The marker follows what the rules say
    let marker_of = |bridges: &[String], links: &[GuestVLANLink]| guest_vlan_rules(bridges, links).1;
    for (name, m) in [
        ("no address", marker_of(&bridges, &[])),
        ("another address", marker_of(&bridges, &[link("br-uow77", "198.51.100.10/24")])),
        ("another bridge", marker_of(&bridges[..1], &links)),
    ] {
        assert_ne!(m, marker, "{name}: the same marker");
    }
    assert_eq!(marker_of(&bridges, &links), marker, "another marker for the same rules");
}

// What root writes and runs is in the daemon's own directory, and what a DHCP
// server sends is only written down.
#[test]
fn dhcp_event() {
    let shell = guest_vlan_shell();
    const EVENT: &str = guest_vlan_event!();
    for s in [&shell, GUEST_VLAN_STATUS, EVENT] {
        assert!(
            !s.replace("/tmp/resolv.conf.d/resolv.conf.auto", "").contains("/tmp"),
            "a file in /tmp:\n{s}"
        );
    }
    assert!(shell.contains(&format!("{RUN_DIR_SCRIPT} && mkdir -p \"$D\"")) && shell.contains(EVENT));
    assert!(GUEST_VLAN_DIR.starts_with("/var/run/oxidair/"));
    let dir = TempDir::new();
    dir.write("event", &EVENT.replace(GUEST_VLAN_DIR, &dir.to_string()));
    let evil = format!("$(touch {dir}/evil)");
    let run = |event: &str, ip: &str, subnet: &str| {
        let c = Command::new("sh")
            .args(["-c", r#"ip() { echo "ip $*"; }; nft() { echo "nft $*"; }; . ./event"#, "event", event])
            .current_dir(dir.path(""))
            .envs([
                ("interface", "br-uow77"),
                ("ip", ip),
                ("subnet", subnet),
                ("router", &evil),
                ("dns", "198.51.100.66"),
                ("staticroutes", "0.0.0.0/1 198.51.100.66"),
            ])
            .output()
            .unwrap();
        assert!(c.status.success() && c.stderr.is_empty(), "{event}: {c:?}");
        (String::from_utf8(c.stdout).unwrap(), dir.read("br-uow77.lease"))
    };
    let nothing = |lease: &str| (String::new(), lease.to_string());
    assert_eq!(run("bound", "198.51.100.9", "255.255.255.0"), nothing("198.51.100.9 255.255.255.0\n"));
    let hostile = format!("{evil} `touch {dir}/evil`\n");
    assert_eq!(run("renew", &evil, &format!("`touch {dir}/evil`")), nothing(&hostile));
    assert_eq!(run("leasefail", "", ""), nothing(&hostile));
    // The guests first, then the address
    let want =
        "nft delete element bridge unifi_guest guest_vlans { \"br-uow77\" }\nip -4 addr flush dev br-uow77\n";
    assert_eq!(run("deconfig", "", ""), (want.into(), String::new()));
    assert!(!dir.path("evil").exists(), "something of the lease was run");
}

// The status of the AP is read strictly: Names and values go into scripts.
#[test]
fn status() {
    let f = parse_guest_vlans(
        "link br-uow77 12 02:00:00:00:00:77
link br-uow77;reboot 12 02:00:00:00:00:77
link br-lan 3 02:00:00:00:00:02
known br-uow78
known ../../etc
known br-uow78$(reboot)
client br-uow77 12 02:00:00:00:00:77
lease br-uow77 198.51.100.9 255.255.255.0
addr br-lan 192.0.2.2/24
addr br-lan fe80::1/64
addr br-lan x
rule 198.51.100.9 990
rule 198.51.100.9 989
rule 198.51.100.9 main
rule all 990
rule $(reboot) 990
route 990 unreachable default
route 990 198.51.100.0/24 br-uow77
route local 127.0.0.1 dev
route 1022 198.51.100.0/24 br-uow77
marker policy_1
arp
gates
gate br-uow77 02:00:00:00:00:77
fw4
fw4rule 12
fw4rule 12;reboot
",
    );
    let one = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
    assert_eq!(f.links, one("br-uow77", "12 02:00:00:00:00:77"));
    assert_eq!(f.known, ["br-uow78"]);
    assert_eq!(f.clients, f.links);
    assert_eq!(f.leases, one("br-uow77", "198.51.100.9 255.255.255.0"));
    assert_eq!(f.addrs, [link("br-lan", "192.0.2.2/24")]);
    assert_eq!(f.rules, [GuestVLANRule { from: "198.51.100.9".into(), table: "990".into() }]);
    assert_eq!(f.routes, one("990", "unreachable default\n198.51.100.0/24 br-uow77\n"));
    assert_eq!(f.gate, one("br-uow77", "02:00:00:00:00:77"));
    assert_eq!(
        (f.marker.as_str(), f.arp, f.gates, f.fw4, f.portal, f.fw4_handle.as_str()),
        ("policy_1", true, true, true, false, "12")
    );
    // Without the rules of set_guest nobody is let in, and the caller is told
    let vlans = |ids: &[&str]| Guest { portal: true, vlans: names(ids), ..Guest::default() };
    let cl = Client::func(|_, _| Ok(Vec::new()));
    assert!(
        cl.guest_vlans(&vlans(&["77"]), "").1.is_err(),
        "the guest rules are not there, and nothing is said"
    );
    for id in ["77; reboot", "", "077", "77777", "br"] {
        let cl = Client::func(|_, _| panic!("something ran"));
        assert!(cl.guest_vlans(&vlans(&[id]), "").1.is_err(), "VLAN {id:?} was taken");
    }
}

/// An AP on which the steps of plan_guest_vlans are carried out. It checks after
/// each of them that the address is never there without its protection, and
/// guests are let in only when all fits.
struct VlanSim {
    f: GuestVLANFacts,
    /// bridge -> the lease that its DHCP server gives
    server: BTreeMap<String, String>,
    /// steps for this bridge fail
    fails: String,
    /// the bridges in the protection
    ruled: Vec<String>,
    /// its rules for addresses
    links: String,
    log: Vec<String>,
}

/// Short forms for maps of texts.
fn put(m: &mut BTreeMap<String, String>, k: &str, v: &str) {
    m.insert(k.into(), v.into());
}

impl VlanSim {
    fn new() -> VlanSim {
        let mut server = BTreeMap::new();
        put(&mut server, "br-uow77", "198.51.100.9 255.255.255.0");
        put(&mut server, "br-uow78", "203.0.113.9 255.255.255.128");
        VlanSim {
            f: parse_guest_vlans("link br-uow77 11 02:00:00:00:00:77\nlink br-uow78 12 02:00:00:00:00:78\naddr br-lan 192.0.2.2/24\nhost 192.0.2.1\ngates\n"),
            server,
            fails: String::new(),
            ruled: Vec::new(),
            links: String::new(),
            log: Vec::new(),
        }
    }

    fn protected(&self, br: &str) -> bool {
        !self.f.marker.is_empty() && self.f.arp && self.ruled.iter().any(|r| r == br)
    }

    fn check(&self, what: &str) {
        let log = || self.log.join("\n");
        for a in &self.f.addrs {
            let safe = !a.bridge.starts_with("br-uow") || self.protected(&a.bridge);
            assert!(safe, "{what}: {} has {} without protection\n{}", a.bridge, a.addr, log());
        }
        for (br, mac) in &self.f.gate {
            let let_in = parse_lease(self.f.leases.s(br)).is_some_and(|l| {
                let own = l.addr().to_string();
                let table = format!("unreachable default\n{} {br}\n", l.masked());
                let rule = format!("iifname \"{br}\" ip saddr {} ip daddr {own} ", l.masked());
                self.f.rules.iter().any(|r| r.from == own && self.f.routes.s(&r.table) == table)
                    && self.f.on(br) == [prefix(&format!("{own}/32"))]
                    && self.links.contains(&rule)
            });
            let ok = let_in
                && self.protected(br)
                && self.f.links.s(br).ends_with(&format!(" {mac}"))
                && (!self.f.fw4 || !self.f.fw4_handle.is_empty());
            assert!(ok, "{what}: guests of {br} are let in: {:?}\n{}", self.f, log());
        }
    }

    fn flush(&mut self, br: &str) {
        self.f.addrs.retain(|a| a.bridge != br);
        // the kernel removes routes with the address as their source
        let end = format!(" {br}\n");
        for r in self.f.routes.values_mut() {
            *r = r.split_inclusive('\n').filter(|l| !l.ends_with(&end)).collect();
        }
        self.f.routes.retain(|_, r| !r.is_empty());
    }

    fn unprotect(&mut self) {
        (self.f.portal, self.f.arp) = (false, false);
        self.f.marker.clear();
        self.ruled.clear();
    }

    fn run(&mut self, script: &str) {
        let shell = guest_vlan_shell();
        let mut body = script.strip_prefix(&shell).expect("the shell part");
        if let Some((nft, rest)) = body.strip_prefix("nft -f - <<'NFT'\n").and_then(|b| b.split_once("NFT\n"))
        {
            // one transaction
            if nft.contains("flush set bridge unifi_guest guest_vlans\n") {
                self.f.gate.clear();
                for l in nft.lines() {
                    let l = l.strip_prefix("add element bridge unifi_guest guest_vlan_mac { \"");
                    if let Some((br, mac)) = l.and_then(|l| l.split_once("\" : ")) {
                        put(&mut self.f.gate, br, mac.strip_suffix(" }").unwrap());
                    }
                }
            }
            if let Some((_, list)) = nft.split_once("set bridges { type ifname; elements = { \"") {
                let (list, _) = list.split_once("\" }; }").unwrap();
                self.ruled = list.split("\", \"").map(String::from).collect();
                self.links = nft.into();
                (self.f.portal, self.f.arp) = (true, true);
                let (_, marker) = nft.split_once("chain policy_").unwrap();
                self.f.marker = format!("policy_{}", marker.split(' ').next().unwrap());
            } else if nft.contains("delete table inet unifi_guest_vlan\n") {
                self.unprotect();
            }
            self.log.push("nft".into());
            self.check("nft");
            body = rest;
        }
        for step in body.lines() {
            if !self.fails.is_empty() && step.contains(&self.fails) {
                continue;
            }
            self.step(step);
            self.log.push(step.into());
            self.check(step);
        }
    }

    fn step(&mut self, step: &str) {
        let w: Vec<&str> = step.split_whitespace().collect();
        match w.as_slice() {
            ["try", "stop", br] => {
                self.flush(br);
                self.f.clients.remove(*br);
                self.f.leases.remove(*br);
                self.f.known.retain(|k| k != br);
            }
            ["try", "start", br, link @ ..] => {
                self.f.known.push(br.to_string());
                put(&mut self.f.clients, br, link.join(" ").trim_matches('\''));
                if let Some(l) = self.server.get(*br).filter(|l| !l.is_empty()) {
                    self.f.leases.insert(br.to_string(), l.clone());
                }
            }
            ["try", "address", br, own, net, table] => {
                self.flush(br);
                self.f.addrs.push(link(br, &format!("{own}/32")));
                put(&mut self.f.routes, table, &format!("unreachable default\n{net} {br}\n"));
                self.f.rules.push(GuestVLANRule { from: own.to_string(), table: table.to_string() });
            }
            ["try", "ip", "-4", "addr", "flush", "dev", br] => self.flush(br),
            ["try", "ip", "rule", "del", "from", from, "table", table] => {
                let k = self.f.rules.iter().position(|r| r.from == *from && r.table == *table);
                self.f.rules.remove(k.unwrap());
            }
            ["try", "ip", "-4", "route", "flush", "table", t] => self.f.routes.retain(|k, _| k != t),
            ["try", "nft", "insert", "rule", "inet", "fw4", "input", ..] => self.f.fw4_handle = "9".into(),
            ["try", "nft", "delete", "rule", "inet", "fw4", "input", "handle", "9"] => {
                self.f.fw4_handle.clear();
            }
            _ => panic!("unknown step {step:?}"),
        }
    }

    /// Does what guest_vlans does. The state by VLAN, None when it does not settle.
    fn settle(&mut self, vids: &[&str]) -> Option<BTreeMap<String, GuestVLAN>> {
        for _ in 0..5 {
            let (state, script) = plan_guest_vlans(&names(vids), &names(&["198.51.100.7"]), &self.f);
            if !script.is_empty() {
                self.run(&script);
                continue;
            }
            for v in &state {
                let let_in = self.f.gate.contains_key(&format!("br-uow{}", v.id));
                assert_eq!(let_in, v.problem.is_empty(), "{v:?}");
            }
            let f = &self.f;
            let clean = f.marker.is_empty()
                && !f.arp
                && f.addrs.len() == 1
                && f.rules.is_empty()
                && f.routes.is_empty()
                && f.known.is_empty()
                && f.fw4_handle.is_empty();
            assert!(!state.is_empty() || clean, "something is left: {f:?}");
            return Some(state.into_iter().map(|v| (v.id.clone(), v)).collect());
        }
        assert!(!self.fails.is_empty(), "no end:\n{}", self.log.join("\n"));
        None
    }

    /// Settles both VLANs and compares their problems.
    #[track_caller]
    fn both(&mut self, what: &str, of77: &str, of78: &str) {
        let got = self.settle(&["77", "78"]).unwrap();
        for (id, want) in [("77", of77), ("78", of78)] {
            let p = &got[id].problem;
            assert!(
                p.is_empty() == want.is_empty() && p.contains(want),
                "{what}: VLAN {id}: {p:?}, want {want:?}"
            );
        }
    }
    fn lease(&mut self, br: &str, lease: &str) {
        put(&mut self.f.leases, br, lease);
    }
}

#[test]
fn plan() {
    let mut s = VlanSim::new();
    put(&mut s.server, "br-uow78", "");
    s.both("one without a server", "", "no answer from a DHCP server");
    s.lease("br-uow78", "203.0.113.9 255.255.255.128");
    s.both("both", "", "");
    let state = s.settle(&["77", "78"]).unwrap();
    assert_eq!(state["77"].addr, Some(prefix("198.51.100.9/24")));
    // The lease of one ends (guest_vlan_event), the other does not notice
    let mark = s.log.len();
    s.f.leases.remove("br-uow77");
    s.flush("br-uow77");
    s.f.gate.remove("br-uow77");
    s.both("lease ended", "no answer from a DHCP server", "");
    assert!(
        !s.log[mark..].iter().any(|l| l.contains("br-uow78")),
        "VLAN 78 was touched: {:?}",
        &s.log[mark..]
    );
    s.lease("br-uow77", "198.51.100.10 255.255.255.0");
    s.both("another address", "", "");
    assert!(s.f.rules.len() == 2 && !s.f.rules.iter().any(|r| r.from == "198.51.100.9"), "{:?}", s.f.rules);
    // Leases that the AP does not take
    s.lease("br-uow77", "192.0.2.2 255.255.255.0");
    s.both("the address of br-lan", "is in that network on br-lan already", "");
    s.lease("br-uow77", "198.51.100.7 255.255.255.0");
    s.both("the controller's", "a host that the AP needs", "");
    // The server of one VLAN cannot keep another one closed with its network.
    // Only the same address is refused, for the one that comes second
    for l in ["203.0.113.10 255.255.255.128", "203.0.113.10 255.0.0.0", "203.0.113.10 255.255.255.248"] {
        s.lease("br-uow77", l);
        s.both("the network of VLAN 78", "", "");
    }
    s.lease("br-uow77", "203.0.113.9 255.255.255.128");
    s.both("the address on VLAN 78", "which the AP has on br-uow78 already", "");
    s.lease("br-uow77", "198.51.100.9 255.255.255.0");
    s.both("good again", "", "");
    // The bridge is made again: Another number, no address, and a new client
    s.flush("br-uow77");
    put(&mut s.f.links, "br-uow77", "31 02:00:00:00:00:77");
    s.both("made again", "", "");
    assert_eq!(
        s.f.clients.s("br-uow77"),
        s.f.links.s("br-uow77"),
        "the DHCP client is still the one of the old bridge"
    );
    put(&mut s.f.links, "br-uow77", "31 02:00:00:00:00:99");
    s.both("another MAC", "", "");
    assert_eq!(s.f.gate.s("br-uow77"), "02:00:00:00:00:99");
    s.f.links.remove("br-uow77");
    s.flush("br-uow77");
    s.f.gate.remove("br-uow77");
    s.both("no bridge", "is not there", "");
    // The guest rules are not those of the portal
    s.f.gates = false;
    s.f.gate.clear();
    s.both("other rules", "is not there", "The guest rules are not loaded");
    s.f.gates = true;
    put(&mut s.f.links, "br-uow77", "32 02:00:00:00:00:77");
    s.both("all", "", "");
    // Steps for one VLAN fail
    s.flush("br-uow77");
    s.f.gate.remove("br-uow77");
    s.fails = "address br-uow77".into();
    s.settle(&["77", "78"]);
    assert!(s.f.gate.keys().eq(["br-uow78"]), "{:?}", s.f.gate);
    s.fails.clear();
    // One VLAN goes, then the portal. The files of the clients are lost
    s.settle(&["77", "78"]);
    s.f.known.clear();
    s.f.clients.clear();
    put(&mut s.server, "br-uow78", "203.0.113.9 255.255.255.128");
    s.settle(&["78"]);
    assert!(
        !s.ruled.contains(&"br-uow77".to_string()) && s.f.known.len() == 1 && s.f.gate.len() == 1,
        "VLAN 77 is still there: {:?}",
        s.f
    );
    s.f.known.clear();
    s.settle(&[]);
}

// Whatever changes under it, and in any order: The checks of VlanSim hold after
// each step, and it settles.
#[test]
fn plan_random() {
    let mut rnd = Random::new();
    let leases = [
        "",
        "198.51.100.9 255.255.255.0",
        "198.51.100.10 255.255.255.0",
        "203.0.113.9 255.255.255.128",
        "203.0.113.10 255.255.255.0",
        "192.0.2.9 255.255.255.0",
        "198.51.100.7 255.255.255.0",
        "x",
    ];
    let vids: [&[&str]; 6] = [&["77", "78"], &["77", "78"], &["77", "78"], &["77"], &["78"], &[]];
    let mut opened = 0;
    for _ in 0..300 {
        let mut s = VlanSim::new();
        for n in 0..40 {
            let br = *rnd.pick(&["br-uow77", "br-uow78"]);
            let event = rnd.below(11);
            match event {
                // the lease ends, as guest_vlan_event does it
                0 => {
                    s.f.gate.remove(br);
                    s.flush(br);
                    s.f.leases.remove(br);
                }
                1 | 2 => {
                    let l = *rnd.pick(&leases);
                    put(&mut s.server, br, l);
                    if !l.is_empty() && !s.f.clients.s(br).is_empty() && rnd.below(2) == 0 {
                        s.lease(br, l);
                    }
                }
                // netifd makes the bridge again
                3 => {
                    put(&mut s.f.links, br, &format!("{} 02:00:00:00:00:{:02x}", 20 + n, rnd.below(3)));
                    s.flush(br);
                }
                4 => {
                    s.f.links.remove(br);
                    s.flush(br);
                }
                // the protection is removed by hand
                5 => {
                    s.unprotect();
                    s.f.gate.clear();
                    s.f.addrs.truncate(1); // what is protected by nothing is not this test's
                }
                6 => {
                    s.f.fw4 = !s.f.fw4;
                    s.f.fw4_handle.clear();
                }
                7 => put(&mut s.f.clients, br, ""), // it died
                8 => {
                    if s.f.known.len() == s.f.clients.len() {
                        s.f.rules.clear();
                    }
                }
                9 => {
                    s.f.gates = !s.f.gates;
                    s.f.gate.clear();
                }
                // the client's files are lost
                _ => {
                    s.f.known.retain(|k| k != br);
                    s.f.clients.remove(br);
                    s.f.leases.remove(br);
                }
            }
            s.log.push(format!("event {event} {br}"));
            s.settle(rnd.pick(&vids));
            opened += s.f.gate.len();
        }
        s.settle(&[]);
    }
    assert!(opened >= 3000, "guests were let in {opened} times only");
}

#[test]
fn local_rules() {
    let early = base::golden::root().join("packaging/files/etc/init.d/oxidair-early");
    let boot = std::fs::read_to_string(early).unwrap();
    assert!(boot.contains(&vlan_local_rules(&[])), "different boot rules");
    for portal in [&[][..], &["br-uow77"]] {
        let rules = vlan_local_rules(&names(portal));
        for name in ["ibrname", "obrname"] {
            let all = format!("meta {name} \"br-uow*\" ether type {{ ip, ip6, arp, 0x8100, 0x88a8 }} drop");
            let except = format!("meta {name} != {{ \"br-uow77\" }}");
            assert!(rules.contains(&all) && rules.contains(&except) != portal.is_empty(), "{rules}");
        }
        assert!(!rules.contains("forward"), "{rules}");
    }
}

#[test]
fn check_vlans() {
    let run = |bridge: bool, table: bool, planned: bool| {
        let dir = TempDir::new();
        if bridge {
            std::fs::create_dir_all(dir.path("br-uow77/bridge")).unwrap();
        }
        let net = dir.to_string();
        let kept = FakeAp::new("");
        kept.client.check_vlans(planned).unwrap();
        let cmd = kept.kept().scripts.replace("/sys/class/net", &net);
        let (ok, out) =
            sh(&format!("nft() {{ [ \"$1\" = list ] && return {}; cat; }}\n{cmd}", u8::from(!table)));
        assert!(ok);
        out
    };
    let rules = vlan_local_rules(&[]);
    assert_eq!(run(true, false, false), rules);
    assert_eq!(run(false, false, true), rules);
    assert_eq!((run(false, false, false), run(true, true, false), run(true, true, true)), Default::default());
}
