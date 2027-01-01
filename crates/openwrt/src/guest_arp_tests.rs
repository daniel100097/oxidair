// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::string_slice, reason = "the texts are ASCII")]
#![expect(clippy::arithmetic_side_effects, reason = "tests")]
#![expect(clippy::cast_possible_truncation, reason = "numbers of 32 bits in 64")]

use super::*;
use crate::guest::{disjoint_ranges, guest_ruleset, nft_ranges, parse_ranges};
use crate::guest_testutil::*;
use base::error::{ignore, Kind};
use base::exec::Failed;
use translate::Guest;

/// The rules for the LAN that a script found.
fn rules_for(out: &str, ifnames: &[String], g: &Guest) -> String {
    let (lan, dns) = parse_guest_lan(out, ifnames);
    guest_ruleset(ifnames, g, &dns, lan).unwrap()
}

#[track_caller]
fn has(rs: &str, wants: &[&str]) {
    for want in wants {
        assert!(rs.contains(want), "missing {want:?} in\n{rs}");
    }
}

fn no_gateway() -> String {
    NATIVE_GUEST_LAN.replace("gateway", "bad")
}
/// A guest sends from the gateway's MAC.
fn spoofed() -> String {
    NATIVE_GUEST_LAN.replacen("020000000001 3 0", "020000000001 4 0", 1)
}

#[test]
fn arp_isolation() {
    let (lan, dns) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    assert_eq!(lan.uplink, "lan1");
    assert_eq!(dns, [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 1)]);
    let g = Guest { pre_allow: names(&["192.0.2.9"]), ..Guest::default() };
    let rs = guest_ruleset(&guest_ap2(), &g, &dns, lan).unwrap();
    has(&rs, &[
        "iifname @guest_ifs ether type ip jump guest_source",
        "@th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 }",
        "@ll,48,48 . @nh,96,32 @guest_leases @ll,48,48 . @nh,96,32 @guest_lease_caps update @guest_leases { @ll,48,48 . @nh,96,32 } return",
        "@ll,0,48 . @nh,128,32 @guest_leases @ll,0,48 . @nh,128,32 @guest_lease_caps return",
        "arp operation request arp daddr ip 192.0.2.1 ether daddr ff:ff:ff:ff:ff:ff ether daddr set 02:00:00:00:00:01",
        "ether type arp oifname != @gateway_port drop",
        r#"set gateway_port { type ifname; elements = { "lan1" }; }"#,
        "ether type arp ether daddr != 02:00:00:00:00:01 drop",
        "ether daddr 02:00:00:00:00:02 arp daddr ip 192.0.2.2 @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps",
        "arp operation reply iifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests",
        "arp operation reply oifname . ether daddr . arp daddr ip . arp saddr ip @arp_requests",
        "iifname @guest_ifs oifname @guest_ifs drop",
        "ether type ip ct state established,related accept\n\t\tdrop",
    ]);
    for denied in
        ["ether type arp accept", "0x888e, arp", "arp daddr ip 192.0.2.9", "arp daddr ip 192.0.2.53"]
    {
        assert!(!rs.contains(denied), "unexpected {denied:?}");
    }
}

#[test]
fn missing_gateway() {
    for broken in ["gateway", "port", "020000000001", "02:00:00:00:00:01", "net", "192.0.2.2/24"] {
        let out = NATIVE_GUEST_LAN.replace(broken, "bad") + "vlan br-uow1\nvlan br-uow4095\nvlan br-uow77*\n";
        let (lan, _) = parse_guest_lan(&out, &guest_ap2());
        let rs = lan.arp_rules(&[Ipv4Addr::new(192, 0, 2, 53)]);
        assert!(lan.pending().unwrap_err().is(ERR_GUEST_GATEWAY), "bad {broken:?}: not reported");
        for open in
            ["update @guest_leases", "arp daddr ip 192.0.2.", "@nh,192,32 @guest_servers", "@guest_lease"]
        {
            assert!(!rs.contains(open), "bad {broken:?} left {open:?}\n{rs}");
        }
        has(&rs, &["chain guest_dhcp {\n\t}", "meta ibrname \"br-uow77\" goto arp_from_guest\n\t\tdrop"]);
        assert_eq!(rs.matches("br-uow").count(), 5, "bad {broken:?}\n{rs}");
    }
}

#[test]
fn lease_sync() {
    let (mut lan, dns) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    let rules = |lan: &GuestLAN, name: &str| {
        guest_ruleset(&names(&[name]), &Guest::default(), &dns, lan.clone()).unwrap()
    };
    lan.marker = marker_of(&rules(&lan, "phy0-ap2")).unwrap().into();
    let rs = rules(&lan, "phy0-ap2");
    // Only the DHCP leases, the servers and the VLAN hosts stay
    for kept in [
        "delete table",
        "delete set bridge unifi_guest guest_lease",
        "delete set bridge unifi_guest guest_servers",
        "delete set bridge unifi_guest vlan_hosts",
    ] {
        assert!(!rs.contains(kept), "{kept}\n{rs}");
    }
    has(&rs, &["flush table bridge unifi_guest", "delete set bridge unifi_guest authorized"]);
    let rs = rules(&lan, "phy0-ap1");
    assert!(!rs.contains("delete table"), "a renamed interface lost the DHCP bindings");
    has(&rs, &[r#"guest_ifs { type ifname; elements = { "phy0-ap1" }; }"#]);
    // a guest interface was there without rules: Its guests may have seeded the sets
    let seen = NATIVE_GUEST_LAN.to_string() + "covered phy0-ap2\nlive phy0-ap2\nlive phy0-ap1\n";
    for (name, want) in [("phy0-ap2", false), ("phy0-ap1", true), ("phy0-ap9", false)] {
        let (mut l, _) = parse_guest_lan(&seen, &names(&[name]));
        l.marker = lan.marker.clone();
        assert_eq!(rules(&l, name).contains("delete table"), want, "{name}");
    }
    // the AP lost its cable and reaches the same gateway over the wireless uplink
    lan.uplink = "phy1-sta0".into();
    let rs = rules(&lan, "phy0-ap2");
    assert!(!rs.contains("delete table"), "another port to the same gateway cost the DHCP bindings");
    has(
        &rs,
        &[
            "delete set bridge unifi_guest gateway_port\n",
            r#"set gateway_port { type ifname; elements = { "phy1-sta0" }; }"#,
        ],
    );
    lan.uplink = "x\" }; } flush ruleset".into();
    let bad = guest_ruleset(&guest_ap2(), &Guest::default(), &dns, lan.clone());
    assert!(bad.is_err(), "a bad name of the gateway's port was taken");
    lan.uplink = "lan1".into();
    lan.gateway = Some(Ipv4Addr::new(192, 0, 2, 3));
    // a new gateway keeps no stale bindings
    has(&rules(&lan, "phy0-ap2"), &["delete table bridge unifi_guest"]);
}

// A binding counts only while it is in both sets. Its own packets renew the
// idle time, only an ACK renews the cap.
#[test]
fn lease_cap() {
    let rs = rules_for(NATIVE_GUEST_LAN, &guest_ap2(), &portal());
    const SET: &str = " { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout ";
    for want in [
        format!("\tset guest_leases{SET}24h; size 4096; }}\n"),
        format!("\tset guest_lease_caps{SET}4d; size 4096; }}\n"),
    ] {
        assert_eq!(rs.matches(&want).count(), 1, "{want}");
    }
    const ACK: &str = "{ @th,288,48 . @th,192,32 }";
    let src = chain_of(&rs, "guest_source");
    // The refresh is the last rule before the drop, behind both sets
    assert!(src.ends_with("\n\t\tmeta ibrname \"br-lan\" @ll,48,48 . @nh,96,32 @guest_leases @ll,48,48 . @nh,96,32 @guest_lease_caps update @guest_leases { @ll,48,48 . @nh,96,32 } return\n\t\tdrop"), "{src}");
    has(
        chain_of(&rs, "guest_dhcp"),
        &[&format!("update @guest_lease_caps {ACK} update @guest_leases {ACK} ")],
    );
    // Those two rules are the only ones that write
    for (text, n) in [
        ("update @guest_lease_caps ", 1),
        ("update @guest_leases ", 2),
        ("add @guest_lease", 0),
        ("delete @guest_lease", 0),
        ("add element", 0),
    ] {
        assert_eq!(rs.matches(text).count(), n, "{text}");
    }
    // Each lookup in the one set has the same lookup in the other next to it
    let mut reads = 0;
    for line in rs.lines() {
        for (i, _) in line.match_indices(" @guest_leases ") {
            let before: Vec<&str> = line[..i].rsplit(' ').take(3).collect();
            if before[0] == "update" {
                continue;
            }
            let key = format!("{} . {}", before[2], before[0]);
            assert!(before[1] == "." && key.matches(',').count() == 4, "a lookup with another form:\n{line}");
            assert!(
                line[i..].starts_with(&format!(" @guest_leases {key} @guest_lease_caps ")),
                "{key:?} does not require the cap:\n{line}"
            );
            reads += 1;
        }
    }
    assert_eq!(reads, 8); // source, destination, and two in each of three ARP rules
}

/// What stands between two texts, for each place.
fn between<'a>(s: &'a str, from: &'a str, to: &'a str) -> Vec<&'a str> {
    s.split(from).skip(1).filter_map(|r| r.split(to).next()).collect()
}

// A guest can ask for its server's MAC address as long as its binding lasts.
#[test]
fn server_lifetime() {
    let (lan, _) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    let rs = lan.arp_rules(&[]);
    let server = between(&rs, "update @guest_servers { @nh,96,32 timeout ", " }");
    let bound = between(
        &rs,
        "set guest_lease_caps { typeof @th,288,48 . @th,192,32; flags dynamic,timeout; timeout ",
        ";",
    );
    assert!(server.len() == 1 && server == bound, "{server:?} {bound:?}");
}

// A renewal is a unicast REQUEST, and its ACK may be unicast too. Neither
// rule asks for a broadcast, and the ACK renews both sets.
#[test]
fn lease_renewal() {
    let (lan, _) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    let rs = lan.arp_rules(&[]);
    let rule_of = |chain, part| {
        let found: Vec<&str> = chain_of(&rs, chain).lines().filter(|l| l.contains(part)).collect();
        assert_eq!(found.len(), 1, "rules with {part:?} in {chain}");
        found[0].trim()
    };
    // The one rule before it that looks at the destination lets the subnet pass
    assert_eq!(
        rule_of("guest_source", "ip daddr"),
        r#"meta ibrname "br-lan" udp sport 68 udp dport 67 ip daddr != { 255.255.255.255, 192.0.2.0/24 } drop"#
    );
    assert_eq!(
        rule_of("guest_source", "@dhcp_requests"),
        r#"meta ibrname "br-lan" udp sport 68 udp dport 67 @th,64,24 0x010106 @th,1952,32 0x63825363 update @dhcp_requests { iifname . @ll,48,48 . @th,96,32 } return"#
    );
    let ack = rule_of("guest_dhcp", "update ");
    for set in ["guest_lease_caps", "guest_leases"] {
        has(ack, &[&format!("update @{set} {{ @th,288,48 . @th,192,32 }}")]);
    }
    let dhcp = chain_of(&rs, "guest_dhcp");
    for cond in ["daddr", "pkttype", "broadcast", "255.255.255.255", "ff:ff", "@ll,0,", "@nh,128,"] {
        assert!(!dhcp.contains(cond), "a DHCP reply depends on its destination ({cond}):\n{dhcp}");
    }
}

// Writes the ruleset with short lease timers to the file that
// OXIDAIR_GUEST_RULESET names, for a check with nft in a VM. The file with the
// suffix .again is what an identical sync loads after it.
#[test]
fn write_guest_ruleset() {
    let Ok(file) = std::env::var("OXIDAIR_GUEST_RULESET") else { return };
    let (mut lan, dns) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    for name in [file.clone(), file + ".again"] {
        let mut rs = guest_ruleset(&guest_ap2(), &Guest::default(), &dns, lan.clone()).unwrap();
        lan.marker = marker_of(&rs).unwrap().into();
        for (long, short) in [(GUEST_LEASE_IDLE, "5s"), (GUEST_LEASE_CAP, "15s")] {
            let long = format!("timeout {long};");
            assert_eq!(rs.matches(&long).count(), 1, "{long}");
            rs = rs.replacen(&long, &format!("timeout {short};"), 1);
        }
        std::fs::write(name, rs).unwrap();
    }
}

// Any host of the LAN may serve DHCP, for a client that asked. A guest may
// not, on this AP or towards another one.
#[test]
fn dhcp_server() {
    let rs = rules_for(NATIVE_GUEST_LAN, &guest_ap2(), &Guest::default());
    has(chain_of(&rs, "guest_destination"), &["iifname != @guest_ifs udp sport 67 udp dport 68 jump guest_dhcp\n\t\tudp sport 67 udp dport 68 drop\n"]);
    let dhcp = chain_of(&rs, "guest_dhcp");
    for bound in ["lan1", "192.0.2.1 ", "02:00:00:00:00:01"] {
        assert!(!dhcp.contains(bound), "DHCP is bound to the gateway's {bound}:\n{dhcp}");
    }
    let learned = dhcp.find("update @guest_lease_caps").unwrap();
    for want in [
        "\n\t\tip saddr != 192.0.2.0/24 drop\n",
        "\n\t\t@th,192,32 { 0xc0000201, 0xc0000202, 0xc6336402 } drop\n",
        "\n\t\t@th,192,32 @guest_servers drop\n",
    ] {
        assert!(
            dhcp.find(want).is_some_and(|i| i < learned),
            "{want:?} does not come before a lease is learned:\n{dhcp}"
        );
    }
    const ASKED: &str = "oifname . @th,288,48 . @th,96,32 @dhcp_requests ";
    has(dhcp, &[
        &format!("@th,64,24 0x020106 @th,1952,56 0x63825363350105 @th,192,32 != 0 {ASKED}update @guest_lease_caps {{ @th,288,48 . @th,192,32 }} update @guest_leases {{ @th,288,48 . @th,192,32 }} update @guest_servers {{ @nh,96,32 timeout 4d }}"),
        &format!("{ASKED}accept"),
    ]);
    assert_eq!((dhcp.matches(ASKED).count(), dhcp.matches("accept").count()), (2, 1), "{dhcp}");
    let src = chain_of(&rs, "guest_source");
    assert!(src.starts_with("\n\t\tudp sport 67 udp dport 68 drop\n\t\tmeta ibrname \"br-lan\" udp sport 68 udp dport 67 ip daddr != { 255.255.255.255, 192.0.2.0/24 } drop\n"), "a guest may serve DHCP, or ask a server outside the subnet:\n{src}");
    // DHCP from the AP itself does not pass the forward hook
    has(chain_of(&rs, "guest_arp_output"), &["udp sport 67 udp dport 68 jump guest_dhcp\n"]);
}

// The guests can ask for the address of the LAN's DNS and portal hosts. The
// gateway and the AP keep the rules that name their MAC.
#[test]
fn server_arp() {
    let rs = rules_for(NATIVE_GUEST_LAN, &guest_ap2(), &portal());
    has(&rs, &["set guest_servers { typeof @nh,96,32; flags dynamic,timeout; size 256; elements = { 0xc0000235, 0xc0000201, 0xc0000207 }; }"]);
    const OTHERS: &str = "ip != { 192.0.2.1, 192.0.2.2, 198.51.100.2 } ";
    for (chain, want) in [
        ("guest_arp_forward", format!("arp daddr {OTHERS}@nh,192,32 @guest_servers accept")),
        ("guest_arp", format!("arp daddr {OTHERS}@nh,192,32 @guest_servers @ll,48,48 . @nh,112,32 @guest_leases @ll,48,48 . @nh,112,32 @guest_lease_caps @nh,64,48 . @nh,112,32 @guest_leases @nh,64,48 . @nh,112,32 @guest_lease_caps goto arp_from_guest")),
        ("guest_arp_out", format!("arp saddr {OTHERS}@nh,112,32 @guest_servers goto arp_to_guest")),
    ] {
        let body = chain_of(&rs, chain);
        has(body, &[&want]);
        assert_eq!(body.matches("@guest_servers").count(), 1, "{chain}:\n{body}");
    }
}

// A guest that sends from the gateway's MAC does not become the uplink.
#[test]
fn uplink_is_no_guest() {
    let (lan, _) = parse_guest_lan(&spoofed(), &guest_ap2());
    assert!(lan.uplink.is_empty() && !lan.gateway_known(), "guest interface {:?} taken", lan.uplink);
    // With VLAN filtering the same MAC may have a second, real entry
    let (lan, _) = parse_guest_lan(&(spoofed() + "020000000001 3 0 12 0\n"), &guest_ap2());
    assert_eq!(lan.uplink, "lan1");
}

// Only guests on br-lan need its gateway.
#[test]
fn shared_lan() {
    for (ifs, want) in [
        (&["phy0-ap2"][..], true),
        (&["phy0-ap3"], false),
        (&["phy0-ap3", "phy0-ap2"], true),
        (&["phy9-ap9"], true), // on no bridge yet
    ] {
        let (lan, _) = parse_guest_lan(NATIVE_GUEST_LAN, &names(ifs));
        assert!(lan.shared == want && lan.pending().is_ok(), "{ifs:?}");
        let (lan, _) = parse_guest_lan(&no_gateway(), &names(ifs));
        assert_eq!(lan.pending().is_err(), want, "{ifs:?} without a gateway");
    }
}

// The script asks for the gateway before it reads the neighbour table and
// the bridge ports, and goes on when the ping is not answered.
#[test]
fn script_resolves_the_gateway() {
    let dir = TempDir::new();
    for d in ["net/br-uow77/bridge/x", "net/br-uow77/brif/lan1.77/x", "net/br-uow77/brif/phy0-ap3/x"] {
        dir.write(d, "");
    }
    dir.write("net/br-lan/address", "02:00:00:00:00:02\n");
    dir.write("net/br-lan/brif/lan1/port_no", "0x3\n");
    let script = GUEST_LAN_SCRIPT
        .replace("/sys/class/net", &format!("{dir}/net"))
        .replace("/proc/net/arp", &format!("{dir}/arp"))
        .replace("/tmp/resolv.conf.d", &dir.to_string());
    let pre = r#"ip() { case "$*" in *route*) echo "default via 192.0.2.1 dev br-lan proto static";; "neigh flush to 192.0.2.1 dev br-lan") : > DIR/arp; : > DIR/flushed;; *"show br-lan") echo " inet 198.51.100.2/24"; echo " inet 192.0.2.2/24";; esac; }
ping() { for a; do :; done; [ -s DIR/arp ] && return 1; echo "$a 0x1 0x2 02:00:00:00:00:01 * br-lan" > DIR/arp; echo "020000000001 3 0 12 0" > DIR/fdb; return 1; }
hexdump() { cat DIR/fdb; }
nft() { case "$*" in "list set"*) printf 'elements = { "phy0-ap3",\n "phy0-ap4" }\n';; *) return 1;; esac; }
"#
    .replace("DIR", &dir.to_string());
    // Nothing known. Then a neighbour entry that is still valid while the
    // bridge has forgotten the port: Only an ARP question brings a frame from
    // a gateway that drops pings.
    // When the port is known the entry stays: The AP needs it for its own
    // connection.
    const NEIGH: &str = "192.0.2.1 0x1 0x2 02:00:00:00:00:01 * br-lan\n";
    const OWN: &str = "020000000002 3 1 0 0\n";
    let known = format!("{OWN}020000000001 3 0 12 0\n");
    let mut out = String::new();
    for (arp, fdb, flushed) in [("", OWN, false), (NEIGH, OWN, true), (NEIGH, &known, false)] {
        dir.write("arp", arp);
        dir.write("fdb", fdb);
        ignore(std::fs::remove_file(dir.path("flushed")));
        let ok;
        (ok, out) = sh(&format!("{pre}{script}"));
        assert!(ok, "{out}");
        let (lan, _) = parse_guest_lan(&out, &guest_ap2());
        let a = |s: &str| s.parse::<Ipv4Addr>().ok();
        assert!(
            lan.gateway_known()
                && lan.gateway == a("192.0.2.1")
                && lan.uplink == "lan1"
                && lan.subnet == Prefix::parse("192.0.2.0/24")
                && lan.ip == a("198.51.100.2")
                && lan.local == a("192.0.2.2")
                && lan.vlans == ["br-uow77"],
            "gateway not resolved: {lan:?}\n{out}"
        );
        assert_eq!(dir.path("flushed").exists(), flushed, "neighbour entry flushed");
    }
    has(&out, &["covered phy0-ap3\ncovered phy0-ap4\n", "live br-uow77\n"]);
    let (lan, _) = parse_guest_lan(&out, &names(&["phy0-ap3"]));
    assert!(!lan.shared, "a guest interface on a VLAN bridge taken as shared:\n{out}");
}

// Guest frames of other types are dropped on arrival. A VLAN 0 tag would hide
// ARP and IPv4 from the checks.
#[test]
fn frame_types() {
    for out in [NATIVE_GUEST_LAN, ""] {
        let rs = rules_for(out, &guest_ap2(), &Guest::default());
        let pre = chain_of(&rs, "guest_arp_pre");
        assert!(pre.starts_with(" type filter hook prerouting priority -310; policy accept;\n\t\tiifname @guest_ifs ether type != { ip, arp, 0x888e } drop\n"), "tagged guest frames get past the checks:\n{pre}");
    }
}

// set_guest reports a missing gateway and does not take a guest interface for
// the way to it.
#[test]
fn set_guest_gateway() {
    for (name, lan, known) in [
        ("known", NATIVE_GUEST_LAN.to_string(), true),
        ("missing", no_gateway(), false),
        ("spoofed", spoofed(), false),
    ] {
        let ap = FakeAp::new(&lan);
        let (_, r) = ap.client.set_guest(&guest_ap2(), &Guest::default());
        assert_eq!(r.map_err(|e| e.is(ERR_GUEST_GATEWAY)), if known { Ok(()) } else { Err(true) }, "{name}");
        assert_eq!(ap.client.guest_gateway(&guest_ap2()).is_ok(), known, "{name}");
        let rules = ap.rules();
        assert!(!rules.is_empty() && rules.contains("@guest_leases ") == known, "{name}\n{rules}");
    }
}

// A portal host that is a DNS server too is listed once.
#[test]
fn servers_once() {
    let g = Guest {
        portal_url: "http://192.0.2.53:8880/guest/".into(),
        portal_host: "192.0.2.53".into(),
        ..portal()
    };
    has(
        &rules_for(NATIVE_GUEST_LAN, &guest_ap2(), &g),
        &["size 256; elements = { 0xc0000235, 0xc0000201 }; }"],
    );
}

// The gateway is in the second subnet of br-lan. The AP's ARP uses its
// address there, the DNS forwarder the first one, and no guest gets either.
#[test]
fn two_subnets() {
    let ap = FakeAp::new(&NATIVE_GUEST_LAN.replacen(
        "ip 192.0.2.2\nnet 192.0.2.2/24\nnet 198.51.100.2/24\n",
        "ip 198.51.100.2\nnet 198.51.100.2/24\nnet 192.0.2.2/24\n",
        1,
    ));
    ap.client.set_guest(&guest_ap2(), &Guest::default()).1.unwrap();
    let rules = ap.rules();
    for (chain, want) in [
        ("guest_arp_out", "ether saddr 02:00:00:00:00:02 arp saddr ether 02:00:00:00:00:02 arp saddr ip 192.0.2.2 goto arp_to_guest"),
        ("guest_arp", "ether daddr 02:00:00:00:00:02 arp daddr ip 192.0.2.2 "),
        ("guest_arp_pre", "arp daddr ip 192.0.2.2 ether daddr ff:ff:ff:ff:ff:ff ether daddr set 02:00:00:00:00:02"),
        ("guest_dhcp", "@th,192,32 { 0xc0000201, 0xc6336402, 0xc0000202 } drop"),
    ] {
        has(chain_of(&rules, chain), &[want]);
    }
    // The DNS forwarder listens where redirect sends the queries
    has(&ap.kept().scripts, &["--listen-address=198.51.100.2 "]);
}

// Of two subnets that hold the gateway the smaller one is used, as the kernel
// does. An almost open prefix is none.
#[test]
fn subnet_choice() {
    for (nets, want) in [
        ("net 192.0.0.2/16\nnet 192.0.2.2/24\n", "192.0.2.0/24"),
        ("net 192.0.2.2/24\nnet 192.0.0.2/16\n", "192.0.2.0/24"),
        ("net 192.0.2.2/8\n", "192.0.0.0/8"),
        ("net 192.0.2.2/7\n", ""),
        ("net 0.0.0.0/0\n", ""),
    ] {
        let (lan, _) =
            parse_guest_lan(&NATIVE_GUEST_LAN.replacen("net 192.0.2.2/24\n", nets, 1), &guest_ap2());
        assert_eq!(lan.subnet, Prefix::parse(want), "{nets:?}");
        assert_eq!(lan.gateway_known(), !want.is_empty(), "{nets:?}");
    }
}

// The AP answers DNS and the portal on br-lan only. On a VLAN bridge guests
// use the DNS server of their own network and nothing else that is private.
#[test]
fn vlan_dns() {
    let ap = FakeAp::new(NATIVE_GUEST_LAN);
    let g = Guest { restricted: names(&["192.168.0.0/16"]), ..Guest::default() };
    ap.client.set_guest(&names(&["phy0-ap2", "phy0-ap3"]), &g).1.unwrap();
    let rules = ap.rules();
    let pre = chain_of(&rules, "prerouting_hook");
    assert_eq!(pre.matches('\n').count(), 1, "DNS is not intercepted on br-lan alone:\n{pre}");
    has(
        pre,
        &[
            r#"iifname @guest_ifs meta ibrname "br-lan" meta l4proto { tcp, udp } th dport 53 meta mark set 0x40000000"#,
        ],
    );
    has(&rules, &["\tset vlan_hosts { type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 1h; size 4096; }\n"]);
    let out = chain_of(&rules, "guest_arp_out");
    let learn = out.find(r#"meta obrname "br-uow77" iifname != @guest_ifs arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp saddr ip != 0.0.0.0 update @vlan_hosts { meta obrname . ether saddr . arp saddr ip }"#);
    let goto = out.find(r#"meta obrname "br-uow77" goto arp_to_guest"#);
    assert!(
        learn.is_some() && learn < goto && rules.matches("update @vlan_hosts").count() == 2,
        "hosts of the guest VLAN are not learned from their ARP:\n{out}"
    );
    let chain = chain_of(&rules, "guest_in");
    let used = chain.find("meta ibrname . ether daddr . ip daddr @vlan_hosts meta l4proto { tcp, udp } th dport 53 update @vlan_hosts { meta ibrname . ether daddr . ip daddr } accept");
    assert!(
        used.is_some()
            && used < chain.find("ip daddr @restricted drop")
            && chain.matches("@vlan_hosts").count() == 2,
        "DNS on the guest VLAN:\n{chain}"
    );
}

// With the portal on, the rules let guests on a VLAN bridge in by a set, which
// set_guest leaves as it is. Without a bridge in it they are cut off, DHCP
// included. Guests on br-lan keep the portal.
#[test]
fn portal_vlan() {
    let g = Guest { vlans: names(&["77"]), ..portal() };
    let native = NATIVE_GUEST_LAN.to_string();
    const IN: &str = "gates\ngate br-uow77 02:00:00:00:00:77\n";
    const OTHER: &str =
        "gate br-uow78 02:00:00:00:00:78\ngate br-uow77*2 02:00:00:00:00:77\ngate br-uow77 x\n";
    let both = &["phy0-ap2", "phy0-ap3"][..];
    let mut marker = None;
    for (lan, ifs, gateway, open) in [
        (native.clone(), &["phy0-ap2"][..], true, false),
        (native.clone(), &["phy0-ap3"], true, false),
        (native.clone(), both, true, false),
        (native.clone() + IN, both, true, true),
        (native.clone() + IN + OTHER, both, true, true),
        (native.clone() + OTHER, both, true, false), // 78 is no guest VLAN any more
        (no_gateway(), both, false, false),
    ] {
        let ap = FakeAp::new(&lan);
        let (_, r) = ap.client.set_guest(&names(ifs), &g);
        assert_eq!(
            r.map_err(|e| e.is(ERR_GUEST_GATEWAY)),
            if gateway { Ok(()) } else { Err(true) },
            "{ifs:?}"
        );
        let all = ap.rules();
        let (rules, elements) = all.split_once("\nadd element ").unwrap_or((&all, ""));
        let want = if open {
            "bridge unifi_guest guest_vlans { \"br-uow77\" }\nadd element bridge unifi_guest guest_vlan_mac { \"br-uow77\" : 02:00:00:00:00:77 }\n"
        } else {
            ""
        };
        assert_eq!(elements, want, "{ifs:?}: let in");
        // No rule names a VLAN bridge, and the sets start empty
        assert!(!rules.contains("br-uow"), "{ifs:?}: rules for the VLAN bridge\n{rules}");
        has(
            rules,
            &["\tset guest_vlans { type ifname; }\n\tmap guest_vlan_mac { type ifname : ether_addr; }\n"],
        );
        let pre = chain_of(&all, "prerouting_hook");
        let n = |what| pre.matches(what).count();
        assert_eq!(
            (
                n("iifname @guest_ifs"),
                n(r#"iifname @guest_ifs meta ibrname "br-lan" "#),
                n("iifname @guest_ifs meta ibrname @guest_vlans ")
            ),
            (6, 3, 3),
            "{pre}"
        );
        has(pre, &["@guest_vlans iifname . ether saddr . ip saddr != @authorized meta l4proto { tcp, udp } th dport 53 meta ibrname . ether daddr . ip daddr != @vlan_hosts "]);
        // Port 68 to 67 is no way out: On a VLAN only by broadcast and to hosts
        // of the network, ahead of the rule that lets DHCP pass
        has(chain_of(&all, "guest_in"), &["\t\tmeta ibrname @guest_vlans udp sport 68 udp dport 67 ip daddr != 255.255.255.255 meta ibrname . ether daddr . ip daddr != @vlan_hosts drop\n\t\tudp sport 68 udp dport 67 accept\n"]);
        // A frame without the AP's MAC must not get the mark, with which it passes
        for line in pre.lines().filter(|l| l.contains("@guest_vlans")) {
            has(
                line,
                &[" ether daddr set meta ibrname map @guest_vlan_mac meta pkttype set host meta mark set 0x"],
            );
        }
        for (chain, want) in [
            ("guest_source", "\t\tmeta ibrname @guest_vlans return\n"),
            ("guest_destination", "\t\tmeta obrname @guest_vlans return\n"),
            ("guest_arp", "\t\tmeta ibrname @guest_vlans goto arp_from_guest\n"),
            ("guest_arp_out", "\t\tmeta obrname @guest_vlans goto arp_to_guest\n"),
        ] {
            let body = chain_of(&all, chain);
            assert!(
                body.contains(want) && body.ends_with("\n\t\tdrop"),
                "{chain}: missing {want:?}, or no drop at its end\n{body}"
            );
        }
        // What is let in does not clear the bindings of the guests on br-lan
        if gateway {
            let m = marker_of(&all).map(String::from);
            assert!(marker.is_none() || m == marker, "{ifs:?}: another marker");
            marker = m;
        }
    }
    // Without the portal the VLAN bridge is open by its name
    let ap = FakeAp::new(&(native + IN));
    ap.client.set_guest(&names(&["phy0-ap3"]), &Guest::default()).1.unwrap();
    let rules = ap.rules();
    has(chain_of(&rules, "guest_source"), &[r#"meta ibrname "br-uow77" return"#]);
    assert!(!rules.contains("guest_vlan"), "{rules}");
}

// Without a guest WLAN on a VLAN the rules know no VLAN: They stay as they were
// before, with the bindings of the guests on br-lan. A bridge that is there is
// closed.
#[test]
fn portal_without_a_vlan() {
    let ap = FakeAp::new(&(NATIVE_GUEST_LAN.to_string() + "gate br-uow77 02:00:00:00:00:77\n"));
    ap.client.set_guest(&names(&["phy0-ap2", "phy0-ap3"]), &portal()).1.unwrap();
    let rules = ap.rules();
    assert!(!rules.contains("br-uow") && !rules.contains("guest_vlan"), "{rules}");
}

// The portal runs for a VLAN also when br-lan has no address.
#[test]
fn portal_without_the_lan() {
    for vlans in [&[][..], &["77"]] {
        let ap = FakeAp::new("vlan br-uow77 lan1.77 phy0-ap3\n");
        let g = Guest { vlans: names(vlans), ..portal() };
        ap.client.set_guest(&names(&["phy0-ap3"]), &g).1.unwrap();
        let s = &ap.kept().scripts;
        let on = s.contains("table ip unifi_guest_nat {") && s.contains("uhttpd -f");
        assert!(on != vlans.is_empty() && !s.contains("dnsmasq --conf"), "VLANs {vlans:?}\n{s}");
    }
}

// The marker must not change for the DNS servers of an ordinary LAN, in the
// order the AP learnt them: A new one clears all bindings once.
#[test]
fn marker_of_the_dns_servers() {
    for (servers, want) in [
        ("192.0.2.53", "748cae5b4647dbcc78c7ae92d3fb12f2cb17941a285af22eeb37730a9a06b16b"),
        ("192.0.2.53 192.0.2.9", "b00be653fc40299798e0b9fd3806da8e40b1769f404b0cb00d777b7557e58cf7"),
        (
            "192.0.2.53 198.51.100.7 192.0.2.9",
            "0bf371730bdf0f53892d8bd2b21bcda4859a4aadbe2a6e9a8b7312a84bc3048b",
        ),
    ] {
        let lines = format!("dns {}\n", servers.replace(' ', "\ndns "));
        let lan = NATIVE_GUEST_LAN.replacen("dns 192.0.2.53\ndns 192.0.2.53\n", &lines, 1);
        let g = Guest { restricted: names(&["10.0.0.0/8"]), ..Guest::default() };
        let rules = rules_for(&lan, &guest_ap2(), &g);
        assert_eq!(marker_of(&rules), Some(format!("guest_policy_{want}").as_str()), "{servers}");
        has(
            &rules,
            &[&format!(
                "set dns {{ type ipv4_addr; flags interval; elements = {{ {}, 192.0.2.1 }}; }}",
                servers.replace(' ', ", ")
            )],
        );
    }
}

#[test]
fn ranges_apart() {
    for (all, want) in [
        ("", ""),
        ("192.168.0.0/16 192.168.5.0/24", "192.168.0.0/16"),
        ("192.168.5.0/24 192.168.0.0/16", "192.168.0.0/16"),
        ("192.0.2.0/24 192.0.2.1", "192.0.2.0/24"),
        ("192.0.2.0 192.0.2.0/24", "192.0.2.0/24"),
        ("192.0.2.1 192.0.2.1/32", "192.0.2.1"),
        ("192.0.2.0/24 192.0.2.0/24", "192.0.2.0/24"),
        ("192.168.5.7/24", "192.168.5.0/24"),
        ("192.168.5.7/24 192.168.5.9", "192.168.5.0/24"),
        // a chain, with others between the two that nest
        ("10.0.0.0/8 10.1.0.0/16 10.1.2.0/24 10.200.0.1 192.0.2.0/24", "10.0.0.0/8, 192.0.2.0/24"),
        // neighbours are not merged
        ("192.0.2.128/25 192.0.2.0/25", "192.0.2.0/25, 192.0.2.128/25"),
        ("203.0.113.6 203.0.113.5", "203.0.113.5, 203.0.113.6"),
        ("10.0.0.0/8 0.0.0.0/0 255.255.255.255", "0.0.0.0/0"),
        ("0.0.0.0 255.255.255.255", "0.0.0.0, 255.255.255.255"),
        ("224.0.0.0/4 10.0.0.0/8 0.0.0.0/8 192.0.2.10", "0.0.0.0/8, 10.0.0.0/8, 192.0.2.10, 224.0.0.0/4"),
    ] {
        let ps = parse_ranges(&all.split_whitespace().collect::<Vec<_>>()).unwrap();
        assert_eq!(nft_ranges(&disjoint_ranges(&ps)), want, "{all}");
    }
    for bad in [
        "",
        "bad",
        "192.0.2.1/33",
        "192.0.2.1/",
        "192.0.2.01",
        "192.0.2.1/08",
        "192.0.2.1/+8",
        "2001:db8::/32",
        "::ffff:192.0.2.1",
        "::ffff:192.0.2.0/120",
        "192.0.2.1-192.0.2.9",
        "192.0.2.1 }",
    ] {
        assert!(parse_ranges(&["192.0.2.0/24", bad]).is_err(), "{bad:?} was taken");
        let (_, dns) = parse_guest_lan(&format!("dns 192.0.2.53\ndns {bad}\n"), &guest_ap2());
        assert!(dns.len() == 1 || bad == "192.0.2.1 }", "DNS server {bad:?} was taken");
    }
}

/// The first and the last address, as numbers.
fn bounds(p: Prefix) -> (u64, u64) {
    let size = 1u64 << (32 - p.bits());
    let first = u64::from(u32::from(p.addr())) & !(size - 1);
    (first, first + size - 1)
}

// The reduced list holds the same addresses, sorted and without an overlap.
#[test]
fn ranges_hold_the_same() {
    let mut rnd = Random::new();
    for n in 0..20_000 {
        let mut orig: Vec<Prefix> = Vec::new();
        for _ in 0..rnd.below(9) {
            let (mut a, mut bits) = (rnd.next(), rnd.below(33) as u8);
            if !orig.is_empty() {
                let p = *rnd.pick(&orig);
                match rnd.below(4) {
                    0 => (a, bits) = (p.addr().into(), p.bits()), // the same again
                    1 => a = p.addr().into(), // around it or inside it, with its host bits
                    2 => (a, bits) = ((bounds(p).1 + 1) as u32, p.bits()), // a neighbour
                    _ => {}
                }
            }
            orig.push(Prefix::new(a.into(), bits).unwrap());
        }
        let text: Vec<String> = orig
            .iter()
            .map(|p| if p.bits() == 32 && rnd.below(2) == 0 { p.addr().to_string() } else { p.to_string() })
            .collect();
        let got = disjoint_ranges(&parse_ranges(&text).unwrap());
        assert_eq!(got.is_empty(), orig.is_empty(), "{n}: {text:?}");
        let mut probes = vec![0, u64::from(u32::MAX), rnd.next().into(), rnd.next().into()];
        for p in &got {
            assert!(
                *p == p.masked() && orig.iter().any(|o| o.masked() == *p),
                "{n}: {p} is no range of {text:?}"
            );
        }
        for p in got.windows(2) {
            assert!(bounds(p[0]).1 < bounds(p[1]).0, "{n}: {text:?} overlaps or is not sorted: {got:?}");
        }
        for p in got.iter().chain(&orig) {
            let (first, last) = bounds(*p);
            let inside = first + u64::from(rnd.next()) % (last - first + 1);
            probes.extend([first, last, first + (1 << 32) - 1, last + 1, inside]);
        }
        for v in probes {
            let a = Ipv4Addr::from(v as u32);
            let holds = |ps: &[Prefix]| {
                let v = u64::from(v as u32);
                ps.iter().any(|p| (bounds(*p).0..=bounds(*p).1).contains(&v))
            };
            assert_eq!(holds(&orig), holds(&got), "{n}: {text:?} and {got:?} differ on {a}");
            assert_eq!(holds(&got), got.iter().any(|p| p.contains(a)), "{n}: {a}");
        }
    }
}

// Ranges that lie inside others do not keep the guest rules from loading.
#[test]
fn set_guest_overlap() {
    // It refuses, like nft, a ruleset with an interval set of which two
    // elements that are not the same overlap.
    let overlaps = |k: &Kept, cmd: &str| {
        if cmd == GUEST_LAN_SCRIPT {
            return None;
        }
        for list in between(&k.rules, "flags interval; elements = { ", " }; }") {
            let ps = parse_ranges(&list.split(", ").collect::<Vec<_>>()).unwrap();
            let clash = |(i, p): (usize, &Prefix)| ps[..i].iter().any(|q| p != q && p.overlaps(*q));
            if ps.iter().enumerate().any(clash) {
                let err = base::err!("exit status 1").with_kind(Kind::Exit(1));
                return Some(Err(Failed { out: b"conflicting intervals specified".to_vec(), err }));
            }
        }
        None
    };
    let restricted = |v| Guest { restricted: names(v), ..Guest::default() };
    for (name, g, want) in [
        (
            "restricted",
            restricted(&["192.168.0.0/16", "192.168.5.0/24"]),
            "set restricted { type ipv4_addr; flags interval; elements = { 192.168.0.0/16 }; }",
        ),
        (
            "restricted host",
            restricted(&["192.0.2.1", "192.0.2.0/24", "192.0.2.0/24"]),
            "set restricted { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }",
        ),
        (
            "pre-allow",
            Guest { pre_allow: names(&["192.0.2.0/24", "192.0.2.1"]), ..Guest::default() },
            "set pre_allow { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }",
        ),
        // one range in both sets is no overlap
        (
            "both",
            Guest { pre_allow: names(&["192.0.2.1"]), ..restricted(&["192.0.2.0/24"]) },
            "set pre_allow { type ipv4_addr; flags interval; elements = { 192.0.2.1 }; }",
        ),
    ] {
        let ap = FakeAp::with(NATIVE_GUEST_LAN, overlaps);
        let (cleared, r) = ap.client.set_guest(&guest_ap2(), &g);
        assert!(r.is_ok() && cleared, "{name}: cleared = {cleared}, {r:?}");
        has(&ap.rules(), &[&format!("\n\t{want}\n"), "chain guest_policy_"]);
    }
}

// What the kernel
// writes as a number.
#[test]
fn numbers_of_the_kernel() {
    for (s, want) in [
        ("0x3", Some(3)),
        ("0X1f", Some(31)),
        ("017", Some(15)),
        ("8", Some(8)),
        ("0", Some(0)),
        ("", None),
        ("0x", None),
        ("+3", None),
        ("0x+3", None),
        ("09", None),
        ("-1", None),
        ("4294967296", None),
    ] {
        assert_eq!(parse_number(s), want, "{s}");
    }
}
