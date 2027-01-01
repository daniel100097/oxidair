// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::unnecessary_wraps, clippy::format_push_string, reason = "shorter tests")]

use super::*;
use crate::guest_testutil::*;

const STATION_DUMP: &str = r#"00000000-0000-4000-8000-000000000001
192.0.2.3 0x1 0x2 02:00:00:00:00:03 * br-lan
BSS phy0-ap1 br-lan
{"clients":{"02:00:00:00:00:03":{"assoc":true,"authorized":true}}}
IW
Station 02:00:00:00:00:03 (on phy0-ap1)
 associated at [boottime]: 123.001s
"#;
const ENTRY: &str = "192.0.2.3 0x1 0x2 02:00:00:00:00:03 * br-lan\n";
const MAC: &str = "02:00:00:00:00:03";

/// The dump with some of its text replaced, once each.
#[track_caller]
fn dump(changes: &[(&str, &str)]) -> String {
    let mut s = STATION_DUMP.to_string();
    for (from, to) in changes {
        assert!(s.contains(from), "no {from:?}");
        s = s.replacen(from, to, 1);
    }
    s
}
/// The station of the dump.
fn station(dump: &str) -> Option<GuestStation> {
    parse_guest_stations(dump).unwrap().0.remove(MAC)
}
fn ip(s: &str) -> Option<Ipv4Addr> {
    Some(s.parse().unwrap())
}

#[test]
fn invalid_associations() {
    let (_, bss) = STATION_DUMP.split_once("\nBSS").unwrap();
    for s in [
        dump(&[("123.001s", "")]),
        dump(&[("true", "false")]),
        dump(&[("true}", "false}")]),
        // on two interfaces at once
        format!("{STATION_DUMP}\nBSS{}", bss.replacen("phy0-ap1", "phy1-ap1", 1)),
        // the interface is on another bridge than the neighbour, or on none
        dump(&[("phy0-ap1 br-lan", "phy0-ap1 br-guest")]),
    ] {
        assert_eq!(parse_guest_stations(&s).unwrap().0, BTreeMap::new(), "{s}");
    }
}

// A client keeps its neighbour entry on a bridge that it has left, and any host
// can make an entry on its own bridge. Only the bridge of the guest's
// interface counts.
#[test]
fn two_bridges() {
    const GUEST: &str = "198.51.100.3 0x1 0x2 02:00:00:00:00:03 * br-uow77\n";
    let on_vlan = dump(&[("\nBSS phy0-ap1 br-lan", &format!("\n{GUEST}\nBSS phy0-ap1 br-uow77"))]);
    let on_lan = on_vlan.replacen("phy0-ap1 br-uow77", "phy0-ap1 br-lan", 1);
    let also = |line: &str| on_vlan.replacen(GUEST, &format!("{GUEST}{line}\n"), 1);
    for (name, dump, want) in [
        ("on the VLAN", on_vlan.clone(), ip("198.51.100.3")),
        ("on br-lan", on_lan.clone(), ip("192.0.2.3")),
        ("under VLAN filtering", on_lan.replacen("* br-lan\n", "* br-lan.1\n", 1), ip("192.0.2.3")),
        (
            "its address on br-lan too",
            also("198.51.100.3 0x1 0x2 02:00:00:00:00:66 * br-lan"),
            ip("198.51.100.3"),
        ),
        (
            "its address on another VLAN",
            also("198.51.100.3 0x1 0x2 02:00:00:00:00:66 * br-uow78"),
            ip("198.51.100.3"),
        ),
        ("another host has its address", also("198.51.100.3 0x1 0x2 02:00:00:00:00:66 * br-uow77"), None),
        ("two addresses there", also("198.51.100.4 0x1 0x2 02:00:00:00:00:03 * br-uow77"), None),
    ] {
        let st = station(&dump).unwrap_or_else(|| panic!("{name}: no station"));
        assert_eq!((st.ip, st.iface.as_str()), (want, "phy0-ap1"), "{name}");
    }
}

// On a VLAN a station counts without a neighbour entry, for a login that is
// there already.
#[test]
fn keeps() {
    let mut st = station(&dump(&[("phy0-ap1 br-lan", "phy0-ap1 br-uow77")])).unwrap();
    assert_eq!(st.ip, None);
    let login = |s: &str| format!("phy0-ap1/00000000-0000-4000-8000-000000000001/123.001s/{s}");
    let guest = login("198.51.100.3");
    for (id, want) in [
        (guest.clone(), ip("198.51.100.3")),
        (String::new(), None),
        (login(""), None),
        (login("x"), None),
        (login("invalid IP"), None),
        ("198.51.100.3".into(), None),
        (guest.replacen("123", "124", 1), None),
        (guest.replacen("phy0-ap1", "phy1-ap1", 1), None),
    ] {
        let got = st.keeps(&id);
        assert_eq!(got.as_ref().and_then(|s| s.ip), want, "{id:?}");
        assert!(got.is_none_or(|s| s.id() == id), "{id:?}");
    }
    // An ARP packet of any host there can give it another one
    st.ip = ip("198.51.100.4");
    assert_eq!(st.keeps(&guest).and_then(|s| s.ip), ip("198.51.100.3"), "a forged entry ends the login");
    // On br-lan the guest rules check the ARP, and the entry counts
    st.vlan = false;
    assert!(st.keeps(&guest).is_none(), "another address keeps the login on br-lan");
    assert!(st.keeps(&login("198.51.100.4")).is_some());
}

#[test]
fn grant_rules() {
    let (live, up) = parse_guest_stations(STATION_DUMP).unwrap();
    assert_eq!((live.len(), up), (1, names(&["phy0-ap1"])));
    let now = clock::now();
    let grant = |ttl| GuestGrant { station: live[MAC].clone(), end: now + ttl };
    for (ttl, want) in [
        (clock::HOUR, "6s"),
        (Dur::millis(6001), "6s"),
        (Dur::millis(2800), "2s"),
        (Dur::millis(1), ""),
        (Dur::secs(-5), ""),
    ] {
        let rules = guest_grant_rules(&[(MAC.into(), grant(ttl))].into(), now).unwrap();
        let mut all = "flush set bridge unifi_guest authorized\n".to_string();
        if !want.is_empty() {
            all += &format!("add element bridge unifi_guest authorized {{ \"phy0-ap1\" . {MAC} . 192.0.2.3 timeout {want} }}\n");
        }
        assert_eq!(rules, all, "{ttl}");
    }
    // One guest in its last second does not cost the others their access
    let other = "02:00:00:00:00:04";
    let rules = guest_grant_rules(
        &[(MAC.into(), grant(clock::HOUR)), (other.into(), grant(Dur::millis(1)))].into(),
        now,
    )
    .unwrap();
    assert!(rules.contains(MAC) && !rules.contains(other), "{rules}");
    // Nothing else gets into the rules
    let bad = |mac: &str, station: GuestStation| {
        guest_grant_rules(&[(mac.into(), GuestGrant { station, end: now + clock::HOUR })].into(), now)
            .is_err()
    };
    let st = || live[MAC].clone();
    assert!(bad("02:00:00:00:00:0A", st()) && bad("x }", st()));
    assert!(
        bad(MAC, GuestStation { ip: None, ..st() }) && bad(MAC, GuestStation { ip: ip("224.0.0.1"), ..st() })
    );
    assert!(bad(MAC, GuestStation { iface: "x\" }".into(), ..st() }));
}

// While netifd makes a bridge again its interfaces are on none. That says nothing
// about their guests, who would lose their logins.
#[test]
fn no_bridge() {
    let got = parse_guest_stations(&dump(&[("phy0-ap1 br-lan", "phy0-ap1 ")]));
    assert_eq!(got.unwrap(), Default::default());
}

// While hostapd or ubus restarts no BSS is listed. That says nothing about
// the guests.
#[test]
fn no_bss() {
    let (without, _) = STATION_DUMP.split_once("\nBSS").unwrap();
    assert!(parse_guest_stations(without).is_err(), "a dump without a BSS was taken as a successful read");
}

#[test]
fn neighbor_table_macs() {
    let table = "IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10       0x1         0x2         02:00:00:00:00:A1     *        br-lan
192.0.2.11       0x1         0x0         00:00:00:00:00:00     *        br-lan
192.0.2.12       0x1         0x0         02:00:00:00:00:a3     *        br-lan
192.0.2.10       0x1         0x6         02:00:00:00:00:a2     *        br-guest
192.0.2.13       0x1         0x2         00:00:00:00:00:00     *        br-lan
192.0.2.1        0x1
";
    for (dev, ip, want) in [
        ("br-lan", "192.0.2.10", "02:00:00:00:00:a1"),
        ("br-lan", "::ffff:192.0.2.10", "02:00:00:00:00:a1"),
        ("br-guest", "192.0.2.10", "02:00:00:00:00:a2"),
        ("br-uow77", "192.0.2.10", ""),
        ("", "192.0.2.10", ""),
        ("br-lan", "192.0.2.11", ""),
        ("br-lan", "192.0.2.12", ""),
        ("br-lan", "192.0.2.13", ""),
        ("br-lan", "192.0.2.1", ""),
        ("br-lan", "192.0.2.100", ""),
    ] {
        assert_eq!(macs_on(table, ip.parse().unwrap(), dev).join(" "), want, "{ip} on {dev:?}");
    }
}

// The interface of an address, on this machine.
#[test]
fn interface_of_an_address() {
    let of = |a: &str| interface_of(a.parse().unwrap());
    assert_eq!(of("127.0.0.1").as_deref(), Some("lo"));
    assert_eq!(of("::ffff:127.0.0.1").as_deref(), Some("lo"));
    assert_eq!((of("0.0.0.0"), of("192.0.2.77"), of("2001:db8::77")), (None, None, None));
}

// The redirector takes the client's MAC from the interface that the client is
// connected to.
#[test]
fn redirect_script_neighbor() {
    let dir = TempDir::new();
    dir.write(
        "arp",
        "IP address       HW type     Flags       HW address            Mask     Device
198.51.100.3     0x1         0x2         02:00:00:00:00:66     *        br-lan
198.51.100.3     0x1         0x2         02:00:00:00:00:03     *        br-uow77
",
    );
    let start = crate::guest::portal_start("http://192.0.2.1:8880/guest/?site=demo");
    let (_, cgi) = start.split_once("<<'CGI'\n#!/bin/sh\n").unwrap();
    let cgi = cgi.split("CGI\n").next().unwrap();
    let cgi = cgi
        .replace("/proc/net/arp", &format!("{dir}/arp"))
        .replace("/sys/class/net/br-lan/address", "/dev/null");
    const PRE: &str = r"ubus() { :; }
ip() { echo '2: br-lan    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan\       valid_lft forever'
echo '7: br-uow77    inet 198.51.100.9/24 scope global noprefixroute br-uow77\       valid_lft forever'; }
";
    for (own, want) in [("198.51.100.9", MAC), ("192.0.2.2", "02:00:00:00:00:66"), ("198.51.100.90", "")] {
        let (ok, out) = sh(&format!(
            "REMOTE_ADDR=198.51.100.3 SERVER_ADDR={own} HTTP_HOST=example.com REQUEST_URI=/\n{PRE}{cgi}"
        ));
        let to = format!("Location: http://192.0.2.1:8880/guest/?site=demo&id={want}&ap=");
        assert!(ok && out.contains(&to), "connected to {own}: want {want:?}\n{out}");
    }
}

// A guest on br-lan without a neighbour entry is still associated. One with an
// unclear entry is something else.
#[test]
fn missing() {
    let two = format!("{ENTRY}192.0.2.4 0x1 0x2 02:00:00:00:00:03 * br-lan\n");
    for (name, changes, want) in [
        ("there", &[][..], false),
        ("none", &[(ENTRY, "\n")], true),
        ("failed", &[("192.0.2.3 0x1 0x2", "192.0.2.3 0x1 0x0")], true),
        ("ambiguous", &[(ENTRY, two.as_str())], false),
        ("VLAN", &[(ENTRY, "\n"), ("phy0-ap1 br-lan", "phy0-ap1 br-uow77")], false),
    ] {
        assert_eq!(station(&dump(changes)).map(|s| s.missing), Some(want), "{name}");
    }
}

#[test]
fn two_addresses() {
    let st = station(&dump(&[("\nBSS", "\n192.0.2.4 0x1 0x2 02:00:00:00:00:03 * br-lan\nBSS")])).unwrap();
    assert!(st.ip.is_none() && !st.vlan);
    for a in ["192.0.2.3", "192.0.2.4"] {
        let bound = GuestStation { ip: ip(a), ..st.clone() };
        assert_eq!(st.keeps(&bound.id()), Some(bound));
    }
}

#[test]
fn hostile_dumps() {
    for (from, to) in [
        (r#""assoc":true"#, r#""assoc":1"#),
        (r#"{"clients""#, r#"[{"clients""#),
        ("phy0-ap1 br-lan\n{", "phy0;ap1 br-lan\n{"),
        (r#"{"02:"#, r#"{"02:":3,"02:"#),
    ] {
        assert!(parse_guest_stations(&dump(&[(from, to)])).is_err(), "{to}");
    }
    for s in ["", "1s", "1.s", ".1s", "1.2", "1.2ss", "1.2.3s", "-1.2s", "1.2s/x"] {
        assert!(!station_since(s), "{s}");
    }
    assert!(station_since("0.001s"));
}
