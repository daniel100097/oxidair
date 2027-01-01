// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::type_complexity, reason = "tables of cases")]

use super::*;
use crate::guest_arp::ERR_GUEST_GATEWAY;
use crate::guest_testutil::*;
use base::error::ignore;
use base::exec::{shell, Failed, Output};
use std::sync::{Arc, Mutex};
use translate::Guest;

// What keeps the bindings and what clears them, by a sync with the first
// settings, one with a change, and the same again.
#[test]
fn clearing() {
    let from = Guest { restricted: names(&["10.0.0.0/8"]), pre_allow: names(&["203.0.113.5"]), ..portal() };
    let with = |f: &dyn Fn(&mut Guest)| {
        let mut g = from.clone();
        f(&mut g);
        g
    };
    let same = || from.clone();
    let native = || NATIVE_GUEST_LAN.to_string();
    let lan = |from: &str, to: &str| {
        assert!(NATIVE_GUEST_LAN.contains(from), "no {from:?}");
        NATIVE_GUEST_LAN.replace(from, to)
    };
    let added = with(&|g| g.restricted = names(&["10.0.0.0/8", "198.51.100.77"]));
    let two = "set pre_allow { type ipv4_addr; flags interval; elements = { 203.0.113.5, 203.0.113.6 }; }";
    // from, to, the LAN after the change, cleared, in the rules after the change
    let cases: Vec<(&str, Guest, Guest, String, bool, &str)> = vec![
        ("nothing", same(), same(), native(), false, ""),
        (
            "restriction added",
            same(),
            added.clone(),
            native(),
            false,
            "set restricted { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 198.51.100.77 }; }",
        ),
        (
            "restriction removed",
            added,
            same(),
            native(),
            false,
            "set restricted { type ipv4_addr; flags interval; elements = { 10.0.0.0/8 }; }",
        ),
        (
            "pre-allow added",
            same(),
            with(&|g| g.pre_allow = names(&["203.0.113.5", "203.0.113.6"])),
            native(),
            false,
            two,
        ),
        (
            "pre-allow emptied",
            same(),
            with(&|g| g.pre_allow.clear()),
            native(),
            false,
            "set pre_allow { type ipv4_addr; flags interval; }",
        ),
        // a guest may hold the address that is a server's now
        (
            "DNS server added",
            same(),
            same(),
            lan("dns 192.0.2.53\ndns", "dns 192.0.2.54\ndns"),
            true,
            "0xc0000236",
        ),
        ("DNS server removed", same(), same(), lan("dns 192.0.2.53\n", ""), true, ""),
        ("portal host", same(), with(&|g| g.portal_host = "192.0.2.8".into()), native(), true, "0xc0000208"),
        ("portal off", same(), with(&|g| g.portal = false), native(), true, ""),
        ("gateway address", same(), same(), lan("gateway 192.0.2.1 ", "gateway 192.0.2.3 "), true, ""),
        (
            "gateway MAC",
            same(),
            same(),
            lan("02:00:00:00:00:01", "02:00:00:00:00:09").replace("020000000001", "020000000009"),
            true,
            "",
        ),
        ("gateway unknown", same(), same(), lan("gateway", "bad"), true, ""),
        // the same gateway, over the wireless uplink
        (
            "uplink port",
            same(),
            same(),
            lan("port lan1", "port phy1-sta0"),
            false,
            r#"set gateway_port { type ifname; elements = { "phy1-sta0" }; }"#,
        ),
        ("subnet", same(), same(), lan("net 192.0.2.2/24", "net 192.0.2.2/25"), true, ""),
        ("address of the AP", same(), same(), lan("192.0.2.2", "192.0.2.4"), true, ""),
        (
            "another address of the AP",
            same(),
            same(),
            lan("net 198.51.100.2/24", "net 198.51.100.3/24"),
            true,
            "",
        ),
        (
            "MAC of the bridge",
            same(),
            same(),
            lan("mac 02:00:00:00:00:02", "mac 02:00:00:00:00:08"),
            true,
            "",
        ),
        ("VLAN bridges", Guest::default(), Guest::default(), lan("vlan br-uow77", "vlan br-uow78"), true, ""),
        ("uncovered", same(), same(), native() + "covered phy0-ap1\nlive phy0-ap2\n", true, ""),
    ];
    for (name, from, to, lan, want_cleared, want) in cases {
        let ap = FakeAp::with_marker(NATIVE_GUEST_LAN);
        let set = |g: &Guest| {
            let (cleared, r) = ap.client.set_guest(&guest_ap2(), g);
            assert!(r.is_ok() || r.is_err_and(|e| e.is(ERR_GUEST_GATEWAY)), "{name}");
            let rules = ap.rules();
            let kept =
                rules.contains("\nflush table bridge unifi_guest\n") && !rules.contains("delete table");
            assert_ne!(kept, cleared, "{name}: not what the rules do");
            cleared
        };
        assert!(set(&from), "{name}: the first rules are not reported as cleared");
        assert!(!set(&from), "{name}: an identical sync cleared the bindings");
        ap.kept().lan = lan.clone();
        assert_eq!(set(&to), want_cleared, "{name}: cleared");
        let rules = ap.rules();
        assert!(rules.contains(want), "{name}: missing {want:?} in\n{rules}");
        if !want_cleared {
            // The old ranges and grants go, what was learned stays
            for (set, gone) in [
                ("restricted", true),
                ("pre_allow", true),
                ("authorized", true),
                ("gateway_port", true),
                ("guest_leases", false),
                ("guest_lease_caps", false),
                ("guest_servers", false),
                ("vlan_hosts", false),
            ] {
                let delete = format!("\ndelete set bridge unifi_guest {set}\n");
                assert_eq!(rules.contains(&delete), gone, "{name}: set {set}");
            }
            assert!(chain_of(&rules, "guest_in").contains("ip daddr @restricted drop"), "{name}");
        }
        // the table has the rules of the change now, and covers the interface
        ap.kept().lan = lan.replace("covered phy0-ap1", "covered phy0-ap2");
        assert!(!set(&to), "{name}: cleared twice");
    }
}

// After a failure the rules are the closed ones. The next load that works
// clears, once.
#[test]
fn clearing_after_close() {
    let ap = FakeAp::with_marker(NATIVE_GUEST_LAN);
    let set = |ifs: &[String], restricted: &[&str]| {
        let g = Guest { restricted: names(restricted), ..Guest::default() };
        let (cleared, r) = ap.client.set_guest(ifs, &g);
        (cleared, r.is_ok())
    };
    set(&guest_ap2(), &[]);
    assert_eq!(set(&guest_ap2(), &["bad"]), (false, false));
    assert_eq!(set(&guest_ap2(), &[]), (true, true));
    // without guest interfaces there is nobody to disconnect
    assert_eq!(set(&[], &[]), (false, true));
}

/// It refuses all rules but the closed ones.
fn refuses(k: &Kept, cmd: &str) -> Option<Output> {
    let open = cmd != crate::guest_arp::GUEST_LAN_SCRIPT && k.rules.contains("guest_policy_");
    open.then(|| Err(Failed::new(err!("nft: no"))))
}

// Frames from the gateway's MAC are dropped from guests, also when the gateway
// is on a guest port already, and in the closed rules.
#[test]
fn gateway_mac() {
    let check = |what: &str, rules: &str, want: bool| {
        for chain in ["guest_arp_pre", "input_hook"] {
            let body = chain_of(rules, chain);
            let drop = body
                .find("\n\t\tiifname @guest_ifs meta ibrname \"br-lan\" ether saddr 02:00:00:00:00:01 drop");
            let mut passes: Vec<usize> = body.find("accept\n").into_iter().collect();
            passes.extend(body.find("jump guest_in").filter(|_| chain == "input_hook"));
            assert_eq!(drop.is_some(), want, "{what}: {chain}:\n{body}");
            assert!(
                want || !body.contains("ether saddr"),
                "{what}: {chain}: a rule without the MAC:\n{body}"
            );
            assert!(!want || passes.iter().all(|p| drop < Some(*p)), "{what}: {chain}: not first:\n{body}");
        }
    };
    let moved = NATIVE_GUEST_LAN.replacen("020000000001 3 0", "020000000001 4 0", 1);
    for (what, lan) in [("gateway on the uplink", NATIVE_GUEST_LAN), ("gateway on a guest port", &moved)] {
        let ap = FakeAp::new(lan);
        ignore(ap.client.set_guest(&guest_ap2(), &Guest::default()));
        check(what, &ap.rules(), true);
        let ap = FakeAp::with(lan, refuses);
        let (_, r) = ap.client.set_guest(&guest_ap2(), &Guest::default());
        assert!(r.is_err() && !ap.rules().contains("guest_policy_"), "not closed");
        check(&format!("{what}, closed"), &ap.rules(), true);
    }
    let ap = FakeAp::new(&NATIVE_GUEST_LAN.replace("gateway", "bad"));
    ignore(ap.client.set_guest(&guest_ap2(), &Guest::default()));
    check("gateway not known", &ap.rules(), false);
    ap.client.close_guest(&guest_ap2()).unwrap();
    check("gateway not known, closed", &ap.rules(), false);
}

#[test]
fn neither_rules_nor_the_cut_off() {
    let ap = FakeAp::with(NATIVE_GUEST_LAN, |_, cmd| {
        let err = err!("exit status 1").with_kind(base::error::Kind::Exit(1));
        cmd.contains("nft -f").then(|| Err(Failed { out: b" no \n".to_vec(), err }))
    });
    let e = ap.client.set_guest(&guest_ap2(), &Guest::default()).1.unwrap_err();
    assert!(e.is(crate::ERR_GUEST_OPEN));
    assert_eq!(
        e.to_string(),
        "guest rules: exit status 1 (no); cutting the guests off failed too: guest rules: exit status 1 (no)"
    );
}

// With the portal on, the guests on br-lan have to rejoin once, whether those
// on a VLAN are let in or not.
#[test]
fn clearing_with_a_portal() {
    let ap = FakeAp::with_marker(NATIVE_GUEST_LAN);
    for want in [true, false] {
        let (cleared, r) = ap.client.set_guest(&names(&["phy0-ap2", "phy0-ap3"]), &portal());
        assert_eq!((cleared, r), (want, Ok(())));
    }
}

fn hostapd_list(ssid: &str, macs: &[&str]) -> String {
    let c: Vec<String> = macs.iter().map(|m| format!(r#""{m}":{{"assoc":true}}"#)).collect();
    format!(
        r#"{{"status":"ENABLED","ssid":"{ssid}"}}{}{{"freq":2412,"clients":{{{}}}}}{}"#,
        "\n=== clients\n",
        c.join(","),
        "\n"
    )
}

#[test]
fn kick_guests() {
    const A: &str = "02:00:00:00:00:0a";
    const B: &str = "02:00:00:00:00:0b";
    let kick = |macs: &[&str]| {
        vec![format!(
            r#"n=0; for m in {}; do ubus call hostapd.phy0-ap1 del_client "{{\"addr\":\"$m\",\"reason\":3,\"deauth\":true,\"ban_time\":0}}" >/dev/null 2>&1 && n=$((n+1)); done; echo $n"#,
            macs.join(" ")
        )]
    };
    let list = |macs: &[&str]| Ok(hostapd_list("Guests", macs));
    let text = |s: &str| Ok(s.to_string());
    let fails = || Err("exit status 1");
    let cases: Vec<(&str, &str, std::result::Result<String, &str>, &str, usize, Vec<String>, &str)> = vec![
        ("two stations", "phy0-ap1", list(&["02:00:00:00:00:0B", A]), "2\n", 2, kick(&[A, B]), ""),
        (
            "one of them fails",
            "phy0-ap1",
            list(&[A, B]),
            "1\n",
            1,
            kick(&[A, B]),
            "1 of 2 stations could not be disconnected",
        ),
        ("no count", "phy0-ap1", list(&[A]), "", 0, kick(&[A]), "no count from the disconnect script"),
        (
            "a count that cannot be",
            "phy0-ap1",
            list(&[A]),
            "2\n",
            0,
            kick(&[A]),
            "no count from the disconnect script",
        ),
        (
            "a count below nothing",
            "phy0-ap1",
            list(&[A]),
            "-1\n",
            0,
            kick(&[A]),
            "no count from the disconnect script",
        ),
        (
            "an ordinary WLAN has the name",
            "phy0-ap1",
            Ok(hostapd_list("Home", &[A])),
            "",
            0,
            vec![],
            ERR_GUEST_OTHER_SSID,
        ),
        ("no stations", "phy0-ap1", list(&[]), "", 0, vec![], ERR_GUEST_NONE),
        ("no list", "phy0-ap1", fails(), "", 0, vec![], "exit status 1"),
        ("no status", "phy0-ap1", text("{}"), "", 0, vec![], "no station list from hostapd"),
        (
            "no clients in the list",
            "phy0-ap1",
            text("{\"ssid\":\"Guests\"}\n=== clients\n{}\n"),
            "",
            0,
            vec![],
            "no station list from hostapd",
        ),
        ("a hostile station", "phy0-ap1", list(&["$(reboot)", A]), "1\n", 1, kick(&[A]), ""),
        ("a hostile name", "x;reboot", list(&[A]), "1\n", 0, vec![], "bad interface name"),
    ];
    for (name, iface, list, count, n, want, error) in cases {
        let kicks = Arc::new(Mutex::new(Vec::new()));
        let (seen, count) = (kicks.clone(), count.to_string());
        let list = list.map_err(|e| err!("{e}"));
        let cl = Client::func(move |cmd, _| {
            if cmd.contains("del_client") {
                seen.lock().unwrap().push(cmd.to_string());
                return Ok(count.clone().into_bytes());
            }
            list.clone().map(String::into_bytes).map_err(Failed::from)
        });
        let (got, r) = cl.kick_guests(iface, "Guests", "");
        let e = r.map_or_else(|e| e.to_string(), |()| String::new());
        assert_eq!((got, e.as_str(), &*kicks.lock().unwrap()), (n, error, &want), "{name}");
    }
}

// The scripts as a shell runs them, with a stand-in for ubus. Guests on a VLAN
// bridge stay. A station that cannot be disconnected does not keep the next one,
// and is not counted.
#[test]
fn kick_guests_script() {
    let dir = TempDir::new();
    for (iface, br) in [("phy0-ap1", "br-lan"), ("phy0-ap2", "br-uow77")] {
        std::fs::create_dir_all(dir.path(iface)).unwrap();
        std::os::unix::fs::symlink(format!("../{br}"), dir.path(iface).join("master")).unwrap();
    }
    let pre = r#"ubus() { case "$1" in list) [ -e DIR/down ] && return 1; echo hostapd.phy0-ap1; echo hostapd.phy0-ap2; return;; esac; case "$3" in get_status) echo '{"ssid":"Guests"}';; get_clients) echo '{"clients":{"02:00:00:00:00:0a":{},"02:00:00:00:00:0b":{}}}';; *) echo "$*" >> DIR/calls; case "$4" in *0a*) return 1;; esac;; esac; }
"#
    .replace("DIR", &dir.to_string());
    let net = dir.to_string();
    let cl = Client::func(move |cmd, _| shell(&(pre.clone() + &cmd.replace("/sys/class/net", &net)), None));
    let kick = |iface, vlan| cl.kick_guests(iface, "Guests", vlan);
    let (n, r) = kick("phy0-ap1", "");
    assert_eq!((n, r.unwrap_err().to_string().as_str()), (1, "1 of 2 stations could not be disconnected"));
    let calls = dir.read("calls");
    for (iface, vlan, want) in [
        ("phy0-ap2", "", ERR_GUEST_VLAN),
        ("phy0-ap", "", ERR_GUEST_NOT_SERVED),
        // The guests of one VLAN
        ("phy0-ap1", "77", ERR_GUEST_ELSEWHERE),
        ("phy0-ap2", "7", ERR_GUEST_ELSEWHERE),
        ("phy0-ap2", "777", ERR_GUEST_ELSEWHERE),
    ] {
        let (n, r) = kick(iface, vlan);
        assert!(
            n == 0 && r.as_ref().is_err_and(|e| e.is(want)),
            "{iface} for VLAN {vlan:?}: {r:?}, want {want}"
        );
    }
    let (n, r) = kick("phy0-ap2", "77) reboot;;");
    assert!(n == 0 && r.is_err(), "a bad VLAN was taken");
    let want = r#"call hostapd.phy0-ap1 del_client {"addr":"02:00:00:00:00:0a","reason":3,"deauth":true,"ban_time":0}
call hostapd.phy0-ap1 del_client {"addr":"02:00:00:00:00:0b","reason":3,"deauth":true,"ban_time":0}
"#;
    assert_eq!((calls.as_str(), dir.read("calls").as_str()), (want, want));
    let (n, r) = kick("phy0-ap2", "77");
    assert!(n == 1 && r.is_err());
    dir.write("down", "");
    let (_, r) = kick("phy0-ap1", "");
    assert!(r.is_err_and(|e| !e.is(ERR_GUEST_NOT_SERVED)), "ubus that does not answer is no failure");
}
