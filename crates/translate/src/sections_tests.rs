// SPDX-License-Identifier: GPL-2.0-or-later

//! Which UCI section a WLAN gets when WLANs come, go, change and are renamed.

use super::*;
use crate::duplicate::{winners, WLANKey};
use crate::roam_assist;
use crate::testutil::*;

/// A WLAN with the password "password-one".
fn one(ssid: &str) -> TestWLAN {
    TestWLAN::new(ssid, "wpa2", "password-one")
}

fn scheduled(w: TestWLAN) -> TestWLAN {
    TestWLAN { scheduled: true, ..w }
}

fn opt<'a>(u: &'a UCI, section: &str, name: &str) -> &'a str {
    u.s(&format!("{section}.{name}"))
}

/// An AP interface with the SSID "a" on radio0 and no password.
fn add_open(u: &mut UCI, section: &str) {
    add_iface(u, section, "radio0", "a");
    put(u, [(format!("{section}.encryption"), "none")]);
}

/// Every plan has this checked: Nothing comes up with old settings when the
/// schedule script runs before the plan is applied.
#[track_caller]
fn no_stale_start(u: &UCI, ws: &[TestWLAN], what: &str) {
    let r = plan(&test_cfg(ws), u, &test_features());
    let stale = stale_starts(u, &r.schedules, ws);
    assert!(stale.is_empty(), "{what}: the schedule switches on {stale:?}");
}

// A deleted WLAN moves the later ones down one index, so a new WLAN gets the
// index in the name of a section that another WLAN still has.
#[test]
fn section_of_another_wlan() {
    let (open, wpa) = (TestWLAN::open, TestWLAN::wpa);
    let guest = || TestWLAN {
        vlan: "77",
        isolate: true,
        hidden: true,
        mac: "02:00:00:00:00:01",
        ..TestWLAN::wpa("guest")
    };
    // want: section number -> SSID at the end
    for (name, steps, want) in [
        (
            "password after open",
            vec![vec![wpa("a"), wpa("b")], vec![wpa("b")], vec![open("b"), wpa("c")]],
            vec![("2", "b"), ("2x2", "c")],
        ),
        (
            "open after password",
            vec![vec![wpa("a"), wpa("b")], vec![wpa("b")], vec![wpa("b"), open("c")]],
            vec![("2", "b"), ("2x2", "c")],
        ),
        (
            "plain after guest VLAN",
            vec![vec![wpa("a"), guest()], vec![guest()], vec![guest(), wpa("c")]],
            vec![("2", "guest"), ("2x2", "c")],
        ),
        (
            "guest VLAN after plain",
            vec![vec![wpa("a"), wpa("b")], vec![wpa("b")], vec![wpa("b"), guest()]],
            vec![("2", "b"), ("2x2", "guest")],
        ),
        (
            "three shift at once",
            vec![vec![wpa("a"), wpa("b"), open("c"), guest()], vec![open("b"), wpa("c"), guest(), wpa("d")]],
            vec![("1", ""), ("2", "b"), ("3", "c"), ("4", "guest"), ("4x2", "d")],
        ),
        (
            "rename in the extra section",
            vec![vec![wpa("a"), wpa("b")], vec![wpa("b"), wpa("c")], vec![wpa("b"), open("d")]],
            vec![("2", "b"), ("2x2", "d")],
        ),
        (
            "extra section held too",
            vec![vec![wpa("a"), wpa("b")], vec![wpa("b"), wpa("c")], vec![wpa("b"), open("d"), wpa("c")]],
            vec![("2", "b"), ("2x2", "c"), ("2x3", "d")],
        ),
    ] {
        let mut u = test_uci();
        for (i, ws) in steps.iter().enumerate() {
            step(&mut u, ws).unwrap_or_else(|e| panic!("{name}, step {}: {e}", i + 1));
        }
        for (number, ssid) in want {
            assert_eq!(opt(&u, &format!("wireless.unifi_radio0_{number}"), "ssid"), ssid, "{name}: {number}");
        }
    }
}

// The sequence as first reproduced, with Personal WLANs: "b" lives in
// unifi_radio0_2 (it was index 2, now index 1). One config makes b open and
// adds the password WLAN "c" at index 2.
#[test]
fn section_reuse_open() {
    let mut c = parse_cfg(CFG);
    c.retain(|k, _| !k.starts_with("wireless.") && !k.starts_with("aaa."));
    c.extend(parse_cfg(
        "wireless.1.status=enabled\nwireless.1.ssid=b\nwireless.1.parent=wifi0\nwireless.1.devname=1\nwireless.1.mode=master
aaa.1.status=enabled\naaa.1.ssid=b
wireless.2.status=enabled\nwireless.2.ssid=c\nwireless.2.parent=wifi0\nwireless.2.devname=2\nwireless.2.mode=master
aaa.2.status=enabled\naaa.2.ssid=c\naaa.2.wpa=2\naaa.2.wpa.key.1.mgmt=WPA-PSK\naaa.2.wpa.1.pairwise=CCMP\naaa.2.wpa.psk=password-of-c",
    ));
    let mut u = parse_uci(CUR);
    u.retain(|k, _| !k.starts_with("wireless.ap0"));
    const SECTION: &str = "wireless.unifi_radio0_2";
    add_iface(&mut u, SECTION, "radio0", "b");
    for (o, v) in
        [("encryption", "psk2+ccmp"), ("key", "password-of-b"), ("network", "lan"), ("disabled", "0")]
    {
        put(&mut u, [(format!("{SECTION}.{o}"), v)]);
    }
    replan(&c, &mut u, &Features::default());
    let c_sections: Vec<&str> = u
        .iter()
        .filter(|(k, v)| k.rsplit('.').next() == Some("ssid") && *v == "c")
        .map(|(k, _)| k.trim_end_matches(".ssid"))
        .collect();
    assert_eq!(c_sections, ["wireless.unifi_radio0_2x2"]);
    assert_eq!(opt(&u, c_sections[0], "encryption"), "psk2+ccmp", "password WLAN c is on air open");
    let left = plan(&c, &u, &Features::default()).ops;
    assert!(!left.iter().any(|op| op.key.contains("unifi_radio0")), "second plan: {}", lines(&left));
}

// Two WLANs with one SSID on one radio: One is used, with nothing of the
// other, and which one does not change when the controller renumbers them.
#[test]
fn same_ssid_twice() {
    let a = TestWLAN { vlan: "77", ..one("a") };
    let b = TestWLAN::open("a");
    let eap = TestWLAN::new("a", "eap", "");
    let off = TestWLAN { disabled: true, ..a.clone() };
    let f = test_features();
    for (i, pair) in [[&a, &b], [&off, &a], [&off, &b], [&off, &off], [&eap, &a], [&eap, &b], [&off, &eap]]
        .into_iter()
        .enumerate()
    {
        let ws = pair.map(Clone::clone);
        let mut u = test_uci();
        step(&mut u, &ws).unwrap_or_else(|e| panic!("case {i}: {e}"));
        let [first, second] = ws.clone();
        let left = plan(&test_cfg(&[second, first]), &u, &f).ops;
        assert_eq!(lines(&left), "", "case {i}: renumbering");
        let r = plan(&test_cfg(&ws), &test_uci(), &f);
        assert!(has_note(&r, "same SSID and radio"), "case {i}: {:?}", r.notes);
    }
    // unifi-openwrt 0.5.2 made a section for each of the two: The one that is
    // no longer used must not stay on air.
    let mut u = test_uci();
    add_open(&mut u, "wireless.unifi_radio0_1");
    add_open(&mut u, "wireless.unifi_radio0_2");
    step(&mut u, &[a, b]).unwrap();
}

// Every step of the order, with the better WLAN at the higher index. The last
// two have equal rank, so the lower index stays.
#[test]
fn preferred_wlan() {
    for (name, more, want) in [
        ("wireless status", "wireless.1.status=disabled\naaa.1.wpa.psk=p", "2"),
        ("aaa status", "aaa.1.status=disabled\naaa.1.wpa.psk=p", "2"),
        ("WPA-EAP", "aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-EAP", "2"),
        ("bad PPSK", "aaa.1.wpa.psk=p\naaa.1.wpa.psk_file.status=enabled", "2"),
        ("password", "aaa.2.wpa.psk=p", "2"),
        ("mesh", "wireless.1.vwire=enabled\naaa.1.wpa.psk=p\nwireless.2.status=disabled", "2"),
        ("index", "aaa.1.wpa.psk=p\naaa.2.wpa.psk=q", "1"),
        ("both disabled", "aaa.1.status=disabled\nwireless.2.status=disabled", "1"),
    ] {
        let c = parse_cfg(&format!(
            "wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.2.ssid=a\nwireless.2.parent=wifi0\n{more}"
        ));
        assert_eq!(winner(&c, "a", "wifi0"), want, "{name}");
        let none = Cfg::new();
        let both = (prefer_wlan(&c, &none, "1", "2"), prefer_wlan(&c, &none, "2", "1"));
        assert_eq!(both, (want, want), "{name}: depends on the order asked");
    }
}

// A private key without a VLAN is not supported on a WLAN that has one, so the
// WPA2 WLAN goes first although its index is higher.
#[test]
fn untagged_ppsk_on_a_vlan() {
    let ppsk = TestWLAN { vlan: "77", ..TestWLAN::new("a", "ppsk", "password-one") };
    let mut c = test_cfg(&[ppsk, TestWLAN::new("a", "wpa2", "password-two")]);
    c.remove("aaa.1.wpa.psk_file.1.vlanid");
    assert_eq!(winner(&c, "a", "wifi0"), "2");
    let mut u = test_uci();
    replan(&c, &mut u, &test_features());
    let get = |o| opt(&u, "wireless.unifi_radio0_2", o);
    assert_eq!((get("ssid"), get("key"), get("network")), ("a", "password-two", "lan"));
    assert_ne!(get("disabled"), "1");
}

// An SSID may stand in aaa.N only. Everything that reads one must see it.
#[test]
fn ssid_from_aaa() {
    let mut c = test_cfg(&[TestWLAN::open("a"), TestWLAN::new("a", "wpa2", "password-two")]);
    c.remove("wireless.2.ssid");
    c.extend(map([
        ("wireless.2.btm_disassoc.status", "enabled"),
        ("wireless.2.btm_disassoc.threshold", "-70"),
        ("stamgr.1.radio", "ng"),
        ("stamgr.1.loadbalance.status", "true"),
        ("stamgr.1.loadbalance.maxsta", "20"),
    ]));
    assert_eq!(winner(&c, "a", "wifi0"), "2");
    assert_eq!(roam_assist(&c).get("a|wifi0"), Some(&-70), "roaming threshold");
    c.remove("wireless.1.ssid");
    let mut u = test_uci();
    add_iface(&mut u, "wireless.ap0", "radio0", "a");
    replan(&c, &mut u, &test_features());
    assert_eq!((u.s("wireless.ap0.key"), u.s("wireless.ap0.maxassoc")), ("password-two", "20"));
}

const UNIFI_1: &str = "wireless.unifi_radio0_1";

// Two sections with the SSID and radio of one WLAN, for every mix of on and off,
// with a name before and one after "unifi_" for the one made by hand.
#[test]
fn section_choice() {
    let f = test_features();
    let wpa = one("a");
    let off = TestWLAN { disabled: true, ..wpa.clone() };
    let eap = TestWLAN { sec: "eap", ..wpa.clone() };
    for name in ["wireless.ap0", "wireless.zlocal"] {
        // state: "1" on, "0" off, "" no section (own, then unifi_). want: the
        // same after the plan. managed: The section with the current settings.
        for (i, (wlan, own, unifi, want, managed)) in [
            (&wpa, "1", "", ["1", ""], "own"),     // a
            (&wpa, "1", "0", ["1", "0"], "own"),   // b
            (&wpa, "0", "1", ["0", "1"], "unifi"), // c
            (&wpa, "1", "1", ["0", "1"], "unifi"), // d
            (&wpa, "0", "0", ["", ""], "any"),     // e
            (&off, "1", "", ["0", ""], ""),        // a, WLAN off
            (&off, "1", "0", ["0", "0"], ""),      // b, WLAN off
            (&off, "0", "1", ["0", "0"], ""),      // c, WLAN off
            (&off, "1", "1", ["0", "0"], ""),      // d, WLAN off
            (&off, "0", "0", ["0", "0"], ""),      // e, WLAN off
            (&eap, "1", "1", ["0", "0"], ""),      // d, WLAN left off
        ]
        .into_iter()
        .enumerate()
        {
            let what = format!("{name}, case {i}");
            let mut u = test_uci();
            for (section, on, current) in
                [(name, own, managed == "own"), (UNIFI_1, unifi, managed == "unifi")]
            {
                if on.is_empty() {
                    continue;
                }
                add_iface(&mut u, section, "radio0", "a");
                for (o, v) in [
                    ("encryption", "psk2+ccmp"),
                    // The one in use has the settings of the controller, the other not.
                    ("key", if current { "password-one" } else { "password-old" }),
                    ("network", "lan"),
                    ("uapsd", "0"),
                    ("hostapd_bss_options", "wpa_key_mgmt=WPA-PSK"),
                    ("disabled", if on == "1" { "0" } else { "1" }),
                ] {
                    put(&mut u, [(format!("{section}.{o}"), v)]);
                }
            }
            let ws = [wlan.clone()];
            let c = test_cfg(&ws);
            let r = plan(&c, &u, &f);
            let marks: Vec<&Op> = r.ops.iter().filter(|op| op.key.ends_with(DUPLICATE_OPT)).collect();
            if matches!(managed, "own" | "unifi") {
                for op in &r.ops {
                    let fine = op.key.starts_with("wireless.radio")
                        || marks.contains(&op)
                        || i == 3 && op.key == format!("{name}.disabled");
                    assert!(fine, "{what}: settled AP gets {op}");
                }
            }
            if i < 5 {
                let own = name.trim_start_matches("wireless.");
                let note =
                    format!("{own} (\"a\") has the SSID and radio of the managed section unifi_radio0_1");
                assert_eq!(has_note(&r, &note), i == 3, "{what}: {:?}", r.notes);
            }
            // a and b with ap0 are settled states of earlier versions
            if name == "wireless.ap0" && i < 2 {
                assert!(marks.is_empty(), "{what}: marks a section on a settled AP");
            }
            apply_ops(&mut u, &r.ops);
            if managed == "any" {
                check_air(&u, &ws).unwrap_or_else(|e| panic!("{what}: {e}"));
            } else {
                let on = |s: &str| match (u.s(s), opt(&u, s, "disabled")) {
                    ("", _) => "",
                    (_, "1") => "0",
                    _ => "1",
                };
                assert_eq!([on(name), on(UNIFI_1)], want, "{what}: on air");
            }
            assert_eq!(lines(&plan(&c, &u, &f).ops), "", "{what}: second plan");
        }
    }
}

// "disabled" of a scheduled WLAN is the work of the schedule: It must not move
// the WLAN to another section.
#[test]
fn section_choice_scheduled() {
    let c = test_cfg(&[scheduled(one("a"))]);
    for (managed, other) in [("wireless.ap0", UNIFI_1), (UNIFI_1, "wireless.zlocal")] {
        for off in ["0", "1"] {
            let mut u = test_uci();
            add_iface(&mut u, managed, "radio0", "a");
            add_iface(&mut u, other, "radio0", "a");
            put(&mut u, [(format!("{managed}.disabled"), off)]);
            let r = plan(&c, &u, &test_features());
            let on: Vec<String> = r.schedules.iter().map(|s| format!("wireless.{}", s.section)).collect();
            assert_eq!(on, [managed], "disabled {off}");
        }
    }
}

// Of two sections made by hand with the SSID of a WLAN one is used. The other
// is disabled, not deleted, and the plan names it.
#[test]
fn own_sections_with_a_managed_ssid() {
    let mut u = test_uci();
    add_open(&mut u, "wireless.ap0");
    add_open(&mut u, "wireless.ap1");
    let ws = [one("a")];
    let r = plan(&test_cfg(&ws), &u, &test_features());
    let ap1: Vec<&Op> = r.ops.iter().filter(|op| op.key.starts_with("wireless.ap1")).collect();
    let want = [Op::set("wireless.ap1.disabled", "1", ""), Op::set("wireless.ap1.uow_duplicate", "1", "")];
    assert_eq!(ap1, [&want[0], &want[1]], "changes more than disabled and the mark");
    assert!(has_note(&r, "ap1 (\"a\") has the SSID and radio of the managed section ap0"), "{:?}", r.notes);
    step(&mut u, &ws).unwrap();
}

// A section that lost to another one has old settings. While the other one is
// there it must not come back, whatever the controller or the user switches.
#[test]
fn duplicate_stays_off() {
    let wpa = one("a");
    let off = TestWLAN { disabled: true, ..wpa.clone() };
    let eap = TestWLAN { sec: "eap", ..wpa.clone() };
    let sched = scheduled(wpa.clone());
    for (name, winner, loser, loser_off) in [
        ("unifi_ wins over ap0", UNIFI_1, "wireless.ap0", "0"),
        ("unifi_ wins over ap0, off", UNIFI_1, "wireless.ap0", "1"),
        ("unifi_ wins over zlocal", UNIFI_1, "wireless.zlocal", "0"),
        ("zlocal wins over unifi_, off", "wireless.zlocal", UNIFI_1, "1"),
    ] {
        let mut settled = test_uci();
        add_open(&mut settled, winner);
        add_open(&mut settled, loser);
        put(&mut settled, [(format!("{loser}.disabled"), loser_off)]);
        step(&mut settled, std::slice::from_ref(&wpa)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let off_now = [winner, loser].map(|s| opt(&settled, s, "disabled") == "1");
        assert_eq!(off_now, [false, true], "{name}: wrong winner");
        // hand: what the user sets "disabled" of the winner and the loser to
        for (what, steps, hand) in [
            ("schedule on", vec![&sched, &wpa], None),
            ("off, then schedule", vec![&off, &sched, &off, &wpa], None),
            ("left off, then schedule", vec![&eap, &sched], None),
            ("loser switched on", vec![&wpa, &sched], Some((None, "0"))),
            ("both switched by hand", vec![&wpa, &sched], Some((Some("1"), "0"))),
            ("both switched, scheduled", vec![&sched, &wpa], Some((Some("1"), "0"))),
        ] {
            let mut u = settled.clone();
            if let Some((win, lose)) = hand {
                put(&mut u, [(format!("{loser}.disabled"), lose)]);
                if let Some(win) = win {
                    put(&mut u, [(format!("{winner}.disabled"), win)]);
                }
            }
            for (i, w) in steps.into_iter().enumerate() {
                let what = format!("{name}, {what}, step {i}");
                let ws = [w.clone()];
                no_stale_start(&u, &ws, &what);
                step(&mut u, &ws).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(opt(&u, loser, "disabled"), "1", "{what}: the duplicate is back");
                if w.scheduled {
                    put(&mut u, [(format!("{winner}.disabled"), "1")]); // outside the window
                    let left = plan(&test_cfg(&ws), &u, &test_features()).ops;
                    assert_eq!(lines(&left), "", "{what}: outside the window");
                }
            }
        }
        // Without the winner the duplicate is the only one: It is used again,
        // with the settings of the controller and without the mark.
        let mut u = settled;
        apply_ops(&mut u, &[Op::del(winner, "")]);
        step(&mut u, std::slice::from_ref(&wpa)).unwrap_or_else(|e| panic!("{name}, winner deleted: {e}"));
        assert_eq!(u.get(&format!("{loser}.{DUPLICATE_OPT}")), None, "{name}, winner deleted");
        assert_ne!(opt(&u, loser, "disabled"), "1", "{name}, winner deleted");
    }
}

// A new WLAN does not take the section of a duplicate either: With a schedule
// that section would come up with the SSID and the old settings it has.
#[test]
fn new_wlan_beside_a_duplicate() {
    let mut u = test_uci();
    add_open(&mut u, "wireless.ap0");
    add_open(&mut u, "wireless.unifi_radio0_2");
    put(&mut u, [("wireless.unifi_radio0_2.disabled", "1")]);
    let mut ws = [one("a"), scheduled(TestWLAN::new("b", "wpa2", "password-two"))];
    no_stale_start(&u, &ws, "b");
    step(&mut u, &ws).unwrap();
    assert_eq!(u.s("wireless.unifi_radio0_2x2.ssid"), "b");
    // Nor an extra section that is left over from another WLAN.
    put(&mut u, [("wireless.unifi_radio0_2x2.disabled", "1")]);
    ws[1].ssid = "c".into();
    no_stale_start(&u, &ws, "c");
    step(&mut u, &ws).unwrap();
}

// A renamed or new WLAN takes the switched-off section of its own number, also
// with a schedule, and an extra section left by another WLAN when it has none.
#[test]
fn old_section_reused() {
    for (name, ws, want) in [
        ("own number, scheduled", vec![scheduled(one("new"))], UNIFI_1),
        ("extra, no schedule", vec![one("b"), one("new")], "wireless.unifi_radio0_2x2"),
    ] {
        let mut u = test_uci();
        for (number, ssid) in [("1", "old"), ("2", "b"), ("2x2", "old")] {
            let section = format!("wireless.unifi_radio0_{number}");
            add_iface(&mut u, &section, "radio0", ssid);
            put(&mut u, [(format!("{section}.disabled"), "1")]);
        }
        step(&mut u, &ws).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(opt(&u, want, "ssid"), "new", "{name}");
    }
}

// A scheduled WLAN that is renamed while it is off, and whose section number
// another WLAN holds, gets another section each time. The old one goes.
#[test]
fn scheduled_renames() {
    let mut u = test_uci();
    const BASE: &str = "wireless.unifi_radio0_2";
    add_iface(&mut u, BASE, "radio0", "b");
    for (ssid, number, old) in [("c", 2, 3), ("d", 3, 2), ("e", 2, 3)] {
        step(&mut u, &[TestWLAN::open("b"), scheduled(one(ssid))]).unwrap_or_else(|e| panic!("{ssid}: {e}"));
        let section = format!("{BASE}x{number}");
        assert_eq!((opt(&u, &section, "ssid"), u.s(&format!("{BASE}x{old}"))), (ssid, ""));
        put(&mut u, [(format!("{section}.disabled"), "1")]); // outside the window
    }
}

// The sections of a deleted WLAN go with everything in them, those of its
// private keys too, and nothing else is written to them. Neither a section that
// the user made nor one of a WLAN that is only off is deleted.
#[test]
fn deleted_wlan() {
    const OWN: &str = "wireless.unifi_radio0_2";
    let f = test_features();
    let home = || TestWLAN::wpa("home");
    let gone = || TestWLAN::wpa("gone");
    let eap = TestWLAN { sec: "eap", ..gone() };
    for (name, w) in [
        ("password", gone()),
        ("private keys", TestWLAN { sec: "ppsk", ..gone() }),
        ("VLAN", TestWLAN { vlan: "77", ..gone() }),
        ("off", TestWLAN { disabled: true, ..gone() }),
        ("schedule", scheduled(gone())),
    ] {
        let mut u = test_uci();
        let both = [home(), w];
        step(&mut u, &both).unwrap_or_else(|e| panic!("{name}: {e}"));
        put(&mut u, [(format!("{OWN}.disabled"), "1"), (format!("{OWN}.maxassoc"), "9")]);
        let r = plan(&test_cfg(&both), &u, &f);
        assert_eq!(op(&r, OWN), None, "{name}: deleted while the controller lists it");
        for op in plan(&test_cfg(&[home()]), &u, &f).ops {
            assert!(!op.key.starts_with(&format!("{OWN}.")), "{name}: {op} in a section that goes");
            assert!(!op.to_string().contains(&both[1].key), "{name}: secret leaked: {op}");
        }
        step(&mut u, &[home()]).unwrap_or_else(|e| panic!("{name}: {e}"));
        let left = u.keys().find(|k| k.starts_with(OWN) || k.starts_with("wireless.uowppsk_"));
        assert_eq!(left, None, "{name}: left behind");
        step(&mut u, &both).unwrap_or_else(|e| panic!("{name}, the WLAN comes back: {e}"));
    }

    // listed, but it cannot be set up
    let mut u = test_uci();
    step(&mut u, &[home(), gone()]).unwrap();
    replan(&test_cfg(&[home(), eap]), &mut u, &f);
    assert_eq!((opt(&u, OWN, "ssid"), opt(&u, OWN, "disabled")), ("gone", "1"), "unsupported security");

    // not made by the daemon
    for section in [
        "wireless.ap0",
        "wireless.unifi_guest",
        "wireless.unifi_radio0_2b",
        "wireless.unifi_radio1_2",
        "wireless.@wifi-iface[0]",
    ] {
        let mut u = test_uci();
        add_iface(&mut u, section, "radio0", "gone");
        put(&mut u, [(format!("{section}.key"), "password-old")]);
        step(&mut u, &[home()]).unwrap();
        let opts = (opt(&u, section, "key"), opt(&u, section, "disabled"));
        assert_eq!(opts, ("password-old", "1"), "{section}");
    }
}

// A radio is away, or the radios could not be read. The reported names are
// positions, so without radio0 the WLANs of wifi0 go to radio1. No section of a
// WLAN that is still listed is deleted, and one of a deleted WLAN goes when its
// radio is back.
#[test]
fn deleted_wlan_radio_away() {
    let wpa = |ssid, radio| TestWLAN { radio, ..TestWLAN::wpa(ssid) };
    let all = test_features();
    let without0 = Features {
        phys: Some(map([("wifi0", "5g")])),
        sections: map([("wifi0", "radio1")]),
        ..test_features()
    };
    let unread = Features { phys: None, sections: BTreeMap::new(), ..test_features() };
    let three = Features {
        phys: Some(map([("wifi0", "2g"), ("wifi1", "5g"), ("wifi2", "5g")])),
        sections: map([("wifi0", "radio0"), ("wifi1", "radio1"), ("wifi2", "radio2")]),
        ..test_features()
    };
    let ws = vec![wpa("O1", 0), wpa("O1", 1), wpa("O2", 0), wpa("O3", 1)];
    let homes = vec![wpa("home", 1), wpa("home", 2)];
    for (name, all, now, before, later, section, goes) in [
        ("radio0 off, listed for it", &all, &without0, &ws[..], &ws[..], "wireless.unifi_radio0_3", false),
        ("radio0 off, listed for the other", &all, &without0, &ws, &ws, "wireless.unifi_radio1_4", false),
        ("radio0 off, deleted meanwhile", &all, &without0, &ws, &ws[..2], "wireless.unifi_radio0_3", true),
        ("two 5 GHz radios, not read", &three, &unread, &homes, &homes, "wireless.unifi_radio2_2", false),
    ] {
        let mut u = test_uci();
        put(&mut u, [("wireless.radio2", "wifi-device"), ("wireless.radio2.band", "5g")]);
        let step = |u: &mut UCI, ws: &[TestWLAN], f: &Features| {
            let mut c = test_cfg(ws);
            put(
                &mut c,
                [("radio.3.phyname", "wifi2"), ("radio.3.ieee_mode", "11naht80"), ("radio.3.channel", "149")],
            );
            replan(&c, u, f);
        };
        step(&mut u, before, all);
        let key = opt(&u, section, "key").to_string();
        assert_ne!(key, "", "{name}: no {section}");
        put(&mut u, [(format!("{section}.local"), "kept")]);
        step(&mut u, later, now);
        let opts = ["key", "local", "disabled"].map(|o| opt(&u, section, o));
        assert_eq!(opts, [&key, "kept", "1"], "{name}: while the radio is not reported");
        step(&mut u, later, all);
        if goes {
            assert_eq!(u.s(section), "", "{name}: still there when the radio is back");
        } else {
            assert_eq!(opt(&u, section, "local"), "kept", "{name}: when the radio is back");
            assert_ne!(opt(&u, section, "disabled"), "1", "{name}: when the radio is back");
        }
    }
}

// Deleting a section gives those without a name behind it other numbers.
#[test]
fn deleted_after_unnamed() {
    let mut u = test_uci();
    add_iface(&mut u, UNIFI_1, "radio0", "gone");
    add_iface(&mut u, "wireless.@wifi-iface[1]", "radio0", "home");
    let c = test_cfg(&[TestWLAN { isolate: true, ..TestWLAN::open("home") }]);
    let ops = plan(&c, &u, &test_features()).ops;
    let deleted = ops.iter().position(|op| op.is_del() && op.key == UNIFI_1).expect("not deleted");
    let after = ops[deleted..].iter().find(|op| op.key.contains("@wifi-iface["));
    assert_eq!(after, None, "after the deletion");
}

// For a WLAN that is off, in either status or for its security, the section is
// the first by name, not the one that is on.
#[test]
fn section_choice_off() {
    for (key, v) in
        [("wireless.1.status", "disabled"), ("aaa.1.status", "disabled"), ("aaa.1.wpa.key.1.mgmt", "WPA-EAP")]
    {
        let mut u = test_uci();
        add_open(&mut u, "wireless.ap0");
        add_open(&mut u, UNIFI_1);
        put(&mut u, [("wireless.ap0.disabled", "1")]);
        let mut c = test_cfg(&[one("a")]);
        put(&mut c, [(key, v)]);
        replan(&c, &mut u, &test_features());
        let state = |s: &str| (opt(&u, s, "disabled"), opt(&u, s, DUPLICATE_OPT));
        assert_eq!((state("wireless.ap0"), state(UNIFI_1)), (("1", ""), ("1", "1")), "{key}={v}");
        assert_eq!(lines(&plan(&c, &u, &test_features()).ops), "", "{key}={v}: second plan");
    }
}

#[test]
fn winners_without_an_ssid() {
    let c = parse_cfg("wireless.1.parent=wifi0\nwireless.2.parent=wifi0\nwireless.2.ssid=a\n");
    let key = WLANKey { ssid: "a".into(), radio: "wifi0".into() };
    assert_eq!(winners(&c), [("2".to_string(), key)].into());
}

const SSIDS: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

fn random_wlan(r: &mut Rand, radios: usize) -> TestWLAN {
    let mut w = TestWLAN { ssid: r.pick(&SSIDS).into(), radio: r.below(radios), ..TestWLAN::default() };
    change_wlan(r, &mut w);
    w
}

fn change_wlan(r: &mut Rand, w: &mut TestWLAN) {
    w.sec = r.pick(&["open", "open", "wpa2", "wpa2", "wpa3", "wpa3", "mixed", "ppsk", "eap"]);
    w.key = format!("password-{}", r.below(1000));
    w.vlan = r.pick(&["", "", "77", "88"]);
    w.mac = r.pick(&["", "", "", "02:00:00:00:00:01"]);
    (w.isolate, w.hidden, w.disabled) = (r.one_in(3), r.one_in(4), r.one_in(6));
    w.scheduled = r.one_in(6);
}

/// Makes one to three changes in the controller. SSIDs may repeat.
fn random_edit(r: &mut Rand, ws: &mut Vec<TestWLAN>, radios: usize) {
    for _ in 0..=r.below(3) {
        let i = r.below(ws.len());
        match r.below(5) {
            0 if ws.len() > 1 => {
                ws.remove(i);
            }
            0 | 1 if ws.len() < 5 => ws.push(random_wlan(r, radios)),
            2 => ws[i].ssid = r.pick(&SSIDS).into(),
            3 => ws[i].disabled = !ws[i].disabled,
            _ => change_wlan(r, &mut ws[i]),
        }
    }
}

// Whatever the controller sends in a row, after every plan each WLAN on air has
// its own settings. OXIDAIR_SECTION_SEQUENCES sets the number of sequences.
#[test]
fn sections_random() {
    let sequences =
        std::env::var("OXIDAIR_SECTION_SEQUENCES").ok().and_then(|n| n.parse().ok()).unwrap_or(1000);
    in_parts(0..sequences, random_sequences);
}

fn random_sequences(seeds: std::ops::Range<u64>) {
    let f = test_features();
    for seed in seeds {
        let mut r = Rand(seed);
        let radios = r.pick(&[1, 2]);
        let mut u = test_uci();
        if r.one_in(3) {
            // the user's own interface
            let s = r.pick(&["wireless.ap0", "wireless.zlocal"]);
            add_iface(&mut u, s, "radio0", "a");
            put(&mut u, [(format!("{s}.encryption"), "psk2"), (format!("{s}.key"), "password-old")]);
            if r.one_in(2) {
                // a stale one beside it
                add_open(&mut u, "wireless.unifi_radio0_2");
                put(&mut u, [("wireless.unifi_radio0_2.disabled", "1")]);
            }
        }
        let mut ws = vec![random_wlan(&mut r, radios)];
        let mut log = vec![format!("seed {seed}")];
        // set up by the last plan: security and key
        let mut ready: BTreeMap<WlanID, (&str, String)> = BTreeMap::new();
        for _ in 0..6 {
            random_edit(&mut r, &mut ws, radios);
            log.push(format!("{ws:?}"));
            if r.one_in(4) {
                // the user adds or changes an interface by hand
                let s = format!("wireless.{}", r.pick(&["ap1", "wifinet1", "zlocal"]));
                let ssid = ws[r.below(ws.len())].ssid.clone();
                let device = format!("radio{}", r.below(radios));
                add_iface(&mut u, &s, &device, &ssid);
                put(
                    &mut u,
                    [
                        (format!("{s}.key"), "password-old"),
                        (format!("{s}.encryption"), r.pick(&["none", "psk2"])),
                        (format!("{s}.disabled"), bool_str(r.one_in(4))),
                    ],
                );
                log.push(format!("by hand: {s} {ssid:?} on {device}"));
                ready.clear();
            }
            // A WLAN that was set up and keeps its security must not come up
            // with other security when the schedule script runs.
            let c = test_cfg(&ws);
            let want: BTreeMap<WlanID, (&str, String)> =
                wanted_wlans(&ws).into_iter().map(|(k, w)| (k, (w.sec, w.key.clone()))).collect();
            for (k, s) in stale_starts(&u, &plan(&c, &u, &f).schedules, &ws) {
                let same = ready.get(&k).is_some_and(|old| Some(old) == want.get(&k));
                assert!(!same, "the schedule switches on {s} with old settings\n{log:#?}");
            }
            ready = want;
            step(&mut u, &ws).unwrap_or_else(|e| panic!("{e}\n{log:#?}"));
            // The schedule script switches its sections: Nothing to plan.
            for s in plan(&c, &u, &f).schedules {
                put(&mut u, [(format!("wireless.{}.disabled", s.section), bool_str(r.one_in(2)))]);
            }
            assert_eq!(lines(&plan(&c, &u, &f).ops), "", "after the schedule\n{log:#?}");
            check_air(&u, &ws).unwrap_or_else(|e| panic!("after the schedule: {e}\n{log:#?}"));
        }
    }
}

#[test]
fn bridge_isolation() {
    let mut u = test_uci();
    let apply = |u: &mut UCI, isolate: bool| {
        let wlan = |radio| TestWLAN { radio, isolate, ..TestWLAN::open("Test") };
        let c = test_cfg(&[wlan(0), wlan(1)]);
        replan(&c, u, &test_features());
        assert_eq!(lines(&plan(&c, u, &test_features()).ops), "", "did not settle");
    };
    const FIRST: &str = UNIFI_1;
    const SECOND: &str = "wireless.unifi_radio1_2";
    apply(&mut u, false);
    let first = format!("{FIRST}.bridge_isolate");
    assert_eq!(u.get(&first), None, "unisolated WLAN changed bridge policy");
    put(&mut u, [(format!("{SECOND}.bridge_isolate"), "1")]);
    apply(&mut u, true);
    for s in [FIRST, SECOND] {
        assert_eq!((opt(&u, s, "isolate"), opt(&u, s, "bridge_isolate")), ("1", "1"), "{s}");
    }
    apply(&mut u, false);
    assert_eq!((u.s(&first), opt(&u, FIRST, "uow_bridge_isolate")), ("", ""));
    assert_eq!(opt(&u, SECOND, "bridge_isolate"), "1", "failed to restore local bridge policy");
}
