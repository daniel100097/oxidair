// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::type_complexity, clippy::format_push_string, reason = "tables of cases")]

use super::*;
use crate::guest_testutil::*;

fn vap(ssid: &str, device: &str) -> VAP {
    VAP { ssid: ssid.into(), device: device.into(), ..VAP::default() }
}

pub(crate) fn test_phys() -> BTreeMap<String, String> {
    [("radio0", "phy0"), ("radio1", "phy1")].map(|(d, p)| (d.into(), p.into())).into()
}

pub(crate) fn test_guest() -> Vec<VAP> {
    vec![vap("Guest", "radio0")]
}

/// Builds a reading. A section is "<name> <device> <ssid> <interface> [<ssid on
/// the air>]": "-" for one that netifd has not named, "off" for a disabled one,
/// "off:<interface>" while netifd still has it. UCI does not have a section
/// "gone:<name>".
pub(crate) fn wifi_state(extra: &str, secs: &[&str]) -> WifiState {
    let mut uci = format!("wireless.radio0=wifi-device\nwireless.radio1=wifi-device\n{extra}");
    let (mut ids, mut ifs) = (String::new(), [Vec::new(), Vec::new()]);
    for (n, s) in secs.iter().enumerate() {
        let f: Vec<&str> = s.split_whitespace().collect();
        let (sec, device, ssid, iface) = (f[0], f[1], f[2], f[3]);
        let gone = sec.strip_prefix("gone:");
        let mut id = gone.unwrap_or(sec).to_string();
        if id.starts_with('@') {
            id = format!("cfg{n:02}3579"); // as uci -X and netifd have it
        }
        let mut name = iface;
        if gone.is_none() {
            ids += &format!("{id}\n");
            let quoted = ssid.replace('\'', r"'\''");
            uci += &format!("wireless.{sec}=wifi-iface\nwireless.{sec}.device='{device}'\nwireless.{sec}.mode='ap'\nwireless.{sec}.ssid='{quoted}'\n");
            if let Some(rest) = iface.strip_prefix("off") {
                uci += &format!("wireless.{sec}.disabled='1'\n");
                if rest.is_empty() {
                    continue;
                }
                name = rest;
            }
            name = name.trim_matches([':', '-']);
        }
        let on_air = f.get(4).unwrap_or(&ssid);
        ifs[usize::from(device == "radio1")]
            .push(json::json!({"section": id, "ifname": name, "config": {"mode": "ap", "ssid": on_air}}));
    }
    let status = json::json!({"radio0": {"interfaces": ifs[0]}, "radio1": {"interfaces": ifs[1]}});
    WifiState::parse(&format!("{uci}=== ids\n{ids}=== status\n{status}")).unwrap()
}

/// phy0-ap0 to phy0-ap15 without those left out.
fn numbered(without: &[u32]) -> Vec<String> {
    uniq((0..MAX_APS).filter(|i| !without.contains(i)).map(|i| format!("phy0-ap{i}")).collect())
}

#[test]
fn guest_ifnames() {
    let guest = test_guest();
    let sched = vec![VAP { scheduled: true, ..vap("Guest", "radio0") }];
    let joe = vec![vap("Joe's", "radio0")];
    let v = names;
    let no = Vec::new;
    let cases: Vec<(&str, &[&str], &[VAP], Vec<String>, Vec<String>, bool)> = vec![
        (
            "on the air",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap1"]),
            no(),
            true,
        ),
        (
            "on one of two radios",
            &["g radio0 Guest phy0-ap0", "h radio1 Guest phy1-ap0"],
            &guest,
            v(&["phy0-ap0"]),
            no(),
            true,
        ),
        (
            "two sections",
            &["g radio0 Guest phy0-ap0", "h radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap0", "phy0-ap1"]),
            no(),
            true,
        ),
        (
            "no name yet",
            &["a radio0 Home phy0-ap0", "g radio0 Guest -"],
            &guest,
            no(),
            v(&["phy0-ap1"]),
            false,
        ),
        (
            "its name is still an ordinary one's",
            &["g radio0 Guest -", "a radio0 Home phy0-ap0"],
            &guest,
            no(),
            numbered(&[0]),
            false,
        ),
        ("switched off", &["a radio0 Home phy0-ap0", "g radio0 Guest off"], &guest, no(), no(), true),
        (
            "off by its schedule",
            &["a radio0 Home phy0-ap0", "g radio0 Guest off"],
            &sched,
            no(),
            v(&["phy0-ap1"]),
            true,
        ),
        (
            "off by its schedule, an ordinary one has its name",
            &["g radio0 Guest off", "a radio0 Home phy0-ap0"],
            &sched,
            no(),
            no(),
            true,
        ),
        ("no guest WLAN", &["a radio0 Home phy0-ap0"], &[], no(), no(), true),
        // the first one has gone, the others still have the old names
        (
            "old names",
            &["a radio0 Home off", "g radio0 Guest phy0-ap1", "b radio0 IoT phy0-ap2"],
            &guest,
            v(&["phy0-ap1"]),
            v(&["phy0-ap0"]),
            false,
        ),
        (
            "still on the air under the old SSID",
            &["g radio0 IoT phy0-ap0 Guest"],
            &guest,
            v(&["phy0-ap0"]),
            no(),
            false,
        ),
        (
            "old name of a guest WLAN",
            &["a radio0 Home off", "g radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap1"]),
            v(&["phy0-ap0"]),
            false,
        ),
        // UCI has lost the section, netifd has not
        (
            "section gone",
            &["a radio0 Home phy0-ap0", "gone:g radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap1"]),
            no(),
            false,
        ),
        ("section gone on another radio", &["gone:g radio1 Guest phy1-ap0"], &guest, no(), no(), false),
        // the first section without a name was deleted by hand: The numbers of
        // the others are now those of other interfaces
        (
            "an ordinary one has a guest's number",
            &["@wifi-iface[0] radio0 Guest phy0-ap0 Home", "gone:cfg093579 radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap1"]),
            no(),
            false,
        ),
        (
            "an ordinary one's section gone",
            &["gone:a radio0 Home phy0-ap0", "g radio0 Guest off"],
            &sched,
            no(),
            numbered(&[0]),
            false,
        ),
        // plan deleted it with its WLAN: The guest WLAN gets its name
        (
            "a deleted WLAN is still on the air",
            &["gone:unifi_radio0_1 radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            &guest,
            v(&["phy0-ap1"]),
            v(&["phy0-ap0"]),
            false,
        ),
        // the section number plan would take for the guest WLAN
        (
            "an ordinary one in a guest's section",
            &["unifi_radio0_2 radio0 IoT phy0-ap0"],
            &guest,
            no(),
            no(),
            true,
        ),
        ("an apostrophe", &["unifi_radio0_7 radio0 Joe's phy0-ap0"], &joe, v(&["phy0-ap0"]), no(), true),
        (
            "without a section name",
            &["@wifi-iface[0] radio0 Home off", "@wifi-iface[1] radio0 Guest phy0-ap0"],
            &guest,
            v(&["phy0-ap0"]),
            no(),
            true,
        ),
    ];
    for (name, secs, guests, live, foreseen, settled) in cases {
        let got = wifi_state("", secs).guest_ifnames(guests, &test_phys());
        assert_eq!(got, GuestNames { live, foreseen, settled }, "{name}");
    }
    // the sections of a radio that is off never get a name
    let st = wifi_state("wireless.radio0.disabled='1'\n", &["a radio0 Home -"]);
    assert!(st.guest_ifnames(&[], &test_phys()).settled, "waits for a radio that is off");
}

fn op(key: &str, value: &str) -> Op {
    Op::set(format!("wireless.{key}"), value, "")
}
fn deleted(sec: &str) -> Op {
    Op::del(format!("wireless.{sec}"), "")
}

// The names that guest WLANs get by an apply.
#[test]
fn guest_ifnames_after() {
    let add = |more: Vec<Op>| {
        let mut ops =
            vec![op("g", "wifi-iface"), op("g.device", "radio0"), op("g.mode", "ap"), op("g.ssid", "Guest")];
        ops.extend(more);
        ops
    };
    let v = names;
    let cases: Vec<(&str, &str, &[&str], Vec<Op>, Vec<String>)> = vec![
        (
            "a new one",
            "",
            &["a radio0 Home phy0-ap0", "c radio1 Home phy1-ap0"],
            add(vec![]),
            v(&["phy0-ap1"]),
        ),
        ("the first WLAN of the radio", "", &[], add(vec![]), v(&["phy0-ap0"])),
        (
            "in place of an ordinary one",
            "",
            &["a radio0 Home phy0-ap0", "b radio0 IoT phy0-ap1"],
            add(vec![op("b.disabled", "1")]),
            v(&["phy0-ap1"]),
        ),
        (
            "on before an ordinary one",
            "",
            &["g radio0 Guest off", "b radio0 IoT phy0-ap0"],
            vec![op("g.disabled", "0")],
            v(&["phy0-ap0"]),
        ),
        (
            "an ordinary one before it goes",
            "",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            vec![op("a.disabled", "1")],
            v(&["phy0-ap0"]),
        ),
        (
            "an ordinary one before it is deleted",
            "",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            vec![deleted("a")],
            v(&["phy0-ap0"]),
        ),
        ("deleted", "", &["g radio0 Guest phy0-ap0"], vec![deleted("g")], v(&[])),
        (
            "nothing moves",
            "",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            vec![op("a.isolate", "1")],
            v(&["phy0-ap1"]),
        ),
        ("switched off", "", &["g radio0 Guest phy0-ap0"], vec![op("g.disabled", "1")], v(&[])),
        (
            "an ordinary one takes the new SSID",
            "",
            &["g radio0 IoT phy0-ap0"],
            vec![op("g.ssid", "Guest")],
            v(&["phy0-ap0"]),
        ),
        ("names given in another way", "", &["a radio0 Home phy0-ap5"], add(vec![]), numbered(&[5])),
        (
            "behind the VAP for mesh children, 24.10",
            "wireless.m.ifname='uowmesh0'\n",
            &["a radio0 Home phy0-ap0", "m radio0 vwire-1 uowmesh0"],
            add(vec![]),
            v(&["phy0-ap1"]),
        ),
        (
            "behind an OWE pair",
            "wireless.a.encryption='owe'\nwireless.a.owe_transition='1'\nuow.counts_named=1\n",
            &["a radio0 Home phy0-ap0"],
            add(vec![]),
            v(&["phy0-ap2"]),
        ),
        (
            "the same, 25.12",
            "wireless.m.ifname='uowmesh0'\nuow.counts_named=1\n",
            &["a radio0 Home phy0-ap0", "m radio0 vwire-1 uowmesh0"],
            add(vec![]),
            v(&["phy0-ap2"]),
        ),
        (
            "the section gets a new SSID and a name of its own",
            "",
            &["g radio0 Home phy0-ap0"],
            vec![op("g.ssid", "Guest"), op("g.ifname", "wlan-uow0")],
            v(&["phy0-ap0", "wlan-uow0"]),
        ),
        (
            "a name of its own",
            "",
            &["a radio0 Home phy0-ap0"],
            add(vec![op("g.ifname", "guest0")]),
            v(&["guest0"]),
        ),
        (
            "one without a section name ahead of it is switched on",
            "",
            &["@wifi-iface[0] radio0 Home off", "g radio0 Guest phy0-ap0"],
            vec![op("@wifi-iface[0].disabled", "0")],
            v(&["phy0-ap1"]),
        ),
        (
            "left off, its section number is an ordinary one's",
            "",
            &["unifi_radio0_2 radio0 IoT phy0-ap0"],
            vec![],
            v(&[]),
        ),
        ("radio 1 of a wiphy", "wireless.radio0.radio='1'\n", &[], add(vec![]), v(&["phy0.1-ap0"])),
    ];
    for (name, extra, secs, ops, want) in cases {
        let got = wifi_state(extra, secs).guest_ifnames_after(&ops, &test_guest(), &test_phys());
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn named_without_a_phy() {
    let st = wifi_state("wireless.g.ifname='wlan-uow0'\n", &["g radio0 Guest off"]);
    let guests = [VAP { scheduled: true, ..vap("Guest", "radio0") }];
    let none = BTreeMap::new();
    assert_eq!(st.guest_ifnames_after(&[], &guests, &none), ["wlan-uow0"], "before apply");
    assert_eq!(st.guest_ifnames(&guests, &none).foreseen, ["wlan-uow0"], "while off");
}

// The guest WLANs that have to stay off when the rules cannot be loaded.
#[test]
fn uncovered() {
    let guests = [vap("Guest", "radio0"), VAP { scheduled: true, ..vap("Guest2", "radio0") }];
    let cases: Vec<(&str, &[&str], Vec<Op>, &[&str], &[&str])> = vec![
        ("new", &["a radio0 Home phy0-ap0", "g radio0 Guest off"], vec![op("g.disabled", "0")], &[], &["g"]),
        (
            "its name is covered",
            &["a radio0 Home phy0-ap0", "g radio0 Guest off"],
            vec![op("g.disabled", "0")],
            &["phy0-ap1"],
            &[],
        ),
        ("keeps its name", &["g radio0 Guest phy0-ap0"], vec![op("g.isolate", "1")], &[], &[]),
        (
            "gets another name",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            vec![op("a.disabled", "1")],
            &["phy0-ap1"],
            &["g"],
        ),
        (
            "explicit name on a radio with other numbering",
            &["g radio0 Guest phy0-ap5"],
            vec![op("g.ifname", "wlan-uow0")],
            &["phy0-ap5"],
            &["g"],
        ),
        (
            "gets the name of a deleted one",
            &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1"],
            vec![deleted("a")],
            &["phy0-ap1"],
            &["g"],
        ),
        ("off by its schedule", &["h radio0 Guest2 off"], vec![], &[], &["h"]),
        (
            "the first stays off, the second keeps its name",
            &["g radio0 Guest off", "h radio0 Guest2 phy0-ap0"],
            vec![op("g.disabled", "0")],
            &[],
            &["g"],
        ),
        ("an ordinary one", &["a radio0 Home off"], vec![op("a.disabled", "0")], &[], &[]),
    ];
    for (name, secs, ops, covered, want) in cases {
        let got = wifi_state("", secs).uncovered(&ops, &guests, &test_phys(), &names(covered));
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn bad_state() {
    for bad in [
        "",
        "wireless.g=wifi-iface\n",
        "=== ids\n=== status\nCommand failed",
        "wireless.g=wifi-iface\n=== ids\n=== status\n{}",
    ] {
        assert!(WifiState::parse(bad).is_err(), "{bad:?} was taken");
    }
    let status = |js: &str| WifiState::parse(&format!("=== ids\n=== status\n{js}"));
    for bad in [
        "[]",
        "1",
        r#"{"radio0":1}"#,
        r#"{"radio0":{"interfaces":{}}}"#,
        r#"{"radio0":{"interfaces":[{"ifname":1}]}}"#,
        r#"{"radio0":{"pending":"x"}}"#,
    ] {
        assert!(status(bad).is_err(), "{bad} was taken");
    }
    for none in ["{}", "null"] {
        assert!(status(none).unwrap().no_radios());
    }
    assert!(!status(r#"{"radio0":{"interfaces":[null,{"config":null}],"pending":null},"radio1":null}"#)
        .unwrap()
        .no_radios());
}

// The wireless uplink is known by its section, not by its mode alone: A client
// interface of the user's own is no uplink of the AP.
#[test]
fn station() {
    for (section, want) in [("unifi_mesh", "phy1-sta0"), ("wwan", "")] {
        let w = WifiState::parse(&format!(
            r#"wireless.{section}=wifi-iface
=== ids
{section}
=== status
{{"radio1":{{"interfaces":[{{"section":"{section}","ifname":"phy1-sta0","config":{{"mode":"sta","ssid":"x"}}}}]}}}}"#
        ));
        assert_eq!(w.unwrap().station(), want, "{section}");
    }
}

// The names change in one transaction, and nothing but a name gets into it.
#[test]
fn set_guest_ifs() {
    let ap = FakeAp::new("");
    ap.client.set_guest_ifs(&names(&["phy0-ap1", "phy1-ap0"]), false).unwrap();
    assert_eq!(ap.rules(), "flush set bridge unifi_guest guest_ifs\nadd element bridge unifi_guest guest_ifs { \"phy0-ap1\" }\nadd element bridge unifi_guest guest_ifs { \"phy1-ap0\" }\n");
    ap.client.set_guest_ifs(&[], true).unwrap();
    assert_eq!(
        ap.rules(),
        ["guest_ifs", "guest_leases", "guest_lease_caps", "guest_servers", "vlan_hosts"]
            .map(|s| format!("flush set bridge unifi_guest {s}\n"))
            .concat()
    );
    assert!(ap.client.set_guest_ifs(&names(&["x }; flush ruleset"]), false).is_err(), "a bad name was taken");
}

// When the AP cannot be asked for its addresses the guests are cut off.
#[test]
fn set_guest_read_fails() {
    let ap = FakeAp::with("", |_, cmd| {
        (cmd == crate::guest_arp::GUEST_LAN_SCRIPT).then(|| Err(base::err!("no answer").into()))
    });
    let (cleared, r) = ap.client.set_guest(&names(&["phy0-ap1"]), &translate::Guest::default());
    assert_eq!(
        (cleared, r.unwrap_err().to_string().as_str()),
        (false, "no answer: guests are cut off until the guest settings can be applied")
    );
    let rules = ap.rules();
    assert!(rules.contains("iifname @guest_ifs drop") && rules.contains(r#""phy0-ap1""#), "{rules}");
}

#[test]
fn retained_guest_ifnames() {
    for pending in [false, true] {
        let w = WifiState::parse(&format!(
            r#"=== ids
=== status
{{"radio0":{{"pending":{pending},"interfaces":[{{"section":"home","ifname":"phy0-ap1","config":{{"mode":"ap"}}}}]}}}}
=== netdevs
phy0-ap0
phy0-ap1
phy1-ap0
other;name
"#
        ))
        .unwrap();
        let want: &[&str] = if pending { &["phy0-ap0", "phy0-ap1"] } else { &["phy0-ap0"] };
        assert_eq!(
            w.retained_guest_ifnames(&names(&["phy0-ap0", "phy0-ap1", "phy1-ap1"])),
            want,
            "{pending}"
        );
    }
}

// Only what is on the air as a guest WLAN counts: Not a name that is
// foreseen, nor a section that gets the guest SSID with the next reload.
#[test]
fn guest_bss() {
    let mut st = wifi_state(
        "",
        &["a radio0 Home phy0-ap0", "g radio0 Guest phy0-ap1", "h radio0 Guest -", "i radio1 Guest phy1-ap0"],
    );
    st.uci.insert("wireless.a.ssid".into(), "Guest".into());
    // The test needs a name under the rules that is still an ordinary WLAN's
    assert!(st.guest_ifnames(&test_guest(), &test_phys()).live.contains(&"phy0-ap0".to_string()));
    let v = vap("Guest", "radio0");
    assert_eq!(st.guest_bss(&test_guest()), ([("phy0-ap1".to_string(), v.clone())].into(), vec![v]));
    // off, or an ordinary WLAN without a name
    let st = wifi_state("", &["a radio0 Home -", "g radio0 Guest off"]);
    assert_eq!(st.guest_bss(&test_guest()), Default::default());
}
