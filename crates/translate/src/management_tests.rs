// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, clippy::format_push_string, reason = "tests")]

use super::*;
use crate::testutil::{apply_ops, has_note, op};
use crate::{parse_cfg, parse_uci, plan};
use std::collections::BTreeMap;

/// The settings of Network 10.6.111 for an AP with one untagged WLAN, one on
/// VLAN 20 and a guest WLAN on VLAN 30. `own` is the AP's VLAN, "" = none.
pub(crate) fn settings(own: &str, address: &str) -> String {
    let mut c = String::from("radio.1.phyname=wifi0\nradio.1.devname=ath0\nradio.1.status=enabled\nradio.1.channel=6\nradio.1.ieee_mode=11nght20\nnetconf.status=enabled\nnetconf.1.status=enabled\nnetconf.1.devname=br0\nconnectivity.status=disabled\n");
    for (i, ssid) in ["Home", "Staff", "Guests"].iter().enumerate() {
        let n = i + 1;
        c += &format!("wireless.{n}.ssid={ssid}\nwireless.{n}.devname=ath{i}\nwireless.{n}.parent=wifi0\nwireless.{n}.status=enabled\naaa.{n}.ssid={ssid}\naaa.{n}.devname=ath{i}\naaa.{n}.status=enabled\naaa.{n}.is_guest={}\n", i == 2);
        if i < 2 {
            c += &format!("aaa.{n}.wpa=2\naaa.{n}.wpa.key.1.mgmt=WPA-PSK\naaa.{n}.wpa.psk=password-{n}\naaa.{n}.wpa.1.pairwise=CCMP\n");
        }
    }
    let name = |vid: &str| match vid {
        v if v == own => "br0".to_string(),
        "" => "br-trunk".into(),
        v => format!("br0.{v}"),
    };
    for (n, (vid, ath)) in [("", "ath0"), ("20", "ath1"), ("30", "ath2")].into_iter().enumerate() {
        let port = if vid.is_empty() { "eth0".into() } else { format!("eth0.{vid}") };
        let n = n + 1;
        c += &format!(
            "bridge.{n}.devname={}\nbridge.{n}.port.1.devname={ath}\nbridge.{n}.port.2.devname={port}\n",
            name(vid)
        );
    }
    if !["", "20", "30"].contains(&own) {
        c += &format!("bridge.4.devname=br0\nbridge.4.port.1.devname=eth0.{own}\n");
    }
    c + &match address {
        "" => "netconf.1.ip=0.0.0.0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n".to_string(),
        ip => format!("netconf.1.ip={ip}\nnetconf.1.netmask=255.255.255.0\nroute.1.status=enabled\nroute.1.devname=br0\nroute.1.ip=0.0.0.0\nroute.1.gateway=192.0.2.1\nresolv.nameserver.1.ip=192.0.2.53\n"),
    }
}

const AP: &str = "wireless.radio0=wifi-device\nwireless.radio0.band='2g'\nnetwork.@device[0]=device\nnetwork.@device[0].name='br-lan'\nnetwork.@device[0].type='bridge'\nnetwork.@device[0].ports='lan1'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='dhcp'\n";

fn features() -> Features {
    Features { mac: "02:00:00:00:00:a0".into(), ap_addr: "192.0.2.7".into(), ..Features::default() }
}

/// Plans and applies. A second plan has nothing to do.
fn step(own: &str, address: &str, cur: &mut UCI, f: &Features) -> Plan {
    let cfg = parse_cfg(&settings(own, address));
    let r = plan(&cfg, cur, f);
    apply_ops(cur, &r.ops);
    let again = plan(&cfg, cur, f);
    assert!(again.ops.is_empty(), "VLAN {own:?}, {address:?} does not settle: {:#?}", again.ops);
    r
}

/// SSID -> the bridge that its WLAN is on
fn bridges(cur: &UCI) -> BTreeMap<String, String> {
    let wlans = cur.iter().filter(|(_, v)| *v == "wifi-iface");
    wlans
        .filter(|(k, _)| cur.s(&format!("{k}.disabled")) != "1" && !cur.s(&format!("{k}.ssid")).is_empty())
        .map(|(k, _)| {
            let network = cur.s(&format!("{k}.network"));
            (cur.s(&format!("{k}.ssid")).to_string(), cur.s(&format!("network.{network}.device")).to_string())
        })
        .collect()
}

/// bridge -> its ports. No port is in two of them.
fn ports(cur: &UCI) -> BTreeMap<String, String> {
    let sections = cur.iter().filter(|(k, v)| *v == "device" && cur.s(&format!("{k}.type")) == "bridge");
    let all: BTreeMap<_, _> = sections
        .map(|(k, _)| (cur.s(&format!("{k}.name")).to_string(), cur.s(&format!("{k}.ports")).to_string()))
        .collect();
    let used: BTreeSet<_> = all.values().collect();
    assert_eq!(used.len(), all.len(), "a port in two bridges: {all:?}");
    all
}

fn strings<const N: usize>(pairs: [(&str, &str); N]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn there_and_back() {
    let f = features();
    let mut cur = parse_uci(AP);
    step("", "", &mut cur, &f);
    let before = cur.clone();
    assert_eq!(bridges(&cur), strings([("Home", "br-lan"), ("Staff", "br-uow20"), ("Guests", "br-uow30")]));

    // To a VLAN that has a WLAN. That of the untagged network stays on br-lan
    let r = step("20", "", &mut cur, &f);
    assert!(has_note(&r, "moves to VLAN 20"), "{:?}", r.notes);
    assert_eq!(bridges(&cur), strings([("Home", "br-lan"), ("Staff", MGMT_BRIDGE), ("Guests", "br-uow30")]));
    assert_eq!(ports(&cur), strings([("br-lan", "lan1"), (MGMT_BRIDGE, "lan1.20"), ("br-uow30", "lan1.30")]));
    for (key, want) in [
        ("network.lan.device", MGMT_BRIDGE),
        ("network.lan.proto", "dhcp"),
        ("network.uowlan.proto", "none"),
        ("network.uowmgmt.macaddr", "02:00:00:00:00:a0"),
        ("network.@device[0].ipv6", "0"),
    ] {
        assert_eq!(cur.s(key), want, "{key}");
    }
    // Only the untagged WLAN has to change in the Wi-Fi settings
    let wireless: Vec<_> = r.ops.iter().filter(|o| o.key.starts_with("wireless.")).collect();
    assert!(matches!(wireless.as_slice(), [o] if o.value() == LAN_NET), "{wireless:?}");

    // To the guests' VLAN, to one without a WLAN, and back again
    step("30", "", &mut cur, &f);
    assert_eq!(bridges(&cur), strings([("Home", "br-lan"), ("Staff", "br-uow20"), ("Guests", MGMT_BRIDGE)]));
    step("40", "", &mut cur, &f);
    assert_eq!(ports(&cur).s(MGMT_BRIDGE), "lan1.40");
    assert_eq!(bridges(&cur).s("Guests"), "br-uow30");
    let r = step("", "", &mut cur, &f);
    assert!(has_note(&r, "untagged network"));
    assert_eq!(cur, before, "not as before");
}

#[test]
fn fixed_address() {
    let f = features();
    let mut cur = parse_uci(AP);
    step("20", "192.0.2.60", &mut cur, &f);
    for (key, want) in [
        ("network.lan.proto", "static"),
        ("network.lan.ipaddr", "192.0.2.60"),
        ("network.lan.netmask", "255.255.255.0"),
        ("network.lan.gateway", "192.0.2.1"),
        ("network.lan.dns", "192.0.2.53"),
        ("network.lan.device", MGMT_BRIDGE),
    ] {
        assert_eq!(cur.s(key), want, "{key}");
    }
    // Once there, another fixed address would lose the AP as in the LAN
    let f = Features { ap_addr: "192.0.2.60".into(), ..f };
    let r = step("20", "192.0.2.61", &mut cur, &f);
    assert!(r.ops.is_empty() && has_note(&r, "not applied (would lose the AP)"), "{:?}", r.notes);
    step("", "", &mut cur, &f);
    assert_eq!((cur.s("network.lan.proto"), cur.s("network.lan.ipaddr")), ("dhcp", ""));
}

/// The AP stays where it is, and the other settings are applied.
#[test]
fn left_off() {
    let base = features();
    let two = AP.replace("'lan1'", "'lan1' 'lan2'");
    let more = |s: &str| format!("{AP}{s}\n");
    for (why, uci, f) in [
        ("wireless uplink", AP.to_string(), Features { mesh_uplink: true, ..base.clone() }),
        ("wireless uplink", AP.into(), Features { mesh_down: "dd".into(), ..base.clone() }),
        (
            "wireless uplink",
            more("wireless.unifi_mesh=wifi-iface\nwireless.unifi_mesh.mode='sta'"),
            base.clone(),
        ),
        ("swconfig", AP.into(), Features { swconfig: true, ..base.clone() }),
        ("port with the cable is not known", two.clone(), base.clone()),
        ("is not in br-lan", AP.into(), Features { uplink_port: "wan".into(), ..base.clone() }),
        ("itself a VLAN", AP.replace("'lan1'", "'eth0.1'"), base.clone()),
        ("is in use", more("network.iot=interface\nnetwork.iot.device='lan1.20'"), base.clone()),
        ("other settings", more("network.x=interface\nnetwork.x.device='br-lan'"), base.clone()),
        (
            "other settings",
            more("network.v=bridge-vlan\nnetwork.v.device='br-lan'\nnetwork.v.vlan='1'"),
            base.clone(),
        ),
        ("names are taken", more("network.x=device\nnetwork.x.name='br-oxmgmt'"), base.clone()),
        ("names are taken", more("network.uowlan=interface"), base.clone()),
        ("no address", AP.replace("'dhcp'", "'none'"), base.clone()),
        ("not on br-lan", AP.replace("device='br-lan'", "device='br-home'"), base.clone()),
    ] {
        let mut cur = parse_uci(&uci);
        let cfg = parse_cfg(&settings("20", ""));
        let r = plan(&cfg, &cur, &f);
        assert!(has_note(&r, why), "{why}: {:?}", r.notes);
        let moved = r.ops.iter().find(|o| {
            o.key.starts_with("network.lan.") || o.key.starts_with(MGMT_DEVICE) || o.value() == LAN_NET
        });
        assert_eq!(moved, None, "{why}");
        apply_ops(&mut cur, &r.ops);
        let air = bridges(&cur);
        assert_eq!((air.s("Staff"), air.len()), ("br-uow20", 3), "{why}: the WLANs wait too: {air:?}");
    }
    // The gateway's port, or the one that the user has named
    for f in [
        Features { switch_uplink: "lan2".into(), ..base.clone() },
        Features { uplink_port: "lan2".into(), switch_uplink: "lan1".into(), ..base },
    ] {
        let mut cur = parse_uci(&two);
        step("20", "", &mut cur, &f);
        assert_eq!(cur.s("network.uowmgmt.ports"), "lan2.20");
    }
}

#[test]
fn hostile_settings() {
    let f = features();
    for own in ["0", "1", "4095", "99999", "-1", "+20", "020", "20;reboot", "20'\nx", "20.30", "", " 20"] {
        // not through `settings`, which has no bridge for an empty one
        let c = settings("", "")
            .replace("bridge.1.port.2.devname=eth0\n", &format!("bridge.1.port.2.devname=eth0.{own}\n"));
        let cfg = parse_cfg(&c.replace("bridge.1.devname=br-trunk", "bridge.1.devname=br0"));
        let mut cfg = cfg;
        cfg.insert("bridge.1.port.2.devname".into(), format!("eth0.{own}"));
        assert_eq!(wanted(&cfg), Wanted::Unclear, "{own:?}");
        for elsewhere in ["", "20"] {
            let mut cur = parse_uci(AP);
            if !elsewhere.is_empty() {
                step(elsewhere, "", &mut cur, &f);
            }
            let r = plan(&cfg, &cur, &f);
            assert!(has_note(&r, "not usable"), "{own:?}: {:?}", r.notes);
            assert!(
                !r.ops.iter().any(|o| o.key.starts_with("network.lan.") || o.key.starts_with(MGMT_DEVICE)),
                "{own:?}"
            );
        }
    }
    // Two VLANs at once, and a cable port without a tag beside one
    let cfg = |more: &str| parse_cfg(&(settings("20", "") + more));
    assert_eq!(wanted(&cfg("bridge.2.port.3.devname=eth1.30\n")), Wanted::Unclear);
    assert_eq!(wanted(&cfg("bridge.2.port.3.devname=eth1.20\n")), Wanted::Vlan("20".into()));
    assert_eq!(wanted(&cfg("bridge.2.port.3.devname=eth1\n")), Wanted::Untagged);

    let fixed = settings("20", "192.0.2.60");
    for (from, to) in [
        ("ip=192.0.2.60", "ip=0.0.0.0"),
        ("ip=192.0.2.60", "ip=127.0.0.1"),
        ("ip=192.0.2.60", "ip=224.0.0.9"),
        ("ip=192.0.2.60", "ip=192.0.2.255"),
        ("ip=192.0.2.60", "ip=192.0.2.0"),
        ("ip=192.0.2.60", "ip=192.0.2.1"),
        ("ip=192.0.2.60", "ip=192.0.2.60'; reboot"),
        ("ip=192.0.2.60", "ip=::1"),
        ("netmask=255.255.255.0", "netmask=255.0.255.0"),
        ("netmask=255.255.255.0", "netmask=0.0.0.0"),
        ("netmask=255.255.255.0", "netmask=255.255.255.255"),
        ("netmask=255.255.255.0", "netmask="),
        ("gateway=192.0.2.1", "gateway=198.51.100.1"),
        ("gateway=192.0.2.1", "gateway=$(reboot)"),
    ] {
        assert!(fixed.contains(from));
        let cur = parse_uci(AP);
        let r = plan(&parse_cfg(&fixed.replace(from, to)), &cur, &f);
        assert!(has_note(&r, "fixed address is not usable"), "{to}: {:?}", r.notes);
        assert!(!r.ops.iter().any(|o| o.key.starts_with("network.lan.")), "{to}");
    }
    assert!(op(&plan(&parse_cfg(&fixed), &parse_uci(AP), &f), "network.lan.device").is_some());
}

/// After a rollback the AP stays, and everything else is applied. Also on the
/// way back to the untagged network.
#[test]
fn kept() {
    let f = features();
    let keep = Features { keep_management: true, ..f.clone() };
    let mut cur = parse_uci(AP);
    let r = plan(&parse_cfg(&settings("20", "192.0.2.60")), &cur, &keep);
    assert!(!r.ops.iter().any(|o| o.key.starts_with("network.lan.")), "{:#?}", r.ops);
    apply_ops(&mut cur, &r.ops);
    assert_eq!(bridges(&cur), strings([("Home", "br-lan"), ("Staff", "br-uow20"), ("Guests", "br-uow30")]));

    step("20", "", &mut cur, &f);
    let r = plan(&parse_cfg(&settings("", "")), &cur, &keep);
    assert_eq!(r.ops, [], "moved although it was refused");
    // The bridge rules are missing: What is there goes on
    let defer = Features { defer_vlans: true, ..f };
    let r = plan(&parse_cfg(&settings("20", "")), &cur, &defer);
    assert_eq!(r.ops, []);
}

/// In-wall ports: br-lan filters VLANs, and the AP's VLAN leaves through it.
#[test]
fn with_filtered_ports() {
    let uci = AP.replace("'lan1'", "'wan' 'lan1'");
    let f = Features {
        switch_uplink: "wan".into(),
        switch_ports: [(1, "lan1".to_string())].into(),
        ..features()
    };
    let switch = "switch.status=enabled\nswitch.vlan.status=enabled\nswitch.port.1.opmode=switch\nswitch.vlan.1.id=1\nswitch.vlan.1.status=enabled\nswitch.vlan.1.port.1.mode=exclude\nswitch.vlan.2.id=20\nswitch.vlan.2.status=enabled\nswitch.vlan.2.port.1.mode=untagged\n";
    let run = |own: &str, more: &str, cur: &mut UCI| {
        let cfg = parse_cfg(&(settings(own, "") + more));
        let r = plan(&cfg, cur, &f);
        apply_ops(cur, &r.ops);
        assert_eq!(plan(&cfg, cur, &f).ops, [], "VLAN {own:?} does not settle");
    };
    let mut cur = parse_uci(&uci);
    for (own, more, lan, native, port) in [
        ("20", "", MGMT_BRIDGE, "br-lan", "wan.20"),
        ("20", switch, MGMT_BRIDGE, "br-lan.1", "br-lan.20"),
        ("40", switch, MGMT_BRIDGE, "br-lan.1", "br-lan.40"),
        ("40", "", MGMT_BRIDGE, "br-lan", "wan.40"),
        ("", switch, "br-lan.1", "", ""),
        ("20", switch, MGMT_BRIDGE, "br-lan.1", "br-lan.20"),
        ("", "", "br-lan", "", ""),
    ] {
        run(own, more, &mut cur);
        let got = ["network.lan.device", "network.uowlan.device", "network.uowmgmt.ports"].map(|k| cur.s(k));
        assert_eq!(got, [lan, native, port], "VLAN {own:?}, ports {}", !more.is_empty());
        if !own.is_empty() {
            assert_eq!(cur.contains_key(&format!("network.uowbv{own}")), !more.is_empty(), "VLAN {own}");
        }
    }
    assert!(!cur.keys().any(|k| k.contains("uowbv") || k.contains("uowmgmt") || k.contains("uow_ipv6")));
}

/// The guest WLANs by their VLAN, and who is told that the portal is missing.
#[test]
fn guests() {
    let portal = "redirector.status=enabled\nredirector.url=http://192.0.2.9:8880/guest/s/default/\n";
    let untagged = "aaa.1.is_guest=true\n";
    for (own, more, vlans, told) in [
        ("", portal.to_string(), &["30"][..], false),
        ("20", portal.to_string(), &["30"], false),
        ("30", portal.to_string(), &["30"], false),
        ("20", format!("{portal}{untagged}"), &["30"], true),
        ("", format!("{portal}{untagged}"), &["30"], false),
        ("20", untagged.to_string(), &[], false),
        ("20", format!("{portal}{untagged}aaa.1.status=disabled\n"), &["30"], false),
    ] {
        let cfg = parse_cfg(&(settings(own, "") + &more));
        assert_eq!(crate::guest_policy(&cfg).vlans, vlans, "VLAN {own:?}: {more}");
        let r = plan(&cfg, &parse_uci(AP), &features());
        assert_eq!(
            has_note(&r, "\"Home\": guests of the untagged network are cut off"),
            told,
            "VLAN {own:?}: {more}"
        );
    }
}
