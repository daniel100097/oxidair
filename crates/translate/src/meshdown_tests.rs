// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{parse_cfg, parse_uci, plan, testutil::*};

const ELEMENT: &str = "dd1900156d00010128010237e58106020000000001820100870100";

#[test]
fn vendor_element() {
    for mac in ["02:00:00:00:00:01", "02-00-00-00-00-01", "0200.0000.0001", "020000000001"] {
        assert_eq!(mesh_element(mac, 0xe537), ELEMENT);
    }
    for bad in ["", "x", "02:00:00:00:00", "02:00:00:00:00:00:00:01"] {
        assert_eq!(mesh_element(bad, 1), "");
    }
}

fn mesh_cfg() -> Cfg {
    parse_cfg(
        "mesh.status=enabled
mesh.version=3
mesh.essid=vwire-0011223344556677
radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
radio.1.status=enabled
radio.2.phyname=wifi1
radio.2.ieee_mode=11naht40
radio.2.status=enabled
wireless.3.devname=wifi1ap3
wireless.3.ssid=Example
wireless.3.parent=wifi1
wireless.3.usage=user
aaa.3.ssid=Example
aaa.3.wpa=2
aaa.3.wpa.key.1.mgmt=WPA-PSK
aaa.3.wpa.psk=wlan-password
wireless.7.devname=vwireap7
wireless.7.ssid=vwire-0011223344556677
wireless.7.parent=wifi1
wireless.7.usage=downlink
wireless.7.wds=enabled
wireless.7.vwire=enabled
wireless.7.vport=disabled
wireless.7.hide_ssid=true
wireless.7.status=enabled
aaa.7.ssid=vwire-0011223344556677
aaa.7.wpa=2
aaa.7.wpa.key.1.mgmt=WPA-PSK
aaa.7.wpa.1.pairwise=CCMP
aaa.7.wpa.psk=mesh-passphrase",
    )
}
fn mesh_uci() -> UCI {
    parse_uci(
        "wireless.radio0=wifi-device
wireless.radio0.band=2g
wireless.radio1=wifi-device
wireless.radio1.band=5g",
    )
}

const SECTION: &str = "wireless.unifi_meshdown";
fn mesh_ops(p: &Plan) -> Vec<String> {
    p.ops.iter().filter(|op| op.key.starts_with(SECTION)).map(ToString::to_string).collect()
}
fn enabled() -> Features {
    Features { mesh_down: ELEMENT.into(), ..Default::default() }
}

#[test]
fn mesh_down() {
    let cfg = mesh_cfg();
    let f = enabled();
    let mut cur = mesh_uci();
    let r = plan(&cfg, &cur, &f);
    let mut next = cur.clone();
    apply_ops(&mut next, &r.ops);
    for (opt, want) in [
        ("", "wifi-iface"),
        (".uow_mesh", "downlink"),
        (".device", "radio1"),
        (".mode", "ap"),
        (".network", "lan"),
        (".ifname", MESH_DOWN_IFNAME),
        (".wds", "1"),
        (".macfilter", "allow"),
        (".hidden", "1"),
        (".encryption", "psk2+ccmp"),
        (".key", "mesh-passphrase"),
        (".vendor_elements", ELEMENT),
    ] {
        assert_eq!(next.s(&format!("{SECTION}{opt}")), want, "{opt}");
    }
    assert!(!format!("{:?}{:?}", mesh_ops(&r), r.notes).contains("mesh-passphrase"));
    assert_eq!(mesh_ops(&plan(&cfg, &next, &f)), Vec::<String>::new());
    put(&mut cur, [("wireless.radio1.disabled", "1")]);
    assert_ne!(mesh_ops(&plan(&cfg, &cur, &f)), Vec::<String>::new());
    cur.remove("wireless.radio1.disabled");
    let deleted = ["uci delete wireless.unifi_meshdown   (was 'wifi-iface')"];
    assert_eq!(mesh_ops(&plan(&cfg, &next, &Features::default())), deleted);
    for (key, value) in [
        ("mesh.status", "disabled"),
        ("connectivity.status", "disabled"),
        ("mesh.status", ""),
        ("wireless.7.usage", "user"),
        ("wireless.7.status", "disabled"),
        ("mesh.essid", "vwire-ffffffffffffffff"),
        ("wireless.7.parent", "wifi0"),
        ("aaa.7.wpa", ""),
        ("aaa.7.wpa.psk", ""),
        ("aaa.7.wpa.psk", "1234567"),
        ("aaa.7.wpa.psk", "12345678' x"),
        ("aaa.7.wpa.psk", "12345678\nwpa=0"),
        ("aaa.7.wpa.key.1.mgmt", "SAE"),
        ("aaa.7.wpa.key.1.mgmt", "WPA-EAP"),
        ("aaa.7.wpa.1.pairwise", "TKIP"),
        ("wireless.3.ssid", "vwire-0011223344556677"),
    ] {
        let mut c = cfg.clone();
        if value.is_empty() {
            c.remove(key);
        } else {
            put(&mut c, [(key, value)]);
        }
        if key == "aaa.7.wpa" {
            c.remove("aaa.7.wpa.psk");
        }
        assert_eq!(mesh_ops(&plan(&c, &next, &f)), deleted, "{key}");
    }
    for ssid in ["a'b", "a\nb", "a b", &"x".repeat(33)] {
        let mut c = cfg.clone();
        put(&mut c, [("mesh.essid", ssid), ("wireless.7.ssid", ssid), ("aaa.7.ssid", ssid)]);
        assert_eq!(mesh_ops(&plan(&c, &cur, &f)), Vec::<String>::new());
    }
}

#[test]
fn mesh_off() {
    let c = mesh_cfg();
    let u = mesh_uci();
    let off = plan(&c, &u, &Features::default());
    let mut on = plan(&c, &u, &enabled());
    assert_eq!(mesh_ops(&off), Vec::<String>::new());
    assert!(has_note(&off, "wireless.7: mesh/uplink vap, not translated"));
    assert!(!has_note(&off, "mesh children: "));
    on.ops.retain(|op| !op.key.starts_with(SECTION));
    assert_eq!(on.ops, off.ops);
}

#[test]
fn ownership() {
    let mut cur = mesh_uci();
    put(&mut cur, [(SECTION, "wifi-iface"), ("wireless.unifi_meshdown.mode", "sta")]);
    for f in [Features::default(), enabled()] {
        assert_eq!(mesh_ops(&plan(&mesh_cfg(), &cur, &f)), Vec::<String>::new());
    }
    put(
        &mut cur,
        [
            ("wireless.unifi_meshdown.mode", "ap"),
            ("wireless.unifi_meshdown.device", "radio1"),
            ("wireless.unifi_meshdown.maxassoc", "12"),
        ],
    );
    assert_eq!(mesh_ops(&plan(&mesh_cfg(), &cur, &Features::default())), Vec::<String>::new());
    cur.remove("wireless.unifi_meshdown.maxassoc");
    put(&mut cur, [("wireless.unifi_meshdown.ifname", MESH_DOWN_IFNAME)]);
    assert_eq!(mesh_ops(&plan(&mesh_cfg(), &cur, &Features::default())).len(), 1);
}
