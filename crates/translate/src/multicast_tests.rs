// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{plan, testutil::*};

const ENHANCE: &str = "wireless.1.mcast.enhance";
const PORTS: &str = "network.br.ports";
const SNOOP: &str = "network.br.igmp_snooping";

fn bridge() -> UCI {
    let mut u = test_uci();
    put(&mut u, [("network.br.type", "bridge")]);
    u
}

fn apply(c: &Cfg, u: &mut UCI, f: &Features) {
    let p = plan(c, u, f);
    apply_ops(u, &p.ops);
}

fn fixture() -> (Cfg, UCI, Features) {
    let c = test_cfg(&[TestWLAN::open("test")]);
    let mut u = bridge();
    let f = Features { bridge_multicast: true, ..Default::default() };
    apply(&c, &mut u, &f);
    (c, u, f)
}

#[test]
fn multicast_plan() {
    let f = Features { bridge_multicast: true, ..Default::default() };
    for vlan in ["", "20"] {
        let mut c = test_cfg(&[
            TestWLAN { vlan, ..TestWLAN::new("test", "wpa2", "test-only") },
            TestWLAN { radio: 1, vlan, isolate: true, ..TestWLAN::open("test") },
        ]);
        let mut u = bridge();
        let (dev, uplink, port) = if vlan.is_empty() {
            ("network.br.", "network.uowmcastlan.", "eth0")
        } else {
            ("network.uowvlan20.", "network.uowmcast20.", "eth0.20")
        };
        let before = plan(&c, &u, &f);
        put(&mut c, [(ENHANCE, "0")]);
        assert_eq!(before, plan(&c, &u, &f));
        put(&mut c, [(ENHANCE, "1")]);
        let mixed = plan(&c, &u, &f);
        assert_eq!(mixed.ops, before.ops);
        assert!(has_note(&mixed, "shared bridge"));
        put(&mut c, [("wireless.2.mcast.enhance", "1")]);
        let unsupported = plan(&c, &u, &Features::default());
        assert_eq!(unsupported.ops, before.ops);
        assert!(has_note(&unsupported, "unavailable"));
        apply(&c, &mut u, &f);
        for (prefix, opt, want) in [
            (uplink, "multicast_router", "2"),
            (uplink, "name", port),
            (dev, "igmp_snooping", "1"),
            (dev, "uow_snooping", "1"),
        ] {
            assert_eq!(u.s(&format!("{prefix}{opt}")), want);
        }
        assert!(list_eq(
            u.s("wireless.unifi_radio0_1.hostapd_bss_options"),
            &["wpa_key_mgmt=WPA-PSK", "ap_isolate=1"]
        ));
        assert_eq!(u.s("wireless.unifi_radio0_1.isolate"), "");
        assert_eq!(u["wireless.unifi_radio1_2.bridge_isolate"], "1");
        assert!(!u.keys().any(|k| k.contains("multicast_to_unicast")));
        assert_eq!(plan(&c, &u, &f).ops, []);
        put(&mut c, [(ENHANCE, "1\nset network.lan.proto=none")]);
        c.remove("wireless.2.mcast.enhance");
        apply(&c, &mut u, &f);
        let mut want = bridge();
        apply_ops(&mut want, &before.ops);
        assert_eq!(u, want);
    }
}

#[test]
fn local_settings() {
    let (mut c, mut u, f) = fixture();
    put(&mut c, [(ENHANCE, "1")]);
    for opt in [
        SNOOP,
        "network.br.multicast_querier",
        "network.br.multicast_to_unicast",
        "wireless.unifi_radio0_1.multicast_to_unicast",
    ] {
        put(&mut u, [(opt, "0")]);
        assert!(plan(&c, &u, &f).ops.is_empty(), "{opt}");
        u.remove(opt);
    }
    put(&mut u, [(SNOOP, "1")]);
    apply(&c, &mut u, &f);
    c.remove(ENHANCE);
    apply(&c, &mut u, &f);
    assert_eq!(u[SNOOP], "1");
}

#[test]
fn uplink() {
    let (mut c, mut u, f) = fixture();
    put(&mut c, [(ENHANCE, "1")]);
    for port in ["eth0 bad;port", "eth0'\nset network.lan.proto=none", ""] {
        put(&mut u, [(PORTS, port)]);
        assert!(plan(&c, &u, &f).ops.is_empty(), "{port}");
    }
    put(
        &mut u,
        [
            (PORTS, "eth0"),
            ("network.wire", "device"),
            ("network.wire.name", "eth0"),
            ("network.wire.multicast_router", "0"),
        ],
    );
    assert_eq!(plan(&c, &u, &f).ops, []);
    put(&mut u, [("network.wire.multicast_router", "2")]);
    apply(&c, &mut u, &f);
    assert_eq!(u[SNOOP], "1");
    assert_eq!(u.s("network.uowmcastlan"), "");
    c.remove(ENHANCE);
    apply(&c, &mut u, &f);
    assert_eq!(u["network.wire.multicast_router"], "2");
}

#[test]
fn single_port_upgrade() {
    let (mut c, mut u, f) = fixture();
    put(&mut c, [(ENHANCE, "1")]);
    put(&mut u, [(PORTS, "eth0.1")]);
    apply(&c, &mut u, &f);
    assert_eq!(u["network.uowmcastlan.name"], "eth0.1");
    assert_eq!(u["network.uowmcastlan.multicast_router"], "2");
    let before = u.clone();
    put(&mut u, [(PORTS, "'eth1' 'eth0.1'")]);
    apply(&c, &mut u, &f);
    assert_eq!(u["network.uowmcastlan.name"], "eth0.1");
    assert!(u.len() > before.len());
    put(&mut u, [(PORTS, "eth0.1")]);
    apply(&c, &mut u, &f);
    assert_eq!(u, before);
}

fn owned(u: &UCI) -> Cfg {
    let mut ports = Cfg::new();
    for (k, v) in u {
        if v == "device" && k.starts_with("network.uowmcast") {
            let name = u.s(&format!("{k}.name"));
            assert_eq!(u.s(&format!("{k}.multicast_router")), "2");
            assert_eq!(u.s(&format!("{k}.uow_router")), "1");
            assert!(ports.insert(name.into(), k.clone()).is_none());
        }
    }
    ports
}

#[test]
fn wired_ports() {
    let f = Features {
        bridge_multicast: true,
        switch_uplink: "lan1".into(),
        switch_ports: BTreeMap::from([(1, "lan3".into())]),
        ..Default::default()
    };
    let mut c = test_cfg(&[TestWLAN::open("test")]);
    let mut u = bridge();
    put(
        &mut u,
        [
            (PORTS, "'lan1' 'lan2' 'lan3' 'lan4'"),
            ("network.local", "device"),
            ("network.local.name", "lan4"),
            ("network.local.multicast_router", "2"),
        ],
    );
    apply(&c, &mut u, &f);
    let before = u.clone();
    put(&mut c, [(ENHANCE, "0")]);
    assert_eq!(plan(&c, &u, &f).ops, []);
    put(&mut c, [(ENHANCE, "1")]);
    apply(&c, &mut u, &f);
    let ports = owned(&u);
    assert_eq!(u[SNOOP], "1");
    assert_eq!(ports.keys().collect::<Vec<_>>(), ["lan1", "lan2", "lan3"]);
    put(&mut u, [(PORTS, "'lan4' 'lan3' 'lan1' 'lan2'")]);
    assert_eq!(plan(&c, &u, &f).ops, []);
    // A port leaves and returns in the same plan as the switch change.
    put(&mut c, [("switch.port.1.status", "disabled")]);
    apply(&c, &mut u, &f);
    let mut remaining = ports.clone();
    remaining.remove("lan3");
    assert_eq!(owned(&u), remaining);
    assert!(!u[PORTS].contains("lan3"));
    c.remove("switch.port.1.status");
    apply(&c, &mut u, &f);
    assert_eq!(owned(&u), ports);
    put(&mut c, [(ENHANCE, "0")]);
    u.insert(PORTS.into(), before[PORTS].clone());
    apply(&c, &mut u, &f);
    assert_eq!(u, before);
}

#[test]
fn whole_bridge() {
    let (mut c, mut u, f) = fixture();
    put(&mut u, [(PORTS, "'eth0' 'eth1'")]);
    put(&mut c, [(ENHANCE, "1")]);
    for opts in [
        map([
            ("network.local", "device"),
            ("network.local.name", "eth1"),
            ("network.local.multicast_router", "1"),
        ]),
        map([("network.local", "device"), ("network.local.name", "eth1")]),
        map([(PORTS, "'eth0' 'eth1;bad'")]),
        map([(PORTS, "'eth0' 'eth1'\n'bad'")]),
        map([(PORTS, "'eth0' 'eth1")]),
        map([("network.br.vlan_filtering", "1")]),
        map([
            ("network.local", "bridge-vlan"),
            ("network.local.device", "br-lan"),
            ("network.local.vlan", "1"),
        ]),
        map([("network.lan.device", "br-lan.1")]),
        map([("wireless.unifi_mesh", "wifi-iface"), ("wireless.unifi_mesh.mode", "sta")]),
    ] {
        let mut cur = u.clone();
        cur.extend(opts);
        let got = plan(&c, &cur, &f);
        assert!(got.ops.is_empty() && has_note(&got, "multicast enhancement left off"), "{got:?}");
    }
    apply(&c, &mut u, &f);
    put(
        &mut u,
        [
            ("network.local", "device"),
            ("network.local.name", "eth1"),
            ("network.local.multicast_router", "0"),
        ],
    );
    apply(&c, &mut u, &f);
    assert_eq!(u.s(SNOOP), "");
    assert_eq!(u["network.local.multicast_router"], "0");
    assert!(!u.keys().any(|k| k.starts_with("network.uowmcast")));
}
