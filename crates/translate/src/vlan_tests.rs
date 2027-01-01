// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{parse_cfg, parse_uci, plan, testutil::*};
use serde_json::{from_value, json, Value};

#[test]
fn golden_plan_vlans() {
    fn nonempty<T>(v: &[T]) -> Option<&[T]> {
        (!v.is_empty()).then_some(v)
    }
    let file = std::env::var("OXIDAIR_GOLDEN_VLANS").unwrap_or_else(|_| "translate/plan_vlans.jsonl".into());
    for case in base::golden::cases(&file) {
        let v = case.input;
        let f = &v["features"];
        let features = Features {
            defer_vlans: f["DeferVLANs"].as_bool().unwrap(),
            refused_bridge: f["RefusedBridge"].as_bool().unwrap(),
            uplink_port: f["UplinkPort"].as_str().unwrap().into(),
            switch_uplink: f["SwitchUplink"].as_str().unwrap().into(),
            switch_ports: from_value::<Option<_>>(f["SwitchPorts"].clone()).unwrap().unwrap_or_default(),
            ..Default::default()
        };
        let mut r = Plan::default();
        let ids = from_value::<Option<Vec<String>>>(v["wifi_ids"].clone()).unwrap().unwrap_or_default();
        let cfg = from_value::<Option<Cfg>>(v["cfg"].clone()).unwrap().unwrap_or_default();
        let cur = from_value::<Option<UCI>>(v["cur"].clone()).unwrap().unwrap_or_default();
        let (ops, ready, _) = plan_vlans(&cfg, &cur, &features, &mut r, &ids);
        let ops: Vec<Value> = ops
            .iter()
            .map(|op| {
                json!({
                    "List": nonempty(op.values()), "Del": op.is_del(),
                    "Key": op.key, "Value": op.value(), "Old": op.old, "Secret": op.secret
                })
            })
            .collect();
        let got = json!({"Ops":nonempty(&ops),"Notes":nonempty(&r.notes),"Ready":nonempty(&ready)});
        assert_eq!(got, case.output, "{}", case.name);
    }
}

fn br_lan(ports: &str) -> UCI {
    map([
        ("network.d", "device"),
        ("network.d.name", "br-lan"),
        ("network.d.ports", ports),
        ("network.lan", "interface"),
        ("network.lan.device", "br-lan"),
    ])
}
fn switch(ports: &[(i64, &str)]) -> Features {
    Features {
        switch_uplink: "wan".into(),
        switch_ports: ports.iter().map(|&(i, p)| (i, p.to_owned())).collect(),
        ..Default::default()
    }
}
fn wifi(id: &str) -> Cfg {
    map([
        ("wireless.1.devname", "wifi0ap1"),
        ("wireless.1.ssid", "home"),
        ("bridge.2.devname", &format!("br0.{id}")),
        ("bridge.2.port.1.devname", "wifi0ap1"),
        ("bridge.2.port.2.devname", &format!("eth0.{id}")),
    ])
}
fn switch_cfg() -> Cfg {
    map([("switch.status", "enabled"), ("switch.vlan.status", "enabled")])
}
fn profile(c: &mut Cfg, id: &str, mode: &str) {
    put(
        c,
        [
            (format!("switch.vlan.{id}.id"), id),
            (format!("switch.vlan.{id}.status"), "enabled"),
            (format!("switch.vlan.{id}.mode"), mode),
        ],
    );
}
fn port_mode(c: &mut Cfg, id: &str, port: i64, mode: &str) {
    c.insert(format!("switch.vlan.{id}.port.{port}.mode"), mode.into());
}
fn access(id: &str) -> Cfg {
    let mut c = switch_cfg();
    profile(&mut c, "1", "untagged");
    profile(&mut c, id, "tagged");
    port_mode(&mut c, "1", 1, "exclude");
    port_mode(&mut c, id, 1, "untagged");
    put(&mut c, [("switch.port.1.opmode", "switch"), ("switch.port.1.pvid", id)]);
    c
}
fn run(c: &Cfg, cur: &UCI, f: &Features) -> Plan {
    let mut r = Plan::default();
    let ids = vlan_networks(c, f).1;
    r.ops = plan_vlans(c, cur, f, &mut r, &ids).0;
    r
}
fn value<'a>(p: &'a Plan, key: &str) -> &'a str {
    op(p, key).map_or("", Op::value)
}
fn deleted(p: &Plan, key: &str) -> bool {
    op(p, key).is_some_and(Op::is_del)
}
#[track_caller]
fn list(p: &Plan, key: &str, want: &[&str]) {
    assert_eq!(op(p, key).map_or(&[][..], Op::values), want, "{key}: {:?}", p.ops);
}
#[track_caller]
fn quiet(p: &Plan) {
    assert!(p.ops.is_empty(), "{p:?}");
}

#[test]
fn vlan() {
    let mut c = wifi("77");
    put(
        &mut c,
        [
            ("wireless.2.devname", "wifi0ap0"),
            ("wireless.2.ssid", "untagged"),
            ("bridge.1.devname", "br0"),
            ("bridge.1.port.1.devname", "eth0"),
            ("bridge.1.port.2.devname", "wifi0ap0"),
        ],
    );
    let f = Features::default();
    let (nets, ids) = vlan_networks(&c, &f);
    assert_eq!(nets, map([("wifi0ap1", "uow77")]));
    assert_eq!(ids, ["77"]);
    let mut cur = br_lan("lan1");
    put(
        &mut cur,
        [
            ("network.uow12", "interface"),
            ("network.uowvlan12", "device"),
            ("network.uowvlan12.name", "br-uow12"),
        ],
    );
    let p = run(&c, &cur, &f);
    assert_eq!(
        p.ops,
        [
            Op::add("network.uowvlan77", "device"),
            Op::add("network.uowvlan77.name", "br-uow77"),
            Op::add("network.uowvlan77.type", "bridge"),
            Op::list("network.uowvlan77.ports", vec!["lan1.77".into()], ""),
            Op::add("network.uow77", "interface"),
            Op::add("network.uow77.device", "br-uow77"),
            Op::add("network.uow77.proto", "none"),
            Op::del("network.uow12", "interface"),
            Op::del("network.uowvlan12", "device")
        ]
    );
    apply_ops(&mut cur, &p.ops);
    quiet(&run(&c, &cur, &f));
}

#[test]
fn explicit_uplink() {
    let p =
        run(&wifi("77"), &br_lan("lan wan"), &Features { uplink_port: "wan".into(), ..Default::default() });
    list(&p, "network.uowvlan77.ports", &["wan.77"]);
}

#[test]
fn access_port() {
    let mut c = access("40");
    c.extend(wifi("20"));
    let f = switch(&[(1, "lan")]);
    let mut cur = br_lan("wan lan");
    let p = run(&c, &cur, &f);
    assert_eq!(value(&p, "network.d.vlan_filtering"), "1");
    assert_eq!(value(&p, "network.lan.device"), "br-lan.1");
    list(&p, "network.uowbv1.ports", &["wan:u*"]);
    list(&p, "network.uowbv20.ports", &["wan:t"]);
    list(&p, "network.uowbv40.ports", &["wan:t", "lan:u*"]);
    list(&p, "network.uowvlan20.ports", &["br-lan.20"]);
    assert!(op(&p, "network.uow40").is_none());
    apply_ops(&mut cur, &p.ops);
    put(
        &mut cur,
        [
            ("network.lan.proto", "dhcp"),
            ("network.uowbv1.ports", "'wan:u*'"),
            ("network.uowbv20.ports", "'wan:t'"),
            ("network.uowvlan20.ports", "'br-lan.20'"),
        ],
    );
    quiet(&run(&c, &cur, &f));
    // Native VLAN 1 with an exclusion still needs filtering.
    port_mode(&mut c, "1", 1, "untagged");
    port_mode(&mut c, "40", 1, "exclude");
    c.remove("switch.port.1.pvid");
    let p = run(&c, &cur, &f);
    for k in ["network.d.vlan_filtering", "network.uowbv1", "network.uowbv20"] {
        assert!(!deleted(&p, k));
    }
    assert!(deleted(&p, "network.uowbv40"));
    list(&p, "network.uowbv1.ports", &["wan:u*", "lan:u*"]);
    let mut c = wifi("20");
    put(&mut c, [("switch.status", "disabled"), ("switch.vlan.status", "disabled")]);
    let p = run(&c, &cur, &f);
    for k in ["network.d.vlan_filtering", "network.uowbv1", "network.uowbv20", "network.uowbv40"] {
        assert!(deleted(&p, k));
    }
    assert_eq!(value(&p, "network.lan.device"), "br-lan");
    list(&p, "network.uowvlan20.ports", &["wan.20"]);
}

#[test]
fn hybrid_and_hot_migration() {
    let f = switch(&[(1, "lan")]);
    let mut c = access("20");
    for id in ["30", "40"] {
        profile(&mut c, id, "tagged");
        port_mode(&mut c, id, 1, "tagged");
    }
    let p = run(&c, &br_lan("wan lan"), &f);
    list(&p, "network.uowbv1.ports", &["wan:u*"]);
    list(&p, "network.uowbv20.ports", &["wan:t", "lan:u*"]);
    for id in ["30", "40"] {
        list(&p, &format!("network.uowbv{id}.ports"), &["wan:t", "lan:t"]);
    }
    let mut cur = br_lan("wan");
    for id in ["20", "40"] {
        let p = run(&wifi(id), &br_lan("wan"), &Features::default());
        apply_ops(&mut cur, &p.ops);
    }
    put(&mut cur, [("network.uowvlan40.ports", "'wan.40' 'lan'")]);
    let mut c = access("20");
    c.extend(wifi("20"));
    let p = run(&c, &cur, &f);
    list(&p, "network.d.ports", &["wan", "lan"]);
    list(&p, "network.uowbv20.ports", &["wan:t", "lan:u*"]);
    list(&p, "network.uowvlan20.ports", &["br-lan.20"]);
    assert!(deleted(&p, "network.uow40") && deleted(&p, "network.uowvlan40"));
}

#[test]
fn disable_reenable() {
    let f = switch(&[(1, "lan")]);
    let off = parse_cfg(
        "switch.status=disabled
switch.vlan.status=disabled
switch.port.1.status=disabled
switch.port.1.opmode=switch",
    );
    let p = run(&off, &br_lan("wan lan"), &f);
    list(&p, "network.d.ports", &["wan"]);
    list(&p, "network.d.uow_removed_ports", &["lan"]);
    assert!(has_note(&p, "disabled"));
    let mut cur = br_lan("wan");
    put(&mut cur, [("network.d.uow_removed_ports", "'lan'")]);
    quiet(&run(&off, &cur, &f));
    let mut c = access("40");
    put(&mut c, [("switch.port.1.status", "disabled")]);
    let p = run(&c, &br_lan("wan lan"), &f);
    assert!(op(&p, "network.uowbv40").is_none() && op(&p, "network.d.vlan_filtering").is_none());
    let p = run(&parse_cfg("switch.status=disabled"), &cur, &f);
    list(&p, "network.d.ports", &["wan", "lan"]);
    assert!(deleted(&p, "network.d.uow_removed_ports"));
    let plain = parse_cfg("switch.status=disabled\nswitch.port.1.opmode=switch\nswitch.port.2.opmode=switch");
    quiet(&run(&plain, &br_lan("lan1"), &Features { switch_uplink: "lan1".into(), ..switch(&[(2, "wan")]) }));
}

fn disabled() -> [Cfg; 2] {
    [
        parse_cfg("switch.port.1.status=disabled"),
        parse_cfg("switch.dot1x.status=enabled\nswitch.port.1.dot1x.mode=auto\nswitch.port.1.opmode=switch"),
    ]
}

#[test]
fn unknown_ports() {
    let known = switch(&[(1, "lan")]);
    let no_uplink = Features { switch_uplink: String::new(), ..known.clone() };
    let no_map = switch(&[]);
    for c in disabled() {
        let mut cur = br_lan("wan lan");
        let p = run(&c, &cur, &known);
        apply_ops(&mut cur, &p.ops);
        assert_eq!(cur["network.d.ports"], "wan");
        assert_eq!(cur["network.d.uow_removed_ports"], "lan");
        for missing in [&no_uplink, &no_map, &switch(&[(2, "lan2")])] {
            for request in [&c, &Cfg::new()] {
                quiet(&run(request, &cur, missing));
            }
        }
        let p = run(&Cfg::new(), &cur, &known);
        list(&p, "network.d.ports", &["wan", "lan"]);
        assert!(deleted(&p, "network.d.uow_removed_ports"));
    }
    let mut cur = br_lan("wan lan");
    let p = run(&access("20"), &cur, &known);
    apply_ops(&mut cur, &p.ops);
    for missing in [no_map, no_uplink] {
        quiet(&run(&Cfg::new(), &cur, &missing));
    }
}

#[test]
fn disabled_first_port() {
    let f = switch(&[(1, "lan"), (2, "lan2")]);
    for mut c in disabled() {
        c.extend(wifi("20"));
        let mut cur = br_lan("lan lan2 wan");
        let p = run(&c, &cur, &f);
        list(&p, "network.d.ports", &["lan2", "wan"]);
        list(&p, "network.uowvlan20.ports", &["wan.20"]);
        apply_ops(&mut cur, &p.ops);
        quiet(&run(&c, &cur, &f));
        put(&mut cur, [("network.uowvlan20.ports", "lan.20")]);
        for defer_vlans in [false, true] {
            let p = run(&c, &cur, &Features { defer_vlans, ..f.clone() });
            list(&p, "network.uowvlan20.ports", &["wan.20"]);
        }
        put(&mut cur, [("network.uowvlan20.ports", "lan2.20")]);
        quiet(&run(&c, &cur, &f));
    }
}

#[test]
fn vlan_id_validation() {
    let mut c = Cfg::new();
    for (i, id) in ["0", "4095", "077", "+40", "4094", "1"].iter().enumerate() {
        let d = format!("wifi0ap{i}");
        c.insert(format!("wireless.{i}.devname"), d.clone());
        c.insert(format!("bridge.{i}.devname"), format!("br0.{id}"));
        c.insert(format!("bridge.{i}.port.1.devname"), d);
    }
    let (nets, ids) = vlan_networks(&c, &Features::default());
    assert_eq!(nets, map([("wifi0ap4", "uow4094")]));
    assert_eq!(ids, ["4094"]);
    quiet(&run(&wifi("1"), &br_lan("wan lan"), &Features::default()));
    let mut c = switch_cfg();
    for (i, id) in ["0", "4095", "040", "+40", "abc", "40", "40"].iter().enumerate() {
        put(&mut c, [(format!("switch.vlan.{i}.id"), *id), (format!("switch.vlan.{i}.status"), "enabled")]);
        port_mode(&mut c, &i.to_string(), 1, if i == 0 || i == 6 { "untagged" } else { "tagged" });
    }
    let sp = switch_port_plan(&c, "wan", &switch(&[(1, "lan")]).switch_ports);
    assert_eq!(sp.bv_members.len(), 1);
    assert_eq!(sp.bv_members["40"], ["lan:t"]);
    assert_eq!(sp.notes.len(), 1);
}

#[test]
fn switch_guards() {
    let f = switch(&[(1, "lan")]);
    let cur = br_lan("wan lan");
    for feature in [Features { switch_uplink: "lan".into(), ..Default::default() }, Features::default()] {
        list(&run(&wifi("20"), &cur, &feature), "network.uowvlan20.ports", &["wan.20"]);
    }
    let mut c = access("40");
    put(&mut c, [("switch.port.1.status", "disabled")]);
    let p = run(&c, &cur, &Features { switch_uplink: String::new(), ..switch(&[(1, "wan")]) });
    quiet(&p);
    assert!(has_note(&p, "not known"));

    let mut busy = br_lan("wan");
    put(
        &mut busy,
        [
            ("network.d.uow_removed_ports", "'lan1' 'lan2' 'lan3' 'lan4' 'lan5'"),
            ("network.dmz", "interface"),
            ("network.dmz.device", "lan1"),
            ("network.br_iot", "device"),
            ("network.br_iot.ports", "'lan2.99'"),
            ("network.v50", "device"),
            ("network.v50.type", "8021q"),
            ("network.v50.ifname", "lan3"),
            ("network.ext", "interface"),
            ("network.ext.ifname", "lan4"),
            ("wireless.default_radio0", "wifi-iface"),
            ("wireless.default_radio0.device", "lan5"),
        ],
    );
    let p = run(
        &access("40"),
        &busy,
        &switch(&[(1, "lan1"), (2, "lan2"), (3, "lan3"), (4, "lan4"), (5, "lan5")]),
    );
    list(&p, "network.d.ports", &["wan", "lan5"]);
    assert!(op(&p, "network.uowbv40").is_none() && op(&p, "network.d.vlan_filtering").is_none());
    assert!(deleted(&p, "network.d.uow_removed_ports"));

    // Never disable an uplink and never switch a bridge it is outside of.
    quiet(&run(
        &parse_cfg("switch.status=enabled\nswitch.port.1.opmode=disabled"),
        &cur,
        &switch(&[(1, "wan")]),
    ));
    let p = run(
        &access("40"),
        &br_lan("lan1"),
        &Features { uplink_port: "wan".into(), ..switch(&[(1, "lan1")]) },
    );
    quiet(&p);
    assert!(has_note(&p, "not in br-lan"));

    // Missing port map. Keep active memberships and add only usable Wi-Fi VLANs.
    let mut active = cur.clone();
    put(
        &mut active,
        [
            ("network.d.vlan_filtering", "1"),
            ("network.lan.device", "br-lan.1"),
            ("network.uowbv1", "bridge-vlan"),
            ("network.uowbv1.device", "br-lan"),
            ("network.uowbv1.vlan", "1"),
            ("network.uowbv1.ports", "'wan:u*'"),
            ("network.uowbv20", "bridge-vlan"),
            ("network.uowbv20.device", "br-lan"),
            ("network.uowbv20.vlan", "20"),
            ("network.uowbv20.ports", "'wan:t'"),
            ("network.uowvlan20", "device"),
            ("network.uowvlan20.type", "bridge"),
            ("network.uowvlan20.name", "br-uow20"),
            ("network.uowvlan20.ports", "'br-lan.20'"),
            ("network.uow20", "interface"),
            ("network.uow20.device", "br-uow20"),
            ("network.uow20.proto", "none"),
        ],
    );
    let mut dual = wifi("20");
    dual.extend(switch_cfg());
    put(
        &mut dual,
        [
            ("wireless.2.devname", "wifi0ap2"),
            ("wireless.2.ssid", "iot"),
            ("bridge.3.devname", "br0.30"),
            ("bridge.3.port.1.devname", "wifi0ap2"),
            ("bridge.3.port.2.devname", "eth0.30"),
        ],
    );
    let p = run(&dual, &active, &switch(&[]));
    list(&p, "network.uowbv30.ports", &["wan:t"]);
    list(&p, "network.uowvlan30.ports", &["br-lan.30"]);
    assert!(!deleted(&p, "network.uowbv1") && !deleted(&p, "network.uowbv20") && has_note(&p, "not known"));
    let p = run(&dual, &active, &Features::default());
    quiet(&p);
    assert!(has_note(&p, "uplink port is not known"));

    // A user-filtered bridge and existing br-lan.20 attachment stay intact.
    active.retain(|k, _| !k.starts_with("network.uowbv"));
    put(
        &mut active,
        [
            ("network.custom_bv", "bridge-vlan"),
            ("network.custom_bv.device", "br-lan"),
            ("network.custom_bv.vlan", "1"),
        ],
    );
    let mut on = wifi("20");
    on.extend(access("40"));
    let p = run(&on, &active, &f);
    quiet(&p);
    assert!(has_note(&p, "non-uow bridge-vlan"));
    put(&mut active, [("network.uowbv1", "bridge-vlan")]);
    let mut off = wifi("20");
    put(&mut off, [("switch.status", "disabled")]);
    quiet(&run(&off, &active, &f));

    let c = access("40");
    for extra in [
        "network.lan6=interface\nnetwork.lan6.device=br-lan",
        "network.v5=device\nnetwork.v5.type=8021q\nnetwork.v5.ifname=br-lan",
        "network.lan.ifname=br-lan",
    ] {
        let mut u = cur.clone();
        if extra.starts_with("network.lan.ifname") {
            u.remove("network.lan.device");
        }
        u.extend(parse_uci(extra));
        let p = run(&c, &u, &f);
        quiet(&p);
        assert!(has_note(&p, "uses br-lan directly"));
    }
    let mut alias = cur.clone();
    put(&mut alias, [("network.lan6", "interface"), ("network.lan6.device", "@lan")]);
    assert_eq!(value(&run(&c, &alias, &f), "network.d.vlan_filtering"), "1");

    // Allow All on every jack should not convert the bridge.
    let mut plain = cur.clone();
    apply_ops(&mut plain, &run(&wifi("20"), &cur, &f).ops);
    put(&mut plain, [("network.uowvlan20.ports", "'wan.20'")]);
    let mut c = wifi("20");
    c.extend(switch_cfg());
    profile(&mut c, "1", "untagged");
    put(&mut c, [("switch.port.1.opmode", "switch")]);
    quiet(&run(&c, &plain, &f));

    // The first section named br-lan is an interface, not the bridge device.
    let u = parse_uci(
        "network.aaa=interface
network.aaa.name=br-lan
network.zzz=device
network.zzz.name=br-lan
network.zzz.ports=wan lan
network.lan=interface
network.lan.device=br-lan",
    );
    let mut c = switch_cfg();
    profile(&mut c, "1", "untagged");
    port_mode(&mut c, "1", 1, "tagged");
    for extra in [false, true] {
        if extra {
            profile(&mut c, "40", "tagged");
            port_mode(&mut c, "40", 1, "tagged");
        }
        let p = run(&c, &u, &f);
        assert_eq!(value(&p, "network.zzz.vlan_filtering"), "1");
        list(&p, "network.uowbv1.ports", &["wan:u*", "lan:t"]);
        if extra {
            list(&p, "network.uowbv40.ports", &["wan:t", "lan:t"]);
        }
    }
    let mut c = switch_cfg();
    put(&mut c, [("switch.vlan.1.id", "1"), ("switch.vlan.1.status", "disabled")]);
    list(&run(&c, &u, &f), "network.uowbv1.ports", &["wan:u*"]);
}

#[test]
fn user_filtered_bridge() {
    let mut cur = br_lan("lan1");
    put(
        &mut cur,
        [
            ("network.d.vlan_filtering", "1"),
            ("network.lan.device", "br-lan.1"),
            ("network.bv1", "bridge-vlan"),
            ("network.bv1.device", "br-lan"),
            ("network.bv1.vlan", "1"),
            ("network.bv1.ports", "lan1:u*"),
        ],
    );
    let check = |u: &UCI, parent: &str| {
        list(&run(&wifi("77"), u, &Features::default()), "network.uowvlan77.ports", &[parent]);
    };
    check(&cur, "lan1.77");
    put(
        &mut cur,
        [
            ("network.bv77", "bridge-vlan"),
            ("network.bv77.device", "br-lan"),
            ("network.bv77.vlan", "77"),
            ("network.bv77.ports", "lan1:t"),
        ],
    );
    check(&cur, "br-lan.77");
    cur.remove("network.d.vlan_filtering");
    check(&cur, "br-lan.77");
    put(&mut cur, [("network.d.vlan_filtering", "0")]);
    check(&cur, "lan1.77");
}

fn apply_plan(c: &Cfg, u: &mut UCI, f: &Features) {
    let p = plan(c, u, f);
    apply_ops(u, &p.ops);
}

#[test]
fn existing_vlan_on_upgrade() {
    let mut c = parse_cfg(CFG);
    let mut u = parse_uci(CUR);
    put(
        &mut c,
        [("wireless.1.devname", "ath1"), ("bridge.1.devname", "br0.20"), ("bridge.1.port.1.devname", "ath1")],
    );
    put(
        &mut u,
        [("network.uowvlan20", "device"), ("network.uow20", "interface"), ("wireless.ap0.network", "uow20")],
    );
    let f = Features { defer_vlans: true, uplink_port: "eth0".into(), ..Default::default() };
    apply_plan(&c, &mut u, &f);
    assert_ne!(u.s("wireless.ap0.disabled"), "1");
    assert_eq!(u["wireless.ap0.network"], "uow20");
    put(&mut c, [("bridge.1.devname", "br0.30")]);
    apply_plan(&c, &mut u, &f);
    assert_eq!(u["wireless.ap0.disabled"], "1");
    assert_eq!(u.s("network.uowvlan30"), "");
}

fn vlan_wlan() -> (Cfg, UCI, Features) {
    let c = test_cfg(&[TestWLAN { vlan: "20", ..TestWLAN::open("test") }]);
    let mut u = test_uci();
    put(&mut u, [("network.br.ports", "wan lan")]);
    let f = switch(&[(1, "lan")]);
    apply_plan(&c, &mut u, &f);
    (c, u, f)
}

#[test]
fn refused_bridge() {
    let (mut c, mut u, mut f) = vlan_wlan();
    c.extend(switch_cfg());
    put(&mut c, [("switch.vlan.1.id", "20"), ("switch.vlan.1.port.1.mode", "untagged")]);
    f.refused_bridge = true;
    quiet(&plan(&c, &u, &f));
    u.remove("network.uowvlan20");
    apply_plan(&c, &mut u, &f);
    assert_eq!(u["wireless.unifi_radio0_1.disabled"], "1");
    assert_eq!(u.s("network.uowvlan20"), "");
}

#[test]
fn deferred_switch_change() {
    let (mut c, mut u, mut f) = vlan_wlan();
    f.defer_vlans = true;
    c.extend(switch_cfg());
    put(&mut c, [("switch.vlan.1.id", "40"), ("switch.vlan.1.port.1.mode", "untagged")]);
    for (status, lan, port) in [("enabled", "br-lan.1", "br-lan.20"), ("disabled", "br-lan", "wan.20")] {
        put(&mut c, [("switch.vlan.status", status)]);
        apply_plan(&c, &mut u, &f);
        assert_eq!(u["network.lan.device"], lan);
        assert_eq!(u["network.uowvlan20.ports"], port);
        assert_ne!(u.s("wireless.unifi_radio0_1.disabled"), "1");
    }
}

#[test]
fn default_network_only() {
    let f = switch(&[(1, "lan1"), (3, "lan3")]);
    let mut cur = br_lan("wan lan1 lan3");
    let mut c = switch_cfg();
    profile(&mut c, "1", "untagged");
    put(&mut c, [("switch.port.1.opmode", "switch"), ("switch.port.3.opmode", "switch")]);
    port_mode(&mut c, "1", 3, "untagged");
    let p = run(&c, &cur, &f);
    assert_eq!(value(&p, "network.d.vlan_filtering"), "1");
    assert_eq!(value(&p, "network.lan.device"), "br-lan.1");
    list(&p, "network.uowbv1.ports", &["wan:u*", "lan1:u*", "lan3:u*"]);
    apply_ops(&mut cur, &p.ops);
    quiet(&run(&c, &cur, &f));
    c.remove("switch.vlan.1.port.3.mode");
    let p = run(&c, &cur, &f);
    assert!(deleted(&p, "network.d.vlan_filtering") && deleted(&p, "network.uowbv1"));
    assert_eq!(value(&p, "network.lan.device"), "br-lan");
}

fn all_networks() -> Cfg {
    let mut c = switch_cfg();
    profile(&mut c, "1", "untagged");
    profile(&mut c, "20", "tagged");
    profile(&mut c, "30", "tagged");
    put(&mut c, [("switch.port.1.opmode", "switch"), ("switch.port.2.opmode", "switch")]);
    c
}

#[test]
fn allow_all() {
    let f = switch(&[(1, "lan1"), (2, "lan2")]);
    let mut cur = br_lan("wan lan1 lan2");
    let mut c = all_networks();
    c.extend(wifi("20"));
    put(&mut c, [("switch.port.1.pvid", "1"), ("switch.port.2.pvid", "1")]);
    let p = run(&c, &cur, &Features::default());
    apply_ops(&mut cur, &p.ops);
    let plain = cur.clone();
    let p = run(&c, &cur, &f);
    quiet(&p);
    assert_eq!(p.notes, Vec::<String>::new());
    port_mode(&mut c, "1", 2, "untagged");
    port_mode(&mut c, "20", 2, "tagged");
    port_mode(&mut c, "30", 2, "exclude");
    let p = run(&c, &cur, &f);
    assert!(has_note(&p, "multicast enhancement"));
    assert_eq!(value(&p, "network.d.vlan_filtering"), "1");
    list(&p, "network.uowbv1.ports", &["wan:u*", "lan1:u*", "lan2:u*"]);
    list(&p, "network.uowbv20.ports", &["wan:t", "lan1:t", "lan2:t"]);
    list(&p, "network.uowbv30.ports", &["wan:t", "lan1:t"]);
    apply_ops(&mut cur, &p.ops);
    let p = run(&c, &cur, &f);
    quiet(&p);
    assert!(!has_note(&p, "multicast enhancement"));
    c.remove("switch.vlan.30.port.2.mode");
    quiet(&run(&c, &cur, &f));
    c.remove("switch.vlan.1.port.2.mode");
    c.remove("switch.vlan.20.port.2.mode");
    let p = run(&c, &cur, &f);
    apply_ops(&mut cur, &p.ops);
    assert_eq!(cur, plain);
}

#[test]
fn switch_port_profiles() {
    let f = switch(&[(1, "lan1"), (2, "lan2"), (3, "lan3"), (5, "wan")]);
    let cur = br_lan("wan lan1 lan2 lan3");
    let mut c = all_networks();
    put(&mut c, [("switch.port.3.opmode", "switch"), ("switch.port.5.status", "disabled")]);
    port_mode(&mut c, "1", 2, "untagged");
    port_mode(&mut c, "20", 2, "exclude");
    port_mode(&mut c, "30", 2, "exclude");
    port_mode(&mut c, "1", 3, "tagged");
    port_mode(&mut c, "20", 3, "untagged");
    let p = run(&c, &cur, &f);
    list(&p, "network.uowbv1.ports", &["wan:u*", "lan1:u*", "lan2:u*", "lan3:t"]);
    list(&p, "network.uowbv20.ports", &["wan:t", "lan1:t", "lan3:u*"]);
    list(&p, "network.uowbv30.ports", &["wan:t", "lan1:t"]);
    put(
        &mut c,
        [
            ("switch.vlan.40.id", "20"),
            ("switch.vlan.40.port.3.mode", "exclude"),
            ("switch.vlan.30.port.3.mode", "tagged\ninvalid"),
            ("switch.port.1.pvid", "30"),
        ],
    );
    let p = run(&c, &cur, &f);
    list(&p, "network.uowbv20.ports", &["wan:t", "lan1:t"]);
    list(&p, "network.uowbv30.ports", &["wan:t", "lan1:u*"]);
    put(&mut c, [("switch.vlan.status", "disabled")]);
    quiet(&run(&c, &cur, &f));
    quiet(&run(&Cfg::new(), &cur, &f));
}

#[test]
fn unsupported_switch_settings() {
    let cur = br_lan("wan lan");
    let f = switch(&[(1, "lan"), (5, "wan")]);
    let mut c = parse_cfg(
        "switch.dot1x.status=enabled\nswitch.port.1.dot1x.mode=auto\nswitch.port.5.dot1x.mode=auto",
    );
    let p = run(&c, &cur, &f);
    list(&p, "network.d.ports", &["wan"]);
    assert!(has_note(&p, "802.1X"));
    put(
        &mut c,
        [
            ("switch.port.1.dot1x.mode", "force_authorized"),
            ("switch.port.1.autoneg", "disabled"),
            ("switch.port.1.speed", "100\ninvalid"),
        ],
    );
    let p = run(&c, &cur, &f);
    quiet(&p);
    assert!(has_note(&p, "link settings") && !has_note(&p, "invalid"));
    let p = run(&parse_cfg("switch.port.1.status=disabled"), &cur, &Features::default());
    quiet(&p);
    assert!(has_note(&p, "swconfig"));
}
