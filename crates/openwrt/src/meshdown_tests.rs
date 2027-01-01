// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

#[test]
fn child_device() {
    let (station, device, other, ambiguous) =
        ("02:00:00:00:00:12", "02:00:00:00:00:11", "02:00:00:00:00:99", "02:00:00:00:00:10");
    for (macs, want) in [
        (vec![device, other], device),
        (vec![station, device], device),
        (vec![station, other], ""),
        (vec![device, ambiguous], ""),
        (vec![], ""),
    ] {
        let child = MeshChild {
            station: Station { mac: station.into(), ..Default::default() },
            macs: macs.into_iter().map(String::from).collect(),
        };
        assert_eq!(child.device(), want);
    }
}

#[test]
fn down_rules() {
    for want in [
        format!("iifname \"{MESH_DOWN_IFNAME}*\" jump child"),
        "iifname \"uowd*\" jump child".into(),
        format!("oifname \"{MESH_DOWN_IFNAME}*\" oifname != @open drop"),
        "iifname != @open drop".into(),
    ] {
        assert!(down_rules!().contains(&want), "{want}");
    }
    assert!(!down_rules!().contains("elements"));
}

#[test]
fn collect_children_before_clients() {
    let station = Station { mac: "02:00:00:00:00:12".into(), rx_packets: 30, ..Default::default() };
    let vap = Radio {
        iface: MESH_DOWN_IFNAME.into(),
        stations: vec![station.clone(), Station { mac: "02:00:00:00:00:40".into(), ..Default::default() }],
        ..Default::default()
    };
    let port =
        Radio { iface: format!("{MESH_DOWN_IFNAME}.sta1"), stations: vec![station], ..Default::default() };
    let secs = crate::sections(
        r#"=== hostapd uowmesh0
{"cLiEnTs":{"02:00:00:00:00:12":{"ht":true,"Vht":true}}}
=== meshport uowmesh0.sta1
0x_5
"#,
    );
    let fdb = [FDBEntry { port: 5, mac: "02:00:00:00:00:11".into(), ..Default::default() }];
    let radios = take_mesh_children(vec![vap, port, Radio::default()], &fdb, &secs);
    assert_eq!(radios.len(), 2);
    assert_eq!(radios[1].stations.len(), 0);
    let row = downlink_vap("vwireap7", "wifi0", &radios[0], &radios[1]);
    assert_eq!(row["state"], "INIT");
    assert_eq!(row["num_sta"], 2);
    assert_eq!(row["sta_table"][0]["is_11ac"], true);
    assert_eq!(row["sta_table"][0]["serialno"], "02:00:00:00:00:11");
    assert_eq!(row["sta_table"][0]["rx_packets"], 30);
    assert!(row["sta_table"][1].get("serialno").is_none());
}

pub(crate) const MESH_CHILDREN: &str = r###"=== board
{"model":"x"}
=== fdb
020000000001 1 1 0 0
021000000011 5 0 100 0
021000000020 5 0 100 0
0210000000ff 1 0 100 0
=== iface uowmesh0 phy1
{"ssid":"vwire-1","bssid":"02:00:00:00:00:0A","mode":"Master","channel":36,"frequency":5180,"htmode":"VHT80","txpower":20,"noise":-95}
=== assoc uowmesh0
{"results":[{"mac":"02:10:00:00:01:20","signal":-50,"noise":-95,"rx":{"rate":6000,"packets":3,"bytes":100},"tx":{"rate":6000,"packets":3,"bytes":100}}]}
=== hostapd uowmesh0
{"clients":{"02:10:00:00:00:12":{"ht":true,"vht":true}}}
=== iface uowmesh0.sta1 phy1
{"ssid":"vwire-1","bssid":"02:00:00:00:00:0A","mode":"Master (VLAN)","channel":36,"frequency":5180}
=== assoc uowmesh0.sta1
{"results":[{"mac":"02:10:00:00:00:12","signal":-60,"noise":-95,"rx":{"rate":866700,"packets":30,"bytes":100},"tx":{"rate":866700,"packets":30,"bytes":100}}]}
=== meshport uowmesh0.sta1
0x5
=== iface phy1-ap0 phy1
{"ssid":"Example","bssid":"02:00:00:00:00:09","mode":"Master","channel":36,"frequency":5180,"htmode":"VHT80","txpower":20,"noise":-95}
=== assoc phy1-ap0
{"results":[{"mac":"02:00:00:00:00:77","signal":-70,"noise":-95,"rx":{"rate":6000,"packets":3,"bytes":100},"tx":{"rate":6000,"packets":3,"bytes":100}}]}
"###;

fn children_fields(dump: &str) -> serde_json::Map<String, Value> {
    let mut s = crate::parse(dump.as_bytes(), base::clock::now()).unwrap();
    if dump == MESH_CHILDREN {
        assert_eq!(s.radios.len(), 1);
        assert_eq!(s.radios[0].vaps.len(), 2);
    }
    let info = crate::CfgInfo {
        dev_name: [("vwire-1|wifi0".into(), "vwireap7".into()), ("Example|wifi0".into(), "wifi0ap0".into())]
            .into(),
        ..Default::default()
    };
    s.fields(None, &info, &std::collections::BTreeMap::new(), &crate::StationSink::default())
}

pub(crate) fn downlink(fields: &serde_json::Map<String, Value>) -> &Value {
    fields["vap_table"].as_array().unwrap().iter().find(|r| r["usage"] == "downlink").unwrap()
}

#[test]
fn children_inform() {
    let m = children_fields(MESH_CHILDREN);
    assert_eq!(m["num_sta"], 1);
    assert_eq!(m["uplink"], "eth0");
    let row = downlink(&m);
    assert_eq!(row["name"], "vwireap7");
    assert_eq!(row["up"], true);
    assert_eq!(row["channel"], 36);
    assert_eq!(row["num_sta"], 2);
    let stas = &row["sta_table"];
    assert_eq!(stas[0]["mac"], "02:10:00:00:00:12");
    assert_eq!(stas[0]["serialno"], "02:10:00:00:00:11");
    assert_eq!(stas[0]["rx_packets"], 30);
    assert_eq!(stas[0]["is_11ac"], true);
    assert_eq!(stas[1]["mac"], "02:10:00:00:01:20");
    assert!(stas[1].get("serialno").is_none());
    // The downlink is down without a cable, but the radio keeps its channel.
    let down = MESH_CHILDREN.replacen(
        r#","channel":36,"frequency":5180,"htmode":"VHT80","txpower":20,"noise":-95"#,
        "",
        1,
    );
    let m = children_fields(&down);
    assert_eq!(m["radio_table"][0]["channel"], 36);
    assert_eq!(downlink(&m)["up"], false);
    assert_eq!(downlink(&m)["state"], "INIT");
}

#[test]
fn children_while_meshing() {
    let m = children_fields(&format!(
        "{MESH_CHILDREN}{}",
        r#"=== iface phy1-sta0 phy1
{"ssid":"vwire-1","bssid":"02:00:00:00:00:0B","mode":"Client","channel":36,"frequency":5180}
=== assoc phy1-sta0
{"results":[]}
"#
    ));
    assert_eq!(downlink(&m)["up"], false);
    assert_eq!(downlink(&m)["state"], "INIT");
}

#[test]
fn sync_mesh_down() {
    use std::sync::{Arc, Mutex};
    for (vap, on, want) in
        [("wifi-iface\n", true, "ask guard watch"), ("", true, "ask"), ("", false, "remove")]
    {
        let did = Arc::new(Mutex::new(Vec::new()));
        let record = did.clone();
        let cl = Client::func(move |cmd, stdin| {
            let action = match cmd {
                MESH_DOWN_OWNED => "ask",
                _ if stdin == Some(MESH_DOWN_SCRIPT.as_bytes()) => "guard",
                WATCH_MESH_DOWN => "watch",
                REMOVE_MESH_DOWN => "remove",
                _ => panic!("{cmd}"),
            };
            record.lock().unwrap().push(action);
            Ok(if action == "ask" { vap.as_bytes().to_vec() } else { vec![] })
        });
        cl.sync_mesh_down(on).unwrap();
        assert_eq!(did.lock().unwrap().join(" "), want);
    }
}

#[test]
fn down_default() {
    let cfg = include_str!("../../../packaging/files/etc/config/oxidair");
    let defaults: Vec<_> = cfg
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            match (f.next(), f.next(), f.next()) {
                (Some("option"), Some("mesh_downlink"), Some(v)) => Some(v.trim_matches(['\'', '"'])),
                _ => None,
            }
        })
        .collect();
    assert_eq!(defaults, ["0"]);
}

#[test]
fn down_boot() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let init = include_str!("../../../packaging/files/etc/init.d/oxidair-early");
    let body = init.split_once("\nmesh_children_off() {").unwrap().1.split_once("\n}\n").unwrap().0;
    assert!(init.contains("\tmesh_children_off\n"));
    for (enabled, down, service, guard, want) in [
        (1, 1, true, true, ""),
        (0, 1, true, true, "delete"),
        (1, 0, true, true, "delete"),
        (1, 1, false, true, "delete"),
        (1, 1, true, false, "delete"),
    ] {
        let d = crate::mesh::run::TestDir::new();
        let dir = &d.0;
        for (name, does) in [("service", service), ("guard", guard)] {
            let file = format!("{dir}/{name}");
            fs::write(&file, format!("#!/bin/sh\n{does}\n")).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let body = body
            .replace("/etc/init.d/oxidair", &format!("{dir}/service"))
            .replace("/etc/oxidair/mesh-down.sh", &format!("{dir}/guard"));
        let script = format!(
            r#"config_load() {{ :; }}
config_get_bool() {{ case $1 in enabled) enabled={enabled} ;; *) mesh_downlink={down} ;; esac; }}
uci() {{ case "$*" in *.uow_mesh) echo downlink ;; *get*) echo wifi-iface ;; *delete*) echo delete ;; esac; }}
f() {{{body}
}}
f
"#
        );
        let out = base::exec::shell(&script, None).unwrap();
        assert_eq!(String::from_utf8_lossy(&out).trim(), want);
    }
}

#[test]
fn golden_down_scripts() {
    for c in base::golden::cases("openwrt/mesh_scripts.jsonl") {
        let script = match c.name.as_str() {
            "mesh_down_script" => MESH_DOWN_SCRIPT,
            "mesh_down_rules" => down_rules!(),
            _ => continue,
        };
        let want = crate::guest_golden_tests::changed_script(&c.name, c.output.as_str().unwrap());
        base::golden::same(&c.name, script, &want);
    }
}

#[test]
fn port_numbers() {
    for raw in ["0x5", "5", "05", "0b101", "0o5", "0X_5", "0_5", "0b1_01"] {
        assert_eq!(bridge_port(raw), Some(5), "{raw}");
    }
    for raw in ["", "+5", "0x+5", "_5", "5_", "0x__5", "0", "65536", "08", "0o8", "0b2"] {
        assert_eq!(bridge_port(raw), None, "{raw}");
    }
}
