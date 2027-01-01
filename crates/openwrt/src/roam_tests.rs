// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{Client, Radio};
use serde_json::{json, Value};

const CLIENT: &str = "02:00:00:00:00:03";
const LEGACY: &str = "02:00:00:00:00:04";
const TARGET: &str = "02:00:00:00:00:09";
const ELEMENT: &str = "020000000009020000007d9500";
const POLICY: &str = "example|wifi0";
fn row(bssid: &str, ssid: &str, el: &str) -> Vec<String> {
    vec![bssid.into(), ssid.into(), el.into()]
}
fn client(mac: &str, signal: i64) -> Station {
    Station { mac: mac.into(), signal, authorized: true, ..Station::default() }
}
fn fixture(stations: Vec<Station>) -> Snapshot {
    let v = Radio {
        mode: "Master".into(),
        iface: "ap0".into(),
        ssid: "example".into(),
        bssid: "02:00:00:00:00:01".into(),
        stations,
        ..Radio::default()
    };
    Snapshot { radios: vec![Radio { vaps: vec![v], ..Radio::default() }], ..Snapshot::default() }
}

#[test]
fn assist() {
    let mut s = fixture(vec![client(CLIENT, -75), client(LEGACY, -80)]);
    let v = &s.radios[0].vaps[0];
    let other =
        Radio { iface: "ap1".into(), bssid: "02:00:00:00:00:02".into(), stations: vec![], ..v.clone() };
    let mut bi = BSSInfo {
        wnm: BTreeMap::from([(CLIENT.into(), true), (LEGACY.into(), false)]),
        neighbors: vec![
            row(&v.bssid, &v.ssid, "020000000001af1800007d9509"),
            row(&other.bssid, &v.ssid, "020000000002af1800007d9509"),
            row("02:00:00:00:00:05", "different", "020000000005af1800007d9509"),
            row("02:00:00:00:00:06", &v.ssid, "bad"),
            row("02:00:00:00:00:07", &v.ssid, "020000000008af1800007d9509"),
        ],
    };
    s.radios.push(Radio { vaps: vec![other], ..Radio::default() });
    let mut thr = BTreeMap::from([(POLICY.into(), -75)]);
    let mut ra = RoamAssist::default();
    for sec in (0..=90).step_by(5) {
        if sec == 25 {
            bi.neighbors.push(row(TARGET, "example", ELEMENT));
        }
        if sec == 90 {
            thr.clear();
        }
        for st in &mut s.radios[0].vaps[0].stations {
            st.connected = sec;
        }
        let mut reads = 0;
        let (send, none) = ra.step(&thr, &s, Time::unix(1000 + sec), |iface| {
            reads += 1;
            assert_eq!(iface, "ap0");
            Ok(bi.clone())
        });
        assert_eq!(reads, i32::from(matches!(sec, 20 | 25 | 85)), "{sec}");
        assert_eq!(send.len(), usize::from(matches!(sec, 25 | 85)), "{sec}");
        assert_eq!(none.len(), usize::from(sec == 20));
        if sec == 20 {
            assert_eq!(none[0].mac, LEGACY);
        }
        if let Some(r) = send.first() {
            assert_eq!(r.mac, CLIENT);
            assert_eq!(r.neighbors, [ELEMENT]);
        }
    }
    assert_eq!(ra.stations.len(), 0);
}

#[test]
fn association() {
    for event in [
        "left",
        "rejoined",
        "new BSS",
        "recreated",
        "idle",
        "recovered",
        "unauthorized",
        "counter reset",
        "threshold",
    ] {
        let mut ra = RoamAssist::default();
        let mut thr = BTreeMap::from([(POLICY.into(), -75)]);
        let mut s = fixture(vec![]);
        for i in 0..10 {
            let mut st = client(CLIENT, -80);
            st.connected = 100 + 5 * i;
            st.rx_packets = 100 + i;
            if event == "rejoined" && i >= 4 {
                st.connected -= 120;
            }
            if event == "counter reset" && i >= 4 {
                st.rx_packets -= 104;
            }
            let v = &mut s.radios[0].vaps[0];
            v.stations = vec![st];
            if i == 4 {
                match event {
                    "left" => v.stations.clear(),
                    "new BSS" => "02:00:00:00:00:02".clone_into(&mut v.bssid),
                    "recreated" => v.if_index += 1,
                    "idle" => v.stations[0].inactive = 15000,
                    "recovered" => v.stations[0].signal = -74,
                    "unauthorized" => v.stations[0].authorized = false,
                    "threshold" => {
                        thr.insert(POLICY.into(), -76);
                    }
                    _ => {}
                }
            }
            let (send, _) = ra.step(&thr, &s, Time::unix(1000 + i * 5), |_| {
                Ok(BSSInfo {
                    wnm: BTreeMap::from([(CLIENT.into(), true)]),
                    neighbors: vec![row(TARGET, "example", ELEMENT)],
                })
            });
            let first = if matches!(event, "left" | "idle" | "recovered" | "unauthorized") { 9 } else { 8 };
            assert_eq!(send.len(), usize::from(i == first), "{event} {i}");
        }
    }
}

#[test]
fn fresh() {
    let mut h = History::default();
    let mut st = client(CLIENT, -80);
    for i in 0..10 {
        st.inactive = i * 1000;
        assert!(!h.sample(&st, -75, Time::unix(1000 + i)));
    }
    assert_eq!(h.weak, 1);
    let cl = Client::func(|_, _| panic!("empty request"));
    assert!(cl
        .bss_transition(&BTMRequest { iface: "ap0".into(), mac: CLIENT.into(), ..BTMRequest::default() })
        .is_err());
}

#[test]
fn parse() {
    let clients = r#"{"freq":5180,"clients":{
"02:00:00:00:00:0A":{"auth":true,"assoc":true,"rrm":[115,0,0,0,0],"extended_capabilities":[4,0,8,0,0,0,0,64]},
"02:00:00:00:00:02":{"auth":true,"assoc":true,"extended_capabilities":[4,0,0,0,0,0,0,64]},
"02:00:00:00:00:03":{"auth":true,"assoc":true,"extended_capabilities":[]}}}"#;
    let nr = r#"{"list":[["02:00:00:00:00:04","home","020000000004af1800007d9509"]]}"#;
    let bi = parse_bss_info(clients, nr).unwrap();
    assert_eq!(
        bi.wnm,
        BTreeMap::from([
            ("02:00:00:00:00:0a".into(), true),
            ("02:00:00:00:00:02".into(), false),
            (CLIENT.into(), false)
        ])
    );
    assert_eq!(bi.neighbors.len(), 1);
    assert_eq!(bi.neighbors[0][1], "home");
    assert_eq!(parse_bss_info(clients, "").unwrap().neighbors.len(), 0);
    assert!(parse_bss_info("", "").is_err());
}

#[test]
fn request() {
    let mut r = BTMRequest { mac: CLIENT.into(), neighbors: vec![ELEMENT.into()], ..BTMRequest::default() };
    let expected = json!({"addr":CLIENT,"disassociation_imminent":true,"abridged":true,"neighbors":[ELEMENT],"validity_period":30,"mbo_reason":5,"cell_pref":1,"reassoc_delay":0});
    assert_eq!(btm_request_json(&r), json::marshal(&expected));
    r.neighbors.clear();
    let empty: Value = serde_json::from_str(&btm_request_json(&r)).unwrap();
    assert_eq!(empty["abridged"], false);
    assert_eq!(empty["disassociation_imminent"], true);
    assert!(empty.get("neighbors").is_none());
    assert!(empty.get("disassociation_timer").is_none());
}

#[test]
fn empty_list() {
    let mut s = fixture(vec![client(CLIENT, -80)]);
    let mut ra = RoamAssist::default();
    let mut reads = 0;
    let thr = BTreeMap::from([(POLICY.into(), -75)]);
    for sec in 0..60 {
        s.radios[0].vaps[0].stations[0].connected = sec;
        ra.step(&thr, &s, Time::unix(1000 + sec), |_| {
            reads += 1;
            Ok(BSSInfo { wnm: BTreeMap::from([(CLIENT.into(), true)]), neighbors: vec![] })
        });
    }
    assert_eq!(reads, 12);
}

fn requests(rows: &[BTMRequest]) -> Value {
    if rows.is_empty() {
        return Value::Null;
    }
    Value::Array(rows.iter().map(|r|json!({"Iface":r.iface,"SSID":r.ssid,"MAC":r.mac,"Signal":r.signal,"Threshold":r.threshold,"Neighbors":(!r.neighbors.is_empty()).then_some(&r.neighbors)})).collect())
}

#[test]
fn golden_roam_assist() {
    let mut ra = RoamAssist::default();
    for c in base::golden::cases("openwrt/roam_assist.jsonl") {
        let q = c.input;
        let stations = q["stations"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|st| Station {
                mac: st["MAC"].as_str().unwrap().into(),
                signal: st["Signal"].as_i64().unwrap(),
                inactive: st["Inactive"].as_i64().unwrap(),
                connected: st["Connected"].as_i64().unwrap(),
                rx_packets: st["RxPackets"].as_i64().unwrap(),
                authorized: st["Authorized"].as_bool().unwrap(),
                ..Station::default()
            })
            .collect();
        let mut s = fixture(stations);
        let v = &mut s.radios[0].vaps[0];
        q["bssid"].as_str().unwrap().clone_into(&mut v.bssid);
        q["ssid"].as_str().unwrap().clone_into(&mut v.ssid);
        q["iface"].as_str().unwrap().clone_into(&mut v.iface);
        let now = Time::unix(q["now"].as_i64().unwrap());
        let thr = serde_json::from_value(q["thr"].clone()).unwrap_or_default();
        let bi = BSSInfo {
            wnm: serde_json::from_value(q["info"]["WNM"].clone()).unwrap_or_default(),
            neighbors: serde_json::from_value(q["info"]["Neighbors"].clone()).unwrap_or_default(),
        };
        let mut reads = 0;
        let (send, none) = ra.step(&thr, &s, now, |_| {
            reads += 1;
            Ok(bi.clone())
        });
        assert_eq!(
            json!({"send":requests(&send),"none":requests(&none),"reads":reads}),
            c.output,
            "{}",
            c.name
        );
    }
}

#[test]
fn hostapd_commands() {
    let cl = Client::func(|cmd, _| {
        if cmd==
        "ubus call hostapd.ap0 get_clients; echo @@; ubus call hostapd.ap0 rrm_nr_list 2>/dev/null; true" {
            Ok(br#"{"clients":{"02:00:00:00:00:03":{"extended_capabilities":[0,0,8]}}}@@{"list":[]}"#
                .to_vec())
        } else {
            assert_eq!(
                cmd,
                r#"ubus call hostapd.ap0 bss_transition_request '{"abridged":true,"addr":"02:00:00:00:00:03","cell_pref":1,"disassociation_imminent":true,"mbo_reason":5,"neighbors":["020000000009020000007d9500"],"reassoc_delay":0,"validity_period":30}'"#
            );
            Ok(vec![])
        }
    });
    let info = cl.bss_info("ap0").unwrap();
    assert_eq!(info.wnm.get(CLIENT), Some(&true));
    assert!(cl.bss_info("ap0;").is_err());
    let mut r = BTMRequest {
        iface: "ap0".into(),
        mac: CLIENT.into(),
        neighbors: vec![ELEMENT.into()],
        ..BTMRequest::default()
    };
    cl.bss_transition(&r).unwrap();
    r.mac.push('\'');
    assert!(cl.bss_transition(&r).is_err());
}
