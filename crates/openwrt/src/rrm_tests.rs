// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{Bss, Radio, ScanResult};
use base::{
    clock::{HOUR, MINUTE},
    Time,
};
use serde_json::json;
use std::collections::BTreeMap;

const ONE: &str = "02:00:00:00:00:01";
const TWO: &str = "02:00:00:00:00:02";

#[test]
fn element() {
    for (bssid, freq, channel, want) in [
        ("02:00:00:00:00:04", 5745, 149, "020000000004af1800007d9509"),
        (TWO, 2412, 1, "020000000002af080000510107"),
        ("x", 5745, 149, ""),
    ] {
        let got = neighbor_element(&Neighbor { bssid: bssid.into(), freq, channel, ..Neighbor::default() });
        assert_eq!(got.is_ok(), !want.is_empty());
        assert_eq!(got.unwrap_or_default(), want);
    }
}

fn own() -> Snapshot {
    Snapshot {
        radios: vec![Radio {
            vaps: vec![Radio { bssid: ONE.into(), ..Radio::default() }],
            ..Radio::default()
        }],
        ..Snapshot::default()
    }
}

#[test]
fn configured() {
    let peers = RoamingPeers(
        [
            (ONE, "home", 5180),
            (TWO, "home", 5745),
            (TWO, "home", 5745),
            ("02:00:00:00:00:03", "other", 5180),
            ("invalid", "home", 5180),
            ("02:00:00:00:00:04", "home", 5181),
        ]
        .map(|(mac, ssid, freq)| RoamingPeer { bssid: mac.into(), ssid: ssid.into(), freq, akms: None })
        .into(),
    );
    let nb = peers.neighbors(&own(), "home", "phy0-ap0");
    assert_eq!(nb.len(), 1);
    assert_eq!(nb[0].bssid, TWO);
    assert_eq!(nb[0].channel, 149);
}

#[test]
fn seen_and_own() {
    let now = Time::unix(10000);
    let scan = |time, macs: &[&str]| ScanResult {
        time,
        bss: macs.iter().map(|m| Bss { bssid: (*m).into(), ..Bss::default() }).collect(),
        ..ScanResult::default()
    };
    let old = scan(now - MINUTE * 20, &["a", "b"]);
    let stale = scan(now - HOUR * 2, &["z"]);
    let cur = crate::keep_seen(&old, scan(now, &["a"]), HOUR);
    assert_eq!(cur.bss.len(), 2);
    assert_eq!(cur.bss[1].bssid, "b");
    assert_eq!(cur.bss[1].seen, old.time);
    assert_eq!(cur.bss[0].seen, now);
    assert_eq!(crate::keep_seen(&stale, scan(now, &[]), HOUR).bss.len(), 0);
    let rows = crate::scan_table(&cur, now, &BTreeSet::new(), &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(rows.as_array().map_or(0, Vec::len), 0);
    let vap = |iface: &str, ssid: &str, bssid: &str| Radio {
        iface: iface.into(),
        ssid: ssid.into(),
        bssid: bssid.into(),
        mode: "Master".into(),
        ..Radio::default()
    };
    let s = Snapshot {
        radios: vec![
            Radio {
                band: "ng".into(),
                channel: 6,
                vaps: vec![vap("phy0-ap0", "home", ONE)],
                ..Radio::default()
            },
            Radio {
                band: "na".into(),
                channel: 36,
                vaps: vec![vap("phy1-ap0", "home", TWO), vap("phy1-ap1", "x", "02:00:00:00:00:03")],
                ..Radio::default()
            },
        ],
        ..Snapshot::default()
    };
    let nb = own_other_bands(&s, "home", "phy0-ap0");
    assert_eq!(nb.len(), 1);
    assert_eq!((&*nb[0].bssid, nb[0].freq, nb[0].channel), (TWO, 5180, 36));
}

#[test]
fn limits() {
    let peers = RoamingPeers(
        [
            ("one", "PSK SAE FT/SAE"),
            ("two", "PSK FT/PSK SAE"),
            ("both", "PSK FT/PSK SAE FT/SAE"),
            ("wpa3", "SAE FT/SAE"),
            ("unknown", ""),
        ]
        .map(|(ssid, akms)| RoamingPeer {
            ssid: ssid.into(),
            akms: Some(akms.split_whitespace().map(str::to_owned).collect()),
            ..RoamingPeer::default()
        })
        .into(),
    );
    assert_eq!(peers.ft_limits(), (BTreeSet::from(["one".into()]), BTreeSet::from(["two".into()])));
}

#[test]
fn parse_peers() {
    let s = own();
    for (entry, count, notes, listed, no_psk, no_sae) in [
        (
            r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}"#,
            1,
            0,
            true,
            true,
            false,
        ),
        (
            r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["WPA-PSK","FT-PSK","SAE","FT-SAE"]}"#,
            1,
            0,
            true,
            false,
            false,
        ),
        (
            r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":["WPA-PSK","sae"]}"#,
            1,
            0,
            true,
            true,
            true,
        ),
        (r#"{"ssid":"x","bssid":"02:00:00:00:00:02","akms":["PSK"]}"#, 1, 0, false, true, false),
        (r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180}"#, 1, 0, true, false, false),
        (r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5181,"akms":["PSK"]}"#, 1, 1, false, true, false),
        (r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5975,"akms":["PSK"]}"#, 1, 1, false, true, false),
        (
            r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":"5180","akms":["PSK"]}"#,
            1,
            1,
            false,
            true,
            false,
        ),
        (r#"{"ssid":"x","freq":5180,"akms":["PSK"]}"#, 1, 1, false, true, false),
        (r#"{"ssid":"x","bssid":"junk","freq":5180,"akms":["PSK"]}"#, 1, 1, false, true, false),
        (r#"{"ssid":"x","bssid":"03:00:00:00:00:02","freq":5180,"akms":["PSK"]}"#, 1, 1, false, true, false),
        (r#"{"bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK"]}"#, 0, 1, false, false, false),
        (r#"{"ssid":"x","bssid":"02:00:00:00:00:02","freq":5180,"akms":"PSK"}"#, 0, 1, false, false, false),
        (r#"null"#, 0, 1, false, false, false),
    ] {
        let input = format!(r#"[{entry},{{"ssid":"good","bssid":"02:00:00:00:00:09","akms":["PSK"]}}]"#);
        let (p, diagnostics) = parse_roaming_peers(input.as_bytes()).unwrap();
        assert_eq!(p.0.len(), count + 1, "{entry}");
        assert_eq!(diagnostics.len(), notes, "{entry}");
        let (psk, sae) = p.ft_limits();
        assert_eq!(
            (p.neighbors(&s, "x", "phy0-ap0").len() == 1, psk.contains("x"), sae.contains("x")),
            (listed, no_psk, no_sae),
            "{entry}"
        );
        assert!(psk.contains("good"));
        if entry.contains("03:00:") {
            assert_eq!(p.0[0].bssid, "");
        }
    }
    assert!(parse_roaming_peers(b"[").is_err());
}

#[test]
fn golden_neighbor_element() {
    for c in base::golden::cases("openwrt/neighbor_element.jsonl") {
        let n = Neighbor {
            bssid: c.input["BSSID"].as_str().unwrap().into(),
            freq: c.input["Freq"].as_i64().unwrap(),
            channel: c.input["Channel"].as_i64().unwrap(),
            ..Neighbor::default()
        };
        let (element, error) = match neighbor_element(&n) {
            Ok(el) => (el, String::new()),
            Err(e) => (String::new(), e.to_string()),
        };
        assert_eq!(json!({"element":element,"error":error}), c.output, "{}", c.name);
    }
}

#[test]
fn golden_parse_roaming_peers() {
    for c in base::golden::cases("openwrt/parse_roaming_peers.jsonl") {
        let result = parse_roaming_peers(c.input.as_str().unwrap().as_bytes());
        let out = match result {
            Err(e) => json!({"peers":null,"notes":null,"error":e.to_string()}),
            Ok((p, notes)) => {
                let peers: Vec<_> =
                    p.0.iter()
                        .map(|r| json!({"SSID":r.ssid,"BSSID":r.bssid,"Freq":r.freq,"AKMs":r.akms}))
                        .collect();
                json!({"peers":(!peers.is_empty()).then_some(peers),"notes":(!notes.is_empty()).then_some(notes),"error":""})
            }
        };
        assert_eq!(out, c.output, "{}", c.name);
    }
}

#[test]
fn local() {
    let raw = br#"{"value":["02:00:00:00:00:01","example","020000000001af180000802409"]}"#;
    for (ssid, bssid, ok) in [("example", ONE, true), ("Example", ONE, false), ("example", TWO, false)] {
        let n = Neighbor { ssid: ssid.into(), bssid: bssid.into(), ..Neighbor::default() };
        assert_eq!(local_report(raw, &n).is_some(), ok);
    }
}

// A reused interface must not receive the old SSID's list. hostapd adds
// entries at the front and reports its own element separately.
#[test]
fn sync_neighbors() {
    let own = r#"["02:00:00:00:00:01","example","020000000001af080000510107"]"#;
    let local = r#"["02:00:00:00:00:02","example","020000000002af180000802409"]"#;
    let remote = r#"["02:00:00:00:00:03","example","020000000003af1800007d9509"]"#;
    let nbrs = [
        Neighbor {
            bssid: "02:00:00:00:00:03".into(),
            ssid: "example".into(),
            freq: 5745,
            channel: 149,
            ..Neighbor::default()
        },
        Neighbor {
            bssid: TWO.into(),
            ssid: "example".into(),
            local_iface: "ap1".into(),
            ..Neighbor::default()
        },
        Neighbor {
            bssid: "02:00:00:00:00:04".into(),
            ssid: "other".into(),
            local_iface: "ap2".into(),
            ..Neighbor::default()
        },
    ];
    for unchanged in [false, true] {
        let cl = crate::Client::func(move |cmd, _| match cmd {
            "ubus call hostapd.ap0 rrm_nr_get_own; echo @@; ubus call hostapd.ap0 rrm_nr_list" => {
                let cur = if unchanged { format!("{own},{remote},{local}") } else { String::new() };
                Ok(format!(r#"{{"value":{own}}}@@{{"list":[{cur}]}}"#).into_bytes())
            }
            "ubus call hostapd.ap1 rrm_nr_get_own" => Ok(format!(r#"{{"value":{local}}}"#).into_bytes()),
            _ => {
                assert!(!unchanged);
                assert_eq!(
                    cmd,
                    format!(r#"ubus call hostapd.ap0 rrm_nr_set '{{"list":[{own},{local},{remote}]}}'"#)
                );
                Ok(vec![])
            }
        });
        assert_eq!(cl.sync_neighbors("ap0", &nbrs).unwrap(), !unchanged);
        assert!(cl.sync_neighbors("ap0;", &nbrs).is_err());
    }
}

#[test]
fn peer_list_type_error() {
    for (raw, kind) in [("1", "number"), ("{}", "object")] {
        let error = parse_roaming_peers(raw.as_bytes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("json: cannot unmarshal {kind} into Go value of type []jsontext.Value")
        );
    }
}
