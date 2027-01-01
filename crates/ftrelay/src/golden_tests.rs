// SPDX-License-Identifier: GPL-2.0-or-later

use crate::*;
use base::{
    golden::cases,
    json::json,
    text::{hex, unhex},
    Time,
};

#[test]
fn golden_frame() {
    for c in cases("ftrelay/to_unifi.jsonl") {
        let i = c.input;
        let p = unhex(i["packet"].as_str().unwrap()).unwrap();
        let src = parse_mac(i["src"].as_str().unwrap()).unwrap();
        let dst = parse_mac(i["dst"].as_str().unwrap()).unwrap();
        let out = to_unifi(&p, src, dst);
        assert_eq!(
            json!({"ok":out.is_some(),"packet":hex(&out.unwrap_or_default())}),
            c.output,
            "{}",
            c.name
        );
    }
    for c in cases("ftrelay/from_unifi.jsonl") {
        let p = unhex(c.input.as_str().unwrap()).unwrap();
        let got = from_unifi(&p);
        assert_eq!(got.is_some(), c.output["ok"], "{}", c.name);
        // Some rejected frames were recorded with their invalid sender. The
        // parser returns None, so the addresses cannot be used by accident.
        if let Some((frame, src, dst)) = got {
            assert_eq!(
                json!({"ok":true,"src":src.to_string(),"dst":dst.to_string(),"packet":hex(&frame)}),
                c.output,
                "{}",
                c.name
            );
        } else {
            assert_eq!(c.output["packet"], "");
        }
    }
}

#[test]
fn golden_hostapd() {
    for c in cases("ftrelay/parse_hostapd.jsonl") {
        let out = parse_hostapd(c.input.as_str().unwrap());
        let got: Vec<_> = out
            .iter()
            .map(|b| {
                json!({
                 "iface": b.iface, "bridge": b.bridge, "key": hex(&b.key),
                 "bssid": b.bssid.to_string(), "wlan": hex(&b.wlan)
                })
            })
            .collect();
        assert_eq!(json!(got), c.output, "{}", c.name);
    }
}

#[test]
fn golden_roam() {
    for c in cases("ftrelay/roam_bytes.jsonl") {
        let key = unhex(c.input["key"].as_str().unwrap()).unwrap();
        let r = &c.input["roam"];
        let roam = Roam {
            bssid: parse_mac(r["bssid"].as_str().unwrap()).unwrap(),
            client: parse_mac(r["client"].as_str().unwrap()).unwrap(),
            wlan: unhex(r["wlan"].as_str().unwrap()).unwrap().try_into().unwrap(),
            time: Time::unix(r["time"].as_i64().unwrap()),
        };
        assert_eq!(hex(&roam.bytes(&key).unwrap()), c.output, "{}", c.name);
    }
    for c in cases("ftrelay/parse_roam.jsonl") {
        let key = unhex(c.input["key"].as_str().unwrap()).unwrap();
        let p = unhex(c.input["packet"].as_str().unwrap()).unwrap();
        let out = match parse_roam(&p, &key) {
            Ok(r) => {
                json!({"error":"","roam":{"bssid":r.bssid.to_string(),"client":r.client.to_string(),"wlan":hex(&r.wlan),"time":r.time.as_unix()}})
            }
            Err(e) => json!({"error":e.to_string(),"roam":null}),
        };
        assert_eq!(out, c.output, "{}", c.name);
    }
}
