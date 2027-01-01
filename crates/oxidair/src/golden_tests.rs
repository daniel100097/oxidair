// SPDX-License-Identifier: GPL-2.0-or-later

//! Small functions against the recorded results.

use crate::active::guest_union;
use crate::mesh::{mesh_want, MeshWant};
use crate::options::Options;
use crate::refused_bridge::{net_sig, refused_sig};
use crate::run::parse_wlan_ids;
use crate::syslog::uaf_syslog_line;
use crate::traffic::{traffic_from_cfg, TrafficPolicy};
use base::golden::{cases, same};
use openwrt::Client;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use translate::{Guest, Op};

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn golden_syslog_lines() {
    for c in cases("uow/uaf_syslog_line.jsonl") {
        let (host, tag) = (text(&c.input["host"]), text(&c.input["tag"]));
        if let Some(line) = c.input["line"].as_str() {
            // The records lose the time on the days 1 to 9, see the tests of
            // syslog.rs
            if line.get(..10).is_some_and(|date| date.contains("  ")) {
                assert_ne!(uaf_syslog_line(line, host, tag), text(&c.output), "{}", c.name);
                continue;
            }
            same(&c.name, &uaf_syslog_line(line, host, tag), text(&c.output));
            continue;
        }
        // Bytes that are no text: What the controller reads in them is U+FFFD
        let hex = |v: &Value| String::from_utf8_lossy(&base::text::unhex(text(v)).unwrap()).into_owned();
        same(&c.name, &uaf_syslog_line(&hex(&c.input["line_hex"]), host, tag), &hex(&c.output["hex"]));
    }
}

#[test]
fn golden_refused_settings() {
    for c in cases("uow/refused_sig.jsonl") {
        same(&c.name, &refused_sig(text(&c.input)), text(&c.output));
    }
    for c in cases("uow/net_sig.jsonl") {
        let op = |v: &Value| {
            let (key, value, old) = (text(&v["Key"]), text(&v["Value"]), text(&v["Old"]));
            let op = match &v["List"] {
                Value::Array(l) => Op::list(key, l.iter().map(|v| text(v).to_string()).collect(), old),
                _ if v["Del"] == true => Op::del(key, old),
                _ => Op::set(key, value, old),
            };
            op.secret_if(v["Secret"] == true)
        };
        let ops: Vec<Op> = c.input["raw"].as_array().unwrap().iter().map(op).collect();
        same(&c.name, &net_sig(&ops), text(&c.output));
    }
}

#[test]
fn golden_mesh_want() {
    for c in cases("uow/mesh_want.jsonl") {
        let cfg = serde_json::from_value(c.input["cfg"].clone()).unwrap();
        let got = match mesh_want(&cfg, text(&c.input["radio"])) {
            MeshWant::Arm { ssid, psk } => json!(["arm", ssid, psk]),
            MeshWant::Leave => json!(["leave", "", ""]),
            MeshWant::Disarm => json!(["disarm", "", ""]),
        };
        assert_eq!(got, c.output, "{}", c.name);
    }
}

#[test]
fn golden_wlan_ids() {
    for c in cases("uow/parse_wlan_ids.jsonl") {
        let (ids, error) = match parse_wlan_ids(text(&c.input)) {
            Ok(ids) => (ids, String::new()),
            Err(e) => (BTreeMap::new(), e.to_string()),
        };
        let want: Option<BTreeMap<String, String>> = serde_json::from_value(c.output["ids"].clone()).unwrap();
        assert_eq!((ids, error.as_str()), (want.unwrap_or_default(), text(&c.output["error"])), "{}", c.name);
    }
}

#[test]
fn golden_traffic() {
    for c in cases("uow/traffic_from_cfg.jsonl") {
        let want: TrafficPolicy = serde_json::from_value(c.output).unwrap();
        // Nothing of a kind is recorded as null
        let plain = |p: TrafficPolicy| {
            (p.limits.unwrap_or_default(), p.dev_name.unwrap_or_default(), p.filters.unwrap_or_default())
        };
        assert_eq!(plain(traffic_from_cfg(text(&c.input))), plain(want), "{}", c.name);
    }
}

#[test]
fn golden_guest_union() {
    for c in cases("uow/guest_union.jsonl") {
        let guest = |v: &Value| serde_json::from_value::<Guest>(v.clone()).unwrap();
        let got = guest_union(guest(&c.input["a"]), guest(&c.input["b"]));
        assert_eq!(got, guest(&c.output), "{}", c.name);
    }
}

#[test]
fn golden_led() {
    let dir = crate::tool_tests::TempDir::new();
    let mut d = crate::daemon::Daemon::test(&Arc::new(Client::func(|_, _| Ok(Vec::new()))), &dir);
    for c in cases("uow/led_wanted.jsonl") {
        let on = |k: &str| c.input[k].as_bool().unwrap();
        std::fs::write(d.core.cfg_path(), text(&c.input["cfg"])).unwrap();
        d.led.started = on("led_started");
        let s = &mut d.core.x.s;
        (s.adopted, s.locating, s.led) = (on("adopted"), on("locating"), on("led"));
        assert_eq!(d.led.wanted(&d.core).to_string(), text(&c.output), "{}", c.name);
    }
}

#[test]
fn golden_flags() {
    for c in cases("uow/flags.jsonl") {
        let args: Vec<String> = serde_json::from_value(c.input).unwrap();
        let (code, stderr, values) = match Options::parse("oxidair", &args) {
            Err(stop) => (stop.code, stop.text, BTreeMap::new()),
            Ok((mut o, given)) => {
                let flags = o.flags("oxidair");
                let values = given.names.iter().map(|n| (n.to_string(), flags.text(n))).collect();
                (0, String::new(), values)
            }
        };
        same(&c.name, &stderr, text(&c.output["stderr"]));
        let want: Option<BTreeMap<String, String>> =
            serde_json::from_value(c.output["values"].clone()).unwrap();
        assert_eq!((json!(code), values), (c.output["code"].clone(), want.unwrap_or_default()), "{args:?}");
    }
}
