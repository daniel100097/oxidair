// SPDX-License-Identifier: GPL-2.0-or-later

//! The guest rules against the recorded results.

use crate::guest::*;
use crate::guest_arp::{parse_guest_lan, GUEST_LAN_SCRIPT};
use crate::guest_binding::{parse_guest_stations, GUEST_STATION_SCRIPT};
use crate::guest_testutil::marker_of;
use crate::guest_vlan::*;
use crate::guestifs::WIFI_STATE_SCRIPT;
use crate::WifiState;
use base::golden::{cases, same};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use translate::{Guest, Op, VAP};

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
/// A list of texts, null for none.
fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().map(|s| text(s).to_string()).collect()
}
/// A list without entries is recorded as null.
fn or_null(v: Vec<String>) -> Value {
    if v.is_empty() {
        Value::Null
    } else {
        v.into()
    }
}
#[track_caller]
fn same_json(name: &str, got: &Value, want: &Value) {
    assert!(got == want, "{name}\n got: {got}\nwant: {want}");
}
/// Rules or a script, with the error in case.
#[track_caller]
fn same_rules(name: &str, got: &base::Result<String>, want: &Value) {
    let (rules, error) = match got {
        Ok(r) => (r.as_str(), String::new()),
        Err(e) => ("", e.to_string()),
    };
    same(name, rules, text(&want["rules"]));
    assert_eq!(error, text(&want["error"]), "{name}");
}

fn links(v: &Value) -> Vec<GuestVLANLink> {
    let link = |l: &Value| GuestVLANLink {
        bridge: text(&l["bridge"]).into(),
        addr: Prefix::parse(text(&l["addr"])).unwrap(),
    };
    v.as_array().unwrap().iter().map(link).collect()
}

#[test]
fn golden_scripts() {
    for c in cases("openwrt/guest_scripts.jsonl") {
        let got = match c.name.as_str() {
            "guest_lan_script" => GUEST_LAN_SCRIPT.to_string(),
            "guest_vlan_status" => GUEST_VLAN_STATUS.into(),
            "guest_vlan_shell" => guest_vlan_shell(),
            "guest_station_script" => GUEST_STATION_SCRIPT.into(),
            "wifi_state_script" => WIFI_STATE_SCRIPT.into(),
            "guest_dns_stop" => GUEST_DNS_STOP.into(),
            "portal_stop" => PORTAL_STOP.into(),
            "guest_nat" => guest_nat(false, "br-lan"),
            "guest_nat_vlan" => guest_nat(true, "br-lan"),
            name => panic!("{name}"),
        };
        same(&c.name, &got, &changed_script(&c.name, text(&c.output)));
    }
    for c in cases("openwrt/portal_start.jsonl") {
        same(&c.name, &portal_start(text(&c.input)), text(&c.output));
    }
}

/// A recorded script with what we changed on purpose, and why
/// (testdata/changed).
pub(crate) fn changed_script(name: &str, recorded: &str) -> String {
    let file = base::golden::root().join("testdata/changed/openwrt/scripts.jsonl");
    let mut script = recorded.to_string();
    for line in std::fs::read_to_string(file).unwrap().lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        if text(&c["script"]) != name {
            continue;
        }
        let (from, to) = (text(&c["from"]), text(&c["to"]));
        assert!(!text(&c["why"]).is_empty() && script.contains(from), "{name}: nothing to change: {from}");
        script = script.replace(from, to);
    }
    script
}

/// The recorded rules with what we changed on purpose. testdata/changed holds
/// each change with its reason. The name of the marker is the sum of the rules.
fn changed(recorded: &str) -> String {
    let marker = |rs: &str| marker_of(rs).unwrap_or_default().to_string();
    let file = base::golden::root().join("testdata/changed/openwrt/guest_ruleset.jsonl");
    let portal = recorded
        .split_once("\t\tip daddr @pre_allow accept\n")
        .and_then(|(_, s)| s.split_once("\t\tip daddr @restricted"));
    let portal: String = portal
        .map_or("", |(lines, _)| lines)
        .split_inclusive('\n')
        .filter(|l| !l.contains("@guest_web"))
        .collect();
    let mut rules = recorded.to_string();
    for line in std::fs::read_to_string(file).unwrap().lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let (from, to) = (text(&c["from"]), text(&c["to"]).replace("PORTAL", &portal));
        assert_ne!(text(&c["why"]), "");
        assert_eq!(rules.matches(from).count(), 1, "{from}");
        rules = rules.replacen(from, &to, 1);
    }
    rules.replacen(&marker(recorded), "MARKER", 1)
}

#[test]
fn golden_ruleset() {
    for c in cases("openwrt/guest_ruleset.jsonl") {
        let ifs = texts(&c.input["ifnames"]);
        let g: Guest = serde_json::from_value(c.input["g"].clone()).unwrap();
        let (lan, dns) = parse_guest_lan(text(&c.input["out"]), &ifs);
        let got = guest_ruleset(&ifs, &g, &dns, lan);
        if let Ok(got) = &got {
            let want = changed(text(&c.output["rules"]));
            same(&c.name, &got.replacen(marker_of(got).unwrap(), "MARKER", 1), &want);
        } else {
            same_rules(&c.name, &got, &c.output);
        }
    }
    for c in cases("openwrt/guest_closed.jsonl") {
        let got = guest_closed(&texts(&c.input["ifnames"]), ("br-lan", text(&c.input["gateway_mac"])));
        same_rules(&c.name, &got, &c.output);
    }
}

#[test]
fn golden_guest_vlan() {
    for c in cases("openwrt/guest_vlan_rules.jsonl") {
        let (rules, marker) = guest_vlan_rules(&texts(&c.input["bridges"]), &links(&c.input["links"]));
        same(&c.name, &rules, text(&c.output["rules"]));
        assert_eq!(marker, text(&c.output["marker"]));
    }
    for c in cases("openwrt/lease_problem.jsonl") {
        let taken = links(&c.input["taken"]);
        let taken: Vec<_> = taken.iter().collect();
        let got = lease_problem(parse_lease(text(&c.input["lease"])), &taken, &texts(&c.input["hosts"]));
        assert_eq!(got, text(&c.output), "{}", c.name);
    }
    for c in cases("openwrt/plan_guest_vlans.jsonl") {
        let f = parse_guest_vlans(text(&c.input["out"]));
        let (state, script) = plan_guest_vlans(&texts(&c.input["vids"]), &texts(&c.input["hosts"]), &f);
        same(&c.name, &script, text(&c.output["script"]));
        let state: Vec<Value> = state
            .iter()
            .map(|s| {
                // A prefix that is not there is recorded as ""
                let addr = s.addr.map_or_else(String::new, |a| a.to_string());
                json!({"ID": s.id, "Addr": addr, "Problem": s.problem})
            })
            .collect();
        same_json(&c.name, &state.into(), &c.output["state"]);
    }
}

#[test]
fn golden_guest_stations() {
    for c in cases("openwrt/parse_guest_stations.jsonl") {
        let got = match parse_guest_stations(text(&c.input)) {
            Err(e) => json!({"stations": null, "up": null, "error": e.to_string()}),
            Ok((stations, up)) => {
                let stations: BTreeMap<_, _> = stations
                    .into_iter()
                    .map(|(mac, s)| {
                        let ip = s.ip.map_or_else(String::new, |a| a.to_string());
                        (mac, json!({"Iface": s.iface, "Boot": s.boot, "Since": s.since, "IP": ip, "VLAN": s.vlan, "Missing": s.missing}))
                    })
                    .collect();
                json!({"stations": stations, "up": or_null(up), "error": ""})
            }
        };
        same_json(&c.name, &got, &c.output);
    }
}

fn vap(v: &Value) -> VAP {
    VAP {
        ssid: text(&v["SSID"]).into(),
        device: text(&v["Device"]).into(),
        guest: v["Guest"].as_bool().unwrap(),
        scheduled: v["Scheduled"].as_bool().unwrap(),
    }
}
fn vap_json(v: &VAP) -> Value {
    json!({"SSID": v.ssid, "Device": v.device, "Guest": v.guest, "Scheduled": v.scheduled})
}
fn op(v: &Value) -> Op {
    match v["Del"].as_bool().unwrap() {
        true => Op::del(text(&v["Key"]), text(&v["Old"])),
        false => Op::set(text(&v["Key"]), text(&v["Value"]), text(&v["Old"])),
    }
}

#[test]
fn golden_wifi_state() {
    for c in cases("openwrt/wifi_state.jsonl") {
        let list = |k: &str| c.input[k].as_array().unwrap();
        let guests: Vec<VAP> = list("guests").iter().map(vap).collect();
        let ops: Vec<Op> = list("ops").iter().map(op).collect();
        let phys: BTreeMap<String, String> = serde_json::from_value(c.input["phys"].clone()).unwrap();
        let got = match WifiState::parse(text(&c.input["text"])) {
            // The words of the JSON decoder are its own
            Err(_) => {
                assert_ne!(text(&c.output["error"]), "", "{}", c.name);
                continue;
            }
            Ok(w) => {
                let n = w.guest_ifnames(&guests, &phys);
                let (bss, starting) = w.guest_bss(&guests);
                let bss: BTreeMap<_, _> = bss.iter().map(|(k, v)| (k, vap_json(v))).collect();
                let starting: Vec<_> = starting.iter().map(vap_json).collect();
                json!({
                    "error": "", "live": or_null(n.live), "foreseen": or_null(n.foreseen), "settled": n.settled,
                    "after": or_null(w.guest_ifnames_after(&ops, &guests, &phys)),
                    "uncovered": or_null(w.uncovered(&ops, &guests, &phys, &texts(&c.input["covered"]))),
                    "bss": bss, "starting": if starting.is_empty() { Value::Null } else { json!(starting) },
                })
            }
        };
        // An empty list and none are the same here
        let mut want = c.output.clone();
        for v in want.as_object_mut().unwrap().values_mut().filter(|v| **v == json!([])) {
            *v = Value::Null;
        }
        same_json(&c.name, &got, &want);
    }
}
