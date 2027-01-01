// SPDX-License-Identifier: GPL-2.0-or-later

//! This crate against the recorded results.

use crate::testutil::{actions, TempDir};
use crate::*;
use base::clock::SECOND;
use base::golden::{cases, same};
use base::text::{hex, unhex};
use base::{Result, Time};
use serde_json::{json, Map, Value};

fn error<T>(r: &Result<T>) -> String {
    r.as_ref().map_or_else(ToString::to_string, |_| String::new())
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn golden_state() {
    let dir = TempDir::new();
    let path = dir.join("state.json");
    for c in cases("device/state.jsonl") {
        std::fs::write(&path, unhex(text(&c.input)).unwrap()).unwrap();
        let s = State::load(&path);
        assert_eq!(s.is_err(), c.output["error"], "{}: {}", c.name, error(&s));
        if let Ok(s) = s {
            s.unwrap().save(&path).unwrap();
            same(&c.name, &std::fs::read_to_string(&path).unwrap(), text(&c.output["file"]));
        }
    }
}

const KEY: &str = "a066a066a066a066a066a066a066a066";
const TOKEN: &str = "00112233445566778899AABBCCDDEEFF";

#[test]
fn golden_handle() {
    for c in cases("device/handle.jsonl") {
        let ops: Vec<&str> = c.input.as_array().unwrap().iter().map(text).collect();
        let dir = TempDir::new();
        let mut now = Time::unix(1_800_000_000);
        let dev = inform::Device {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: "192.0.2.50".into(),
            netmask: "255.255.255.0".into(),
            gateway: "192.0.2.1".into(),
            hostname: "ap".into(),
            ..Default::default()
        };
        let mut x = Session::new(State::new("http://192.0.2.1:8080/inform"), dev, dir.to_path_buf());
        (x.boot, x.ssh_port, x.wifi_caps, x.hw_caps) = (now, 2222, 0xf000_0001, 2);
        x.unhandled = Some(Ledger::open(dir.join("unhandled.json")));
        x.known_section = Some(|s| s == "aaa" || s == "radio");
        x.s.hash_id = "0123456789abcdef".into();
        let mut steps = c.output["steps"].as_array().unwrap().iter();
        for op in ops {
            now = now + SECOND * 10;
            match op {
                "!adopt" => {
                    (x.s.key, x.s.adopted, x.s.confirmed, x.s.gcm) = (KEY.into(), true, true, true);
                    x.s.guest_token = TOKEN.into();
                    continue;
                }
                "!rollback" => {
                    (x.s.rolled_back, x.s.rollback_reason, x.s.rollback_at) = (true, RollbackReason::WiFi, 5);
                    continue;
                }
                "!confirm" => {
                    if let Ok(b) = std::fs::read(dir.join("system_cfg.txt")) {
                        std::fs::write(dir.join(CONFIRMED_SETTINGS), b).unwrap();
                    }
                    continue;
                }
                "!event" => {
                    let event = [("event_string", "EVT_AP_RadarDetected"), ("vap", "a<b")];
                    x.notify(event.map(|(k, v)| (k.into(), v.into())).into(), now);
                    continue;
                }
                _ => {}
            }
            let got = match x.handle(op.as_bytes(), now) {
                // The records tell int64 from int
                Err(e) => json!({"error": e.to_string()}),
                Ok(mut o) => {
                    x.inform_done(false, true);
                    let field = |e: &String| e.starts_with("unhandled field ");
                    o.events.chunk_by_mut(|a, b| field(a) && field(b)).for_each(<[String]>::sort);
                    let server = (!o.server_time.is_zero()).then(|| o.server_time.as_unix_milli());
                    json!({"events": o.events, "actions": actions(&o), "server_time": server,
                        "interval": o.interval.to_string(),
                        "flags": format!("{} {} {} {} {} {} {} {}", o.immediate, o.changed, o.reset, o.unknown,
                            o.replacement, o.system_cfg_changed, o.system_cfg_saved, o.guest_config_confirmed),
                        "more": format!("{} {} {}", x.refusal_repeats, now.since(x.boot), x.s.awaiting_replacement())})
                }
            };
            let mut want = steps.next().unwrap().clone();
            if let Some(Value::String(e)) = want.get_mut("error") {
                *e = e.replace("of type int64", "of type int");
            }
            let show = |v: &Value| serde_json::to_string_pretty(v).unwrap();
            same(&format!("{}: {op}", c.name), &show(&got), &show(&want));
        }
        assert!(steps.next().is_none());
        if !["", TOKEN].contains(&x.s.guest_token.as_str()) {
            assert_eq!(x.s.guest_token.len(), 32);
            x.s.guest_token = "random".into();
        }
        // The order of the fields inside radio_table differs. To the
        // controller an object has none.
        let same_value = |got: Result<Vec<u8>>, want: &Value| {
            let show = |b: &[u8]| {
                serde_json::to_string_pretty(&serde_json::from_slice::<Value>(b).unwrap()).unwrap()
            };
            same(&c.name, &show(&got.unwrap()), &show(text(want).as_bytes()));
        };
        let body = |r: Result<Vec<u8>>| String::from_utf8(r.unwrap()).unwrap();
        if let Some(want) = c.output.get("payload_false") {
            same_value(x.payload(now, None), want);
            let extra: Map<String, Value> = serde_json::from_value(
                json!({"uptime": 5000, "sys_stats": 1, "ip": "192.0.2.51", "vap_table": [1.5, "<"]}),
            )
            .unwrap();
            same_value(x.payload(now, Some(extra)), &c.output["payload_true"]);
            assert_eq!(x.event_ready(now), c.output["event_ready"], "{}", c.name);
            if let Some(want) = c.output.get("event") {
                same(&c.name, &body(x.event_payload(now + SECOND * 3)), text(want));
            }
        }
        let path = dir.join("state.json");
        x.s.save(&path).unwrap();
        same(&c.name, &std::fs::read_to_string(&path).unwrap(), text(&c.output["state"]));
        x.unhandled.unwrap().flush();
        let ledger = std::fs::read_to_string(dir.join("unhandled.json")).unwrap_or_default();
        same(&c.name, &ledger, text(&c.output["unhandled"]));
    }
}

#[test]
fn golden_portal() {
    for c in cases("device/decrypt_ec.jsonl") {
        let got = decrypt_ec(text(&c.input["token"]), text(&c.input["ec"]));
        assert_eq!(error(&got), c.output["error"], "{}", c.name);
        let got = got.map_or(Value::Null, Value::Object);
        assert_eq!(base::json::marshal(&got), base::json::marshal(&c.output["object"]), "{}", c.name);
    }
    for c in cases("device/parse_portal_guest.jsonl") {
        let now = c.input["now"].as_i64().unwrap();
        let empty = Map::new();
        let m = c.input["object"].as_object().unwrap_or(&empty);
        let got = parse_portal_guest(m, text(&c.input["ap"]), now);
        assert_eq!(error(&got), c.output["error"], "{}", c.name);
        // The records also have what was read before an error
        if let Ok(g) = got {
            assert_eq!(
                json!({"MAC": g.mac, "Expire": g.expire, "URL": g.url}),
                c.output["guest"],
                "{}",
                c.name
            );
        }
    }
}

#[test]
fn golden_syslog() {
    for c in cases("device/seal_syslog.jsonl") {
        let bytes = |k: &str| unhex(text(&c.input[k])).unwrap();
        let nonce = bytes("nonce").try_into().unwrap_or_default();
        let got = syslog::seal(text(&c.input["key"]), text(&c.input["id"]), &bytes("msg"), nonce);
        assert_eq!(error(&got), c.output["error"], "{}", c.name);
        assert_eq!(hex(&got.unwrap_or_default()), c.output["packet"], "{}", c.name);
    }
    for c in cases("device/open_syslog.jsonl") {
        let got = open_syslog(text(&c.input["key"]), &unhex(text(&c.input["packet"])).unwrap());
        assert_eq!(error(&got), c.output["error"], "{}", c.name);
        if let Ok((id, msg)) = got {
            assert_eq!(json!([id, hex(&msg)]), json!([c.output["id"], c.output["msg"]]), "{}", c.name);
        }
    }
}
