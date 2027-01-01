// SPDX-License-Identifier: GPL-2.0-or-later

//! The scripts and commands against the recorded ones, byte for byte: A router
//! can be updated in the middle of a transaction.

use crate::apply::*;
use crate::collect::Radio;
use crate::restore::{archive_rollback, boot_restore, recover_live, ROLLBACK_STATUS};
use crate::*;
use base::golden::{cases, same};
use base::{Dur, Result, Time};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use translate::{BroadcastFilter, Op, Policy, Schedule, User, WLANKey, ACL, VAP};

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn list<T>(v: &Value, f: impl Fn(&Value) -> T) -> Vec<T> {
    v.as_array().into_iter().flatten().map(f).collect()
}
fn strings(v: &Value) -> Vec<String> {
    list(v, |s| text(s).to_string())
}
fn ops(v: &Value) -> Vec<Op> {
    list(v, |o| {
        let (key, old) = (text(&o["Key"]), text(&o["Old"]));
        let op = match &o["List"] {
            l @ Value::Array(_) => Op::list(key, strings(l), old),
            _ if o["Del"] == true => Op::del(key, old),
            _ => Op::set(key, text(&o["Value"]), old),
        };
        op.secret_if(o["Secret"] == true)
    })
}
fn acls(v: &Value) -> Vec<ACL> {
    list(v, |a| ACL {
        section: text(&a["Section"]).into(),
        policy: match text(&a["Policy"]) {
            "deny" => Policy::Deny,
            "allow" => Policy::Allow,
            _ => Policy::None,
        },
        macs: strings(&a["MACs"]),
    })
}
/// Where the scripts differ from the recorded ones on purpose (docs/internals.md,
/// "What differs on purpose"). With these lines put back they are the same.
fn as_recorded(script: &str, changes: &[(&str, &str, usize)]) -> String {
    changes.iter().fold(script.to_string(), |s, (ours, recorded, times)| {
        assert_eq!(s.matches(ours).count(), *times, "{ours}\nin\n{s}");
        s.replace(ours, recorded)
    })
}
/// An apply removes leftovers, and its services write files that others can read,
/// also after the rollback of its timer.
fn apply_as_recorded(script: &str) -> String {
    as_recorded(&live_as_recorded(script), &[(REMOVE_LEFTOVERS, "", 1), (READABLE, "", 2)])
}
/// A live change makes hostapd's file anew, for everybody to read.
fn live_as_recorded(script: &str) -> String {
    let list = r#"for uow_m in $uow_configured; do echo "$uow_m"; done > "$UOW_RUN/hostapd-$uow_if.maclist""#;
    let ours = format!("{{ rm -f \"$UOW_RUN/hostapd-$uow_if.maclist\" && (umask 022; {list}); }}");
    let live = script.contains("uow_live()");
    as_recorded(script, &[(&ours, list, usize::from(live))])
}
fn check_scripts(name: &str, got: Result<(String, String)>, want: &Value) {
    match got {
        Ok((batch, script)) => {
            assert_eq!(want["error"], "", "{name}");
            same(&format!("{name}: batch"), &batch, text(&want["batch"]));
            same(&format!("{name}: script"), &apply_as_recorded(&script), text(&want["script"]));
        }
        Err(e) => assert_eq!(want["error"], e.to_string(), "{name}"),
    }
}

#[test]
fn golden_uci_batch() {
    for c in cases("openwrt/uci_batch.jsonl") {
        match uci_batch(&ops(&c.input)) {
            Ok(b) => same(&c.name, &b, text(&c.output["batch"])),
            Err(e) => assert_eq!(c.output["error"], e.to_string(), "{}", c.name),
        }
    }
}

#[test]
fn golden_apply_script() {
    for c in cases("openwrt/apply_script.jsonl") {
        let rollback = Dur::secs(c.input["rollback"].as_i64().unwrap());
        let got = scheduled_apply_script(
            &ops(&c.input["ops"]),
            rollback,
            text(&c.input["id"]),
            c.input["schedule"].as_str(),
        );
        check_scripts(&c.name, got, &c.output);
    }
    for c in cases("openwrt/live_apply_script.jsonl") {
        let i = &c.input;
        let rollback = Dur::secs(i["rollback"].as_i64().unwrap());
        let got = live_apply_script(
            &ops(&i["ops"]),
            &acls(&i["changed"]),
            &strings(&i["keep"]),
            rollback,
            text(&i["id"]),
        );
        check_scripts(&c.name, got, &c.output);
    }
}

#[test]
fn golden_scripts() {
    for c in cases("openwrt/apply_scripts.jsonl") {
        let got = match c.name.as_str() {
            "confirm_script" => confirm_script(text(&c.input)),
            "cleanup_script" => cleanup_script(text(&c.input)),
            "boot_restore" => boot_restore(),
            "recover_live" => as_recorded(
                &recover_live(),
                &[(&keep_backups("$id"), "", 1), (WIFI_OUT_OF_MANAGEMENT, "", 1)],
            ),
            "rollback_status" => ROLLBACK_STATUS.into(),
            "archive_rollback" => archive_rollback(),
            "feature_script" => feature_script(),
            "setup_script" => setup_script().into(),
            other => panic!("unknown script {other}"),
        };
        if c.name == "feature_script" {
            // The recorded script read the program once for each name. The
            // questions are the same.
            let (head, rest) = got.split_once("\nhas() {").unwrap();
            let (first, _) = head.split_once("\n#").unwrap();
            let (_, rest) = rest.split_once('\n').unwrap();
            let want = regex_lite::Regex::new(r#"grep -q ?-?a (\S+) "\$b""#).unwrap();
            let want = want
                .replace_all(text(&c.output), "has $1")
                .replace(r#"tr '\0' '\n' < "$b" | grep -qx"#, r#"printf '%s\n' "$s" | grep -qx"#);
            same(&c.name, &format!("{first}\n{rest}"), &want);
            continue;
        }
        same(&c.name, &got, &guest_golden_tests::changed_script(&c.name, text(&c.output)));
    }
    for c in cases("openwrt/restore_script.jsonl") {
        same(&c.name, &restore_script(text(&c.input["id"]), c.input["timer"] == true), text(&c.output));
    }
    for c in cases("openwrt/rollback_now_script.jsonl") {
        same(
            &c.name,
            &as_recorded(
                &rollback_now_script(text(&c.input["id"]), c.input["wired_only"] == true),
                &[
                    (&keep_backups(text(&c.input["id"])), "", 1),
                    (WIFI_OUT_OF_MANAGEMENT, "", usize::from(c.input["wired_only"] != true)),
                ],
            ),
            text(&c.output),
        );
    }
}

#[test]
fn golden_broadcast_rules() {
    let vap = |ssid: &str, iface: &str, if_index| Radio {
        mode: "Master".into(),
        ssid: ssid.into(),
        iface: iface.into(),
        if_index,
        ..Radio::default()
    };
    let vaps = vec![vap("a", "phy0-ap0", 27), vap("b", "phy0-ap1", 5)];
    let snap = Snapshot {
        mac: "02:00:00:00:00:0F".into(),
        radios: vec![Radio { vaps, ..Radio::default() }],
        ..Snapshot::default()
    };
    for c in cases("openwrt/broadcast_rules.jsonl") {
        let filters =
            list(&c.input, |f| BroadcastFilter { arp: f["ARP"] == true, sources: strings(&f["Sources"]) });
        let keys = ["a", "b"].map(|ssid| WLANKey { ssid: ssid.into(), radio: "wifi0".into() });
        match snap.broadcast_rules(&keys.into_iter().zip(filters).collect()) {
            Ok(r) => same(&c.name, &r, text(&c.output["rules"])),
            Err(e) => assert_eq!(c.output["error"], e.to_string(), "{}", c.name),
        }
    }
}

fn rates(v: &Value) -> BTreeMap<String, ClientRate> {
    let rate = |r: &Value| ClientRate { down_kbps: int(&r["DownKbps"]), up_kbps: int(&r["UpKbps"]) };
    v.as_object().into_iter().flatten().map(|(m, r)| (m.clone(), rate(r))).collect()
}
fn int(v: &Value) -> i64 {
    v.as_i64().unwrap()
}

/// Calls the method that the case is named after: its result as it is recorded,
/// and the error.
pub(crate) fn call(cl: &Client, name: &str, args: &Value) -> (Value, Result<()>) {
    let nothing = |r| (Value::Null, r);
    let (method, rest) = name.split_once(' ').unwrap_or((name, ""));
    match method {
        "reboot" => nothing(cl.reboot()),
        "kick" => nothing(cl.kick(text(args))),
        "kick_from" => nothing(cl.kick_from(text(&args[0]), text(&args[1]))),
        "enforce_blocked" => nothing(cl.enforce_blocked(&strings(args))),
        "unblock" => nothing(cl.unblock(&strings(args))),
        "bans" => (json!(String::from_utf8(cl.bans().unwrap()).unwrap()), Ok(())),
        "has_tc" => (json!(cl.has_tc()), Ok(())),
        "confirm" => nothing(cl.confirm(text(args))),
        "begin_recovery_check" => nothing(cl.begin_recovery_check()),
        "restart_time_service" => nothing(cl.restart_time_service()),
        "set_clock" => nothing(cl.set_clock(Time::unix(int(args)))),
        "clock" => match cl.clock() {
            Ok(t) => (json!(t.as_unix()), Ok(())),
            Err(e) => nothing(Err(e)),
        },
        "wifi_healthy" => {
            let h = cl.wifi_healthy();
            (json!([h.ok(), h.why]), Ok(()))
        }
        "wifi_health" => {
            let v = |ssid: &str, scheduled| VAP {
                ssid: ssid.into(),
                device: "radio0".into(),
                scheduled,
                ..VAP::default()
            };
            let required =
                BTreeMap::from([("a".to_string(), v("x", true)), ("b".to_string(), v("y", false))]);
            let h = cl.wifi_health(&required, &["radio0".to_string()]);
            (json!([h.ok(), h.starting(), h.why]), Ok(()))
        }
        "check_rollback" => match cl.check_rollback(Time::unix(1_800_000_000)) {
            Ok(Rollback::None) => (json!([false, false, false]), Ok(())),
            Ok(Rollback::Waiting) => (json!([true, false, false]), Ok(())),
            Ok(Rollback::Check { archived }) => (json!([false, true, archived]), Ok(())),
            Err(e) => (json!([true, false, false]), Err(e)),
        },
        "set_shaping" => nothing(cl.set_shaping(&list(args, |s| IfShape {
            ifname: text(&s["Ifname"]).into(),
            if_index: int(&s["IfIndex"]),
            down_kbps: int(&s["DownKbps"]),
            up_kbps: int(&s["UpKbps"]),
            stations: strings(&s["Stations"]),
            own: rates(&s["Own"]),
        }))),
        "set_limits" => nothing(cl.set_limits(&list(args, |s| IfLimit {
            if_index: int(&s["IfIndex"]),
            down_kbps: int(&s["DownKbps"]),
            up_kbps: int(&s["UpKbps"]),
            own: rates(&s["Own"]),
        }))),
        "sync_acls" => nothing(cl.sync_acls(&acls(&args["acls"]), &strings(&args["keep"]))),
        "set_band_steering" => nothing(cl.set_band_steering(text(&args["mode"]), &strings(&args["ssids"]))),
        "sync_users" => {
            let users = list(args, |u| User { name: text(&u["Name"]).into(), hash: text(&u["Hash"]).into() });
            let (changed, r) = cl.sync_users(&users);
            (if changed.is_empty() { Value::Null } else { json!(changed) }, r)
        }
        "sync_snmp" => {
            let cfg =
                args.as_object().unwrap().iter().map(|(k, v)| (k.clone(), text(v).to_string())).collect();
            match snmp_config(&cfg) {
                Ok(conf) => {
                    let (changed, r) = cl.sync_snmp(&conf);
                    (json!(changed), r)
                }
                Err(e) => nothing(Err(e)),
            }
        }
        "prepare_schedules" => {
            let days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
            let schedules = list(args, |s| Schedule {
                section: text(&s["Section"]).into(),
                on_during: s["OnDuring"] == true,
                windows: days
                    .into_iter()
                    .filter(|d| s["Windows"][d].is_array())
                    .map(|d| (d, strings(&s["Windows"][d])))
                    .collect(),
            });
            match cl.prepare_schedules(&schedules) {
                Ok(conf) => (json!(conf), Ok(())),
                Err(e) => nothing(Err(e)),
            }
        }
        _ => panic!("unknown method {method} {rest}"),
    }
}

/// Three scripts write their files on flash in another way than the recorded
/// ones, which lost data when the flash was full or the power was cut
/// (`client::PUT`). The rest of them is the same, and so are all other commands.
fn same_but_for_flash(name: &str, got: &str, want: &str) {
    use crate::client::{sh_quote, PUT};
    let between = |s: &str, a: &str, b: &str| {
        s.split_once(a).and_then(|(_, s)| s.split_once(b)).map(|(s, _)| s.to_string()).unwrap()
    };
    if name.starts_with("sync_users ") {
        assert_eq!(got, format!("sh -c {}", sh_quote(&users::users_script())), "{name}");
    } else if name.starts_with("prepare_schedules ") {
        for (a, b) in [("helper=$(", "\nS=/etc"), ("\nwant=", "\nC=/etc")] {
            same(name, &between(got, a, b), &between(want, a, b));
        }
    } else if name.starts_with("sync_snmp ") {
        let want = want
            .replace("snmpd.conf\n", &format!("snmpd.conf\n{PUT}\n"))
            .replace(r#"else mv "$f.new""#, r#"else settle "$f.new"; mv "$f.new""#);
        same(name, got, &want);
    } else {
        same(name, got, want);
    }
}

#[test]
fn golden_client_commands() {
    for c in cases("openwrt/client_commands.jsonl") {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (log, answer) = (sent.clone(), text(&c.input["answer"]).to_string());
        let cl = Client::func(move |cmd, stdin| {
            log.lock()
                .unwrap()
                .push((cmd.to_string(), stdin.map(|b| String::from_utf8(b.to_vec()).unwrap())));
            if answer == "fail" {
                return Err(base::exec::Failed {
                    out: b"part\n".to_vec(),
                    err: base::err!("exit status 1: no"),
                });
            }
            Ok(answer.clone().into_bytes())
        });
        let (result, r) = call(&cl, &c.name, &c.input["args"]);
        let sent = sent.lock().unwrap();
        for (i, (got, want)) in sent.iter().zip(c.output["sent"].as_array().unwrap()).enumerate() {
            // Only the recovery after a lost timer has the added lines.
            let cmd = got.0.replace(&keep_backups("$id"), "").replace(WIFI_OUT_OF_MANAGEMENT, "");
            let cmd = live_as_recorded(&cmd);
            same_but_for_flash(&format!("{}: command {i}", c.name), &cmd, text(&want["cmd"]));
            assert_eq!(json!(got.1), want["stdin"], "{}: stdin {i}", c.name);
        }
        assert_eq!(sent.len(), c.output["sent"].as_array().unwrap().len(), "{}: commands", c.name);
        assert_eq!(c.output["error"], r.err().map_or_default(|e| e.to_string()), "{}", c.name);
        assert_eq!(result, c.output["result"], "{}", c.name);
    }
}

fn sum(s: &str) -> String {
    use sha2::{Digest, Sha256};
    base::text::hex(&Sha256::digest(base::golden::as_recorded(s).as_bytes()))
}
/// An error text, or "" with the hash of the script.
fn hashed(r: Result<String>) -> (String, String) {
    r.map_or_else(|e| (sum(""), e.to_string()), |s| (sum(&s), String::new()))
}

/// OXIDAIR_RANDOM: a longer file of the same kind, outside of the tree.
#[test]
fn golden_apply_random() {
    let file = std::env::var("OXIDAIR_RANDOM").unwrap_or("openwrt/apply_random.jsonl".into());
    for c in cases(&file) {
        let (name, i) = (&c.name, &c.input);
        let got = match name.split_once(' ').unwrap().0 {
            "health" => {
                let vaps = i["required"].as_object().unwrap().iter();
                let required = vaps.map(|(sec, v)| {
                    let v = VAP {
                        ssid: text(&v["SSID"]).into(),
                        device: text(&v["Device"]).into(),
                        ..VAP::default()
                    };
                    (sec.clone(), v)
                });
                let ask = |ifname: &str| i["answers"][ifname].as_str().unwrap_or_default().to_string();
                let out = text(&i["out"]).as_bytes();
                let h =
                    wifi_health_with_fallback(out, Some(&ask), &required.collect(), &strings(&i["enabled"]));
                let bad = "wireless status: ";
                let why = if h.why.starts_with(bad) { bad } else { &h.why };
                json!({"ok": h.ok(), "starting": h.starting(), "why": why, "dfs": h.dfs_only()})
            }
            "setup" => {
                let answer = text(i).as_bytes().to_vec();
                let s = Client::func(move |_, _| Ok(answer.clone())).setup().unwrap();
                let lan = s.guest_lan();
                let nets: Vec<String> = s.nets.iter().map(|(ip, bits)| format!("{ip}/{bits}")).collect();
                json!({
                    "flags": [s.bridge, s.hostapd, s.hostapd_cli, s.nft, s.apk, s.boot, s.veth, s.hostapd_runs],
                    "free": s.free_kb,
                    "text": [s.wpad, s.basic_wpad, s.route_dev, s.gateway, s.mesh_mac],
                    "failed": s.failed_radios, "nets": nets, "lan": lan.is_ok(), "why": lan.err().unwrap_or_default(),
                })
            }
            "apply" => {
                let after = Dur::secs(int(&i["seconds"]));
                let r = scheduled_apply_script(&ops(&i["ops"]), after, "abc", i["schedule"].as_str());
                scripts(r)
            }
            "live" => {
                let live = live_acl(&ops(&i["ops"]), &acls(&i["acls"]));
                let changed = live.clone().unwrap_or_default();
                let mut v = scripts(live_apply_script(&ops(&i["ops"]), &changed, &[], Dur::secs(60), "abc"));
                v["live"] = json!(live.is_some());
                v["changed"] = json!(changed.len());
                v
            }
            "limits" => {
                let own = rates(&i["Own"]);
                let s = IfShape {
                    ifname: text(&i["Ifname"]).into(),
                    if_index: int(&i["IfIndex"]),
                    down_kbps: int(&i["DownKbps"]),
                    up_kbps: int(&i["UpKbps"]),
                    stations: strings(&i["Stations"]),
                    own: own.clone(),
                };
                let limit = IfLimit { if_index: s.if_index, down_kbps: s.down_kbps, up_kbps: s.up_kbps, own };
                let other = IfLimit { if_index: 3, up_kbps: 9, ..IfLimit::default() };
                let (shape, shape_error) = hashed(shape::shape_script(&s));
                let (qos, qos_error) = hashed(qos::qos_ruleset(&[limit, other]));
                json!({"shape": shape, "shape_error": shape_error, "qos": qos, "qos_error": qos_error})
            }
            "snmp" => {
                let cfg =
                    i.as_object().unwrap().iter().map(|(k, v)| (k.clone(), text(v).to_string())).collect();
                match snmp_config(&cfg) {
                    Ok(conf) => json!({"conf": conf, "error": ""}),
                    Err(e) => json!({"conf": "", "error": e.to_string()}),
                }
            }
            kind => panic!("unknown kind {kind}"),
        };
        assert_eq!(got, c.output, "{name}: {i}");
    }
}

fn scripts(r: Result<(String, String)>) -> Value {
    match r {
        Ok((batch, script)) => {
            json!({"batch": batch, "script": sum(&apply_as_recorded(&script)), "error": ""})
        }
        Err(e) => json!({"batch": "", "script": sum(""), "error": e.to_string()}),
    }
}
