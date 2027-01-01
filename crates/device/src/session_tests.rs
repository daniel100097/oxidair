// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testutil::{actions, handle, new_session, payload, TempDir, NEW_KEY, OTHER_KEY};
use crate::AdoptRequest;
use std::os::unix::fs::PermissionsExt;

fn setparam(mgmt_cfg: &str) -> String {
    json!({"_type": "setparam", "mgmt_cfg": mgmt_cfg}).to_string()
}

// The adoption sequence seen on a real U7PG2 (open-unifi live log):
// setparam{mgmt_cfg with authkey, use_aes_gcm} -> device switches key + GCM.
#[test]
fn adoption_via_mgmt_cfg() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let o = handle(
        &mut x,
        &format!(
            r#"{{"_type":"setparam","mgmt_cfg":"capability=notif,notif-assoc-stat\nselfrun_guest_mode=pass\ncfgversion=1111222233334444\nled_enabled=true\nstun_url=stun://192.168.1.1:3478/\nmgmt_url=https://192.168.1.1:8443/manage/site/default\nauthkey={NEW_KEY}\nuse_aes_gcm=true\nreport_crash=true\n","server_time_in_utc":"1"}}"#
        ),
    );
    assert!(
        x.s.adopted && x.s.key == NEW_KEY && x.s.gcm && x.s.cfg_version == "1111222233334444",
        "{:?}",
        x.s
    );
    assert!(o.immediate && o.changed, "{o:?}");
    assert_eq!(actions(&o), ["led:on"]);
    assert_eq!(
        o.events,
        ["setparam: mgmt_cfg keys=[capability selfrun_guest_mode cfgversion led_enabled stun_url mgmt_url authkey use_aes_gcm report_crash] cfgversion 0->1111222233334444 ADOPTED: new authkey stored GCM on"]
    );
    let m = payload(&mut x);
    assert_eq!(
        [&m["default"], &m["state"], &m["cfgversion"], &m["x_aes_gcm"]],
        [&json!(false), &json!(2), &json!("1111222233334444"), &json!(true)]
    );
    assert!(matches!(x.cipher(), inform::Cipher::Gcm), "cipher not GCM after use_aes_gcm=true");
}

#[test]
fn adopted_payload_stats() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    x.s.adopted = true;
    // The simulator has no AP to read from.
    let sim = payload(&mut x);
    assert_eq!(sim["sys_stats"]["mem_total"], 129130496);
    assert_eq!(sim["radio_table_stats"].as_array().unwrap().len(), 2);
    let stats = json!({
        "sys_stats": {"mem_total": 1 << 30, "loadavg_1": "0.75"},
        "radio_table_stats": [{"radio": "6e", "channel": 37, "num_sta": 3}],
    });
    let got = x.payload(clock::now(), stats.as_object().cloned()).unwrap();
    let got: Value = serde_json::from_slice(&got).unwrap();
    for (key, want) in stats.as_object().unwrap() {
        assert_eq!(&got[key], want, "{key}");
    }
    // An AP without a reading must not look like the simulator.
    let got: Value = serde_json::from_slice(&x.payload(clock::now(), Some(Map::new())).unwrap()).unwrap();
    assert!(got.get("sys_stats").is_none() && got.get("radio_table_stats").is_none());
}

// A later mgmt_cfg must not replace an adopted key (stuck-adopt bug).
#[test]
fn authkey_only_from_default() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam(&format!("authkey={NEW_KEY}\n")));
    let o = handle(&mut x, &setparam("authkey=ffffffffffffffffffffffffffffffff\n"));
    assert_eq!(x.s.key, NEW_KEY, "key replaced");
    assert!(o.events[0].contains("(ignored a different authkey"), "{o:?}");
}

#[test]
fn full_provisioning_saves_but_does_not_log_system_cfg() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam(&format!("authkey={NEW_KEY}\n")));
    let cfg = "aaa.1.ssid=HomeWiFi\naaa.1.wpa_psk=SECRETSECRET\nradio.1.phyname=wifi0\n";
    let reply = json!({"_type": "setparam", "cfgversion": "abcdabcdabcdabcd", "system_cfg": cfg, "blocked_sta": "",
        "mgmt_cfg": "cfgversion=abcdabcdabcdabcd\n"});
    let o = handle(&mut x, &reply.to_string());
    assert_eq!(x.s.cfg_version, "abcdabcdabcdabcd");
    assert!(
        o.system_cfg_saved && o.system_cfg_changed && o.guest_config_confirmed && !o.replacement,
        "{o:?}"
    );
    assert_eq!(std::fs::read_to_string(dir.join("system_cfg.txt")).unwrap(), cfg);
    assert_eq!(x.s.system_cfg_n, i64::try_from(cfg.len()).unwrap());
    for e in &o.events {
        assert!(!e.contains("SECRET") && !e.contains("HomeWiFi"), "event leaks system_cfg values: {e}");
    }
    assert_eq!(
        o.events,
        [format!(
            "setparam: mgmt_cfg keys=[cfgversion] cfgversion 0->abcdabcdabcdabcd system_cfg {} bytes saved (not applied), sections=[aaa radio] blocked_sta=0",
            cfg.len()
        )]
    );
    // the same again is no change
    let o = handle(&mut x, &reply.to_string());
    assert!(o.system_cfg_saved && !o.system_cfg_changed && !o.guest_config_confirmed, "{o:?}");
    // unless the AP has confirmed something else
    std::fs::write(dir.join(CONFIRMED_SETTINGS), "older").unwrap();
    assert!(handle(&mut x, &reply.to_string()).system_cfg_changed);
}

// Settings that were rolled back are not taken again until others arrive.
#[test]
fn refused_settings() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let reply =
        |v: &str, cfg: &str| json!({"_type": "setparam", "cfgversion": v, "system_cfg": cfg}).to_string();
    handle(&mut x, &reply("a", "radio.1=1\n"));
    (x.s.rolled_back, x.s.rollback_at, x.s.rollback_reason) = (true, 5, RollbackReason::WiFi);
    std::fs::write(dir.join(CONFIRMED_SETTINGS), "radio.1=0\n").unwrap();
    assert_eq!(payload(&mut x)["cfgversion"], "0");
    for repeat in 1..5 {
        let o = handle(&mut x, &reply("a", "radio.1=1\n"));
        assert!(!o.system_cfg_saved && !o.changed && x.s.rolled_back, "{o:?}");
        assert_eq!(o.events.iter().any(|e| e.contains("remain unapplied")), repeat == 3, "{o:?}");
    }
    assert_eq!(payload(&mut x)["cfgversion"], "a");
    // The version arrives first. The old settings must not run under it.
    handle(&mut x, &reply("b", ""));
    assert!(x.s.rollback_version == "a" && x.s.awaiting_replacement() && x.s.rolled_back);
    let o = handle(&mut x, &reply("b", "radio.1=1\n"));
    assert!(o.system_cfg_saved && o.replacement && o.system_cfg_changed && !x.s.rolled_back, "{o:?}");
    assert!(
        x.s.rollback_version.is_empty()
            && x.s.rollback_at == 0
            && x.s.rollback_reason == RollbackReason::None
    );
}

#[test]
fn upgrade_is_never_applied() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let later = x.boot + Dur::secs(100);
    let js = r#"{"_type":"upgrade","version":"6.8.9.99999","url":"http://192.168.1.1:8080/dl/firmware/x.bin","sha256sum":"00"}"#;
    let o = x.handle(js.as_bytes(), later).unwrap();
    assert!(x.s.version == "6.8.9.99999" && x.boot == later && o.immediate && o.actions.is_empty(), "{o:?}");
    assert_eq!(o.events, ["UPGRADE requested to \"6.8.9.99999\" (from host 192.168.1.1:8080): NOT applied, nothing downloaded; reporting \"6.8.9.99999\" and faking a reboot"]);
}

#[test]
fn upgrade_without_target_version() {
    let dir = TempDir::new();
    for reply in [
        r#"{"_type":"upgrade","version":"unknown","url":"http://192.0.2.99/fw.bin"}"#,
        r#"{"_type":"cmd","cmd":"upgrade","version":""}"#,
    ] {
        let mut x = new_session(&dir);
        x.s.version = "6.8.9.99999".into();
        let o = handle(&mut x, reply);
        assert_eq!(x.s.version, "6.8.9.99999");
        assert!(o.immediate && !o.changed && o.actions.is_empty(), "{o:?}");
    }
}

#[test]
fn setdefault_and_cmds() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam(&format!("authkey={NEW_KEY}\nuse_aes_gcm=true\n")));
    x.s.guest_token = "AB".into();
    x.s.traffic_policy = Some("{}".into());
    let o = handle(&mut x, r#"{"_type":"cmd","cmd":"setdefault"}"#);
    assert!(!x.s.adopted && x.s.key == DEFAULT_KEY_HEX && !x.s.gcm && x.s.cfg_version == "0", "{:?}", x.s);
    assert!(o.reset && o.changed && x.s.traffic_policy.is_none() && x.s.guest_token.len() == 32, "{:?}", x.s);
    let adopt = format!(
        r#"{{"_type":"cmd","cmd":"set-adopt","key":"{NEW_KEY}","uri":"http://192.168.1.1:8080/inform"}}"#
    );
    handle(&mut x, &adopt);
    assert!(x.s.adopted && x.s.key == NEW_KEY, "after set-adopt: {:?}", x.s);
    handle(&mut x, r#"{"_type":"setdefault"}"#);
    assert!(!x.s.adopted, "top-level setdefault ignored");
}

#[test]
fn state_round_trip() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let p = dir.join("state.json");
    assert_eq!(State::load(&p).unwrap(), None);
    x.s.key = NEW_KEY.into();
    x.s.inform_addr.insert("unifi.home.example".into(), "192.168.0.14".into());
    x.s.save(&p).unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(State::load(&p).unwrap().unwrap(), x.s);
    // a state file from before inform_addr
    let old =
        format!(r#"{{"key":"{NEW_KEY}","adopted":true,"inform_url":"http://192.168.1.1:8080/inform"}}"#);
    std::fs::write(&p, old).unwrap();
    let s = State::load(&p).unwrap().unwrap();
    assert!(s.adopted && s.inform_addr.is_empty(), "{s:?}");
    // a damaged one is an error, not a new AP
    for bad in ["", "{", "[]", r#"{"gcm":1}"#, r#"{"guests":{"a":"x"}}"#, r#"{"rollback_reason":256}"#] {
        std::fs::write(&p, bad).unwrap();
        assert!(State::load(&p).is_err(), "{bad}");
    }
}

// mgmt_cfg moves the inform URL to a name: the controller has just answered at
// the previous address, so that is the name's address.
#[test]
fn inform_url_name_from_mgmt_cfg_learns_addr() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam("cfgversion=1\ninform_url=http://unifi.test:8080/inform\n"));
    assert_eq!(x.s.inform_url, "http://unifi.test:8080/inform");
    assert_eq!(x.s.inform_addr["unifi.test"], "192.168.1.1");
}

// "Override inform host": the controller repeats the setparam until the device
// reports the new address.
#[test]
fn inform_url_from_mgmt_cfg() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam(&format!("authkey={NEW_KEY}\ncfgversion=1\n")));
    let o = handle(&mut x, &setparam("cfgversion=1\ninform_url=http://192.168.1.9:8080/inform\n"));
    assert!(x.s.inform_url == "http://192.168.1.9:8080/inform" && o.changed && o.immediate, "{o:?}");
    let m = payload(&mut x);
    assert_eq!((&m["inform_url"], &m["inform_ip"]), (&json!(x.s.inform_url), &json!("192.168.1.9")));
    for bad in ["ftp://192.168.1.9/x", "192.168.1.9:8080", "http://"] {
        handle(&mut x, &setparam(&format!("cfgversion=1\ninform_url={bad}\n")));
        assert_eq!(x.s.inform_url, "http://192.168.1.9:8080/inform", "malformed inform_url {bad} taken");
    }
}

// A setparam the controller keeps repeating unchanged must not keep the device
// informing twice a second for ever.
#[test]
fn repeated_setparam_stops_hurrying() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let same = setparam("cfgversion=7\nsomething_new=1\n");
    let got: Vec<bool> = (0..6).map(|_| handle(&mut x, &same).immediate).collect();
    assert_eq!(got, [true, true, true, false, false, false]);
    assert!(
        handle(&mut x, &setparam("cfgversion=8\n")).immediate,
        "a new setparam must be answered right away"
    );
}

#[test]
fn server_time_forms() {
    let at = |v: &str| {
        let js = format!(r#"{{"_type":"noop","interval":10,"server_time_in_utc":{v}}}"#);
        let o = Session::default().handle(js.as_bytes(), clock::now()).unwrap();
        assert_eq!(o.interval, Dur::secs(10));
        o.server_time
    };
    for v in [r#""1700000000000""#, "1700000000000", "1.7e12"] {
        assert_eq!(at(v).as_unix(), 1_700_000_000, "{v}");
    }
    for v in [r#""""#, r#""x""#, "null", "true", "-5", r#""-99999999999999999999""#, "[1]"] {
        assert!(at(v).is_zero(), "{v}");
    }
    assert!(!at(r#""99999999999999999999""#).is_zero());
    let o = handle(&mut Session::default(), r#"{"_type":"noop"}"#);
    assert!(o.server_time.is_zero(), "no server time sent");
}

#[test]
fn refused_commands() {
    const TOKEN: &str = "VGhpcyBpcyBhIG9uZS10aW1lIHRva2VuIGZvciBhbiB1cGxvYWQ=";
    for (cmd, want) in [
        ("get-support-file", "not supported"),
        ("build-ssh-session", "not supported"),
        ("close-ssh-session", "not supported"),
        ("run", "refused"),
    ] {
        let js = format!(
            r#"{{"_type":"cmd","cmd":"{cmd}","token":"{TOKEN}","password":"p4ss","shellcmd":"reboot","upload_url":"https://192.0.2.1:28082/x"}}"#
        );
        let o = handle(&mut Session::default(), &js);
        let all = o.events.join("\n");
        assert!(all.contains(want) && o.actions.is_empty() && !o.changed, "{cmd}: {o:?}");
        assert!(!all.contains(TOKEN) && !all.contains("p4ss"), "{cmd}: a secret is in the log: {all}");
    }
}

#[test]
fn raw_reply_hides_secrets() {
    const TOKEN: &str = "VGhpcyBpcyBhIG9uZS10aW1lIHRva2VuIGZvciBhbiB1cGxvYWQ=";
    let js = format!(
        r#"{{"_type":"cmd","cmd":"something-new","token":"{TOKEN}","pinned_pubkey":"sha256//abc","note":"kept"}}"#
    );
    let all = handle(&mut Session::default(), &js).events.join("\n");
    assert!(all.contains("raw reply") && all.contains("kept"), "no raw reply for an unknown cmd: {all}");
    assert!(!all.contains(TOKEN) && !all.contains("sha256//abc"), "a secret is in the raw reply: {all}");
}

// Only a GCM session under the AP's own key may stop its mesh.
#[test]
fn mesh_halt() {
    let halt = |x: &mut Session, fields: &str| {
        let o = handle(x, &format!(r#"{{"_type":"cmd","cmd":"mesh-halt"{fields}}}"#));
        (actions(&o), o.events)
    };
    let own = || {
        let mut x = Session::default();
        (x.s.adopted, x.s.gcm, x.s.key) = (true, true, NEW_KEY.into());
        x
    };
    assert_eq!(
        halt(&mut own(), r#","timeout":60"#),
        (vec!["mesh-halt:60".to_string()], vec!["cmd mesh-halt for 60 s".to_string()])
    );
    let declined = (Vec::new(), vec!["cmd mesh-halt declined".to_string()]);
    for bad in ["", r#","timeout":0"#, r#","timeout":601"#, r#","timeout":"60""#, r#","timeout":null"#] {
        assert_eq!(halt(&mut own(), bad), declined, "{bad}");
    }
    let changes: [fn(&mut Session); 4] = [
        |x| x.s.adopted = false,
        |x| x.s.gcm = false,
        |x| x.s.key.clear(),
        |x| x.s.key = DEFAULT_KEY_HEX.to_uppercase(),
    ];
    for change in changes {
        let mut x = own();
        change(&mut x);
        assert_eq!(halt(&mut x, r#","timeout":60"#), declined);
    }
}

// The config version in a reply must not choose where the history copy of the
// configuration is written.
#[test]
fn history_name_from_version() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }
    for v in ["/../../../../x", "../../x", "a/b", "..", "0123456789abcdef"] {
        let root = TempDir::new();
        let mut x = new_session(&root);
        // the state directory sits two levels down, so an escape stays in root
        x.state_dir = root.join("etc").join("state");
        std::fs::create_dir_all(&x.state_dir).unwrap();
        let js = json!({"_type": "setparam", "mgmt_cfg": format!("cfgversion={v}\n"), "system_cfg": "radio.1.name=wifi0\n"});
        handle(&mut x, &js.to_string());
        let mut got = Vec::new();
        walk(&root, &mut got);
        assert_eq!(got.len(), 2, "version {v}: files {got:?}");
        for f in got {
            let history = f.parent() == Some(&x.state_dir.join("system_cfg.history"));
            assert!(history || f == x.state_dir.join("system_cfg.txt"), "version {v} wrote {}", f.display());
        }
    }
    assert_eq!(safe_name(&format!("/../ab-C_9{}", "z".repeat(40))), format!("abC9{}", "z".repeat(28)));
}

// A state file written before "confirmed" existed belongs to an AP that was
// adopted and running: It must not come up open to a new key.
#[test]
fn load_old_state() {
    let dir = TempDir::new();
    let p = dir.join("state.json");
    for (key, more, want) in [
        (NEW_KEY, r#""adopted":true,"gcm":true"#, true),
        (NEW_KEY, r#""adopted":true,"confirmed":false"#, false),
        (NEW_KEY, r#""adopted":true,"confirmed":true"#, true),
        (DEFAULT_KEY_HEX, r#""adopted":false"#, false),
    ] {
        let js = format!(r#"{{"key":"{key}",{more},"inform_url":"http://192.168.1.1:8080/inform"}}"#);
        std::fs::write(&p, &js).unwrap();
        assert_eq!(State::load(&p).unwrap().unwrap().confirmed, want, "{js}");
    }
    // what is saved says so either way
    let mut x = new_session(&dir);
    (x.s.key, x.s.adopted) = (NEW_KEY.into(), true);
    x.s.save(&p).unwrap();
    assert!(!State::load(&p).unwrap().unwrap().confirmed, "an unconfirmed state was loaded as confirmed");
}

// What the controller sends as a key must be one, and a new key under the old
// one waits for its own first answer.
#[test]
fn keys_from_replies() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    handle(&mut x, &setparam("authkey=nothex\n"));
    assert!(!x.s.adopted && x.s.key != "nothex", "a key that is no key was stored: {:?}", x.s);
    (x.s.key, x.s.adopted, x.s.confirmed) = (NEW_KEY.into(), true, true);
    handle(&mut x, r#"{"_type":"cmd","cmd":"set-adopt","key":"zz"}"#);
    assert!(x.s.key == NEW_KEY && x.s.confirmed, "cmd set-adopt with a bad key: {:?}", x.s);
    handle(&mut x, &format!(r#"{{"_type":"cmd","cmd":"set-adopt","key":"{OTHER_KEY}"}}"#));
    assert!(x.s.key == OTHER_KEY && !x.s.confirmed, "cmd set-adopt with a new key: {:?}", x.s);
    let own = br#"{"mac":"02:00:00:00:00:01","state":2}"#;
    assert_eq!(x.handle(own, clock::now()).unwrap_err().to_string(), "reply has no type: ignored");
    assert!(
        handle(&mut x, r#"{"_type":"something-new"}"#).unknown,
        "a reply of an unknown type was not marked so"
    );
}

#[test]
fn blocked_sta() {
    let dir = TempDir::new();
    let mut x = Session { state_dir: dir.to_path_buf(), ..Default::default() };
    let o = handle(
        &mut x,
        r#"{"_type":"setparam","blocked_sta":"AA:BB:CC:00:11:22\n02:00:00:00:00:01\nbogus\naa:bb:cc:00:11:22"}"#,
    );
    assert_eq!(x.s.blocked, ["02:00:00:00:00:01", "aa:bb:cc:00:11:22"]);
    assert_eq!(actions(&o), ["block"]);
    // same list again: no action
    let o = handle(&mut x, r#"{"_type":"setparam","blocked_sta":"02:00:00:00:00:01\naa:bb:cc:00:11:22"}"#);
    assert!(o.actions.is_empty(), "unchanged list gave actions {o:?}");
    // setparam without blocked_sta leaves the list alone
    handle(&mut x, r#"{"_type":"setparam","mgmt_cfg":"led_enabled=true"}"#);
    handle(&mut x, r#"{"_type":"setparam","blocked_sta":null}"#);
    assert_eq!(x.s.blocked.len(), 2);
    // unblock one via cmd, then empty string clears
    handle(&mut x, r#"{"_type":"cmd","cmd":"unblock-sta","mac":"AA:BB:CC:00:11:22"}"#);
    assert_eq!(x.s.blocked, ["02:00:00:00:00:01"]);
    let o = handle(&mut x, r#"{"_type":"setparam","blocked_sta":""}"#);
    assert_eq!(x.s.blocked, [""; 0]);
    assert_eq!(actions(&o), ["unblock:02:00:00:00:00:01", "block"]);
}

#[test]
fn kick_sta() {
    let mut x = Session::default();
    let o = handle(&mut x, r#"{"_type":"cmd","cmd":"kick-sta","mac":"02:00:00:00:00:01"}"#);
    assert_eq!(actions(&o), ["kick:02:00:00:00:00:01"]);
    let o = handle(&mut x, r#"{"_type":"cmd","cmd":"kick-sta","mac":"02:00:00:00:00:01; reboot"}"#);
    assert!(o.actions.is_empty(), "bad mac accepted: {o:?}");
}

#[test]
fn guest_auth() {
    let mut x = Session::default();
    let now = Time::unix(1_800_000_000);
    let mut send = |js: &str| (actions(&x.handle(js.as_bytes(), now).unwrap()), x.s.guests.clone());
    let auth =
        |more: &str| format!(r#"{{"_type":"cmd","cmd":"authorize-guest","mac":"02:00:00:00:00:A2"{more}}}"#);
    for (more, seconds) in [
        (r#","minutes":60"#, 3600),
        ("", 8 * 3600),
        (r#","minutes":-1"#, 8 * 3600),
        (r#","minutes":60,"end":1800000005"#, 5),
    ] {
        let (acts, guests) = send(&auth(more));
        assert_eq!(acts, ["guest-auth:02:00:00:00:00:a2"]);
        assert_eq!(guests["02:00:00:00:00:a2"], 1_800_000_000 + seconds, "{more}");
    }
    let (acts, guests) = send(r#"{"_type":"cmd","cmd":"unauthorize-guest","mac":"02:00:00:00:00:a2"}"#);
    assert_eq!((acts, guests.len()), (vec!["guest-unauth:02:00:00:00:00:a2".to_string()], 0));
    // far beyond any clock
    send(&auth(r#","minutes":9223372036854775807"#));
    send(&auth(r#","end":9223372036854775807"#));
}

#[test]
fn expired_guest_deadline() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    (x.s.key, x.s.adopted) = (NEW_KEY.into(), true);
    let now = Time::unix(1_800_000_000);
    for end in [now.as_unix() - 1, now.as_unix(), -1] {
        let js = format!(
            r#"{{"_type":"cmd","cmd":"authorize-guest","mac":"02:00:00:00:00:03","end":{end},"minutes":60}}"#
        );
        let o = x.handle(js.as_bytes(), now).unwrap();
        assert!(o.actions.is_empty() && x.s.guests.is_empty(), "expired grant: {o:?}");
    }
}

#[test]
fn history_is_pruned() {
    let dir = TempDir::new();
    for i in 0..25 {
        std::fs::write(dir.join(format!("20261112-{i:06}-x.txt")), "").unwrap();
    }
    prune_history(&dir, 20);
    let mut names: Vec<_> = std::fs::read_dir(&*dir).unwrap().flatten().map(|e| e.file_name()).collect();
    names.sort();
    assert_eq!((names.len(), names[0].to_str()), (20, Some("20261112-000005-x.txt")));
}

// A failed write leaves the old file whole and no temporary file behind that a
// later run would take for settings.
#[test]
fn atomic_writes() {
    let dir = TempDir::new();
    let path = dir.join("system_cfg.txt");
    write_file_atomic(&path, b"old", 0o600).unwrap();
    write_file_atomic(&path, b"new settings", 0o600).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new settings");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    // The temporary name is taken by a directory: The write fails.
    let tmp = with_suffix(&path, ".tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let e = write_file_atomic(&path, b"x", 0o600).unwrap_err();
    assert_eq!(e.to_string(), format!("open {}: is a directory", tmp.display()));
    assert_eq!(std::fs::read(&path).unwrap(), b"new settings");
    std::fs::remove_dir(&tmp).unwrap();
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 1);
}

#[test]
fn restored_led() {
    let mut x = Session::default();
    x.s.mgmt_cfg = "a=1\n led_enabled=true\n".into();
    x.restore_from_mgmt_cfg();
    assert!(x.s.led);
    // known, so the same value again is no action
    assert_eq!(actions(&handle(&mut x, &setparam("led_enabled=true"))), [""; 0]);
    assert_eq!(actions(&handle(&mut x, &setparam("led_enabled=no"))), ["led:off"]);
}

#[test]
fn hidden_keys() {
    let key = "0123456789abcdefABCDEF0123456789";
    assert_eq!(
        mask_hex(&format!("k={key}{key}ab é {}", key.split_at(1).1)),
        format!("k=<masked><masked>ab é {}", key.split_at(1).1)
    );
}

// Which URLs are valid, and their host.
#[test]
fn hosts_of_urls() {
    for (u, valid, host) in [
        ("http://192.168.1.1:8080/inform", true, "192.168.1.1"),
        ("HTTPS://Unifi.Example/inform", true, "Unifi.Example"),
        ("http://user:pw@unifi:8080", true, "unifi"),
        ("http://a@b@c/", true, "c"),
        ("http://[fe80::1%25br-lan]:8080/inform", true, "fe80::1%br-lan"),
        ("http://[fe80::1%br-lan]/", false, ""),
        ("http://[::1]", true, "::1"),
        ("http://[::1", false, ""),
        ("http://[192.0.2.1]/", false, ""),
        ("http://x[::1]/", false, ""),
        ("http://::1/", false, ""),
        ("ftp://a:b:1/", false, "a:b"),
        ("ftp://192.168.1.1/inform", false, "192.168.1.1"),
        ("http://", false, ""),
        ("http:///x", false, ""),
        ("http:x", false, ""),
        ("http://:8080/", false, ""),
        ("192.168.1.1:8080", false, ""),
        ("unifi:8080", false, ""),
        (":8080", false, ""),
        ("//unifi/x", false, "unifi"),
        ("http://192.168.1.1:8080/in form", false, "192.168.1.1"),
        ("http://a b/", false, ""),
        ("http://a:80x/", false, ""),
        ("http://a:/", true, "a"),
        ("http://a/%zz", false, ""),
        ("http://a/?%zz", true, "a"),
        ("http://a/#%zz", false, ""),
        ("http://a%41/", false, ""),
        ("http://%c3%a9/", true, "é"),
        ("http://é/", true, "é"),
        ("http://a\u{7f}/", false, ""),
        ("http://a/\n", false, ""),
        ("http://a%", false, ""),
        ("http://a?x:y", true, "a"),
        ("", false, ""),
    ] {
        assert_eq!((valid_inform_url(u), url_host(u).as_str()), (valid, host), "{u:?}");
    }
}

const URL: &str = "http://192.168.1.1:8080/inform";

fn adopt(url: &str, key: &str) -> AdoptRequest {
    AdoptRequest { url: url.into(), key: key.into(), ..Default::default() }
}

#[test]
fn apply_adopt_and_ssh_port() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    x.ssh_port = 2222;
    x.apply_adopt(adopt(URL, NEW_KEY));
    assert!(x.s.adopted && x.s.key == NEW_KEY, "{:?}", x.s);
    assert_eq!(payload(&mut x)["sshd_port"], 2222);
}

// set-adopt to a host name ("Override inform host"): the SSH peer is the
// controller, kept as that name's address for an AP that cannot resolve it
// (OpenWrt's dnsmasq drops answers with private addresses).
#[test]
fn apply_adopt_learns_inform_addr() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let from = |url: &str, peer: &str| AdoptRequest { peer: peer.into(), ..adopt(url, NEW_KEY) };
    x.apply_adopt(from("http://unifi.home.example:8080/inform", "192.168.0.14"));
    assert_eq!(x.s.inform_addr["unifi.home.example"], "192.168.0.14", "want the SSH peer");
    // SSH forwarded through the AP: the peer is the AP itself, so the address
    // the previous inform URL reached is taken instead.
    x = new_session(&dir);
    let own = x.dev.ip.clone();
    x.apply_adopt(from("http://unifi.test:8080/inform", &own));
    assert_eq!(x.s.inform_addr["unifi.test"], "192.168.1.1", "want the previous inform address");
    x = new_session(&dir);
    x.apply_adopt(from("http://192.168.0.14:8080/inform", "192.168.0.14"));
    assert!(x.s.inform_addr.is_empty(), "learned {:?} for an IP literal", x.s.inform_addr);
}

// Who may give an AP a new key over SSH.
#[test]
fn apply_adopt_on_adopted_ap() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    x.apply_adopt(adopt(URL, NEW_KEY));
    assert!(x.s.key == NEW_KEY && !x.s.confirmed, "first adoption: {:?}", x.s);
    // the controller tries again before it has answered once: taken
    x.apply_adopt(adopt(URL, OTHER_KEY));
    assert_eq!(x.s.key, OTHER_KEY, "a second adoption before the first answer was refused");
    x.s.confirmed = true; // the controller has answered with OTHER_KEY
    let stranger =
        AdoptRequest { peer: "192.168.1.1".into(), ..adopt("http://192.0.2.66:8080/inform", NEW_KEY) };
    let o = x.apply_adopt(stranger);
    assert!(x.s.key == OTHER_KEY && x.s.inform_url == URL && !o.changed, "taken without the login: {o:?}");
    assert!(o.events.len() == 1 && o.events[0].contains("refused"), "{o:?}");
    // the same key again is not a new key
    let o = x.apply_adopt(adopt(URL, OTHER_KEY));
    assert!(o.changed && x.s.confirmed, "the same key again: {o:?}");
    // set-inform moves the AP, it does not replace the key
    x.apply_adopt(adopt("http://192.0.2.2:8080/inform", ""));
    assert!(
        x.s.inform_url == "http://192.0.2.2:8080/inform" && x.s.key == OTHER_KEY,
        "set-inform: {:?}",
        x.s
    );
    // with the device login a new key is taken, and waits for its answer
    x.apply_adopt(AdoptRequest { verified: true, ..adopt(URL, NEW_KEY) });
    assert!(x.s.key == NEW_KEY && !x.s.confirmed, "a new key with the device login: {:?}", x.s);
    // Remove in the controller makes the AP new again
    x.s.confirmed = true;
    handle(&mut x, r#"{"_type":"setdefault"}"#);
    x.apply_adopt(adopt(URL, OTHER_KEY));
    assert_eq!(x.s.key, OTHER_KEY, "adoption after setdefault was refused");
}

// A request with something that is no inform URL changes nothing: Stored, it
// would fail every inform from then on.
#[test]
fn apply_adopt_bad_url() {
    let dir = TempDir::new();
    for u in [
        "http://[::1",
        "ftp://192.168.1.1/inform",
        "http://",
        "192.168.1.1:8080",
        "http://192.168.1.1:8080/in form",
    ] {
        let mut x = new_session(&dir);
        let before = x.s.clone();
        for key in ["", NEW_KEY] {
            let o = x.apply_adopt(adopt(u, key));
            assert!(!o.changed && x.s == before, "{u} was taken: {:?}", x.s);
        }
        handle(&mut x, &json!({"_type": "cmd", "cmd": "set-adopt", "uri": u}).to_string());
        assert_eq!(x.s.inform_url, before.inform_url, "cmd set-adopt took {u}");
    }
}

// A new key starts without GCM, as a new AP does: Its controller switches GCM
// on again, and until then answers in CBC must count.
#[test]
fn new_key_drops_gcm() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    (x.s.key, x.s.adopted, x.s.confirmed, x.s.gcm) = (NEW_KEY.into(), true, true, true);
    x.apply_adopt(AdoptRequest { verified: true, ..adopt(URL, NEW_KEY) });
    assert!(x.s.gcm && x.s.confirmed, "the same key again changed the state: {:?}", x.s);
    x.apply_adopt(AdoptRequest { verified: true, ..adopt(URL, OTHER_KEY) });
    assert!(!x.s.gcm && !x.s.confirmed && x.s.key == OTHER_KEY, "a new key over SSH: {:?}", x.s);
    (x.s.confirmed, x.s.gcm) = (true, true);
    handle(&mut x, &format!(r#"{{"_type":"cmd","cmd":"set-adopt","key":"{NEW_KEY}"}}"#));
    assert!(!x.s.gcm && !x.s.confirmed && x.s.key == NEW_KEY, "a new key by cmd set-adopt: {:?}", x.s);
}

/// Nothing half written: The old file stays when the new one cannot be written,
/// and no part of the new one is left.
#[test]
fn whole_or_not_at_all() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let path = dir.join("f");
    let files = || std::fs::read_dir(&*dir).unwrap().count();
    write_file_atomic(&path, b"old", 0o600).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    write_file_atomic(&path, b"new", 0o600).unwrap();
    assert_eq!((std::fs::read(&path).unwrap(), files()), (b"new".to_vec(), 1));
    // The device that is always full
    std::os::unix::fs::symlink("/dev/full", dir.join("f.tmp")).unwrap();
    let e = write_file_atomic(&path, b"lost", 0o600).unwrap_err().to_string();
    assert!(e.contains("no space left on device"), "{e}");
    assert_eq!((std::fs::read(&path).unwrap(), files()), (b"new".to_vec(), 1));
}

fn adopted(dir: &TempDir) -> State {
    let mut s = State::new("http://192.0.2.1:8080/inform");
    (s.key, s.adopted, s.confirmed, s.gcm) = (NEW_KEY.into(), true, true, true);
    (s.cfg_version, s.guest_token) = ("v1".into(), "token".into());
    s.save(dir.join("state.json")).unwrap();
    s
}

/// A wrong address typed at the first start must not stay for good. What a
/// controller gave the AP stays, and so does the address of an adopted AP.
#[test]
fn changed_inform_option() {
    const WRONG: &str = "http://192.0.2.9:8080/inform";
    const RIGHT: &str = "http://192.0.2.1:8080/inform";
    let dir = TempDir::new();
    let path = dir.join("state.json");
    let mut s = State::new(WRONG);
    assert!(s.follow_option(WRONG) && !s.follow_option(WRONG) && !s.follow_option("192.0.2.1"));
    s.save(&path).unwrap();
    let mut s = State::load(&path).unwrap().unwrap();
    assert!(s.follow_option(RIGHT) && s.inform_url == RIGHT, "{s:?}");

    s.inform_url = "http://192.0.2.2:8080/inform".into(); // set-inform
    assert!(!s.follow_option(RIGHT) && s.inform_url == "http://192.0.2.2:8080/inform", "{s:?}");

    s.adopted = true;
    assert!(s.follow_option(WRONG) && s.inform_url == "http://192.0.2.2:8080/inform", "{s:?}");

    // A state of an earlier version has no note: The option may be unchanged
    let mut s = State::new(RIGHT);
    assert!(s.follow_option(WRONG) && s.inform_url == RIGHT && s.inform_option == WRONG, "{s:?}");
}

/// A damaged state must not keep the AP without its daemon, or without its key.
#[test]
fn damaged_state() {
    let dir = TempDir::new();
    let path = dir.join("state.json");
    let mut s = adopted(&dir);
    s.guests.insert("02:00:00:00:00:09".into(), 1_900_000_000);
    s.cfg_version = "v2".into();
    s.save(&path).unwrap();
    let whole = std::fs::read(&path).unwrap();
    assert_eq!(State::recover(&path).unwrap(), Some(s.clone()), "a good file");
    for bad in [&b""[..], &[0; 300], &whole[..whole.len() / 2], b"[]", b"null x"] {
        std::fs::write(&path, bad).unwrap();
        let (got, log) = log::capture(|| State::recover(&path).unwrap().unwrap());
        assert!(got.adopted && got.confirmed && got.gcm && got.key == NEW_KEY && got.guest_token == "token");
        assert!(got.guests.is_empty() && got.cfg_version == "0", "{got:?}");
        assert!(log.contains("spare copy") && !log.contains(NEW_KEY), "{log}");
        assert_eq!(std::fs::read(dir.join("state.json.damaged")).unwrap(), bad);
        assert_eq!(State::load(&path).unwrap(), Some(got));
    }
    // Both damaged: a new AP. No file at all: the same, without a word.
    std::fs::write(&path, "").unwrap();
    std::fs::write(dir.join("state.json.spare"), "{").unwrap();
    let (got, log) = log::capture(|| State::recover(&path).unwrap());
    assert!(got.is_none() && log.contains("adopt it again"), "{log}");
    assert_eq!(log::capture(|| State::recover(&path).unwrap()), (None, String::new()));
    // What cannot be read at all is no reason to forget the adoption
    std::fs::create_dir_all(&path).unwrap();
    assert!(State::recover(&path).is_err() && path.is_dir());
}

/// The spare copy follows the key, costs no write of its own while the key
/// stays, and does not outlive the adoption.
#[test]
fn spare_state() {
    use std::os::unix::fs::MetadataExt;
    let dir = TempDir::new();
    let (path, spare) = (dir.join("state.json"), dir.join("state.json.spare"));
    let mut s = adopted(&dir);
    let inode = || std::fs::metadata(&spare).unwrap().ino();
    let first = inode();
    for n in 0..5 {
        s.system_cfg_n = n;
        s.save(&path).unwrap();
        assert_eq!(inode(), first, "the same key was copied again");
    }
    s.key = OTHER_KEY.into();
    s.save(&path).unwrap();
    assert_eq!(State::load(&spare).unwrap().unwrap().key, OTHER_KEY);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode(), "the data was written twice");
    State::new("http://192.0.2.1:8080/inform").save(&path).unwrap();
    assert!(!spare.exists(), "an old key is left after the AP was removed");
    let mut names: Vec<_> = std::fs::read_dir(&*dir).unwrap().flatten().map(|e| e.file_name()).collect();
    names.sort();
    assert_eq!(names, ["state.json"]);
}

/// No plan from settings that are cut off: It would take WLANs away.
#[test]
fn damaged_settings() {
    let dir = TempDir::new();
    let path = dir.join("system_cfg.txt");
    for (on_flash, good) in
        [(Some("a=1\nb=2\n"), true), (Some("a=1\n"), false), (Some(""), false), (None, false)]
    {
        let mut x = new_session(&dir);
        (x.s.cfg_version, x.s.system_cfg_n) = ("v1".into(), 8);
        ignore(std::fs::remove_file(&path));
        if let Some(text) = on_flash {
            std::fs::write(&path, text).unwrap();
        }
        let ((), log) = log::capture(|| x.check_settings());
        assert_eq!((log.is_empty(), path.exists()), (good, good), "{on_flash:?}: {log}");
        assert_eq!(x.s.cfg_version, if good { "v1" } else { "0" });
        // Before the first settings there is nothing to miss
        x.s.system_cfg_n = 0;
        assert_eq!(log::capture(|| x.check_settings()).1, "");
    }
}

/// UniFi sends nothing by itself for a radio that is switched on after the
/// adoption.
#[test]
fn a_new_radio_asks_for_settings() {
    let dir = TempDir::new();
    let one =
        "radio.countrycode=276\nradio.1.phyname=wifi0\nradio.1.status=enabled\nwireless.1.parent=wifi0\n";
    let two = format!("{one}radio.2.phyname=wifi1\n");
    for (cfg, radios, state, asks) in [
        (one, 2, "adopted", true),
        (one, 1, "adopted", false),
        (&two, 2, "adopted", false),
        (&two, 1, "adopted", false), // one was switched off
        (one, 2, "pending", false),
        (one, 2, "refused", false),
        ("a=1\n", 2, "adopted", false),
        ("radio.1.phyname=\n", 2, "adopted", false),
    ] {
        let mut x = new_session(&dir);
        std::fs::write(dir.join("system_cfg.txt"), cfg).unwrap();
        (x.s.cfg_version, x.s.system_cfg_n) = ("v1".into(), i64::try_from(cfg.len()).unwrap());
        (x.s.adopted, x.s.rolled_back) = (state != "pending", state == "refused");
        let ((), log) = log::capture(|| x.check_radios(radios));
        assert_eq!(x.s.cfg_version, if asks { "0" } else { "v1" }, "{cfg} {radios} {state}");
        assert_eq!(log.is_empty(), !asks, "{log}");
    }
}

/// When new settings cannot be written (a full flash), the AP must not say that
/// it has them: The controller would never send them again.
#[test]
fn settings_that_cannot_be_written() {
    let dir = TempDir::new();
    let mut x = new_session(&dir);
    let reply = |v: &str, cfg: &str| {
        json!({"_type": "setparam", "mgmt_cfg": format!("cfgversion={v}\n"), "cfgversion": v, "system_cfg": cfg}).to_string()
    };
    assert!(handle(&mut x, &reply("v1", "a.b=1\n")).system_cfg_saved);
    // No file can take the place of a directory that is in use
    let (path, kept) = (dir.join("system_cfg.txt"), dir.join("kept"));
    std::fs::rename(&path, &kept).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    let mut lines = 0;
    for _ in 0..50 {
        let o = handle(&mut x, &reply("v2", "a.b=2\n"));
        assert!(!o.system_cfg_saved && !o.system_cfg_changed && x.s.cfg_version == "0", "{o:?}");
        lines += o.events.iter().filter(|e| e.contains("asks for these again")).count();
    }
    assert!((1..6).contains(&lines), "{lines} lines in the log for one trouble");
    std::fs::remove_dir_all(&path).unwrap();
    std::fs::rename(&kept, &path).unwrap();
    let o = handle(&mut x, &reply("v2", "a.b=2\n"));
    assert!(o.system_cfg_saved && o.system_cfg_changed && x.s.cfg_version == "v2");
}
