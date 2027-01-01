// SPDX-License-Identifier: GPL-2.0-or-later

//! Any replies of a controller, state files, portal cookies and syslog packets.

use crate::testutil::{TempDir, NEW_KEY};
use crate::*;
use base::clock::SECOND;
use base::ignore;
use base::robust::{each, golden, number, parts, text, unhex, Counting, Parts, Target};
use base::text::hex;
use base::{json, Time};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[global_allocator]
static COUNTING: Counting = Counting;

const TOKEN: &str = "00112233445566778899AABBCCDDEEFF";

#[test]
fn robust_replies() {
    let mut seeds: Vec<Parts> = base::golden::cases("device/handle.jsonl")
        .into_iter()
        .map(|c| parts(c.input.as_array().unwrap().iter().filter_map(Value::as_str)))
        .collect();
    seeds.push(parts([
        r#"{"_type":"cmd","cmd":"rate-update","mac":"02:00:00:00:00:a1","dl_max":4096,"ul_max":2048}"#,
        r#"{"_type":"cmd","cmd":"mesh-halt","timeout":60}"#,
        r#"{"_type":"setparam","blocked_sta":"02:00:00:00:00:a1\n02:00:00:00:00:a2","mgmt_cfg":"capability=notif\nled_enabled=true\n"}"#,
    ]));
    // It writes files
    Target::new("device::Session::handle", seeds).sequence().every(2).run(|p| {
        let dir = TempDir::new();
        let mut now = Time::unix(1_800_000_000);
        let mut x = testutil::new_session(&dir);
        x.unhandled = Some(Ledger::open(dir.join("unhandled.json")));
        x.known_section = Some(|s| s == "aaa");
        for reply in p.iter().take(30) {
            now = now + SECOND * 10;
            match reply.as_slice() {
                b"!adopt" => {
                    (x.s.key, x.s.adopted, x.s.confirmed, x.s.gcm) = (NEW_KEY.into(), true, true, true);
                    x.s.guest_token = TOKEN.into();
                }
                b"!rollback" => (x.s.rolled_back, x.s.rollback_at) = (true, 5),
                reply => ignore(x.handle(reply, now)),
            }
            x.inform_done(false, true);
            x.notify(BTreeMap::from([("event_string".into(), "a".into())]), now);
            x.restore_from_mgmt_cfg();
            let extra = json::value(reply).ok().and_then(|v| v.as_object().cloned());
            x.payload(now, extra).unwrap();
            if x.event_ready(now) {
                x.event_payload(now + SECOND).unwrap();
            }
            x.s.keep_client_rates(&BTreeMap::from([("02:00:00:00:00:a1".into(), SECOND)]), now);
        }
        let path = dir.join("state.json");
        x.s.save(&path).unwrap();
        // A restart finds what was saved
        let mut saved = State::load(&path).unwrap().unwrap();
        if x.s.adopted {
            saved.confirmed = x.s.confirmed; // State::parse makes up for old files
            assert!(saved == x.s, "the state is another one after a restart");
        }
        ignore(Ledger::open(dir.join("unhandled.json")));
    });
}

#[test]
fn robust_state_files() {
    let mut seeds = unhex(golden("device/state.jsonl", &[]), 0);
    seeds.extend(each([
        r#"{"client_rates":{"02:00:00:00:00:a1":{"down":1000,"up":0,"seen":1800000000}},"adopted":true}"#,
        r#"[{"kind":"cmd","name":"dance","count":2,"first_seen":"2026-01-01T00:00:00Z","sample":"x"}]"#,
    ]));
    let dir = TempDir::new();
    let path = dir.join("state.json");
    Target::new("device::State::load", seeds).run(|p| {
        std::fs::write(&path, &p[0]).unwrap();
        let mut ledger = Ledger::open(&path);
        ledger.note("cmd", "x", &text(p, 0), Time::unix(1));
        std::fs::write(&path, &p[0]).unwrap();
        let Ok(Some(mut s)) = State::load(&path) else { return };
        let (mut files, mut saved) = (Vec::new(), s.clone());
        for _ in 0..3 {
            saved.save(&path).unwrap();
            files.push(std::fs::read(&path).unwrap());
            saved = State::load(&path).unwrap().unwrap();
        }
        assert!(files[1] == files[2], "the file changes with each restart");
        let now = Time::unix(1_800_000_000);
        ignore((s.awaiting_replacement(), s.keep_client_rates(&BTreeMap::new(), now)));
        let mut x = Session::new(s, testutil::new_session(&dir).dev, dir.to_path_buf());
        x.restore_from_mgmt_cfg();
        ignore((x.payload(now, None), x.handle(br#"{"_type":"noop"}"#, now)));
        let (url, key) = (text(p, 0).chars().take(200).collect(), NEW_KEY.into());
        x.apply_adopt(AdoptRequest { url, key, peer: "192.0.2.9".into(), verified: true });
    });
}

#[test]
fn robust_cookies() {
    let now = 1_794_500_000;
    Target::new("device::decrypt_ec", golden("device/decrypt_ec.jsonl", &["token", "ec"])).run(|p| {
        ignore((decrypt_ec(&text(p, 0), &text(p, 1)), decrypt_ec(TOKEN, &text(p, 1))));
    });
    // A cookie under the right key with anything in it
    let mut seeds = golden("device/parse_portal_guest.jsonl", &["object", "ap"]);
    seeds.extend(each([
        r#"{"mac":"02:00:00:00:00:a1","ap":"02:00:00:00:00:01","expire":"1794503600","url":"http://x/"}"#,
    ]));
    Target::new("device::parse_portal_guest", seeds).run(|p| {
        let ec = portal::encrypt(TOKEN, &p[0]).unwrap();
        if let Ok(m) = decrypt_ec(TOKEN, &ec) {
            ignore(encrypt_ec(TOKEN, &m));
            for ap in ["02:00:00:00:00:01", &text(p, 1)] {
                assert!(parse_portal_guest(&m, ap, now).ok().is_none_or(|g| g.expire > now));
            }
        }
        ignore(parse_portal_guest(&Map::new(), "", i64::MIN));
    });
}

#[test]
fn robust_syslog_and_logins() {
    let seeds = unhex(golden("device/open_syslog.jsonl", &["key", "packet"]), 1);
    Target::new("device syslog", seeds).run(|p| {
        let key = text(p, 0);
        ignore(open_syslog(&key, &p[1]));
        if let Ok(d) = seal_syslog(&key, &hex(p[1].get(..8).unwrap_or_default()), &p[1]) {
            assert!(d.len() <= MAX_SYSLOG_DATAGRAM && open_syslog(&key, &d).is_ok());
        }
    });
    let hash = "$6$rounds=1000$saltstring$".to_string() + &"a".repeat(86);
    let seeds = vec![parts(["password", &hash]), parts(["", "$6$salt$x"])];
    // One login is allowed to cost up to a million rounds
    Target::new("device::check_sha512_crypt", seeds).every(10).run(|p| {
        let hash = text(p, 1);
        let rounds = hash.split("rounds=").nth(1).and_then(|r| r.split('$').next()?.parse().ok());
        if rounds.unwrap_or(5000) <= 5000 {
            ignore(check_sha512_crypt(&text(p, 0), &hash));
        }
        ignore((parse_macs(&hash), mask_hex(&hash), valid_inform_url(&hash), number(p, 0)));
    });
}

/// What the controller, or anybody else on the LAN, types over SSH.
#[test]
fn robust_ssh_commands() {
    let (requests, _) = crossbeam_channel::bounded(1);
    let ssh = SshAdopt {
        listen: String::new(),
        allow_from: Vec::new(),
        allow_func: None,
        host_key: "x".into(),
        requests,
        guests: None,
        verify: None,
    };
    let seeds = [
        "mca-cli-op set-adopt http://192.0.2.1:8080/inform a066a066a066a066a066a066a066a066",
        "/usr/bin/syswrapper.sh set-inform http://192.0.2.1:8080/inform; exit",
    ];
    Target::new("device::SshAdopt::command", each(seeds)).run(|p| {
        for guest in [false, true] {
            if let Some(r) = ssh.command(&text(p, 0), "192.0.2.9", guest, false) {
                assert!(r.key.is_empty() || r.key.len() == 32);
            }
        }
    });
}
