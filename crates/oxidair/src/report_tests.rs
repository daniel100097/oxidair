// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::guest::tests::{guest_station, new_guest_runtime, GUEST_MAC};
use crate::portal::tests::request;
use crate::run::tests::{controller, MAC};
use crate::run::{inform_wait, Loop};
use crate::tool_tests::TempDir;
use base::err;
use base::exec::Failed;
use base::log::capture;
use device::State;
use openwrt::GuestStation;
use serde_json::json;
use std::sync::Mutex;

const REPORT_AP: &str = r#"=== board
{}
=== info
{"uptime":123}
=== iwdevices
{"devices":["wlan0","wlan1","monitor"]}
=== iface monitor phy1
{
=== iface wlan0 phy0
{"mode":"Master","frequency":2412}
=== assoc wlan0
{"results":[{"mac":"02:00:00:00:00:03","signal":-80}]}
=== iface wlan1 phy0
{"mode":"Master","frequency":2412}
=== assoc wlan1
{"results":[{"mac":"02:00:00:00:00:04","signal":-60}]}
"#;

/// What the AP answers, None = not at all, and how often it was asked.
struct Source(Mutex<(Option<String>, usize)>);

impl Source {
    fn ap() -> (Arc<Client>, Arc<Source>) {
        let s = Arc::new(Source(Mutex::new((Some(REPORT_AP.into()), 0))));
        let shared = s.clone();
        let run = move |_: &str, _: Option<&[u8]>| {
            let mut s = shared.0.lock().unwrap();
            s.1 += 1;
            s.0.clone().map(String::into_bytes).ok_or_else(|| Failed::new(err!("unavailable")))
        };
        (Arc::new(Client::func(run)), s)
    }
    fn set(&self, text: impl Into<String>) {
        self.0.lock().unwrap().0 = Some(text.into());
    }
    fn down(&self) {
        self.0.lock().unwrap().0 = None;
    }
    fn take_reads(&self) -> usize {
        std::mem::take(&mut self.0.lock().unwrap().1)
    }
}

/// A daemon that only logs, after its first reading.
fn logging(ap: &Arc<Client>, dir: &TempDir) -> Daemon {
    let mut d = Daemon::test(ap, dir);
    d.core.apply = false;
    d.reports.prev = Arc::new(ap.collect_for_inform(None).unwrap());
    d
}

#[test]
fn partial_report() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let (ap, source) = Source::ap();
    let dir = TempDir::new();
    let broken = REPORT_AP.replacen("=== assoc wlan0\n", "=== assoc wlan0\n{", 1);
    source.set(&broken);
    assert!(ap.collect().is_err(), "strict collection accepted a broken interface");
    source.set(REPORT_AP);
    let mut d = logging(&ap, &dir);
    let mut check = |reads: usize, clients: i64, signal: i64| {
        source.take_reads();
        let f = d.report(&ap, CfgInfo::default());
        assert_eq!((source.take_reads(), &f["num_sta"]), (reads, &json!(clients)));
        let vaps = f["vap_table"].as_array().unwrap();
        assert_eq!(vaps.last().unwrap()["sta_table"][0]["signal"], signal, "working BSS");
    };
    check(1, 2, -60); // the monitor interface has never been readable
    source.set(broken.replacen("-60", "-40", 1));
    clock.advance(Dur::secs(10));
    check(2, 2, -40);
    clock.advance(Dur::secs(49));
    check(2, 2, -40);
    clock.advance(Dur::secs(1));
    check(2, 1, -40);
    check(1, 1, -40);
    source.set(REPORT_AP);
    check(1, 2, -60);
    source.set(broken.replacen("00:04", "00:03", 1)); // moved to wlan1
    check(2, 1, -60);
    source.set(REPORT_AP.replacen(r#"{"mac":"02:00:00:00:00:03","signal":-80}"#, "", 1));
    check(1, 1, -60); // empty but readable
    source.set(REPORT_AP);
    check(1, 2, -60);
    // a WLAN that was taken away is not listed any more: gone at once
    let (head, tail) = REPORT_AP.split_once("=== iface wlan0 phy0\n").unwrap();
    let (_, tail) = tail.split_once("=== iface wlan1 phy0\n").unwrap();
    source.set(head.replacen(r#""wlan0","#, "", 1) + "=== iface wlan1 phy0\n" + tail);
    check(1, 1, -60);
}

#[test]
fn report_after_failed_reading() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let missing = REPORT_AP.replacen(r#""uptime":123"#, r#""load":[]"#, 1);
    let readings = Mutex::new(vec![
        REPORT_AP.to_string(),
        String::new(),
        REPORT_AP.into(),
        missing.clone(),
        missing.clone(),
        missing + "=== bootclock\n150\n",
        REPORT_AP.replacen(r#""uptime":123"#, r#""uptime":0"#, 1),
    ]);
    let ap = Arc::new(Client::func(move |_, _| Ok(readings.lock().unwrap().remove(0).into_bytes())));
    let dir = TempDir::new();
    let mut d = logging(&ap, &dir);
    for up in [123, 133, 150, 0] {
        clock.advance(Dur::secs(10));
        let f = d.report(&ap, CfgInfo::default());
        assert_eq!((&f["uptime"], &f["num_sta"]), (&json!(up), &json!(2)));
    }
}

#[test]
fn reports_during_outage() {
    const KEY: &str = "abababababababababababababababab";
    let clock = clock::freeze(Time::unix(1_000_000));
    let (ap, source) = Source::ap();
    let posts = Arc::new(Mutex::new(Vec::new()));
    let seen = posts.clone();
    let url = controller(move |body| {
        let (_, plain) = inform::decode(&body, KEY).unwrap();
        let mut posts = seen.lock().unwrap();
        posts.push(serde_json::from_slice::<Value>(&plain).unwrap());
        let reply = if posts.len() == 21 {
            r#"{"_type":"setparam","cfgversion":"1234","mgmt_cfg":"led_enabled=true\n","system_cfg":"radio.1.channel=6\n"}"#
        } else {
            r#"{"_type":"noop","interval":30}"#
        };
        inform::encode(&MAC, KEY, inform::Cipher::Gcm, reply.as_bytes(), None).unwrap()
    });
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    d.core.x.dev.mac = MAC.to_vec();
    d.core.x.boot = clock::now();
    d.core.x.s = State { adopted: true, gcm: true, key: KEY.into(), ..State::new(&url) };
    d.reports.prev = Arc::new(ap.collect_for_inform(None).unwrap());
    let mut l = Loop::test();
    let ((), logged) = capture(|| {
        for i in 0..=20 {
            if i > 0 {
                source.down();
            }
            source.take_reads();
            let (o, ok) = d.inform_once(Some(&ap), &mut l);
            let post = posts.lock().unwrap()[i].clone();
            assert_eq!(
                (ok, &post["num_sta"], &post["uptime"], post["vap_table"].is_array()),
                (true, &json!(2), &json!(123 + i * 30), true),
                "step {i}"
            );
            assert!(i == 0 || source.take_reads() == 2, "step {i}");
            if i == 20 {
                let s = &d.core.x.s;
                let saved = std::fs::read_to_string(d.core.cfg_path()).unwrap();
                assert!(o.system_cfg_saved && s.led && s.cfg_version == "1234");
                assert_eq!(saved, "radio.1.channel=6\n");
            } else {
                clock.advance(inform_wait(&mut d.core.x, &o, o.interval, 0));
            }
        }
    });
    assert_eq!(logged.matches("continuing informs").count(), 1, "{logged}");
    source.set(REPORT_AP);
    d.report(&ap, CfgInfo::default());
    assert!(!d.reports.warned, "outage did not clear");
}

/// Reads the AP while it takes its time, until `done`.
fn slow_read(d: &mut Daemon, done: impl Fn() -> bool + Send + Sync + 'static) -> bool {
    let ap = Client::func(move |_, _| {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed().as_secs() < 20, "the guests are not served during a reading");
            std::thread::sleep(Dur::millis(5).std());
        }
        Ok(REPORT_AP.into())
    });
    d.read(&ap).1
}

#[test]
fn guest_grants_during_report() {
    let mut g = new_guest_runtime(true);
    let end = clock::now().as_unix() + 3600;
    g.ifaces = vec![guest_station().iface];
    g.d.core.x.s.guests = [(GUEST_MAC.to_string(), end)].into();
    g.d.core.x.s.guest_bindings = [(GUEST_MAC.to_string(), guest_station().id())].into();
    let ap = g.ap.clone();
    assert!(slow_read(&mut g.d, move || ap.f().grants >= 5));
    assert_eq!(g.ap.f().installed[GUEST_MAC].end.as_unix(), end);
    // A new association with the same MAC must not inherit the login.
    let other = GuestStation { since: "23.456s".into(), ..guest_station() };
    g.ap.f().stations.insert(GUEST_MAC.into(), other.clone());
    let ap = g.ap.clone();
    slow_read(&mut g.d, move || ap.f().installed.is_empty());
    assert!(g.d.core.x.s.guests.is_empty(), "renewed a login for a different association");

    // A fresh callback must be handled before its deadline.
    let (queue, requests) = crossbeam_channel::bounded(1);
    g.portal.as_mut().unwrap().requests = Some(requests);
    let (req, answer) = request(GUEST_MAC, end, other.ip.unwrap(), None);
    queue.send(req).unwrap();
    let handled = answer.clone();
    slow_read(&mut g.d, move || !handled.is_empty());
    assert!(answer.try_recv().unwrap(), "login timed out during a slow reading");
    assert_eq!(g.d.core.x.s.guest_bindings[GUEST_MAC], other.id());
}
