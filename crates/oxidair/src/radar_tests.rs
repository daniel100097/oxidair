// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

const LINE: &str = "<3>DFS-RADAR-DETECTED freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0";

#[test]
fn parse() {
    assert_eq!(parse_radar(LINE), Some(5260));
    assert_eq!(parse_radar(&format!("{LINE}\n")), Some(5260));
    assert_eq!(
        parse_radar("<3>DFS-RADAR-DETECTED freq=5180 ht_enabled=1 chan_offset=1 chan_width=5 cf1=5250 cf2=0"),
        Some(5180)
    );
    for msg in [
        "<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1",
        "<3>DFS-CAC-START freq=5260 chan=52 sec_chan=1, width=1, seg0=58, seg1=0, cac_time=60s",
        "<3>DFS-CAC-COMPLETED success=1 freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0",
        "<3>DFS-NOP-FINISHED freq=5260 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5290 cf2=0",
        "<3>AP-STA-CONNECTED 02:00:00:00:00:01 DFS-RADAR-DETECTED freq=5260",
        "DFS-RADAR-DETECTED freq=5260",
        "<3>DFS-RADAR-DETECTED",
        "<3>DFS-RADAR-DETECTED freq=x",
        "<3>DFS-RADAR-DETECTED freq=2412",
        "<3>DFS-RADAR-DETECTED freq=5260\n<3>x",
        "",
        "<3>DFS-RADAR-DETECTED freq=5261 freq=5260",
        "<3>DFS-RADAR-DETECTED freq=5260\0",
        "<3>DFS-RADAR-DETECTED freq=18446744073709551616",
        "<é>DFS-RADAR-DETECTED freq=5260",
    ] {
        assert_eq!(parse_radar(msg), None, "{msg:?}");
    }
}

#[test]
fn channels() {
    for (band, channel, width, want) in [
        ("na", 36, 80, false),
        ("na", 48, 160, true),
        ("na", 52, 20, true),
        ("na", 144, 20, true),
        ("na", 149, 80, false),
        ("na", 0, 0, true),
        ("ng", 6, 0, false),
        ("ng", 0, 0, false),
        ("6e", 53, 160, false),
    ] {
        assert_eq!(radar_channel(&Radio { band: band.into(), channel, width, ..Default::default() }), want);
    }
}

use crate::tool_tests::TempDir;
use base::Dur;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn snapshot(channel: i64) -> Snapshot {
    let vap =
        |iface: &str, ssid: &str| Radio { iface: iface.into(), ssid: ssid.into(), ..Default::default() };
    Snapshot {
        vap_names: BTreeMap::from([
            ("phy0-ap0".into(), "wifi0ap0".into()),
            ("phy1-ap0".into(), "wifi1ap0".into()),
            ("phy1-ap1".into(), "wifi1ap1".into()),
        ]),
        radios: vec![
            Radio {
                section: "radio0".into(),
                band: "ng".into(),
                channel: 6,
                vaps: vec![vap("phy0-ap0", "a")],
                ..Default::default()
            },
            Radio {
                section: "radio1".into(),
                band: "na".into(),
                channel,
                width: 80,
                vaps: vec![vap("phy1-ap0", "a"), vap("phy1-ap1", "b")],
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}

fn payload() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("event_string".into(), "EVT_AP_RadarDetected".into()),
        ("vap".into(), "wifi1ap0".into()),
        ("channel".into(), "52".into()),
        ("freq".into(), "5260".into()),
    ])
}

#[test]
fn once_per_detection() {
    let c = clock::freeze(Time::unix(1_800_000_000));
    let dir = TempDir::new();
    let mut watch = RadarWatch::new(dir.to_str().unwrap());
    watch.follow(&snapshot(52));
    let rx = watch.found();
    let mut d = watch.detections.lock().unwrap();
    d.detected("phy1-ap0", 5260);
    d.detected("phy1-ap1", 5260);
    c.advance(Dur::secs(5));
    d.detected("phy1-ap0", 5260);
    assert_eq!(rx.try_recv().unwrap().payload(), payload());
    assert!(rx.is_empty());
    d.detected("phy1-ap0", 5500);
    assert_eq!(rx.try_recv().unwrap().channel(), 100);
    c.advance(clock::MINUTE * 31);
    d.detected("phy1-ap0", 5260);
    assert_eq!(rx.len(), 1);
    d.detected("phy0-ap0", 5260);
    assert_eq!(rx.len(), 1);
}

#[test]
fn remote_has_no_watch() {
    let mut w: Option<RadarWatch> = None;
    if let Some(w) = &mut w {
        w.follow(&snapshot(52));
    }
    let events = w.as_ref().map_or_else(never, RadarWatch::found);
    drop(w);
    assert!(matches!(events.try_recv(), Err(crossbeam_channel::TryRecvError::Empty)));
}

fn watch(dir: &TempDir) -> RadarWatch {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut watch = RadarWatch::new(dir.to_str().unwrap());
    watch.subscriptions.addr =
        |iface| if iface == "phy1-ap0" { ftrelay::MAC([2, 0, 0, 0, 0, 16]) } else { ftrelay::MAC::default() };
    watch
}

fn expect(s: &UnixDatagram, text: &str) -> SocketAddr {
    s.set_read_timeout(Some(Dur::secs(3).std())).unwrap();
    let mut buf = [0; 64];
    let (n, peer) = s.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], text.as_bytes());
    peer
}

fn quiet(s: &UnixDatagram) {
    s.set_read_timeout(Some(Dur::millis(200).std())).unwrap();
    assert!(s.recv(&mut [0; 64]).is_err());
}

fn attach(s: &UnixDatagram) -> SocketAddr {
    let peer = expect(s, "GET_CONFIG");
    s.send_to_addr(b"bssid=02:00:00:00:00:10\nssid=x\n", &peer).unwrap();
    let peer = expect(s, "ATTACH");
    s.send_to_addr(b"OK\n", &peer).unwrap();
    peer
}

fn one(channel: i64) -> Snapshot {
    let mut s = snapshot(channel);
    s.radios[1].vaps.truncate(1);
    s
}

#[test]
fn renamed_socket() {
    let dir = TempDir::new();
    let s = UnixDatagram::bind(dir.join("phy1-ap1")).unwrap();
    let mut w = watch(&dir);
    w.follow(&one(52));
    s.send_to_addr(LINE.as_bytes(), &attach(&s)).unwrap();
    assert_eq!(w.found().recv_timeout(Dur::secs(3).std()).unwrap().payload(), payload());
    w.follow(&one(52));
    quiet(&s);
}

#[test]
fn from_hostapd() {
    let dir = TempDir::new();
    let other = UnixDatagram::bind(dir.join("phy0-ap0")).unwrap();
    let path = dir.join("phy1-ap0");
    let s = UnixDatagram::bind(&path).unwrap();
    let mut w = watch(&dir);
    w.follow(&one(36));
    quiet(&s);
    let mut radar = |s: &UnixDatagram, line: &str, channel: i64| {
        w.follow(&one(52));
        let peer = attach(s);
        for msg in
            ["<3>AP-STA-CONNECTED 02:00:00:00:00:01", line, "<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1"]
        {
            s.send_to_addr(msg.as_bytes(), &peer).unwrap();
        }
        let r = w.found().recv_timeout(Dur::secs(3).std()).unwrap();
        assert_eq!(r.vap, "wifi1ap0");
        assert_eq!(r.channel(), channel);
    };
    radar(&s, LINE, 52);
    // hostapd restarts, same name but a new socket.
    drop(s);
    std::fs::remove_file(&path).unwrap();
    let s = UnixDatagram::bind(&path).unwrap();
    radar(&s, "<3>DFS-RADAR-DETECTED freq=5500 ht_enabled=1 chan_offset=1 chan_width=3 cf1=5530 cf2=0", 100);
    w.follow(&one(36));
    expect(&s, "DETACH");
    quiet(&other);
}

#[test]
fn vap_name() {
    let mut s = snapshot(52);
    s.vap_names.clear();
    let info = openwrt::CfgInfo {
        dev_name: BTreeMap::from([("a|wifi1".into(), "wifi1ap0".into())]),
        ..Default::default()
    };
    let f = s.fields(None, &info, &BTreeMap::new(), &openwrt::StationSink::default());
    let names: Vec<_> =
        f["vap_table"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap()).collect();
    let got = ["phy0-ap0", "phy1-ap0", "phy1-ap1"].map(|iface| s.vap_names[iface].as_str());
    assert_eq!(names, got);
    assert_eq!(got[1], "wifi1ap0");
}

#[test]
fn golden_parse_radar() {
    for c in base::golden::cases("uow/parse_radar.jsonl") {
        let freq = parse_radar(c.input.as_str().unwrap());
        // The recorded number means nothing when ok is false.
        assert_eq!(freq.is_some(), c.output["ok"], "{}", c.name);
        if let Some(freq) = freq {
            assert_eq!(freq, c.output["freq"], "{}", c.name);
        }
    }
}

use crate::daemon::Daemon;
use crate::run::tests::{controller, device_at, MAC};
use crate::run::{inform_wait, Loop};
use crossbeam_channel::{after, never};
use device::Outcome;
use openwrt::Client;

const KEY: &str = "ffeeddccbbaa99887766554433221100";

fn adopted(url: &str, dir: &TempDir) -> Daemon {
    let mut d = device_at(url, dir);
    let st = &mut d.core.x.s;
    st.key = KEY.into();
    st.adopted = true;
    st.mgmt_cfg = "capability=notif\n".into();
    d
}

fn reply(body: &[u8]) -> Vec<u8> {
    inform::encode(&MAC, KEY, inform::Cipher::Cbc, body, None).unwrap()
}

#[test]
fn radar_inform() {
    let (tx, rx) = bounded(3);
    let url = controller(move |body| {
        let (_, json) = inform::decode(&body, KEY).unwrap();
        tx.try_send(serde_json::from_slice::<serde_json::Value>(&json).unwrap()).unwrap();
        reply(br#"{"_type":"noop","interval":10}"#)
    });
    let dir = TempDir::new();
    let mut d = adopted(&url, &dir);
    d.core.x.s.mgmt_cfg = "capability=notif,notif-assoc-stat\n".into();
    d.core.x.notify(payload(), clock::now());
    let mut l = Loop::test();
    for _ in 0..3 {
        assert!(d.inform_once(None, &mut l).1);
    }
    let got: Vec<_> = rx.try_iter().collect();
    assert_eq!(got.len(), 3);
    assert!(got[0]["notif_reason"].is_null());
    assert_eq!(got[1]["notif_reason"], "event");
    assert!(got[2]["notif_reason"].is_null());
    assert_eq!(got[1]["notif_payload"], serde_json::json!(payload()));
    assert!(got[1]["radio_table"].is_null());
    assert!(!got[2]["radio_table"].is_null());
}

#[test]
fn radar_follows_readings() {
    let dir = TempDir::new();
    let ap = Arc::new(Client::func(|_, _| panic!("unexpected command")));
    let mut d = Daemon::test(&ap, &dir);
    d.radar = Some(watch(&dir));
    d.ap_fields(&ap, snapshot(52), openwrt::CfgInfo::default());
    let detections = d.radar.as_ref().unwrap().detections.lock().unwrap();
    assert_eq!(detections.vaps.len(), 2);
}

#[test]
fn radar_ends_wait() {
    let dir = TempDir::new();
    let mut d = adopted("", &dir);
    d.core.x.inform_done(false, true);
    let wait = |d: &mut Daemon| inform_wait(&mut d.core.x, &Outcome::default(), Dur::secs(10), 0);
    assert_eq!(wait(&mut d), Dur::secs(10));
    let w = watch(&dir);
    let event = RadarFound { vap: "wifi1ap0".into(), freq: 5260 };
    w.detections.lock().unwrap().events.try_send(event).unwrap();
    d.radar = Some(w);
    assert!(!d.wait_inform(None, &Loop::test(), never(), after(Dur::secs(5).std())));
    assert!(d.core.x.event_ready(clock::now()));
    assert_eq!(wait(&mut d), Dur::millis(500));
}

// An intervening event must not cancel the controller's request for a
// regular inform right away.
#[test]
fn event_keeps_immediate() {
    let mut first = true;
    let url = controller(move |_| {
        if std::mem::take(&mut first) {
            reply(br#"{"_type":"noop","interval":10,"immediate":1}"#)
        } else {
            reply(br#"{"_type":"noop","interval":10}"#)
        }
    });
    let dir = TempDir::new();
    let mut d = adopted(&url, &dir);
    let mut l = Loop::test();
    for (i, want) in [Dur::millis(500), Dur::millis(500), Dur::secs(10)].into_iter().enumerate() {
        if i == 1 {
            d.core.x.notify(payload(), clock::now());
        }
        let (o, ok) = d.inform_once(None, &mut l);
        assert!(ok);
        assert_eq!(inform_wait(&mut d.core.x, &o, Dur::secs(10), 0), want);
    }
}
