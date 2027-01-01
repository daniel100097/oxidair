// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use base::ignore;
use device::State;
use inform::Cipher;
use openwrt::{Radio, RadioCaps, Snapshot};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

pub(crate) const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const OWN: &str = "ffeeddccbbaa99887766554433221100";

/// A controller on this machine: `answer` gets each inform and returns the
/// body of the reply.
pub(crate) fn controller(mut answer: impl FnMut(Vec<u8>) -> Vec<u8> + Send + 'static) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/inform", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in l.incoming() {
            ignore(serve(conn.unwrap(), &mut answer));
        }
    });
    url
}

fn serve(conn: TcpStream, answer: &mut dyn FnMut(Vec<u8>) -> Vec<u8>) -> std::io::Result<()> {
    let mut r = BufReader::new(conn);
    let mut length = 0;
    loop {
        let mut line = String::new();
        r.read_line(&mut line)?;
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().map_err(std::io::Error::other)?;
        }
        if line.trim().is_empty() {
            break;
        }
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    let reply = answer(body);
    let mut conn = r.into_inner();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
    conn.write_all(head.as_bytes())?;
    conn.write_all(&reply)
}

impl Loop {
    /// A loop without signals, adoption and ticks.
    pub(crate) fn test() -> Loop {
        Loop {
            http: http::Client::new(Dur::secs(10), Box::new(http::dial), http::Roots::system()),
            stop: never(),
            adopt: never(),
            tick: never(),
            overrides: BTreeMap::new(),
            model: "U7PG2".into(),
            mac: "02:00:00:00:00:01".into(),
            last_health: clock::now(),
            last_listing: String::new(),
            wlan_bad_checks: 0,
        }
    }
}

/// A made-up device (no AP) that informs to `url`.
pub(crate) fn device_at(url: &str, dir: &Path) -> Daemon {
    let ap = Arc::new(Client::func(|cmd, _| panic!("a command without an AP: {cmd}")));
    let mut d = Daemon::test(&ap, dir);
    d.core.apply = false;
    d.core.x.s = State::new(url);
    d.core.x.dev.mac = MAC.to_vec();
    d
}

fn encode(key: &str, cipher: Cipher, body: &str) -> Vec<u8> {
    inform::encode(&MAC, key, cipher, body.as_bytes(), None).unwrap()
}

/// An inform packet whose flags say "not encrypted".
fn plain_packet(body: &str) -> Vec<u8> {
    let mut p = b"TNBU".to_vec();
    p.extend(0u32.to_be_bytes());
    p.extend(MAC);
    p.extend(0u16.to_be_bytes()); // flags
    p.extend([0; 16]); // IV
    p.extend(1u32.to_be_bytes());
    p.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    p.extend(body.as_bytes());
    p
}

// The factory key is public: A reply under it may come from anyone who can
// answer in the controller's place.
#[test]
fn inform_once_key() {
    const EVIL: &str = "00112233445566778899aabbccddeeff";
    let adopt = format!(
        r#"{{"_type":"cmd","cmd":"set-adopt","key":"{EVIL}","uri":"http://192.0.2.66:8080/inform"}}"#
    );
    let reboot = r#"{"_type":"reboot"}"#;
    let settings =
        r#"{"_type":"setparam","mgmt_cfg":"cfgversion=ffff\n","system_cfg":"users.status=enabled\n"}"#;
    let factory = inform::DEFAULT_KEY_HEX;
    for (name, key, body, taken) in [
        ("not encrypted, new key and controller", "", adopt.as_str(), false),
        ("not encrypted, reboot", "", reboot, false),
        ("factory key, new key and controller", factory, &adopt, false),
        ("factory key, reboot", factory, reboot, false),
        ("factory key, configuration", factory, settings, false),
        ("factory key, noop", factory, r#"{"_type":"noop","interval":1}"#, false),
        ("another key", EVIL, reboot, false),
        ("own key", OWN, reboot, true),
    ] {
        let pkt = if key.is_empty() { plain_packet(body) } else { encode(key, Cipher::Cbc, body) };
        let url = controller(move |_| pkt.clone());
        let dir = TempDir::new();
        let mut d = device_at(&url, &dir);
        d.core.x.s.key = OWN.into();
        d.core.x.s.adopted = true;
        let (o, ok) = d.inform_once(None, &mut Loop::test());
        let s = &d.core.x.s;
        if taken {
            let saved = State::load(d.core.state_path()).unwrap().unwrap();
            assert!(
                ok && o.actions.len() == 1 && s.confirmed && saved.confirmed,
                "{name}: not taken: {ok} {o:?}"
            );
            continue;
        }
        assert!(
            !ok && o.actions.is_empty() && !s.confirmed && !d.core.cfg_path().exists(),
            "{name}: taken {o:?}"
        );
        assert_eq!((s.key.as_str(), &s.inform_url, s.cfg_version.as_str()), (OWN, &url, "0"), "{name}");
    }
}

// The AP's own inform sent back to it decodes under its key, but it is no
// answer of the controller: It must not count as one.
#[test]
fn inform_once_reflected() {
    for gcm in [false, true] {
        let dir = TempDir::new();
        let mut d = device_at(&controller(|body| body), &dir);
        let s = &mut d.core.x.s;
        (s.key, s.adopted, s.gcm) = (OWN.into(), true, gcm);
        let (_, ok) = d.inform_once(None, &mut Loop::test());
        assert!(
            !ok && !d.core.x.s.confirmed,
            "gcm={gcm}: the AP's own inform counted as the controller's answer"
        );
    }
}

// Once the controller has switched AES-GCM on, a reply in CBC is not taken:
// CBC carries no integrity check.
#[test]
fn inform_once_gcm_only() {
    for (gcm, reply, taken) in [
        (true, Cipher::Cbc, false),
        (true, Cipher::Gcm, true),
        (false, Cipher::Cbc, true),
        (false, Cipher::Gcm, true),
    ] {
        let pkt = encode(OWN, reply, r#"{"_type":"reboot"}"#);
        let dir = TempDir::new();
        let mut d = device_at(&controller(move |_| pkt.clone()), &dir);
        let s = &mut d.core.x.s;
        (s.key, s.adopted, s.gcm) = (OWN.into(), true, gcm);
        let (o, ok) = d.inform_once(None, &mut Loop::test());
        assert_eq!((ok, o.actions.len()), (taken, usize::from(taken)), "gcm={gcm}, want taken={taken}");
    }
}

// A stored inform URL that cannot be parsed must not take the daemon down.
#[test]
fn inform_once_bad_url() {
    let dir = TempDir::new();
    let mut d = device_at("http://[::1", &dir);
    assert!(!d.inform_once(None, &mut Loop::test()).1, "an inform to a malformed URL counted as answered");
}

// Before adoption the factory key is the only key there is.
#[test]
fn inform_once_adoption() {
    let body = format!(r#"{{"_type":"setparam","mgmt_cfg":"authkey={OWN}\ncfgversion=1\n"}}"#);
    let pkt = encode(inform::DEFAULT_KEY_HEX, Cipher::Cbc, &body);
    let dir = TempDir::new();
    let mut d = device_at(&controller(move |_| pkt.clone()), &dir);
    let (_, ok) = d.inform_once(None, &mut Loop::test());
    let s = &d.core.x.s;
    assert!(ok && s.key == OWN && s.adopted && !s.confirmed, "adoption by inform reply: ok={ok}");
}

#[test]
fn mesh_halt_command() {
    let factory = inform::DEFAULT_KEY_HEX;
    for (name, key, timeout, adopted, gcm, cipher, want) in [
        ("restart", OWN, "600", true, true, Cipher::Gcm, true),
        ("short", OWN, "1", true, true, Cipher::Gcm, true),
        ("factory", factory, "600", true, true, Cipher::Gcm, false),
        ("not adopted", OWN, "600", false, true, Cipher::Gcm, false),
        ("legacy", OWN, "600", true, false, Cipher::Cbc, false),
        ("downgrade", OWN, "600", true, true, Cipher::Cbc, false),
        ("long", OWN, "601", true, true, Cipher::Gcm, false),
        ("zero", OWN, "0", true, true, Cipher::Gcm, false),
        ("negative", OWN, "-1", true, true, Cipher::Gcm, false),
        ("fraction", OWN, "1.5", true, true, Cipher::Gcm, false),
        ("text", OWN, r#""600;exit""#, true, true, Cipher::Gcm, false),
    ] {
        let pkt = encode(key, cipher, &format!(r#"{{"_type":"cmd","cmd":"mesh-halt","timeout":{timeout}}}"#));
        let dir = TempDir::new();
        let mut d = device_at(&controller(move |_| pkt.clone()), &dir);
        let s = &mut d.core.x.s;
        (s.key, s.adopted, s.gcm) = (key.into(), adopted, gcm);
        let (o, ok) = d.inform_once(None, &mut Loop::test());
        if !want {
            assert_eq!(o.actions, [], "{name}");
            continue;
        }
        assert!(
            ok && o.actions.len() == 1 && o.actions[0].to_string() == format!("mesh-halt:{timeout}"),
            "{name}"
        );
        for (enabled, apply) in [(false, false), (false, true), (true, false), (true, true)] {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seen = calls.clone();
            let ap = Arc::new(Client::func(move |_, _| {
                seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(Vec::new())
            }));
            d.core.opts.mesh_uplink = enabled;
            d.core.apply = apply;
            d.run_action(&ap, &o.actions[0]);
            let calls = calls.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(calls != 0, enabled && apply, "{name}: enabled {enabled} apply {apply} calls {calls}");
        }
    }
}

#[test]
fn wlan_ids() {
    let ids = parse_wlan_ids("Example Guest=2,Lab=A=3").unwrap();
    assert_eq!((ids["Example Guest"].as_str(), ids["Lab=A"].as_str()), ("2", "3"));
    for bad in ["Example", "=2", "Example=0", "Example=x", "Example=+1", "Example=1,Example=2"] {
        assert!(parse_wlan_ids(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn wlan_ids_in_report() {
    // Other: not listed. Lab: listed, with an id on one radio, an entry
    // without one on the next, and none on the third.
    const CFG: &str = "wireless.1.ssid=Other\nwireless.1.parent=wifi0\nwireless.1.id=4\n\
        wireless.2.ssid=Lab\nwireless.2.parent=wifi0\nwireless.2.id=5\n\
        wireless.3.ssid=Lab\nwireless.3.parent=wifi1\n";
    let vaps: Vec<Radio> =
        ["Example", "Other", "Lab"].map(|s| Radio { ssid: s.into(), ..Radio::default() }).into();
    let radio = |band: &str| Radio { band: band.into(), vaps: vaps.clone(), ..Radio::default() };
    let radios = ["ng", "na", "6e"].map(radio).to_vec();
    let mut s = Snapshot { radios, ..Snapshot::default() };
    for (value, want) in [
        ("", ["", "4", "5", "", "4", "", "", "4", "5"]),
        ("Example=2,Lab=3", ["2", "4", "3", "2", "4", "3", "2", "4", "3"]),
    ] {
        let mut info = info_from_cfg(CFG);
        override_wlan_ids(&mut info, &parse_wlan_ids(value).unwrap());
        let f = s.fields(None, &info, &BTreeMap::new(), &openwrt::StationSink::default());
        let got: Vec<&str> =
            f["vap_table"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap_or_default()).collect();
        assert_eq!(got, want, "{value:?}");
    }
}

// Check that the loop syncs only with resync_ap, for a new configuration, for
// an automatic channel, to plan again and for guest WLANs that were kept off.
#[test]
fn main_loop_resyncs() {
    let src = include_str!("run.rs");
    let count = |call: &str| src.matches(call).count();
    assert_eq!((count("self.resync_ap(ap)"), count("sync_ap(")), (4, 4));
}

// The same U6ENT profile can run on dual-band and tri-band APs. Only
// support_wifi6e should differ when the PHY reports 6 GHz AP support.
#[test]
fn wifi_6e_inform() {
    let p = models::profile(models::lookup("U6ENT").unwrap());
    let caps = RadioCaps { radio_caps: p.radios["6e"].radio_caps, ..RadioCaps::default() };
    let caps = [("6e".to_string(), caps)].into();
    let now = Time::unix(1000);
    let _c = clock::freeze(now);
    for (name, data, rows, off) in [
        ("live", "=== iface phy7-ap0 phy7\n{\"mode\":\"Master\",\"channel\":37,\"frequency\":6135,\"htmode\":\"HE160\",\"txpower\":18}\n=== assoc phy7-ap0\n{\"results\":[]}", 1, 0),
        ("idle", "=== wstatus\n{\"radio0\":{\"config\":{\"band\":\"6g\",\"htmode\":\"HE80\"}}}", 1, 0),
        ("disabled", "=== wstatus\n{\"radio0\":{\"disabled\":true,\"config\":{\"band\":\"6g\"}}}", 0, 1),
        ("dual band", "=== wstatus\n{\"radio0\":{\"config\":{\"band\":\"2g\"}},\"radio1\":{\"config\":{\"band\":\"5g\",\"htmode\":\"HE160\"}}}", 2, 0),
        ("bad status", "=== wstatus\n{", 0, 0),
    ] {
        let payload = |probe: &str| -> Map<String, Value> {
            let mut s = openwrt::parse(format!("=== board\n{{}}\n{probe}{data}").as_bytes(), now).unwrap();
            assert_eq!((s.radios.len(), s.off_radios.len()), (rows, off), "{name}");
            let dir = TempDir::new();
            let mut x = device_at("http://192.0.2.1:8080/inform", &dir).core.x;
            x.dev.model.clone_from(&p.model);
            x.s.adopted = true;
            let f = s.fields(None, &CfgInfo::default(), &caps, &openwrt::StationSink::default());
            serde_json::from_slice(&x.payload(now, Some(f)).unwrap()).unwrap()
        };
        let mut want = payload("");
        assert!(!want.contains_key("support_wifi6e"), "{name}: claimed Wi-Fi 6E without PHY evidence");
        want.insert("support_wifi6e".into(), true.into());
        assert_eq!(payload("=== wifi6e\n1\n"), want, "{name}");
    }
}

// A thread that ended must not make the loop inform without a pause.
#[test]
fn closed_channels() {
    let dir = TempDir::new();
    let mut d = device_at("http://192.0.2.1/inform", &dir);
    let mut l = Loop::test();
    l.stop = crossbeam_channel::bounded(1).1;
    l.adopt = crossbeam_channel::bounded(1).1;
    let changes = crossbeam_channel::bounded(1).1;
    let start = std::time::Instant::now();
    let wait = Dur::millis(200).std();
    assert!(!d.wait_inform(None, &l, changes, after(wait)), "a closed channel stopped the daemon");
    assert!(start.elapsed() >= wait);
}

#[test]
fn the_controllers_interval_has_limits() {
    let (mut cut, mut said) = (false, Vec::new());
    for (asked, want) in [(1, 1), (10, 10), (600, 600), (601, 600), (86400, 600), (30, 30), (i64::MAX, 600)] {
        let (got, log) = log::capture(|| asked_interval(Dur::secs(asked), &mut cut));
        assert_eq!(got, Dur::secs(want), "{asked}");
        said.push(log.lines().count());
    }
    // One line each time it starts, not with every answer
    assert_eq!(said, [0, 0, 0, 1, 0, 0, 1]);
    assert_eq!(asked_interval(Dur(1), &mut cut), SECOND);
}

#[test]
fn waits_further_and_further_apart() {
    let _c = clock::freeze(Time::unix(1_000_000));
    let mut x = Session::default();
    let o = Outcome::default();
    let mut wait = |interval, errs| inform_wait(&mut x, &o, Dur::secs(interval), errs);
    assert_eq!((wait(10, 0), wait(1, 0)), (Dur::secs(10), Dur::secs(1)));
    let waits: Vec<i64> = (1..7).map(|n| wait(1, n).as_secs()).collect();
    assert_eq!(waits, [5, 10, 20, 40, 60, 60]);
    assert_eq!((wait(30, 1), wait(30, u32::MAX)), (Dur::secs(30), MINUTE));
    let now = Outcome { immediate: true, ..Outcome::default() };
    assert_eq!(inform_wait(&mut x, &now, Dur::secs(10), 0), Dur::millis(500));
}
