// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use device::State;
use ftrelay::MAC;
use openwrt::{Port, Radio};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::time::Duration;

const BSSID: MAC = MAC([2, 0, 0, 0, 0, 0x10]);
const WAIT: Duration = Duration::from_secs(3);

/// The control socket of a BSS, as hostapd has it.
struct Hostapd {
    sock: UnixDatagram,
    /// An address without a file.
    client: Option<SocketAddr>,
}

impl Hostapd {
    fn new(path: &Path) -> Hostapd {
        let sock = UnixDatagram::bind(path).unwrap();
        sock.set_read_timeout(Some(WAIT)).unwrap();
        Hostapd { sock, client: None }
    }
    fn expect(&mut self, want: &str) {
        let mut buf = [0; 64];
        let (n, from) = self.sock.recv_from(&mut buf).unwrap_or_else(|e| panic!("want {want}: {e}"));
        assert_eq!(String::from_utf8_lossy(&buf[..n]), want);
        self.client = Some(from);
    }
    fn say(&self, msg: &str) {
        self.sock.send_to_addr(msg.as_bytes(), self.client.as_ref().unwrap()).unwrap();
    }
    /// Answers a subscription to the BSS.
    fn attach(&mut self) {
        self.expect("GET_CONFIG");
        self.say(&format!("bssid={BSSID}\nssid=x\n"));
        self.expect("ATTACH");
        self.say("OK\n");
    }
}

fn addr(iface: &str) -> MAC {
    if iface == "phy1-ap0" {
        BSSID
    } else {
        MAC::default()
    }
}

/// A watch whose changes are lines of text.
fn watch(dir: &Path) -> (ClientWatch, Receiver<String>) {
    let (tx, log) = bounded(16);
    let mut w = ClientWatch::with(&dir.to_string_lossy(), move |iface, change| {
        let line = match change {
            Change::Events(on) => format!("{iface} events {on}"),
            Change::Joined(mac) => format!("{iface} joined {mac}"),
            Change::Left(mac) => format!("{iface} left {mac}"),
        };
        tx.send(line).unwrap();
    });
    w.events.addr = addr;
    (w, log)
}

fn snapshot(vaps: &[(&str, &str)]) -> Snapshot {
    let vap = |(iface, mode): &(&str, &str)| Radio {
        iface: iface.to_string(),
        mode: mode.to_string(),
        ..Radio::default()
    };
    let radio = Radio { vaps: vaps.iter().map(vap).collect(), ..Radio::default() };
    Snapshot { radios: vec![radio], ..Snapshot::default() }
}

#[test]
fn follows_events() {
    let dir = TempDir::new();
    let path = dir.join("phy1-ap0");
    let mut s = Hostapd::new(&path);
    let (mut w, log) = watch(&dir);
    let expect = |want: &str| assert_eq!(log.recv_timeout(WAIT).as_deref(), Ok(want));
    let mut snap = snapshot(&[("phy1-ap0", "Master"), ("phy1-sta0", "Client")]);
    w.follow(&mut snap);
    s.attach();
    expect("phy1-ap0 events true");
    for line in [
        "<3>AP-STA-CONNECTED 02:00:00:00:00:0a auth_alg=ft",
        "<3>DFS-NEW-CHANNEL freq=5180 chan=36 sec_chan=1",
        "AP-STA-DISCONNECTED 02:00:00:00:00:0b",
        "<3>AP-STA-DISCONNECTED 02:00:00:00:00:0a",
    ] {
        s.say(line);
    }
    expect("phy1-ap0 joined 02:00:00:00:00:0a");
    expect("phy1-ap0 left 02:00:00:00:00:0a");

    // hostapd restarts: The lists count until its new socket is found
    std::fs::remove_file(&path).unwrap();
    drop(s);
    // The new socket can get the inode number of the old one, never its time
    std::thread::sleep(Duration::from_millis(20));
    let mut s = Hostapd::new(&path);
    w.follow(&mut snap);
    expect("phy1-ap0 events false");
    s.attach();
    expect("phy1-ap0 events true");
    let changed = w.changed.clone();
    drop(w);
    expect("phy1-ap0 events false");
    assert_eq!(changed.len(), 1, "join and leave should request a single fresh inform");
}

/// No control socket: Nothing says events, so the station lists count.
#[test]
fn no_socket() {
    let dir = TempDir::new();
    let (mut w, log) = watch(&dir);
    let mut snap = snapshot(&[("phy1-ap0", "Master")]);
    for _ in 0..20 {
        w.follow(&mut snap);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(log.is_empty());
}

/// The watch ends while a subscription is still being made. Nothing is said
/// about it, and the thread does not keep the subscription.
#[test]
fn ends_while_attaching() {
    let dir = TempDir::new();
    let mut s = Hostapd::new(&dir.join("phy1-ap0"));
    let (mut w, log) = watch(&dir);
    w.follow(&mut snapshot(&[("phy1-ap0", "Master")]));
    s.expect("GET_CONFIG");
    drop(w);
    s.say(&format!("bssid={BSSID}\nssid=x\n"));
    s.expect("ATTACH");
    s.say("OK\n");
    s.expect("DETACH");
    assert!(log.is_empty());
}

#[test]
fn wired_ports() {
    let port = |name: &str, bridge_port, up, switch: &str| Port {
        name: name.into(),
        bridge_port,
        up,
        switch: switch.into(),
        ..Port::default()
    };
    let mut s = Snapshot {
        rear_uplink: 5,
        uplink_name: "wan".into(),
        ports: vec![
            port("wan", 1, true, ""),
            port("lan1", 2, true, ""),
            port("lan2", 3, false, ""),
            port("lan3", 0, true, ""),
            port("lan4", 4, true, "switch0"),
        ],
        ..Snapshot::default()
    };
    assert_eq!(wired_interfaces(&s), ["lan1"]);
    s.rear_uplink = 0;
    assert_eq!(wired_interfaces(&s), [""; 0]);
    s.rear_uplink = 5;
    s.uplink_name.clear();
    assert_eq!(wired_interfaces(&s), [""; 0]);
}

/// When a client change may bring the next inform forward. How long it then
/// waits at least: `changes_wait_for_the_floor` in guest_tests.rs.
#[test]
fn changes_advance_inform() {
    const CAPS: &str = "capability=notif,notif-assoc-stat\n";
    let dir = TempDir::new();
    let (w, _log) = watch(&dir);
    let session = |adopted, cfg: &str| {
        let s = State { adopted, mgmt_cfg: cfg.into(), ..State::default() };
        let mut x = Session::default();
        x.s = s;
        x
    };
    for (adopted, cfg, wait, errs) in [
        (false, CAPS, 30, 0),
        (true, CAPS, 30, 1),
        (true, CAPS, 1, 0),
        (true, CAPS, 11, 0),
        (true, "capability=notif,notif-assoc-stats", 30, 0),
        (true, "capability=notif-assoc-stat", 30, 0),
    ] {
        let x = session(adopted, cfg);
        assert!(w.changes(&x, Dur::secs(wait), errs).is_none(), "{adopted} {cfg} {wait} {errs}");
    }
    assert!(w.changes(&session(true, CAPS), Dur::secs(30), 0).is_some());
    w.wake.send(()).unwrap();
    w.before_read();
    assert!(w.changed.is_empty(), "repeat inform for changes already covered");
}
