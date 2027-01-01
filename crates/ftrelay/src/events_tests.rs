// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::relay::tests::{bss, mac, T};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::time::{Duration, Instant};

struct Dir(String);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir()
            .join(format!("uowft-{}", base::text::hex(&base::rand::bytes::<6>().unwrap())));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir.to_str().unwrap().into())
    }
    fn path(&self, name: &str) -> PathBuf {
        Path::new(&self.0).join(name)
    }
    fn bind(&self, name: &str) -> UnixDatagram {
        let server = UnixDatagram::bind(self.path(name)).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        server
    }
    fn setup(&self) -> (Relay, UnixDatagram) {
        let r = Relay::new(false, &self.0, |_, _| {});
        let b = bss();
        let server = self.bind(&b.iface);
        lock(&r.shared).bss = vec![b].into();
        (r, server)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        base::ignore(fs::remove_dir_all(&self.0));
    }
}

fn expect(s: &UnixDatagram, cmd: &str) -> SocketAddr {
    let mut buf = [0; 64];
    let (n, peer) = s.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], cmd.as_bytes());
    peer
}
fn reply(s: &UnixDatagram, peer: &SocketAddr, msg: &str) {
    s.send_to_addr(msg.as_bytes(), peer).unwrap();
}
fn identify(s: &UnixDatagram, id: MAC) {
    let peer = expect(s, "GET_CONFIG");
    reply(s, &peer, &format!("bssid={id}\n"));
}
fn attach(r: &mut Relay, s: &UnixDatagram) -> SocketAddr {
    thread::scope(|scope| {
        scope.spawn(|| identify(s, bss().bssid));
        r.sync_monitors();
    });
    let peer = expect(s, "ATTACH");
    reply(s, &peer, "OK\n");
    expect(s, "STA-FIRST");
    peer
}
fn wait_seen(r: &Relay, client: MAC, iface: Option<&str>) {
    let start = Instant::now();
    loop {
        if lock(&r.shared).seen.get(&client).map(|a| a.iface.as_str()) == iface {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(4), "waiting for {client} on {iface:?}");
        thread::sleep(Duration::from_millis(2));
    }
}
fn event(s: &UnixDatagram, peer: &SocketAddr, m: MAC, join: bool) {
    let action = if join { "CONNECTED" } else { "DISCONNECTED" };
    reply(s, peer, &format!("<3>AP-STA-{action} {m}"));
}

#[test]
#[ignore = "set OXIDAIR_FT_BSS on an isolated AP with hostapd"]
fn hostapd_attach() {
    let iface = std::env::var("OXIDAIR_FT_BSS").unwrap();
    let c = control("/var/run/hostapd", &iface).unwrap();
    attach_stations(&c).unwrap();
    unsubscribe(&c);
}

#[test]
fn check_socket() {
    let d = Dir::new();
    let _s = d.bind("phy0-ap0");
    symlink(d.path("phy0-ap0"), d.path("link")).unwrap();
    let _global = d.bind("global");
    for iface in ["../phy0-ap0", "link", "global", "", ".", "..", "phy0-ap0/", "a\0b"] {
        assert!(station_socket(&d.0, iface).is_err());
    }
    station_socket(&d.0, "phy0-ap0").unwrap();
    fs::set_permissions(&d.0, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(station_socket(&d.0, "phy0-ap0").is_err());
}

#[test]
fn monitor() {
    let d = Dir::new();
    let (mut r, s) = d.setup();
    let peer = attach(&mut r, &s);
    reply(&s, &peer, "");
    let other = d.bind("other");
    assert!(other.send_to_addr(b"<3>AP-STA-CONNECTED 02:00:00:00:00:02", &peer).is_err());
    drop(other);
    reply(&s, &peer, "daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 02:00:00:00:00:02");
    reply(&s, &peer, &format!("<3>AP-STA-CONNECTED {} {}", mac(2), "x".repeat(3000)));
    // Even an empty or malformed datagram does not end the event loop.
    reply(&s, &peer, "");
    for join in [true, false, true] {
        event(&s, &peer, mac(1), join);
        wait_seen(&r, mac(1), join.then_some("phy0-ap0"));
        assert_eq!(lock(&r.shared).seen.len(), usize::from(join));
    }
    fs::remove_file(d.path("phy0-ap0")).unwrap();
    let old = s;
    let s = d.bind("phy0-ap0");
    let peer = attach(&mut r, &s);
    expect(&old, "DETACH");
    assert!(lock(&r.shared).seen.is_empty());
    reply(&s, &peer, "");
    event(&s, &peer, mac(1), true);
    wait_seen(&r, mac(1), Some("phy0-ap0"));

    // New key, same socket.
    let mut b = bss();
    b.key = vec![0; 16];
    lock(&r.shared).bss = vec![b.clone()].into();
    let peer = thread::scope(|scope| {
        scope.spawn(|| {
            expect(&s, "DETACH");
            identify(&s, b.bssid);
        });
        r.sync_monitors();
        expect(&s, "ATTACH")
    });
    assert!(lock(&r.shared).seen.is_empty());
    reply(&s, &peer, "OK\n");
    expect(&s, "STA-FIRST");
    reply(&s, &peer, "");
    event(&s, &peer, mac(1), true);
    wait_seen(&r, mac(1), Some("phy0-ap0"));

    // A different BSS has the expected name. Follow the actual BSSID.
    b.iface = "phy0-ap2".into();
    let wrong = d.bind(&b.iface);
    lock(&r.shared).bss = vec![b.clone()].into();
    thread::scope(|scope| {
        scope.spawn(|| {
            expect(&s, "DETACH");
            identify(&wrong, mac(99));
            identify(&s, b.bssid);
        });
        r.sync_monitors();
    });
    assert!(lock(&r.shared).seen.is_empty());
    let peer = expect(&s, "ATTACH");
    reply(&s, &peer, "OK\n");
    expect(&s, "STA-FIRST");
    reply(&s, &peer, "");
    event(&s, &peer, mac(1), true);
    wait_seen(&r, mac(1), Some("phy0-ap2"));
    r.sync_monitors();
    assert_eq!(lock(&r.shared).seen.len(), 1);
    drop(wrong);
    fs::remove_file(d.path("phy0-ap0")).unwrap();
    r.sync_monitors();
    expect(&s, "DETACH");
    assert!(lock(&r.shared).seen.is_empty());
}

#[test]
fn stations_before() {
    for join in [false, true] {
        let d = Dir::new();
        let (mut r, s) = d.setup();
        let start = clock::now();
        let peer = attach(&mut r, &s);
        let (early, late, half, left, back) = (mac(1), mac(2), mac(3), mac(4), mac(5));
        let next = |m| {
            expect(&s, &format!("STA-NEXT {m}"));
        };
        let tell = |m, sec| {
            reply(&s, &peer, &format!("{m}\nflags=[AUTH][ASSOC][AUTHORIZED]\naid=1\nconnected_time={sec}\n"));
        };
        tell(left, 50);
        next(left);
        event(&s, &peer, left, false);
        reply(&s, &peer, "FAIL\n");
        expect(&s, "STA-FIRST");
        reply(&s, &peer, &format!("{half}\nflags=[AUTH][ASSOC]\n"));
        next(half);
        tell(early, 100);
        next(early);
        tell(back, 30);
        next(back);
        if join {
            event(&s, &peer, late, true);
        }
        reply(&s, &peer, "");
        wait_seen(&r, early, Some("phy0-ap0"));
        let mut st = lock(&r.shared);
        assert_eq!(st.seen.len(), 2 + usize::from(join));
        assert_eq!(st.seen.contains_key(&late), join);
        assert!(st.seen.contains_key(&back));
        assert!((95..=101).contains(&start.since(st.seen[&early].at).as_secs()));
        let b = bss();
        let now = clock::now();
        let p = crate::Roam { bssid: mac(9), wlan: b.wlan, client: early, time: now }.bytes(&b.key).unwrap();
        st.handle(
            &b.bridge,
            mac(30),
            &crate::frame(crate::ROAM_GROUP, mac(31), crate::ETHER_ROAM, &p),
            false,
            now,
        );
        assert!(!st.seen.contains_key(&early));
    }
}

#[test]
fn seed() {
    let mut s = State::default();
    let ago = |sec| T - Dur::secs(sec);
    for (client, t) in [(mac(2), 30), (mac(3), 5)] {
        s.record(client, Arrival { iface: "other".into(), at: ago(t) });
    }
    s.seed_stations("ap", BTreeMap::from([(mac(1), ago(100)), (mac(2), ago(20)), (mac(3), ago(20))]));
    for (client, iface, t) in [(mac(1), "ap", 100), (mac(2), "ap", 20), (mac(3), "other", 5)] {
        let a = &s.seen[&client];
        assert_eq!(a.iface, iface);
        assert!(a.at.same(ago(t)));
    }
}

#[test]
fn walk_limit() {
    for hang in [false, true] {
        let d = Dir::new();
        let (mut r, s) = d.setup();
        r.walk_time = Dur::millis(150);
        let peer = attach(&mut r, &s);
        event(&s, &peer, mac(1), true);
        if !hang {
            reply(&s, &peer, "");
        }
        wait_seen(&r, mac(1), Some("phy0-ap0"));
        thread::sleep(Duration::from_millis(400));
        event(&s, &peer, mac(2), true);
        wait_seen(&r, mac(2), Some("phy0-ap0"));
        r.close();
        expect(&s, "DETACH");
    }
}

#[test]
fn walk_after_close() {
    let d = Dir::new();
    let (mut r, s) = d.setup();
    let peer = attach(&mut r, &s);
    reply(&s, &peer, &format!("{}\nflags=[AUTHORIZED]\nconnected_time=100\n", mac(1)));
    expect(&s, &format!("STA-NEXT {}", mac(1)));
    let start = Instant::now();
    r.close();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(lock(&r.shared).seen.is_empty());
}

#[test]
fn close_and_sync() {
    for close in [true, false] {
        let d = Dir::new();
        let (mut r, s) = d.setup();
        let peer = attach(&mut r, &s);
        reply(&s, &peer, "");
        // &mut Relay serializes sync and close. A shared caller must wait
        // until the active operation gives the relay back.
        let relay = std::sync::Mutex::new(r);
        let (tx, rx) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            let guard = relay.lock().unwrap();
            scope.spawn(|| {
                let mut r = relay.lock().unwrap();
                if close {
                    r.close();
                } else {
                    r.sync(Vec::new()).unwrap();
                }
                tx.send(()).unwrap();
            });
            assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
            assert_eq!(guard.monitors.len(), 1);
            drop(guard);
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        assert!(relay.lock().unwrap().monitors.is_empty());
        expect(&s, "DETACH");
    }
}

#[test]
fn missing() {
    let d = Dir::new();
    let (mut r, s) = d.setup();
    let peer = attach(&mut r, &s);
    reply(&s, &peer, "UNKNOWN COMMAND\n");
    event(&s, &peer, mac(1), true);
    wait_seen(&r, mac(1), Some("phy0-ap0"));
}

#[test]
fn silent() {
    let d = Dir::new();
    let (mut r, s) = d.setup();
    let shared = r.shared.clone();
    thread::scope(|scope| {
        scope.spawn(|| r.sync_monitors());
        expect(&s, "GET_CONFIG");
        assert!(shared.try_lock().is_ok());
    });
}

#[test]
fn detach() {
    let d = Dir::new();
    let _s = d.bind("phy0-ap0");
    let mut senders = Vec::new();
    for _ in 0..64 {
        let c = control(&d.0, "phy0-ap0").unwrap();
        c.set_nonblocking(true).unwrap();
        let mut full = true;
        while c.send(b"PING").is_ok() {
            full = false;
        }
        senders.push(c);
        if full {
            break;
        }
    }
    let best = (0..5)
        .map(|_| {
            let c = control(&d.0, "phy0-ap0").unwrap();
            let start = Instant::now();
            unsubscribe(&c);
            start.elapsed()
        })
        .min()
        .unwrap();
    assert!(best < Duration::from_millis(25));
}

#[test]
fn public_subscription() {
    let d = Dir::new();
    let s = d.bind("phy0-ap0");
    let (conn, socket) = thread::scope(|scope| {
        scope.spawn(|| {
            identify(&s, mac(1));
            let peer = expect(&s, "ATTACH");
            reply(&s, &peer, "OK\n");
        });
        subscribe(&d.0, "phy0-ap0", mac(1)).unwrap()
    });
    assert!(subscribed(&d.0, &socket));
    fs::remove_file(d.path("phy0-ap0")).unwrap();
    let _new = d.bind("phy0-ap0");
    assert!(!subscribed(&d.0, &socket));
    unsubscribe(&conn);
    expect(&s, "DETACH");
}
