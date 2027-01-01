// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::netcheck::tests::{arp_ask, dns_ask, CLIENT, GW, T};
use std::io;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

fn follow(taps: &mut Taps, up: bool, open: &mut dyn FnMut(u32) -> Result<Packet, OpenError>) {
    taps.follow_with(&["ap0".into()], [("ap0".into(), 7, up)], open);
}
fn fake() -> Packet {
    Packet(UnixDatagram::unbound().unwrap().into())
}

#[test]
fn unable() {
    let now = clock::freeze(T);
    let mut taps = Taps::new();
    let mut opened = 0;
    let ((), logs) = log::capture(|| {
        for _ in 0..5 {
            follow(&mut taps, true, &mut |_| {
                opened += 1;
                Err(OpenError("socket filter", io::Error::from_raw_os_error(libc::EPERM)))
            });
            now.advance(clock::HOUR);
        }
    });
    assert_eq!(opened, 1);
    assert_eq!(logs.lines().count(), 1);
    assert!(logs.contains("Connection checks off"));
    assert_eq!(
        taps.watch.check(CLIENT, T, T),
        crate::Checks { dns_latency: -1, ping_rtt: -1, ..Default::default() }
    );
    taps.close();
    taps.close();
}

#[test]
fn retry() {
    let now = clock::freeze(T);
    let mut taps = Taps::new();
    let opened = std::cell::Cell::new(0);
    let mut open = |_| {
        opened.set(opened.get() + 1);
        if opened.get() < 3 {
            Err(OpenError("packet socket", io::Error::from_raw_os_error(libc::ENOMEM)))
        } else {
            Ok(fake())
        }
    };
    let ((), logs) = log::capture(|| {
        for _ in 0..5 {
            follow(&mut taps, true, &mut open);
            now.advance(clock::SECOND);
        }
        assert_eq!(opened.get(), 1);
        for _ in 0..5 {
            now.advance(TAP_PAUSE);
            follow(&mut taps, true, &mut open);
        }
    });
    assert_eq!(opened.get(), 3);
    assert_eq!(logs.lines().count(), 2);
    assert!(logs.contains("Not watching ap0") && logs.ends_with(" on ap0\n"));
    let start = Instant::now();
    taps.follow(&[]);
    assert!(taps.active.is_empty() && start.elapsed() < Duration::from_secs(3));
}

#[test]
fn ended() {
    let now = clock::freeze(T);
    let mut taps = Taps::new();
    let opened = std::cell::Cell::new(0);
    let mut open = |_| {
        opened.set(opened.get() + 1);
        Ok(fake())
    };
    follow(&mut taps, true, &mut open);
    let mut other = dns_ask(1);
    other[11] = 2;
    taps.watch.frame("ap0", &dns_ask(1), false, T);
    taps.watch.frame("ap1", &other, false, T);
    taps.active.get_mut("ap0").unwrap().reader.close();
    for _ in 0..5 {
        now.advance(clock::SECOND);
        follow(&mut taps, true, &mut open);
    }
    assert!(taps.active.is_empty());
    assert_eq!(opened.get(), 1);
    let at = T + Dur::secs(12);
    now.set(at);
    assert_eq!(taps.watch.check(CLIENT, T, at).dns_timeouts, 0);
    assert_eq!(taps.watch.check("02:00:00:00:00:02", T, at).dns_timeouts, 1);
    now.advance(TAP_PAUSE);
    follow(&mut taps, true, &mut open);
    assert_eq!(opened.get(), 2);
}

#[test]
fn down() {
    let mut taps = Taps::new();
    let ((), logs) = log::capture(|| follow(&mut taps, false, &mut |_| panic!("opened down interface")));
    assert_eq!(logs, "");
    follow(&mut taps, true, &mut |_| Ok(fake()));
    assert_eq!(taps.active.len(), 1);
}

#[test]
fn refusals() {
    for e in [libc::EPERM, libc::EACCES, libc::ENOPROTOOPT, libc::EAFNOSUPPORT] {
        assert!(refused(Some(e)));
    }
    for e in [libc::ENOMEM, libc::ENOBUFS, libc::EMFILE, libc::ENETDOWN, libc::ENODEV] {
        assert!(!refused(Some(e)));
    }
    assert!(!refused(None));
}

#[test]
fn vlan() {
    assert!(vlan_of("phy0-ap0-v20", "phy0-ap0"));
    for name in ["phy0-ap0", "phy0-ap0-v", "phy0-ap0-vx", "phy0-ap01"] {
        assert!(!vlan_of(name, "phy0-ap0"));
    }
}

#[test]
fn tap_kernel() {
    let Some(index) = base::net::if_index("lo") else { return };
    for filter in [FILTER, ADDRESS_FILTER] {
        let socket = match Packet::open(index, ALL, filter) {
            Ok(s) => s,
            Err(OpenError(_, e)) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("{e:?}"),
        };
        let mut tap = Tap::start(index, socket, Watch::default(), "lo".into(), true).unwrap();
        assert!(!tap.packet.dropped());
        let start = Instant::now();
        tap.reader.close();
        assert!(tap.reader.ended() && start.elapsed() < Duration::from_secs(3));
    }
}

#[test]
fn meter() {
    let mut m = Meter::default();
    let mut over = 0;
    for ms in 0..3000 {
        // One frame each millisecond: 300 of them pass in each second.
        over += i32::from(m.busy(T + Dur::millis(ms)));
    }
    assert_eq!(over, 3 * 700);
    let mut m = Meter::default();
    assert!((0..3000).all(|i| !m.busy(T + Dur::millis(4 * i))), "250 a second are not too many");
}

/// Floods a real socket on lo, as a client would. Needs the right to open one.
#[test]
fn a_flood_ends_the_checks_for_a_while() {
    let Some(index) = base::net::if_index("lo") else { return };
    let open = |_| Packet::open(index, ALL, FILTER);
    let sender = match open(0) {
        Ok(s) => s,
        Err(OpenError(_, e)) if e.kind() == io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("{e:?}"),
    };
    let start = Instant::now();
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let mut taps = Taps::new();
    follow(&mut taps, true, &mut |i| open(i));
    let busy = taps.active["ap0"].busy.clone();
    let paused = || busy.lock().unwrap().is_some();
    sender.send(index, &arp_ask(GW)).unwrap();
    for i in 0..BUSY * 2 {
        sender.send(index, &dns_ask(u16::try_from(i).unwrap())).unwrap();
        if i % 50 == 0 {
            std::thread::sleep(Duration::from_millis(1)); // the socket buffer is small
        }
    }
    wait("the flood was not noticed", &paused);
    let ((), logs) = log::capture(|| {
        follow(&mut taps, true, &mut |_| panic!("opened again"));
        follow(&mut taps, true, &mut |_| panic!("opened again"));
    });
    assert_eq!(logs.lines().count(), 1, "{logs}");
    assert!(logs.contains("connection checks paused") && paused());
    let now = clock::now();
    assert_eq!(
        taps.watch.check(CLIENT, now - Dur::secs(20), now + Dur::secs(12)).dns_timeouts,
        0,
        "nobody is blamed"
    );
    *busy.lock().unwrap() = Some(clock::now() - CALM);
    follow(&mut taps, true, &mut |_| panic!("opened again"));
    assert!(!paused(), "the checks go on when it is calm");
}

/// The Wi-Fi restarts while the checks are paused. Nothing would end the pause
/// for the new interface.
#[test]
fn a_new_interface_starts_without_the_pause() {
    let mut taps = Taps::new();
    follow(&mut taps, true, &mut |_| Ok(fake()));
    taps.watch.pause("ap0", true);
    follow(&mut taps, false, &mut |_| panic!("opened down interface"));
    follow(&mut taps, true, &mut |_| Ok(fake()));
    taps.watch.frame("ap0", &dns_ask(1), false, T);
    assert_eq!(taps.watch.check(CLIENT, T, T + Dur::secs(12)).dns_timeouts, 1, "the checks go on");
}
