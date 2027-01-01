// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::frame::seq_req;
use base::clock::{HOUR, MINUTE, SECOND};

pub(crate) const T: Time = Time::unix(1800000000);
pub(crate) fn mac(last: u8) -> MAC {
    MAC([2, 0, 0, 0, 0, last])
}
pub(crate) fn bss() -> BSS {
    BSS {
        iface: "phy0-ap0".into(),
        bssid: mac(11),
        bridge: "br-lan".into(),
        wlan: [0xa1, 0xb2],
        key: vec![0x11; 16],
    }
}
fn state() -> State {
    let mut b = bss();
    let mut entries = vec![b.clone()];
    b.iface = "phy1-ap0".into();
    b.bssid = mac(12);
    entries.push(b.clone());
    b.iface = "phy0-ap1".into();
    b.bssid = mac(13);
    b.bridge = "br-iot".into();
    b.wlan = [0xc3, 0xd4];
    entries.push(b);
    State { bss: entries.into(), verbose: true, ..Default::default() }
}

#[test]
fn handle_rrb() {
    let mut s = state();
    let (br, eth, peer, other) = (mac(30), mac(31), mac(5), mac(32));
    let mut u = seq_req();
    let inbound = frame(BROADCAST, eth, ETHER_RRB, &u);
    for n in 0..inbound.len() {
        assert!(s.handle("br-lan", br, &inbound[..n], false, T).is_empty());
    }
    let outs = s.handle("br-lan", br, &inbound, false, T);
    assert_eq!(outs.len(), 2);
    for (o, b) in outs.iter().zip(s.bss.iter()) {
        assert!(o.inject);
        assert_eq!(o.frame[..6], b.bssid.0);
        assert_eq!(o.frame[6..12], peer.0);
        assert!(is_upstream(&o.frame[14..]));
    }
    let up = &outs[0].frame[14..];
    let out = s.handle("br-lan", br, &frame(peer, mac(11), ETHER_RRB, up), true, T);
    assert_eq!(out.len(), 1);
    assert!(!out[0].inject);
    let f = &out[0].frame;
    assert_eq!(f[..6], BROADCAST.0);
    assert_eq!(f[6..12], br.0);
    assert_eq!(from_unifi(&f[14..]).unwrap(), (up.to_vec(), mac(11), peer));
    for dst in [BROADCAST, other] {
        let out = s.handle("br-lan", br, &frame(dst, mac(12), ETHER_RRB, up), true, T);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].frame[..6], BROADCAST.0);
    }
    u[12..18].copy_from_slice(&other.0);
    for (f, out) in [
        (frame(eth, br, ETHER_RRB, &f[14..]), true),
        (frame(mac(12), mac(11), ETHER_RRB, up), true),
        (frame(BROADCAST, mac(13), ETHER_RRB, up), true),
        (frame(BROADCAST, other, ETHER_RRB, up), false),
        (frame(mac(11), peer, ETHER_RRB, up), false),
        (frame(other, eth, ETHER_RRB, &u), false),
    ] {
        assert!(s.handle("br-lan", br, &f, out, T).is_empty());
    }
}

#[test]
fn log_once() {
    let mut s = state();
    let clock = clock::freeze(T);
    let ((), lines) = log::capture(|| {
        for i in 0..LOG_ONCE_MAX_ENTRIES + 10 {
            s.log_once(format!("peer-{i}"), format_args!("unknown peer"));
        }
        assert_eq!(s.once.len(), LOG_ONCE_MAX_ENTRIES);
        s.log_once("peer-0".into(), format_args!("again"));
        clock.advance(LOG_ONCE_INTERVAL);
        s.log_once("new-peer".into(), format_args!("unknown peer"));
    });
    assert_eq!(s.once.len(), 1);
    assert_eq!(lines.lines().count(), LOG_ONCE_MAX_ENTRIES + 1);
}

fn announcement(client: MAC, wlan: [u8; 2], key: &[u8], time: Time) -> Vec<u8> {
    let p = Roam { bssid: mac(5), wlan, client, time }.bytes(key).unwrap();
    frame(ROAM_GROUP, mac(30), ETHER_ROAM, &p)
}
fn moved(s: &mut State, client: MAC, stamp: Time, heard: Time) {
    let b = bss();
    s.handle("br-lan", mac(31), &announcement(client, b.wlan, &b.key, stamp), false, heard);
}

#[test]
fn handle_roam() {
    let (tx, rx) = bounded(4);
    let mut s = state();
    s.kicks = Some(tx);
    let client = mac(1);
    moved(&mut s, client, T, T);
    assert!(rx.try_recv().is_err());
    s.joined("phy1-ap0", client, T - MINUTE);
    moved(&mut s, client, T, T);
    assert_eq!(rx.try_recv().unwrap(), ("phy1-ap0".into(), client));
    s.joined("phy0-ap0", client, T + SECOND * 2);
    moved(&mut s, client, T, T + SECOND * 3);
    assert!(rx.try_recv().is_err());
    s.joined("phy0-ap0", client, T - HOUR);
    let b = bss();
    let ((), logs) = log::capture(|| {
        moved(&mut s, client, T - MINUTE * 2, T);
        s.handle("br-lan", mac(31), &announcement(client, [9, 9], &b.key, T), false, T);
        s.handle("br-lan", mac(31), &announcement(client, b.wlan, &[0x22; 16], T), false, T);
    });
    assert!(rx.try_recv().is_err());
    assert!(logs.contains("clock") && logs.contains("does not decrypt"));
}

#[test]
fn parse_bridge_vlan() {
    for vid in [1, 4094] {
        assert_eq!(parse_bridge_vlan_iface(&format!("br-lan.{vid}")), Some(("br-lan", vid)));
    }
    for bad in
        ["br-lan", "br-lan.0", "br-lan.4095", "br-lan.01", "br-lan.foo", ".1", "br-lan.+1", "br-lan.1.1"]
    {
        assert!(parse_bridge_vlan_iface(bad).is_none());
    }
}

#[test]
fn association_order() {
    let now = T + Dur::millis(750);
    let client = mac(1);
    for (iface, join, stamp) in [
        ("phy0-ap0", Dur::millis(-500), Dur::ZERO),
        ("phy0-ap0", Dur::ZERO, -SECOND),
        ("phy0-ap0", -SECOND, SECOND * 32),
        ("phy0-ap0", SECOND * 5, SECOND * 5),
        ("phy0-ap1", -SECOND, Dur::ZERO),
        ("phy0-ap2", -SECOND, Dur::ZERO),
    ] {
        let mut s = state();
        let mut entries = s.bss.to_vec();
        entries.push(BSS { iface: "phy0-ap2".into(), bssid: mac(14), wlan: [9, 9], ..bss() });
        s.bss = entries.into();
        s.joined(iface, client, now + join);
        moved(&mut s, client, now + stamp, now);
        assert_eq!(s.seen[&client].iface, iface);
    }
    let mut s = state();
    for stamp in [now, now + SECOND * 30] {
        s.joined("phy0-ap0", client, now - SECOND);
        moved(&mut s, client, stamp, now);
        assert!(s.seen.is_empty());
    }
    s.joined("phy0-ap0", client, now);
    moved(&mut s, client, now, now + SECOND);
    assert_eq!(s.seen[&client].iface, "phy0-ap0");
}

#[test]
fn shared_domain() {
    let mut s = state();
    let mut b = s.bss[..2].to_vec();
    b[1].key = vec![0x22; 16];
    s.bss = b.clone().into();
    for (i, current) in b.iter().enumerate() {
        let client = mac(u8::try_from(i + 1).unwrap());
        s.joined(&current.iface, client, T - SECOND);
        for other in [&b[1 - i], current] {
            let f = announcement(client, current.wlan, &other.key, T);
            s.handle("br-lan", mac(31), &f, false, T);
            assert_eq!(s.seen.contains_key(&client), other.iface != current.iface);
        }
    }
}

#[test]
fn replay() {
    let mut s = state();
    let at = |n| T + SECOND * n;
    for (join, stamp, heard, here) in [
        (-10, 20, 0, false),
        (5, 20, 6, true),
        (5, 30, 10, false),
        (11, 15, 15, false),
        (100, 101, 101, false),
    ] {
        let client = mac(1);
        if !s.seen.contains_key(&client) {
            s.joined("phy0-ap0", client, at(join));
        }
        moved(&mut s, client, at(stamp), at(heard));
        assert_eq!(s.seen.contains_key(&client), here);
    }
    assert_eq!(s.dropped[&mac(1)], at(101).as_unix());
    s.joined("phy0-ap0", mac(2), at(190));
    moved(&mut s, mac(2), at(200), at(200));
    assert_eq!(s.dropped.len(), 1);
    assert_eq!(s.dropped[&mac(2)], at(200).as_unix());
}

#[test]
fn bounded_associations() {
    let mut s = state();
    for i in 0..=MAX_ASSOCIATIONS {
        let [hi, lo] = u16::try_from(i).unwrap().to_be_bytes();
        s.joined("phy0-ap0", MAC([2, 0, 0, 0, hi, lo]), T + Dur(i64::try_from(i).unwrap()));
    }
    assert!(!s.seen.contains_key(&mac(0)));
    assert_eq!(s.seen.len(), MAX_ASSOCIATIONS);
    s.joined("phy1-ap0", mac(1), T + HOUR);
    assert_eq!(s.seen.len(), MAX_ASSOCIATIONS);
}

#[test]
fn worker_joins_on_close() {
    let wait = std::time::Duration::from_secs(3);
    let (tx, rx) = bounded(4);
    let (resume, paused) = bounded(1);
    let mut r = Relay::new(false, "", move |iface, m| {
        tx.send((iface.to_owned(), m)).unwrap();
        if m == mac(1) {
            paused.recv_timeout(wait).unwrap();
        }
    });
    r.start_worker().unwrap();
    {
        let mut s = lock(&r.shared);
        s.bss = vec![bss()].into();
        for i in 1..=3 {
            s.joined("phy0-ap0", mac(i), T - SECOND);
            moved(&mut s, mac(i), T, T);
        }
    }
    assert_eq!(rx.recv_timeout(wait).unwrap(), ("phy0-ap0".into(), mac(1)));
    lock(&r.shared).joined("phy0-ap0", mac(2), T + SECOND);
    resume.send(()).unwrap();
    assert_eq!(rx.recv_timeout(wait).unwrap(), ("phy0-ap0".into(), mac(3)));
    r.close();
    assert!(rx.try_recv().is_err());
    assert!(r.worker.is_none());
    r.close();
}
