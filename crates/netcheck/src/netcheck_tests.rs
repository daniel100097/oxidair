// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(
    clippy::arithmetic_side_effects,
    reason = "bounded packet test fixtures and BPF instruction offsets"
)]
use super::*;
pub(crate) const T: Time = Time::unix(100000);
pub(crate) const CLIENT: &str = "02:00:00:00:00:01";
const AP: &str = "phy0-ap0";
const VAP: &str = "phy0-ap0-v20";
const HW: Mac = [2, 0, 0, 0, 0, 1];
const ROUTER: Mac = [2, 0, 0, 0, 0, 254];
const IP: [u8; 4] = [192, 0, 2, 10];
pub(crate) const GW: [u8; 4] = [192, 0, 2, 1];
const SERVER: [u8; 4] = [192, 0, 2, 53];

fn words(data: &[u16]) -> Vec<u8> {
    data.iter().flat_map(|x| x.to_be_bytes()).collect()
}
fn eth(dst: Mac, src: Mac, kind: u16, p: &[u8]) -> Vec<u8> {
    [dst.as_slice(), &src, &kind.to_be_bytes(), p].concat()
}
fn ipv4(pair: (Mac, Mac), proto: u8, from: [u8; 4], to: [u8; 4], p: &[u8]) -> Vec<u8> {
    let mut data = words(&[0x4500, 20 + u16::try_from(p.len()).unwrap(), 1, 0, 0x4000 + u16::from(proto), 0]);
    data.extend(from);
    data.extend(to);
    data.extend(p);
    eth(pair.0, pair.1, 0x0800, &data)
}
fn udp(pair: (Mac, Mac), from: [u8; 4], to: [u8; 4], sport: u16, dport: u16, p: &[u8]) -> Vec<u8> {
    let mut data = words(&[sport, dport, 8 + u16::try_from(p.len()).unwrap(), 0]);
    data.extend(p);
    ipv4(pair, 17, from, to, &data)
}

pub(crate) fn dhcp(kind: u8) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..3].copy_from_slice(&[1, 1, 6]);
    p[28..34].copy_from_slice(&HW);
    p[236..].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    p.extend([0, 53, 1, kind]);
    if matches!(kind, 2 | 5 | 6) {
        p[0] = 2;
        p.extend([3, 4]);
        p.extend(GW);
        p.push(255);
        udp(([255; 6], ROUTER), GW, [255; 4], 67, 68, &p)
    } else {
        p.push(255);
        udp(([255; 6], HW), [0; 4], [255; 4], 68, 67, &p)
    }
}
pub(crate) fn arp_ask(target: [u8; 4]) -> Vec<u8> {
    let mut p = words(&[1, 0x800, 0x604, 1]);
    p.extend(HW);
    p.extend(IP);
    p.extend([0; 6]);
    p.extend(target);
    eth([255; 6], HW, 0x806, &p)
}
pub(crate) fn arp_reply(sender: [u8; 4]) -> Vec<u8> {
    let mut p = words(&[1, 0x800, 0x604, 2]);
    p.extend(ROUTER);
    p.extend(sender);
    p.extend(HW);
    p.extend(IP);
    eth(HW, ROUTER, 0x806, &p)
}
fn dns(id: u16, flags: u16) -> Vec<u8> {
    let mut data = words(&[id, flags, 1, 0, 0, 0]);
    data.extend(b"\x07example\0\0\x01\0\x01");
    data
}
pub(crate) fn dns_ask(id: u16) -> Vec<u8> {
    udp((ROUTER, HW), IP, SERVER, 40000 + id, 53, &dns(id, 0x100))
}
pub(crate) fn dns_reply(id: u16, rcode: u16) -> Vec<u8> {
    udp((HW, ROUTER), SERVER, IP, 53, 40000 + id, &dns(id, 0x8180 | rcode))
}
fn ping_ask(seq: u16) -> Vec<u8> {
    ipv4((ROUTER, HW), 1, IP, SERVER, &words(&[0x800, 0, 7, seq]))
}
fn ping_reply(seq: u16) -> Vec<u8> {
    ipv4((HW, ROUTER), 1, SERVER, IP, &words(&[0, 0, 7, seq]))
}
fn ping_to(seq: u16) -> Vec<u8> {
    ipv4((HW, ROUTER), 1, SERVER, IP, &words(&[0x800, 0, 7, seq]))
}
fn pong_from(seq: u16) -> Vec<u8> {
    ipv4((ROUTER, HW), 1, IP, SERVER, &words(&[0, 0, 7, seq]))
}

/// What a client and its network send, for the robust tests.
pub(crate) fn seeds() -> Vec<Vec<Vec<u8>>> {
    vec![
        vec![dhcp(1), dhcp(2), dhcp(3), dhcp(5), arp_ask(GW), arp_reply(GW)],
        vec![dhcp(3), dhcp(6), dhcp(7)],
        vec![dns_ask(1), dns_reply(1, 0), dns_ask(2), dns_reply(2, 3)],
        vec![arp_ask(GW), ping_ask(1), ping_reply(1), ping_to(1), pong_from(1)],
    ]
}

fn feed(w: &Watch, steps: Vec<(i64, Vec<u8>)>) {
    for (ms, f) in steps {
        w.frame("ap0", &f, f[6..12] != HW, T + Dur::millis(ms));
    }
}
#[test]
fn checks() {
    let s = 1000;
    let clean = Checks { dns_latency: -1, ping_rtt: -1, ..Default::default() };
    let no_ip = Checks { no_ip: true, ..clean };
    let no_dhcp = Checks { no_dhcp: true, ..no_ip };
    let no_arp = Checks { no_arp: true, ..clean };
    let timeouts = |dns_timeouts| Checks { dns_timeouts, ..clean };
    let lease = || vec![(0, dhcp(1)), (20, dhcp(2)), (30, dhcp(3)), (60, dhcp(5))];
    let with = |more: Vec<_>| {
        let mut all = lease();
        all.extend(more);
        all
    };
    for (name, steps, since, at, want) in [
        ("silent client", vec![], 0, 60 * s, clean),
        ("DHCP answered", lease(), 0, 30 * s, clean),
        ("DHCP not answered yet", vec![(0, dhcp(1))], 0, 9999, clean),
        ("DHCP not answered", vec![(0, dhcp(1))], 0, 10 * s, no_dhcp),
        ("DHCP asked again", vec![(0, dhcp(1)), (8 * s, dhcp(1))], 0, 12 * s, clean),
        ("DHCP not answered, long ago", vec![(0, dhcp(1))], 0, 121 * s, clean),
        (
            "DHCP answered late",
            vec![(0, dhcp(1)), (15 * s, dhcp(2)), (15 * s, dhcp(3)), (15 * s, dhcp(5))],
            0,
            16 * s,
            clean,
        ),
        (
            "DHCP answered just before the rounded join",
            with(vec![(3600 * s, dhcp(3))]),
            1060,
            3615 * s,
            clean,
        ),
        ("offer, but no lease", vec![(0, dhcp(1)), (20, dhcp(2)), (30, dhcp(3))], 0, 11 * s, no_ip),
        ("offer not taken", vec![(0, dhcp(1)), (20, dhcp(2))], 0, 11 * s, clean),
        ("request refused", vec![(0, dhcp(3)), (20, dhcp(6))], 0, 11 * s, clean),
        ("renewal not answered", with(vec![(50 * s, dhcp(3))]), 0, 65 * s, clean),
        ("DHCP not answered after a new join", with(vec![(50 * s, dhcp(3))]), 40 * s, 65 * s, no_dhcp),
        ("DHCP not answered before a new join", vec![(0, dhcp(1))], 5 * s, 15 * s, clean),
        ("ARP answered", with(vec![(100, arp_ask(GW)), (110, arp_reply(GW))]), 0, 5 * s, clean),
        (
            "ARP answered just before the rounded join",
            with(vec![(100, arp_ask(GW)), (110, arp_reply(GW)), (60 * s, arp_ask(GW))]),
            1110,
            65 * s,
            clean,
        ),
        ("ARP not answered yet", with(vec![(1000, arp_ask(GW))]), 0, 3000, clean),
        ("ARP not answered", with(vec![(1000, arp_ask(GW))]), 0, 3001, no_arp),
        ("ARP answered late", with(vec![(1000, arp_ask(GW)), (4000, arp_reply(GW))]), 0, 5 * s, clean),
        ("ARP not answered, long ago", with(vec![(1000, arp_ask(GW))]), 0, 62 * s, clean),
        (
            "ARP not answered after an answer",
            with(vec![(100, arp_ask(GW)), (110, arp_reply(GW)), (9 * s, arp_ask(GW))]),
            0,
            15 * s,
            clean,
        ),
        ("ARP for a neighbour not answered", with(vec![(1000, arp_ask(SERVER))]), 0, 5 * s, clean),
        (
            "ARP answered by a neighbour",
            with(vec![(1000, arp_ask(GW)), (1010, arp_reply(SERVER))]),
            0,
            5 * s,
            no_arp,
        ),
        ("ARP without a lease seen", vec![(0, arp_ask(GW))], 0, 5 * s, clean),
        (
            "DNS answered",
            vec![(0, dns_ask(1)), (30, dns_reply(1, 0)), (s, dns_ask(2)), (s + 50, dns_reply(2, 0))],
            0,
            16 * s,
            Checks { dns_latency: 40, ..clean },
        ),
        ("DNS answered, window still open", vec![(0, dns_ask(1)), (30, dns_reply(1, 0))], 0, 14 * s, clean),
        ("DNS answered, a window ago", vec![(0, dns_ask(1)), (30, dns_reply(1, 0))], 0, 31 * s, clean),
        (
            "DNS answered late",
            vec![(0, dns_ask(1)), (3 * s, dns_reply(1, 0))],
            0,
            20 * s,
            Checks { dns_latency: 3000, ..clean },
        ),
        ("DNS answered too late", vec![(0, dns_ask(1)), (11 * s, dns_reply(1, 0))], 0, 12 * s, timeouts(1)),
        ("DNS answered with an error", vec![(0, dns_ask(1)), (3 * s, dns_reply(1, 3))], 0, 20 * s, clean),
        ("DNS not answered yet", vec![(0, dns_ask(1))], 0, 9999, clean),
        ("DNS not answered", vec![(0, dns_ask(1)), (0, dns_ask(2)), (0, dns_ask(3))], 0, 10 * s, timeouts(3)),
        (
            "DNS not answered, at most four",
            vec![(0, dns_ask(1)), (0, dns_ask(2)), (0, dns_ask(3)), (0, dns_ask(4)), (0, dns_ask(5))],
            0,
            10 * s,
            timeouts(4),
        ),
        ("DNS not answered, 30 s later", vec![(0, dns_ask(1))], 0, 41 * s, clean),
        ("DNS not answered before a new join", vec![(0, dns_ask(1))], 5 * s, 15 * s, clean),
        ("DNS answer to another query", vec![(0, dns_ask(1)), (10, dns_reply(2, 0))], 0, 10 * s, timeouts(1)),
        (
            "ping answered",
            vec![(0, arp_ask(SERVER)), (0, ping_ask(1)), (250, ping_reply(1))],
            0,
            20 * s,
            Checks { ping_rtt: 250, ..clean },
        ),
        (
            "ping to the client",
            vec![(0, arp_ask(SERVER)), (0, ping_to(1)), (900, pong_from(1))],
            0,
            20 * s,
            clean,
        ),
        (
            "ping not answered",
            vec![(0, arp_ask(SERVER)), (0, ping_ask(1)), (5 * s, ping_ask(2))],
            0,
            20 * s,
            clean,
        ),
        (
            "ping answered late",
            vec![(0, arp_ask(SERVER)), (0, ping_ask(1)), (2001, ping_reply(1))],
            0,
            20 * s,
            clean,
        ),
        (
            "ping answered, long ago",
            vec![(0, arp_ask(SERVER)), (0, ping_ask(1)), (250, ping_reply(1))],
            0,
            90 * s,
            clean,
        ),
    ] {
        let w = Watch::default();
        feed(&w, steps);
        assert_eq!(w.check(CLIENT, T + Dur::millis(since), T + Dur::millis(at)), want, "{name}");
    }
}

#[test]
fn lost() {
    for (iface, lost) in [("ap1", false), ("ap0", true)] {
        let w = Watch::default();
        feed(&w, vec![(0, dhcp(1)), (0, dns_ask(1))]);
        w.lost(iface);
        let c = w.check(CLIENT, T, T + SECOND * 15);
        assert_eq!((c.no_ip, c.dns_timeouts), (!lost, i64::from(!lost)));
    }
}

#[test]
fn caps() {
    let w = Watch::default();
    let from = |i: usize| {
        let mut f = dns_ask(1);
        f[10..12].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
        f
    };
    for i in 0..MAX_CLIENTS + 100 {
        w.frame("ap0", &from(i), false, T);
    }
    assert_eq!(w.clients().0.len(), MAX_CLIENTS);
    assert_eq!(w.check(&base::text::hex(&from(MAX_CLIENTS)[6..12]), T, T + SECOND * 15).dns_timeouts, 0);
    let later = T + FORGET_CLIENT + SECOND;
    w.frame("ap0", &from(MAX_CLIENTS), false, later);
    assert_eq!(w.clients().0.len(), 1);
    w.clean(later + FORGET_CLIENT + SECOND);
    assert!(w.clients().0.is_empty());
    for i in 0..1000 {
        w.frame("ap0", &dns_ask(i), false, T);
    }
    assert_eq!(w.clients().0[&HW].queries.len(), DNS_QUERIES);
    for i in (10..600).step_by(10) {
        w.frame("ap0", &dns_ask(i), false, T + SECOND * i64::from(i));
    }
    let clients = w.clients();
    let c = &clients.0[&HW];
    assert!(c.timeouts.len() <= DNS_TIMEOUTS && c.queries.len() <= 1);
}

#[test]
fn short_frames() {
    for f in [
        dhcp(1),
        dhcp(5),
        arp_ask(GW),
        arp_reply(GW),
        dns_ask(1),
        dns_reply(1, 0),
        ping_ask(1),
        ping_reply(1),
    ] {
        for n in 0..f.len() {
            let w = Watch::default();
            feed(&w, vec![(0, dhcp(5))]);
            for out in [false, true] {
                w.frame("ap0", &f[..n], out, T);
                for i in [14, 20, 23, 283, 284, 285] {
                    if i < n {
                        let mut g = f[..n].to_vec();
                        g[i] = 255;
                        w.frame("ap0", &g, out, T);
                    }
                }
            }
        }
    }
}

#[test]
fn station_ipv4() {
    let w = Watch::default();
    let get = || w.station(AP, CLIENT, 10, T + SECOND).0;
    let mut ask = arp_ask(GW);
    ask[6..12].copy_from_slice(&ROUTER);
    w.frame(AP, &ask, false, T);
    w.frame(AP, &arp_reply(GW), true, T);
    assert_eq!(get(), "");
    w.frame(VAP, &arp_ask(GW), false, T);
    assert_eq!(get(), "192.0.2.10");
    for (iface, connected, now) in [("phy1-ap0", 10, T), (AP, 0, T + SECOND * 2), (AP, 1000, T + MINUTE * 11)]
    {
        assert_eq!(w.station(iface, CLIENT, connected, now).0, "");
    }
    w.lost(VAP);
    assert_eq!(get(), "");
    for ip in [[0; 4], [255; 4], [224, 0, 0, 1], [127, 0, 0, 1], [169, 254, 0, 1]] {
        let mut f = arp_ask(GW);
        f[28..32].copy_from_slice(&ip);
        w.frame(AP, &f, false, T);
        assert_eq!(get(), "");
    }
}

const BOOTP: usize = 14 + 20 + 8;
fn lease_pair(name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut req = dhcp(3);
    req.pop();
    req.extend([12, u8::try_from(name.len()).unwrap()]);
    req.extend(name.as_bytes());
    req.extend([50, 4]);
    req.extend(IP);
    req.push(255);
    let mut ack = dhcp(5);
    ack[BOOTP + 16..BOOTP + 20].copy_from_slice(&IP);
    (req, ack)
}

#[test]
fn station_dhcp() {
    for case in ["match", "other station", "other address", "other xid", "other iface", "late", "unsolicited"]
    {
        let w = Watch::default();
        let (mut req, mut ack) = lease_pair("abc");
        let (mut iface, mut at) = (AP, T);
        match case {
            "other station" => req[6..12].copy_from_slice(&ROUTER),
            "other address" => ack[BOOTP + 16..BOOTP + 20].copy_from_slice(&GW),
            "other xid" => ack[BOOTP + 4] += 1,
            "other iface" => iface = "phy1-ap0",
            "late" => at = at + MINUTE,
            _ => {}
        }
        if case != "unsolicited" {
            w.frame(AP, &req, false, T);
        }
        w.frame(iface, &ack, true, at);
        let want = if case == "match" { ("192.0.2.10".into(), "abc".into()) } else { Default::default() };
        assert_eq!(w.station(AP, CLIENT, 100, at), want, "{case}");
    }
}

#[test]
fn restart() {
    let w = Watch::default();
    w.frame(AP, &arp_ask(GW), false, T);
    w.frame(AP, &dhcp(6), true, T);
    assert_ne!(w.station(AP, CLIENT, 10, T).0, "");
    w.frame(AP, &dhcp(1), false, T);
    assert_eq!(w.station(AP, CLIENT, 10, T).0, "");
}

#[test]
fn station_name() {
    for good in ["e\u{301}", "\u{308}A", "'\"\\"] {
        assert_eq!(client_name(good.as_bytes()), good);
    }
    for bad in ["\u{200c}", "\u{200d}", "\u{a0}", "\u{7f}"] {
        assert_eq!(client_name(bad.as_bytes()), "");
    }
    for bad in [b"a\tb".as_slice(), b"\0", b"\n", b"\xff", "\u{202e}".as_bytes(), &[b'x'; 64]] {
        assert_eq!(client_name(bad), "");
    }
    let w = Watch::default();
    let (req, ack) = lease_pair("Ä");
    w.frame(VAP, &req, false, T);
    w.frame(VAP, &ack, true, T);
    let now = T + MINUTE;
    w.frame(VAP, &arp_ask(GW), false, now);
    assert_eq!(w.station(AP, CLIENT, 61, now).1, "Ä");
    assert_eq!(w.station(AP, CLIENT, 2, now).1, "");
    w.lost(VAP);
    assert_eq!(w.station(AP, CLIENT, 61, now).1, "");
}

#[test]
fn wired() {
    let w = Watch::default();
    let (req, ack) = lease_pair("test");
    w.frame("lan1", &req, false, T);
    w.frame("lan2", &ack, true, T);
    assert_eq!(w.wired("lan1", CLIENT, T).0, "");
    w.frame("lan1", &ack, true, T);
    assert_eq!(w.wired("lan1", CLIENT, T), ("192.0.2.10".into(), "test".into()));
    assert_eq!(w.wired("lan2", CLIENT, T).0, "");
    assert_eq!(w.wired("lan1", CLIENT, T + MINUTE * 11).0, "");
    w.lost("lan1");
    assert_eq!(w.wired("lan1", CLIENT, T).0, "");
}

use crate::tap::{ADDRESS_FILTER, FILTER, PKT_TYPE, SNAP_ARP, SNAP_DHCP, SNAP_DNS, SNAP_RA};

// Execute the kernel filter on the same fixtures, including out-of-bounds
// loads (the kernel drops those packets).
pub(crate) fn run_filter(program: &[libc::sock_filter], f: &[u8], out: bool) -> u32 {
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
    while let Some(i) = program.get(pc) {
        pc += 1;
        let k = i.k;
        let jump = |yes| usize::from(if yes { i.jt } else { i.jf });
        match i.code {
            0x20 if k == PKT_TYPE => a = if out { crate::packet::OUTGOING } else { 0 },
            0x28 | 0x30 | 0x20 | 0x40 | 0x48 | 0x50 | 0xb1 => {
                let at = (k + if matches!(i.code, 0x40 | 0x48 | 0x50) { x } else { 0 }) as usize;
                let n = match i.code {
                    0x28 | 0x48 => 2,
                    0x20 | 0x40 => 4,
                    _ => 1,
                };
                let Some(bytes) = f.get(at..at + n) else { return 0 };
                let v = bytes.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b));
                if i.code == 0xb1 {
                    x = (v & 15) * 4;
                } else {
                    a = v;
                }
            }
            0x15 => pc += jump(a == k),
            0x45 => pc += jump(a & k != 0),
            0x05 => pc += k as usize,
            0x87 => a = x,
            0x04 => a += k,
            0x16 => return a,
            0x06 => return k,
            _ => panic!("unknown BPF code {}", i.code),
        }
    }
    panic!("filter did not return")
}

#[test]
fn filter() {
    let options = |mut f: Vec<u8>| {
        f.splice(34..34, [0; 8]);
        f[14] = 0x47;
        f
    };
    let mut frag = dns_ask(1);
    frag[21] = 9;
    let mut v6 = dns_ask(1);
    v6[12..14].copy_from_slice(&[0x86, 0xdd]);
    let mut unreachable = ping_reply(1);
    unreachable[34] = 3;
    for (f, out, want) in [
        (dhcp(1), false, SNAP_DHCP),
        (dhcp(5), true, SNAP_DHCP),
        (arp_ask(GW), false, SNAP_ARP),
        (arp_ask(GW), true, 0),
        (arp_reply(GW), true, SNAP_ARP),
        (dns_ask(1), false, 20 + SNAP_DNS),
        (dns_reply(1, 0), true, 20 + SNAP_DNS),
        (options(dns_ask(1)), false, 28 + SNAP_DNS),
        (options(dns_reply(1, 0)), true, 28 + SNAP_DNS),
        (frag, false, 0),
        (ping_ask(1), false, 20 + SNAP_DNS),
        (ping_reply(1), true, 20 + SNAP_DNS),
        (unreachable, true, 0),
        (udp((ROUTER, HW), IP, SERVER, 5000, 5001, &[]), false, 0),
        (ipv4((ROUTER, HW), 6, IP, SERVER, &words(&[5000, 53, 0, 0])), false, 0),
        (v6, false, 0),
        (router(1800), true, SNAP_RA),
        (eth(ROUTER, HW, 0x888e, &[0; 60]), false, 0),
        (dns_ask(1)[..30].to_vec(), false, 0),
    ] {
        assert_eq!(run_filter(FILTER, &f, out), want);
    }
    for opt in [false, true] {
        let w = Watch::default();
        for (f, out, now) in [(dns_ask(1), false, T), (dns_reply(1, 0), true, T + Dur::millis(30))] {
            let mut f = if opt { options(f) } else { f };
            f.truncate(run_filter(FILTER, &f, out) as usize);
            assert_eq!(f.len(), 14 + usize::from(f[14] & 15) * 4 + 8 + 12);
            w.frame("ap0", &f, out, now);
        }
        assert_eq!(w.check(CLIENT, T, T + SECOND * 16).dns_latency, 30);
    }
}

#[test]
fn address_filter() {
    for (f, out, want) in [
        (arp_ask(GW), false, SNAP_ARP),
        (arp_reply(IP), false, SNAP_ARP),
        (arp_reply(IP), true, 0),
        (dhcp(3), false, SNAP_DHCP),
        (dhcp(5), true, SNAP_DHCP),
        (ping_ask(1), false, 0),
        (dns_ask(1), false, 0),
        (dns_reply(1, 0), true, 0),
        (router(1800), true, 0),
    ] {
        assert_eq!(run_filter(ADDRESS_FILTER, &f, out), want);
    }
}

/// A router advertisement to all hosts.
pub(crate) fn router(lifetime: u16) -> Vec<u8> {
    let mut p = vec![0; 40 + 16];
    p[0] = 0x60;
    p[6] = 58;
    p[40] = 134;
    p[46..48].copy_from_slice(&lifetime.to_be_bytes());
    eth([0x33, 0x33, 0, 0, 0, 1], ROUTER, 0x86dd, &p)
}

#[test]
fn a_network_without_ipv4() {
    let other = |mut f: Vec<u8>| {
        f[11] = 9; // another client's MAC address, in the frame and in DHCP
        f[75] = 9;
        f
    };
    for (name, mut steps, bad) in [
        ("IPv6 only", vec![(0, router(1800)), (10, dhcp(1))], false),
        ("no router either", vec![(10, dhcp(1))], true),
        ("a router that is none any more", vec![(0, router(0)), (10, dhcp(1))], true),
        (
            "others get an address",
            vec![(0, router(1800)), (5, other(dhcp(1))), (6, other(dhcp(5))), (10, dhcp(1))],
            true,
        ),
    ] {
        let w = Watch::default();
        w.joined("ap0", CLIENT, T);
        for (_, f) in &mut steps {
            let out = f[6..12] != HW && f[11] != 9;
            let n = run_filter(FILTER, f, out) as usize;
            f.truncate(n); // as the kernel hands them over
        }
        feed(&w, steps);
        let at = T + Dur::secs(20);
        assert_eq!(w.check(CLIENT, T, at).no_ip, bad, "{name}");
        assert_eq!(!w.connections(at, 8, |_, _| false).is_empty(), bad, "{name}: event");
    }
}

#[test]
fn paused_checks_blame_nobody() {
    let w = Watch::default();
    feed(&w, vec![(0, dhcp(1)), (20, dhcp(2)), (30, dhcp(3)), (60, dhcp(5))]);
    w.joined("ap0", CLIENT, T);
    feed(&w, vec![(100, dns_ask(1)), (100, arp_ask(GW))]);
    w.pause("ap0", true);
    feed(&w, vec![(200, arp_ask(GW))]); // its answer does not pass the address filter
    let (at, clean) = (T + Dur::secs(15), Checks { dns_latency: -1, ping_rtt: -1, ..Default::default() });
    assert_eq!(w.check(CLIENT, T, at), clean);
    assert_eq!(w.connections(at, 8, |_, _| false), []);
    assert_eq!(w.station("ap0", CLIENT, 60, at).0, "192.0.2.10", "addresses go on");
    w.pause("ap0", false);
    feed(&w, vec![(20_000, arp_ask(GW))]);
    assert!(w.check(CLIENT, T, T + Dur::secs(25)).no_arp, "the checks go on");
}
