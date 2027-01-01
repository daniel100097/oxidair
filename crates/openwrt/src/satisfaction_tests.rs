// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{FDBEntry, Radio, Snapshot};
use base::clock;
use netcheck::Checks;

const MAC: &str = "02:00:00:00:40:01";
const FAST: i64 = 866700;
const START: Time = Time::unix(1000);
fn at(sec: i64) -> Time {
    START + Dur::secs(sec)
}
fn sta(up: i64) -> Station {
    Station { mac: MAC.into(), tx_rate: FAST, connected: up, ..Default::default() }
}
fn vap(iface: &str, ssid: &str, stations: Vec<Station>) -> Radio {
    Radio { iface: iface.into(), ssid: ssid.into(), mode: "Master".into(), stations, ..Default::default() }
}
fn radio(band: &str, vaps: Vec<Radio>) -> Radio {
    Radio { band: band.into(), vaps, ..Default::default() }
}
fn snap(time: Time, vaps: Vec<Radio>) -> Snapshot {
    Snapshot { time, radios: vec![radio("na", vaps)], ..Default::default() }
}

#[derive(Default)]
struct Ap(StationSink);
impl Ap {
    fn with_events(ifaces: &[&str]) -> Self {
        let a = Self::default();
        for iface in ifaces {
            a.0.station_events(iface, true, START);
        }
        a
    }
    fn read_port(&self, sec: i64, port: i64, vaps: Vec<Radio>) -> SatResult {
        let mut s = snap(at(sec), vaps);
        if port != 0 {
            s.fdb = vec![
                FDBEntry { mac: MAC.to_uppercase(), port, ..Default::default() },
                FDBEntry { mac: MAC.into(), port: 9, local: true, ..Default::default() },
            ];
        }
        self.0.note_leaves(&s);
        let mut res = SatResult::default();
        for v in &s.radios[0].vaps {
            for st in &v.stations {
                res = self.0.score(&v.iface, st, 5180, 100, s.time, "", false);
            }
        }
        self.0.clean(s.time);
        res
    }
    fn both(&self, sec: i64, port: i64, iface: &str, up: i64) -> SatResult {
        self.read_port(
            sec,
            port,
            ["ap0", "ap1"].map(|i| vap(i, "", if i == iface { vec![sta(up)] } else { vec![] })).into(),
        )
    }
    fn read(&self, sec: i64, st: Station) -> SatResult {
        self.read_port(sec, 0, vec![vap("ap0", "", vec![st])])
    }
    fn up(&self, sec: i64, up: i64) -> SatResult {
        self.read(sec, sta(up))
    }
    fn absent(&self, sec: i64) {
        self.read_port(sec, 0, vec![vap("ap0", "", vec![])]);
    }
    fn missing(&self, sec: i64) {
        self.read_port(sec, 0, vec![]);
    }
    fn left(&self, sec: i64, iface: &str) {
        self.0.station_left(iface, MAC, at(sec));
    }
    fn join(&self, sec: i64, iface: &str) {
        self.0.station_joined(iface, MAC, at(sec));
    }
    fn leaves(&self, iface: &str) -> i64 {
        lock(&self.0 .0).states[&(iface.into(), MAC.into())].leaves
    }
    fn state<T>(&self, f: impl FnOnce(&mut SatState) -> T) -> T {
        f(lock(&self.0 .0).states.get_mut(&("ap0".into(), MAC.into())).unwrap())
    }
}

#[test]
fn satisfaction() {
    for (rate, avail, want) in [
        (866700, 100, 100),
        (866700, 15, 99),
        (100000, 100, 98),
        (12000, 100, 84),
        (6000, 100, 71),
        (500, 100, 0),
    ] {
        assert_eq!(phy_score(rate, avail, 5180), want);
    }
    assert_eq!(phy_score(6000, 100, 2437), 100);
    for (r, a, want) in [
        (60, 100, 100),
        (179, 179, 100),
        (180, 180, 62),
        (20, 200, 100),
        (100, 200, 88),
        (134, 200, 79),
        (200, 200, 62),
    ] {
        assert_eq!(retry_score(r, a), want);
    }
}

#[test]
fn disconnect() {
    for (n, want) in [100, 100, 90, 80, 70, 60].into_iter().enumerate() {
        assert_eq!(disconnect_score(i64::try_from(n).unwrap()), want);
    }
    assert_eq!(disconnect_score(30), 0);
}

#[test]
fn leave_count() {
    for (n, want) in [100, 100, 90, 80, 70, 60].into_iter().enumerate() {
        for absent in [false, true] {
            let a = Ap::default();
            a.up(0, 500);
            for i in 0..i64::try_from(n).unwrap() {
                if absent {
                    a.absent(i * 10 + 5);
                }
                a.up(i * 10 + 10, if absent { 2 } else { 1 });
            }
            assert_eq!(a.up(55, 1000).now, want);
        }
    }
}

#[test]
fn leave_window() {
    let a = Ap::default();
    a.up(0, 500);
    for sec in [10, 20, 30] {
        a.up(sec, 1);
    }
    for (sec, want) in [(40, 80), (59, 80), (60, 80), (61, 100), (70, 100)] {
        assert_eq!(a.up(sec, sec - 29).now, want);
    }
    assert_eq!(a.up(80, 1).now, 100);
}

#[test]
fn leave_memory() {
    let a = Ap::default();
    a.up(0, 500);
    a.up(10, 1);
    a.absent(20);
    assert_eq!(a.up(50, 1).now, 90);
    a.absent(100);
    for (sec, n) in [(120, 1), (230, 1), (240, 0)] {
        a.absent(sec);
        assert_eq!(lock(&a.0 .0).states.len(), n);
    }
    assert_eq!(a.up(250, 1), SatResult::FULL);
}

#[test]
fn leave_per_interface() {
    let a = Ap::default();
    a.both(0, 0, "ap0", 500);
    for sec in [10, 30] {
        a.both(sec, 0, "ap1", 3);
        a.both(sec + 10, 0, "ap0", 3);
    }
    assert_eq!((a.leaves("ap0"), a.leaves("ap1")), (0, 0));
    a.both(50, 0, "ap0", 3);
    assert_eq!(a.both(55, 0, "ap0", 2).now, 90);
    assert_eq!((a.leaves("ap0"), a.leaves("ap1")), (2, 0));
}

#[test]
fn no_false_leave() {
    let a = Ap::default();
    a.up(0, 500);
    a.missing(10);
    a.up(20, 520);
    a.up(30, 526);
    assert_eq!(a.leaves("ap0"), 0);
    a.missing(40);
    a.up(50, 5);
    assert_eq!(a.leaves("ap0"), 1);
    let a = Ap::default();
    for i in 0..5 {
        a.up(i * 10, 0);
    }
    assert_eq!(a.leaves("ap0"), 0);
}

#[test]
fn disconnect_anomaly() {
    let a = Ap::default();
    a.up(0, 500);
    for i in 1..=8 {
        a.up(i, 0);
    }
    assert_eq!(a.leaves("ap0"), 1);
    let a = Ap::default();
    a.up(0, 500);
    let mut r = SatResult::default();
    for i in 1..=5 {
        a.absent(i * 2 - 1);
        r = a.up(i * 2, 1);
    }
    assert_eq!((r.now, r.real, r.anomalies), (60, 80, 0));
    a.up(15, 6);
    let r = a.up(30, 21);
    assert_eq!((r.real, r.reported, r.anomalies), (73, 73, DISCONNECT));
}

#[test]
fn steady_client() {
    for step in [1, 2, 7, 10, 13, 90] {
        let a = Ap::default();
        for sec in (0..=600).step_by(step) {
            assert_eq!(
                a.read(sec, Station { tx_packets: 50 * sec, tx_retries: 5 * sec, ..sta(100 + sec) }),
                SatResult::FULL
            );
        }
        a.state(|c| {
            assert_eq!(c.hist.len(), HIST_SLOTS);
            assert_eq!(c.rates.len(), RATE_SLOTS);
            assert!(c.txs.len() <= 7);
        });
    }
}

#[test]
fn history() {
    for (step, want) in [
        (1, vec![0, 15, 30, 45, 60, 75]),
        (10, vec![0, 20, 30, 50, 60, 80]),
        (12, vec![0, 24, 36, 48, 60, 84]),
        (20, vec![0, 20, 40, 60, 80]),
    ] {
        let a = Ap::default();
        let mut before = Time::ZERO;
        let mut got = vec![];
        for sec in (0..=84).step_by(step) {
            a.up(sec, 100 + sec);
            let next = a.state(|c| c.hist_next);
            if !next.same(before) {
                got.push(sec);
                before = next;
            }
        }
        assert_eq!(got, want);
    }
    let a = Ap::default();
    assert_eq!(
        a.read(0, Station { tx_rate: 500, ..sta(100) }),
        SatResult {
            reported: 60,
            anomalies: PHY_RATE,
            anomalies_now: PHY_RATE,
            reason: PHY_RATE,
            reason_now: PHY_RATE,
            ..Default::default()
        }
    );
    a.state(|c| c.rates.clear());
    for (sec, real) in [(1, 50), (14, 50), (15, 50), (16, 66), (31, 66), (46, 75), (60, 80), (61, 100)] {
        let r = a.up(sec, 100 + sec);
        assert_eq!((r.now, r.real), (100, real));
    }
}

#[test]
fn rate_samples() {
    for (rates, want) in [(vec![], 0), (vec![0, 0], 0), (vec![6000], 6000), (vec![6000, 0, 12000], 9000)] {
        assert_eq!(rate_mean(&rates.into()), want);
    }
    for (step, rates, want) in [
        (10, vec![1, 2, 3, 4, 5, 6, 7, 8], vec![3, 4, 5, 6, 7, 8]),
        (5, vec![1, 2, 3, 4, 5], vec![1, 3, 5]),
        (25, vec![1, 2, 0, 4], vec![1, 2, 0, 4]),
    ] {
        let a = Ap::default();
        for (i, tx_rate) in rates.into_iter().enumerate() {
            let sec = i64::try_from(i).unwrap() * step;
            a.read(sec, Station { tx_rate, ..sta(100 + sec) });
        }
        a.state(|c| assert_eq!(c.rates, want));
    }
}

#[test]
fn retry_window() {
    let a = Ap::default();
    for (sec, tx_packets, tx_retries, want) in [
        (0, 1000, 900, 100),
        (10, 1080, 980, 100),
        (20, 1100, 1000, 88),
        (30, 1100, 1000, 88),
        (60, 1100, 1000, 88),
        (70, 1100, 1000, 100),
        (90, 1100, 1000, 100),
        (100, 5, 50, 100),
        (110, 105, 150, 88),
        (200, 205, 250, 88),
    ] {
        assert_eq!(a.read(sec, Station { tx_packets, tx_retries, ..sta(1000 + sec) }).now, want);
    }
}

#[test]
fn bounded() {
    let a = Ap::default();
    for i in 0..1000 {
        a.read(i * 10, Station { mac: format!("02:00:00:01:{:02x}:{:02x}", i >> 8, i & 255), ..sta(1) });
        assert!(lock(&a.0 .0).states.len() <= 20);
    }
    a.missing(20000);
    assert!(lock(&a.0 .0).states.is_empty());
}

#[test]
fn retry_idle() {
    for (case, want) in [100, 100, 75].into_iter().enumerate() {
        for step in [1, 10] {
            let a = Ap::default();
            let mut low = 100;
            let mut r = SatResult::default();
            for sec in (0..=300).step_by(step) {
                let (tx_packets, tx_retries) = match case {
                    0 => (sec / 6, sec / 2),
                    1 => ((sec / 20).min(5), 35 * (sec / 100).min(1)),
                    _ => (sec, 3 * sec),
                };
                r = a.read(sec, Station { tx_packets, tx_retries, ..sta(1000 + sec) });
                low = low.min(r.now);
            }
            assert_eq!(low, want);
            assert_eq!(r.anomalies == RETRIES, want < 80);
        }
    }
}

#[test]
fn retry_span() {
    for step in 1..=61 {
        let a = Ap::default();
        for sec in (0..=1200).step_by(step) {
            if sec > 200 {
                let span = a.state(|c| {
                    c.txs.iter().map(|x| at(sec).since(x.at)).find(|&d| d <= RETRY_WINDOW).unwrap().as_secs()
                });
                assert!(((if step > 20 { 31 } else { 40 })..=61).contains(&span));
            }
            a.up(sec, 100 + sec);
        }
    }
}

#[test]
fn steady_odd_readings() {
    for case in 0..5 {
        let a = Ap::default();
        for i in 0..20 {
            let sec = i * 10;
            let up = match case {
                0 => 86400 + sec - 7 * (i % 2),
                1 => 86400 + sec - 30 * (i % 2),
                2 => 300,
                3 if matches!(i, 2 | 4 | 6) => -1,
                4 if matches!(i, 2 | 3) => -1,
                _ => 86400 + sec,
            };
            if up < 0 {
                a.absent(sec);
            } else {
                assert_eq!(a.up(sec, up), SatResult::FULL);
            }
        }
        assert_eq!(a.leaves("ap0"), 0);
    }
}

#[test]
fn leave_reloads() {
    for (n, want) in [100, 100, 90, 80].into_iter().enumerate() {
        let a = Ap::default();
        let mut r = a.up(0, 500);
        for i in 0..i64::try_from(n).unwrap() {
            a.absent(i * 20 + 10);
            r = a.up(i * 20 + 20, 5);
        }
        assert_eq!(r.now, want);
    }
}

#[test]
fn phy_frequency() {
    for (rate, mhz, want) in [
        (6000, 2437, 100),
        (6000, 4799, 100),
        (6000, 4800, 71),
        (6000, 5180, 71),
        (6000, 5955, 71),
        (500, 6415, 0),
        (27500, 4920, 97),
        (27500, 5000, 97),
        (30000, 5000, 100),
        (60000, 4920, 100),
        (27500, 5180, 95),
        (60000, 5180, 96),
        (60000, 5955, 96),
        (150000, 5955, 100),
    ] {
        assert_eq!(phy_score(rate, 100, mhz), want);
    }
    for (mhz, band, want) in
        [(5955, "6e", 5955), (4920, "na", 4920), (0, "ng", 0), (0, "", 0), (0, "na", 5180), (0, "6e", 5955)]
    {
        assert_eq!(sat_freq(mhz, band), want);
    }
}

#[test]
fn reason() {
    let a = Ap::default();
    a.up(0, 500);
    assert_eq!(a.up(10, 1), SatResult::FULL);
    let r = a.up(20, 1);
    assert_eq!((r.reason, r.reason_now, r.anomalies, r.anomalies_now), (DISCONNECT, DISCONNECT, 0, 0));
    let slow = Station { tx_rate: 6000, ..sta(1) };
    let r = a.read(30, slow.clone());
    assert_eq!((r.reason, r.reason_now, r.anomalies, r.anomalies_now), (PHY_RATE, PHY_RATE, 0, PHY_RATE));
    let a = Ap::default();
    a.read(0, slow);
    let r = a.read(10, Station { tx_rate: 2000000, ..sta(11) });
    assert_eq!((r.now, r.reason_now, r.anomalies_now, r.real, r.reason), (100, 0, 0, 85, PHY_RATE));
}

#[test]
fn event_leaves() {
    for (case, want) in [1, 1, 3, 1, 0, 0, 1].into_iter().enumerate() {
        let a = Ap::with_events(&["ap0"]);
        a.up(0, 500);
        match case {
            0 => {
                a.left(5, "ap0");
                a.absent(10);
                a.join(12, "ap0");
                a.up(20, 8);
            }
            1 => {
                a.left(5, "ap0");
                a.join(7, "ap0");
                a.up(10, 3);
            }
            2 => {
                for sec in [1, 3, 5] {
                    a.left(sec, "ap0");
                    a.join(sec + 1, "ap0");
                }
                a.up(10, 4);
            }
            3 => {
                a.left(9, "ap0");
                a.up(10, 509);
                a.absent(20);
                a.join(22, "ap0");
                a.up(30, 8);
            }
            4 => {
                a.absent(10);
                a.up(20, 520);
            }
            5 => {
                a.absent(10);
                a.up(20, 2);
            }
            _ => {
                a.left(1, "ap0");
                a.join(2, "ap0");
                a.up(4, 2);
                a.up(20, 8);
            }
        }
        assert_eq!(a.leaves("ap0"), want);
    }
}

#[test]
fn event_leave_unseen() {
    let a = Ap::with_events(&["ap0"]);
    a.absent(0);
    for sec in [2, 5] {
        a.join(sec, "ap0");
        a.left(sec + 1, "ap0");
    }
    a.join(8, "ap0");
    assert_eq!(a.up(10, 2).now, 90);
}

#[test]
fn moves_are_no_drops() {
    for events in [true, false] {
        for (case, want) in [1, 0, 0, 0, 0, 0, 1, 1].into_iter().enumerate() {
            let a = Ap::with_events(if events { &["ap0", "ap1"] } else { &[] });
            a.both(0, 1, "ap0", 500);
            let left = |sec| {
                if events {
                    a.left(sec, "ap0");
                }
            };
            let clock = clock::freeze(at(1));
            match case {
                0..=2 => {
                    left(5);
                    a.both(10, if case == 1 { 2 } else { 1 }, "", 0);
                    if case == 2 {
                        a.both(20, 2, "", 0);
                    }
                    a.both(if case == 2 { 30 } else { 20 }, 1, "ap0", 3);
                }
                3 => {
                    left(5);
                    if events {
                        a.join(5, "ap1");
                    }
                    a.both(10, 0, "ap1", 4);
                    a.both(20, 0, "ap0", 3);
                }
                4 => {
                    clock.set(at(4));
                    a.0.sent_away(&MAC.to_uppercase());
                    left(5);
                    a.both(10, 0, "", 0);
                    a.both(20, 0, "ap0", 3);
                }
                6 => {
                    a.0.sent_away(MAC);
                    left(2);
                    a.both(10, 0, "ap0", 6);
                    a.both(40, 0, "ap0", 36);
                    left(45);
                    a.both(50, 0, "", 0);
                }
                _ => {
                    if case == 5 {
                        a.0.sent_roam(MAC);
                    } else {
                        a.0.sent_away(MAC);
                    }
                    a.both(10, 0, "ap0", 510);
                    a.both(20, 0, "ap0", 520);
                    left(25);
                    a.both(30, 0, "", 0);
                }
            }
            assert_eq!(a.leaves("ap0"), want, "events {events} case {case}");
        }
    }
    let a = Ap::with_events(&["ap0"]);
    a.both(0, 1, "ap0", 500);
    a.left(9, "ap0");
    a.both(10, 1, "ap0", 509);
    a.both(20, 2, "", 0);
    assert_eq!(a.leaves("ap0"), 0);
    let a = Ap::with_events(&["ap0", "ap1"]);
    a.both(0, 0, "ap0", 500);
    a.join(5, "ap1");
    a.left(5, "ap0");
    assert_eq!(a.leaves("ap0"), 0);
    a.left(7, "ap1");
    assert_eq!(a.leaves("ap1"), 1);
}

#[test]
fn events_come_and_go() {
    let a = Ap::default();
    a.up(0, 500);
    a.up(10, 3);
    assert_eq!(a.leaves("ap0"), 1);
    a.0.station_events("ap0", true, at(15));
    a.up(20, 1);
    assert_eq!(a.leaves("ap0"), 2);
    a.left(25, "ap0");
    a.0.station_events("ap0", false, at(26));
    a.absent(30);
    a.up(40, 3);
    assert_eq!(a.leaves("ap0"), 3);
}

#[test]
fn event_state_bounded() {
    let _clock = clock::freeze(START);
    let a = Ap::with_events(&["ap0"]);
    for i in 0..3 * 1024 {
        let mac = format!("02:00:00:02:{:02x}:{:02x}", i >> 8, i & 255);
        a.0.station_joined("ap0", &mac, START);
        a.0.station_left("ap0", &mac, START);
        a.0.sent_away(&mac);
    }
    let sizes = || {
        let t = lock(&a.0 .0);
        [t.states.len(), t.joined.len(), t.moved.len()]
    };
    assert_eq!(sizes(), [1024; 3]);
    a.0.clean(START);
    a.0.clean(at(121));
    assert_eq!(sizes(), [0; 3]);
}

#[test]
fn check_scores() {
    let ok = Checks { dns_latency: -1, ping_rtt: -1, ..Default::default() };
    for (c, now, reason) in [
        (ok, 100, 0),
        (Checks { no_ip: true, ..ok }, 0, IP),
        (Checks { no_ip: true, no_dhcp: true, ..ok }, 0, IP),
        (Checks { no_arp: true, ..ok }, 0, ARP),
        (Checks { dns_timeouts: 1, ..ok }, 90, DNS_TIMEOUT),
        (Checks { dns_timeouts: 4, ..ok }, 60, DNS_TIMEOUT),
        (Checks { dns_latency: 0, ..ok }, 100, 0),
        (Checks { dns_latency: 30, ..ok }, 99, DNS_LATENCY),
        (Checks { dns_latency: 750, ..ok }, 80, DNS_LATENCY),
        (Checks { dns_latency: 9000, ..ok }, 60, DNS_LATENCY),
        (Checks { ping_rtt: 99, ..ok }, 100, 0),
        (Checks { ping_rtt: 400, ..ok }, 80, PING),
        (Checks { ping_rtt: 2000, ..ok }, 0, PING),
    ] {
        let a = Ap::default();
        a.0.set_checks(move |_, _, _| c);
        let r = a.up(0, 500);
        assert_eq!((r.now, r.real, r.reason), (now, now, reason));
        assert_eq!(r.anomalies & reason != 0, now <= 79);
    }
}

#[test]
fn check_smoothing() {
    let a = Ap::default();
    a.0.set_checks(|_, since, now| {
        assert!(since.same(at(-500)));
        let fail = now.same(at(15)) || now.same(at(30));
        Checks { no_ip: fail, no_dhcp: fail, dns_latency: -1, ping_rtt: -1, ..Default::default() }
    });
    let ((), log) = log::capture(|| {
        a.up(0, 500);
        let r = a.up(15, 515);
        assert_eq!((r.real, r.reason, r.anomalies), (0, IP, IP | DHCP));
        a.up(30, 530);
        let r = a.up(45, 545);
        assert_eq!((r.now, r.real, r.reason, r.anomalies), (100, 50, DHCP, DHCP));
    });
    assert_eq!(log, format!("EXPERIENCE: {MAC} on ap0: sta_ip_timeout, no_dhcp_response\n"));
}

#[test]
fn leave_before_first_score() {
    let a = Ap::with_events(&["ap0"]);
    a.absent(0);
    a.left(11, "ap0");
    assert_eq!(a.up(10, 4), SatResult::FULL);
    a.join(15, "ap0");
    assert_eq!(a.up(20, 5).now, 100);
    assert_eq!(a.leaves("ap0"), 1);
}

#[test]
fn check_since() {
    let a = Ap::default();
    let since = Arc::new(Mutex::new(Time::ZERO));
    let asked = since.clone();
    a.0.set_checks(move |_, s, _| {
        *lock(&asked) = s;
        Checks::default()
    });
    for (sec, up, want) in [(0, 0, 0), (10, 0, 0), (20, -1, 0), (30, 0, 30), (40, 0, 30), (50, 15, 35)] {
        if up < 0 {
            a.absent(sec);
            continue;
        }
        a.up(sec, up);
        assert!(lock(&since).same(at(want)));
    }
}

#[test]
fn old_queries() {
    let a = Ap::default();
    let w = netcheck::Watch::default();
    let checks = w.clone();
    a.0.set_checks(move |mac, since, now| checks.check(mac, since, now));
    let query = |sec, id| {
        let mut f = [0u8; 54];
        f[..15].copy_from_slice(&[2, 0, 0, 0, 0, 0xfe, 2, 0, 0, 0, 0x40, 1, 8, 0, 0x45]);
        f[23] = 17;
        f[35] = id;
        f[37] = 53;
        f[43] = id;
        w.frame("ap0", &f, false, at(sec));
    };
    a.up(0, 0);
    for id in 1..=4 {
        query(8, id);
    }
    a.absent(10);
    assert_eq!(a.up(20, 0).now, 100);
    query(21, 9);
    let r = a.up(32, 0);
    assert_eq!((r.now, r.reason_now), (90, DNS_TIMEOUT));
}

fn report(s: &mut Snapshot, prev: Option<&Snapshot>, sink: &StationSink) -> serde_json::Value {
    serde_json::Value::Object(s.fields(prev, &crate::CfgInfo::default(), &BTreeMap::new(), sink))
}

#[test]
fn mesh_uplink() {
    let parent =
        Station { mac: "02:00:00:00:41:01".into(), tx_rate: 500, authorized: true, ..Default::default() };
    let mut s = snap(
        START,
        vec![
            vap("sat-ap0", "a", vec![sta(100)]),
            Radio { mode: "Client".into(), ..vap("sat-sta0", "b", vec![parent]) },
        ],
    );
    let f = report(&mut s, None, &StationSink::default());
    let v = &f["vap_table"];
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[1]["usage"], "uplink");
    assert!(v[1]["sta_table"][0].get("satisfaction").is_none());
    assert_eq!(v[0]["satisfaction"], 100);
    assert_eq!(f["satisfaction"], 100);
}

#[test]
fn fields_leaves() {
    let sink = StationSink::default();
    let read = |sec, up| report(&mut snap(at(sec), vec![vap("sat-ap1", "a", vec![sta(up)])]), None, &sink);
    read(0, 500);
    read(10, 2);
    let row = &read(20, 2)["vap_table"][0]["sta_table"][0];
    assert_eq!(row["satisfaction_now"], 90);
    assert_eq!(row["satisfaction_real"], 95);
    assert_eq!(row["satisfaction"], 95);
    assert_eq!(row["anomalies"], 0);
}

#[test]
fn steady_fields() {
    let mut prev = None;
    let sink = StationSink::default();
    let mut f = serde_json::Value::Null;
    for i in 0..12 {
        let st = Station {
            mac: "02:00:00:00:43:01".into(),
            tx_rate: 60000,
            rx_rate: 1000,
            signal: -60,
            noise: -95,
            mhz: 80,
            nss: 2,
            connected: 100 + i * 10,
            tx_packets: i * 200,
            tx_retries: i * 10,
            ..Default::default()
        };
        let ng = Station { mac: "02:00:00:00:43:02".into(), ..st.clone() };
        let up = Station { mac: "02:00:00:00:43:03".into(), ..st.clone() };
        let mut s = Snapshot {
            time: Time::unix(50000 + i * 10),
            radios: vec![
                radio("ng", vec![vap("steady0", "b", vec![ng])]),
                radio(
                    "na",
                    vec![
                        vap("steady1", "b", vec![st]),
                        Radio { mode: "Client".into(), ..vap("steady2", "m", vec![up]) },
                    ],
                ),
            ],
            ..Default::default()
        };
        f = report(&mut s, prev.as_ref(), &sink);
        prev = Some(s);
    }
    let file = base::golden::root().join("crates/openwrt/testdata/fields-steady.json");
    base::golden::same(
        "steady",
        &(base::json::marshal_indent(&f, " ") + "\n"),
        &std::fs::read_to_string(file).unwrap(),
    );
}

#[test]
fn sat_6ghz() {
    let mut s = crate::parse(
        br#"=== board
{"hostname":"ap","model":"m","release":{"description":"OpenWrt"}}
=== iface sat6 phy0
{"ssid":"x","bssid":"02:00:00:00:00:06","mode":"Master","channel":1,"frequency":5955,"txpower":17}
=== assoc sat6
{"results":[{"mac":"02:00:00:00:44:01","connected_time":60,"rx":{},"tx":{"rate":6000}}]}
"#,
        Time::unix(7000),
    )
    .unwrap();
    let row = &report(&mut s, None, &StationSink::default())["vap_table"][0]["sta_table"][0];
    assert_eq!(row["satisfaction"], 71);
    assert_eq!(row["satisfaction_reason"], PHY_RATE);
}

#[test]
fn anomalies() {
    let got = anomalies_bar_chart(&[0, PHY_RATE, PHY_RATE | DISCONNECT, RETRIES]);
    let want = BTreeMap::from([("low_phy_rate", 2), ("high_wifi_retries", 1), ("high_disconnect_count", 1)]);
    assert_eq!(got.len(), 16);
    for (name, n) in got {
        assert_eq!(n, want.get(name).copied().unwrap_or_default());
    }
    let slow = Station { tx_rate: 6000, ..sta(100) };
    let mut s = snap(START, vec![vap("chart0", "a", vec![slow]), vap("chart1", "b", vec![])]);
    let f = report(&mut s, None, &StationSink::default());
    for i in 0..2 {
        let chart = &f["vap_table"][i]["anomalies_bar_chart"];
        assert_eq!(chart.as_object().unwrap().len(), 16);
        assert_eq!(chart["low_phy_rate"], 1 - i);
    }
}

#[test]
fn retry_by_model() {
    for (model, want, bit) in [("U7PG2", 100, 0), ("U6ENT", 75, RETRIES)] {
        let info = crate::CfgInfo { model: model.into(), ..Default::default() };
        let sink = StationSink::default();
        let mut prev = None;
        for i in 0..10 {
            let st =
                Station { tx_packets: 100 * i, tx_retries: 300 * i, tx_failed: 10 * i, ..sta(100 + i * 10) };
            let mut s = snap(at(i * 10), vec![vap(model, "", vec![st])]);
            let m = s.fields(prev.as_ref(), &info, &BTreeMap::default(), &sink);
            prev = Some(s);
            if i != 9 {
                continue;
            }
            let v = &m["vap_table"][0];
            let row = &v["sta_table"][0];
            assert_eq!(row["tx_retries"], 300 * i);
            assert_eq!(row["wifi_tx_dropped"], 10 * i);
            assert_eq!(row["satisfaction"], want);
            assert_eq!(row["satisfaction_now"], want);
            assert_eq!(row["anomalies"], bit);
            assert_eq!(row["satisfaction_reason"], bit);
            assert_eq!(v["satisfaction"], want);
            assert_eq!(m["satisfaction"], want);
        }
    }
}

#[test]
fn station_history_belongs_to_the_ap() {
    let ap = crate::Client::func(|_, _| Ok(Vec::new()));
    let other = crate::Client::func(|_, _| Ok(Vec::new()));
    let events = ap.stations.clone();
    events.set_checks(|_, _, _| Checks { no_ip: true, ..Default::default() });
    let row = |sink: &StationSink, sec, nss| {
        let st = Station { nss, ..sta(100) };
        let mut s = snap(at(sec), vec![vap("ap0", "x", vec![st])]);
        report(&mut s, None, sink)["vap_table"][0]["sta_table"][0].take()
    };
    assert_eq!(row(&ap.stations, 0, 2)["satisfaction_reason_now"], IP);
    assert_eq!(row(&events, 1, 0)["nss"], 2);
    let independent = row(&other.stations, 1, 0);
    assert!(independent.get("nss").is_none());
    assert_eq!(independent["satisfaction_now"], 100);
    ap.stations.clean(at(602));
    assert!(row(&events, 603, 0).get("nss").is_none());
}

#[test]
fn guest_before_the_login() {
    // A query to another DNS server every 10 s, none answered: the firewall's doing
    let run = |login: i64| {
        let a = Ap::default();
        a.0.set_checks(|_, since, now| {
            let old = now - Dur::secs(40);
            let from = if since.after(old) { since } else { old };
            let open = (now - Dur::secs(10)).since(from).as_secs().max(0) / 10;
            Checks { dns_timeouts: open, dns_latency: -1, ping_rtt: -1, ..Default::default() }
        });
        (0..12i64)
            .map(|i| {
                let st = sta(500 + i * 10);
                a.0.score("ap0", &st, 5180, 100, at(i * 10), "", i * 10 < login).now
            })
            .collect::<Vec<_>>()
    };
    assert!(run(0).iter().all(|&s| s == 70), "a client whose DNS does not work: {:?}", run(0));
    let guest = run(60);
    assert!(guest[..7].iter().all(|&s| s == 100), "before the login, and just after: {guest:?}");
    assert_eq!(guest[11], 70, "after the login it counts: {guest:?}");
}
