// SPDX-License-Identifier: GPL-2.0-or-later

//! Wi-Fi experience after UAP 6.8.2 (docs/internals.md). The firmware takes
//! the minimum of the smoothed sub-scores. Signal strength is not an input.
//! We have no TCP latency or chip-specific drop sub-score.

use crate::{client::lock, Station};
use base::{clock::MINUTE, log, Dur, Time};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

#[path = "satisfaction_leaves.rs"]
mod leaves;
use leaves::{SatJoin, SatMove};

const HIST_EVERY: Dur = Dur::secs(15);
const HIST_SLOTS: usize = 4;
const INPUT_EVERY: Dur = Dur::secs(10);
const RATE_SLOTS: usize = 6;
const RETRY_WINDOW: Dur = Dur::secs(61);
const UPTIME_SLACK: i64 = 5;

const PHY_RATE: i64 = 2;
const RETRIES: i64 = 16;
const IP: i64 = 256;
const ARP: i64 = 512;
const DNS_TIMEOUT: i64 = 1024;
const DNS_LATENCY: i64 = 2048;
const PING: i64 = 4096;
const DISCONNECT: i64 = 8192;
const DHCP: i64 = 16384;
const TRAFFIC: i64 = IP | ARP | DNS_TIMEOUT | DNS_LATENCY | PING | DHCP;

type Scores = [i64; 9];
const BITS: Scores = [PHY_RATE, RETRIES, IP, ARP, DNS_TIMEOUT, DNS_LATENCY, PING, DISCONNECT, DHCP];
const BIT_NAMES: [&str; 16] = [
    "weak_signal",
    "low_phy_rate",
    "high_tcp_packet_loss",
    "high_tcp_latency",
    "high_wifi_retries",
    "poor_stream_eff",
    "sleepy_client",
    "high_wifi_latency",
    "sta_ip_timeout",
    "sta_arp_timeout",
    "sta_dns_timeout",
    "high_dns_latency",
    "high_icmp_rtt",
    "high_disconnect_count",
    "no_dhcp_response",
    "high_wifi_drops",
];

/// The controller expects every name even for an idle VAP.
pub(crate) fn anomalies_bar_chart(clients: &[i64]) -> BTreeMap<&'static str, usize> {
    BIT_NAMES
        .iter()
        .enumerate()
        .map(|(i, &name)| (name, clients.iter().filter(|&&bits| bits >> i & 1 != 0).count()))
        .collect()
}

fn check_scores(scores: &mut Scores, c: netcheck::Checks) {
    let [_, _, ip, arp, dns, latency, ping, _, dhcp] = scores;
    let failed = |bad| if bad { 0 } else { 100 };
    *ip = failed(c.no_ip);
    *arp = failed(c.no_arp);
    *dhcp = failed(c.no_dhcp);
    *dns = 100i64.saturating_sub(c.dns_timeouts.saturating_mul(10)).max(0);
    let ms = u16::try_from(c.dns_latency.clamp(0, 1500)).unwrap_or_default();
    *latency = sub_score(100.0 - 40.0 * (f64::from(ms) / 1500.0));
    *ping = if c.ping_rtt <= 99 {
        100
    } else {
        100i64.saturating_sub(c.ping_rtt.saturating_sub(100) / 15).max(0)
    };
}

// A current timeout takes effect immediately, historical zeros for these
// checks are ignored. -1 denotes a sub-score that wasn't computed.
fn sat_mean(bit: i64, now: i64, hist: &VecDeque<Scores>, i: usize) -> i64 {
    let timeout = bit & (IP | ARP | DNS_TIMEOUT) != 0;
    if timeout && now == 0 {
        return 0;
    }
    let (mut sum, mut n) = if now >= 0 { (now, 1i64) } else { (0, 0) };
    for &v in hist.iter().filter_map(|s| s.get(i)) {
        if v > 0 || v == 0 && !timeout {
            sum = sum.saturating_add(v);
            n = n.saturating_add(1);
        }
    }
    sum.checked_div(n).unwrap_or(-1)
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SatResult {
    pub reported: i64,
    pub real: i64,
    pub now: i64,
    pub anomalies: i64,
    pub reason: i64,
    pub anomalies_now: i64,
    pub reason_now: i64,
}

impl SatResult {
    const FULL: Self =
        Self { reported: 100, real: 100, now: 100, anomalies: 0, reason: 0, anomalies_now: 0, reason_now: 0 };
    fn from_scores(cur: Scores, hist: &VecDeque<Scores>) -> Self {
        let mut res = Self::FULL;
        // Ascending bit order breaks ties in favour of the lowest bit.
        for (i, (v, bit)) in cur.into_iter().zip(BITS).enumerate() {
            let mean = sat_mean(bit, v, hist, i);
            if mean < 0 {
                continue;
            }
            if v >= 0 && v < res.now {
                res.now = v;
                res.reason_now = bit;
            }
            if mean < res.real {
                res.real = mean;
                res.reason = bit;
            }
            if (0..=79).contains(&v) {
                res.anomalies_now |= bit;
            }
            if mean <= 79 {
                res.anomalies |= bit;
            }
        }
        res.reported = res.real.clamp(60, 100);
        res
    }
}

pub(crate) fn sat_freq(mhz: i64, band: &str) -> i64 {
    if mhz > 0 {
        return mhz;
    }
    match band {
        "na" => 5180,
        "6e" => 5955,
        _ => 0,
    }
}

#[derive(Default, Clone, Copy)]
struct SatTx {
    at: Time,
    packets: i64,
    retries: i64,
}

#[derive(Default)]
struct SatState {
    last: Time,
    connected: i64,
    /// the last reading as a guest before the login
    waited: Time,
    first: Time,
    tx: SatTx,
    res: SatResult,
    input_next: Time,
    rates: VecDeque<i64>,
    txs: VecDeque<SatTx>,
    hist_next: Time,
    hist: VecDeque<Scores>,
    leaves: i64,
    counted: i64,
    window_at: Time,
    gone: bool,
    gone_at: Time,
    by_event: bool,
    charged: bool,
    port: i64,
    check_bits: i64,
    check_logged: Time,
}

type Check = dyn Fn(&str, Time, Time) -> netcheck::Checks + Send + Sync;
#[derive(Default)]
struct SatTracker {
    states: BTreeMap<(String, String), SatState>,
    cleaned: Time,
    ports: BTreeMap<String, i64>,
    events: BTreeMap<String, Time>,
    joined: BTreeMap<String, SatJoin>,
    moved: BTreeMap<String, SatMove>,
    checks: Option<Box<Check>>,
    streams: BTreeMap<String, (i64, Time)>,
}

/// One AP's station history, shared by its report loop and hostapd event listeners.
#[derive(Default, Clone)]
pub struct StationSink(Arc<Mutex<SatTracker>>);

impl StationSink {
    pub fn set_checks(&self, checks: impl Fn(&str, Time, Time) -> netcheck::Checks + Send + Sync + 'static) {
        lock(&self.0).checks = Some(Box::new(checks));
    }

    /// Keep the greatest number of streams seen. A legacy keep-alive
    /// reports none even when data frames use several.
    pub(crate) fn client_nss(&self, mac: &str, nss: i64, now: Time) -> i64 {
        let mut t = lock(&self.0);
        let n = nss.max(t.streams.get(mac).map_or(0, |e| e.0));
        if n > 0 {
            t.streams.insert(mac.into(), (n, now));
        }
        n
    }

    pub(crate) fn clean(&self, now: Time) {
        let mut t = lock(&self.0);
        t.streams.retain(|_, (_, last)| now.since(*last) <= MINUTE * 10);
        if t.cleaned.is_zero() {
            t.cleaned = now;
        }
        if now.since(t.cleaned) < MINUTE * 2 {
            return;
        }
        t.cleaned = now;
        t.states.retain(|_, c| now.since(if c.gone { c.gone_at } else { c.last }) <= MINUTE);
        t.joined.retain(|_, j| now.since(j.at) <= MINUTE);
        t.moved.retain(|_, m| now.since(m.until) <= MINUTE);
    }

    #[expect(clippy::too_many_arguments, reason = "all of one reading of a client")]
    pub(crate) fn score(
        &self,
        iface: &str,
        st: &Station,
        mhz: i64,
        avail: i64,
        now: Time,
        model: &str,
        waits: bool,
    ) -> SatResult {
        use std::collections::btree_map::Entry;
        let mut t = lock(&self.0);
        let SatTracker { states, ports, checks, events, moved, .. } = &mut *t;
        let c = match states.entry((iface.into(), st.mac.clone())) {
            Entry::Vacant(e) => e.insert(SatState {
                first: now,
                window_at: now,
                hist_next: now,
                port: ports.get(&st.mac).copied().unwrap_or_default(),
                ..Default::default()
            }),
            Entry::Occupied(e) => {
                let c = e.into_mut();
                if !now.after(c.last) {
                    return c.res;
                }
                let elapsed = now.since(c.last);
                if c.gone && !c.by_event && stayed(st.connected, elapsed) {
                    c.gone = false; // incomplete station list
                    c.excuse();
                }
                // A list read just before the leave can still have this client.
                let old = c.gone && c.by_event && stayed(st.connected, now.since(c.gone_at));
                let mut back = c.gone && !old;
                if !c.gone && rejoined(c.connected, st.connected, elapsed) {
                    if !leaves::told(events, iface, c.last) {
                        c.leave(moved, &st.mac, c.last, now);
                    }
                    back = true;
                }
                if back {
                    c.gone = false;
                    c.by_event = false;
                    c.charged = false;
                    c.rates.clear();
                    c.txs.clear();
                    c.first = now;
                } else if st.tx_retries < c.tx.retries || st.tx_packets < c.tx.packets {
                    c.txs.clear();
                }
                c
            }
        };
        c.last = now;
        c.connected = st.connected;
        c.tx = SatTx { at: now, packets: st.tx_packets, retries: st.tx_retries };
        let retries = c.sample(st, now, model);
        // A leave in the reading that closes the window still counts in it.
        let leaves = c.leaves.saturating_sub(c.counted);
        if now.since(c.window_at) >= MINUTE {
            c.counted = c.leaves;
            c.window_at = now;
        }
        let mut cur = [
            phy_score(rate_mean(&c.rates), avail, mhz),
            retries,
            -1,
            -1,
            -1,
            -1,
            -1,
            disconnect_score(leaves),
            -1,
        ];
        if let Some(check) = checks {
            let since = if st.connected > 0 { now - Dur::secs(st.connected) } else { c.first };
            let mut found = check(&st.mac, since, now);
            if waits {
                c.waited = now;
            }
            // Queries of a guest before the login do not count, also after it.
            if c.waited.after(since) {
                found.dns_timeouts = check(&st.mac, c.waited, now).dns_timeouts;
            }
            check_scores(&mut cur, found);
        }
        let res = SatResult::from_scores(cur, &c.hist);
        if sat_due(&mut c.hist_next, HIST_EVERY, now) {
            if c.hist.len() == HIST_SLOTS {
                c.hist.pop_front();
            }
            c.hist.push_back(cur);
        }
        c.log_checks(iface, &st.mac, res.anomalies_now & TRAFFIC, now);
        c.res = res;
        res
    }
}

impl SatState {
    fn sample(&mut self, st: &Station, now: Time, model: &str) -> i64 {
        // Count against the oldest sample in the window. With longer gaps,
        // keep the last sample even when it is more than 61 seconds old.
        while self.txs.len() > 1 && self.txs.front().is_some_and(|x| now.since(x.at) > RETRY_WINDOW) {
            self.txs.pop_front();
        }
        // The AC Pro's two radio chips do not apply the retry penalty.
        let score_retries = model != inform::U7PG2_MODEL;
        let retries = self.txs.front().filter(|_| score_retries).map_or(100, |x| {
            let dp = st.tx_packets.wrapping_sub(x.packets);
            let dr = st.tx_retries.wrapping_sub(x.retries);
            retry_score(dr, dp.wrapping_add(dr))
        });
        if self.rates.is_empty() || score_retries && self.txs.is_empty() {
            self.input_next = now;
        }
        if sat_due(&mut self.input_next, INPUT_EVERY, now) {
            if score_retries {
                self.txs.push_back(self.tx);
            }
            if self.rates.len() == RATE_SLOTS {
                self.rates.pop_front();
            }
            self.rates.push_back(st.tx_rate);
        }
        retries
    }

    fn log_checks(&mut self, iface: &str, mac: &str, bits: i64, now: Time) {
        let began = bits & !self.check_bits;
        self.check_bits = bits;
        if began == 0 || !self.check_logged.is_zero() && now.since(self.check_logged) < MINUTE {
            return;
        }
        self.check_logged = now;
        let names: Vec<_> = BIT_NAMES
            .iter()
            .enumerate()
            .filter_map(|(i, name)| (bits >> i & 1 != 0).then_some(*name))
            .collect();
        log!("EXPERIENCE: {mac} on {iface}: {}", names.join(", "));
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the firmware drops fractions of a score between zero and 100"
)]
fn sub_score(n: f64) -> i64 {
    n as i64
}

fn phy_score(rate: i64, avail: i64, mhz: i64) -> i64 {
    if rate <= 0 || mhz < 4800 {
        return 100;
    }
    // Even with 1% available, any rate above u32::MAX is past the top step.
    let rate = u32::try_from(rate).unwrap_or(u32::MAX);
    let avail = u8::try_from(avail).unwrap_or_default();
    let m = f64::from(rate) * f64::from(avail) / 100.0 / 1000.0;
    let top = if mhz <= 5000 { 30.0 } else { 150.0 };
    if m < 1.0 {
        0
    } else if m < 10.0 {
        sub_score(60.0 + (m - 1.0) / 9.0 * 20.0)
    } else if m < 15.0 {
        sub_score(80.0 + (m - 10.0) / 5.0 * 10.0)
    } else if m < 25.0 {
        sub_score(90.0 + (m - 15.0) / 10.0 * 5.0)
    } else if m < top {
        sub_score(95.0 + (m - 25.0) / (top - 25.0) * 5.0)
    } else {
        100
    }
}

fn retry_score(retries: i64, attempts: i64) -> i64 {
    // Even idle clients can reach the firmware's threshold of 30 attempts.
    if attempts < 180 {
        return 100;
    }
    let pct = retries.wrapping_mul(100).checked_div(attempts).unwrap_or_default();
    if pct <= 25 {
        100
    } else {
        100i64.saturating_sub(pct.saturating_sub(25).saturating_mul(51) / 100)
    }
}

fn disconnect_score(leaves: i64) -> i64 {
    100i64.saturating_sub(leaves.saturating_sub(1).clamp(0, 10).saturating_mul(10))
}

fn rate_mean(rates: &VecDeque<i64>) -> i64 {
    let (sum, n) = rates
        .iter()
        .filter(|&&r| r > 0)
        .fold((0i64, 0i64), |(sum, n), r| (sum.wrapping_add(*r), n.saturating_add(1)));
    sum.checked_div(n).unwrap_or_default()
}

// Take at most one sample per reading, on a fixed grid even if the
// interval between readings does not divide the sampling interval.
fn sat_due(next: &mut Time, every: Dur, now: Time) -> bool {
    if now.before(*next) {
        return false;
    }
    *next = *next + every;
    if !next.after(now) {
        *next = now + every;
    }
    true
}

pub(crate) fn rejoined(before: i64, connected: i64, elapsed: Dur) -> bool {
    if before == 0 && connected == 0 || stayed(connected, elapsed) {
        return false;
    }
    connected < before || connected.saturating_add(UPTIME_SLACK) < before.saturating_add(elapsed.as_secs())
}

fn stayed(connected: i64, since: Dur) -> bool {
    connected > since.as_secs().saturating_add(UPTIME_SLACK)
}

#[cfg(test)]
#[path = "satisfaction_tests.rs"]
mod tests;
