// SPDX-License-Identifier: GPL-2.0-or-later

//! Passive client connection checks. Timings follow ubnt_common on UAP
//! firmware 6.8.2 (docs/internals.md). No packet contents are kept.
use crate::join::{Join, Step};
use crate::tap::vlan_of;
use base::net::parse_mac;
use base::{
    clock::{MILLISECOND, MINUTE, SECOND},
    Dur, Time,
};
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};

const DHCP_AFTER: Dur = Dur::secs(10);
pub(crate) const DNS_AFTER: Dur = Dur::secs(10);
const DNS_COUNTED: Dur = Dur::secs(30);
const DNS_TIMEOUTS: usize = 4;
const DNS_QUERIES: usize = 32;
const ECHO_UNTIL: Dur = Dur::secs(2);
const WINDOW_EVERY: Dur = Dur::secs(15);
const WINDOW_SLOTS: usize = 4;
/// How long a router counts after an advertisement, its usual lifetime.
const ROUTER_FOR: Dur = Dur::secs(1800);
const MAX_CLIENTS: usize = 512;
pub(crate) const FORGET_CLIENT: Dur = Dur::secs(600);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checks {
    pub no_ip: bool,
    pub no_dhcp: bool,
    pub no_arp: bool,
    pub dns_timeouts: i64,
    /// Mean of the last full 15 s, in ms. -1 without answers.
    pub dns_latency: i64,
    /// Mean of the last four full windows, in ms. -1 without answers.
    pub ping_rtt: i64,
}

type Mac = [u8; 6];

#[derive(Default, Copy, Clone)]
struct Mean {
    sum: Dur,
    n: i64,
}
#[derive(Default)]
struct Windows {
    start: Time,
    cur: Mean,
    done: [Mean; WINDOW_SLOTS],
}

impl Windows {
    fn roll(&mut self, now: Time) {
        for i in 0..=WINDOW_SLOTS + 1 {
            if self.start.is_zero() || now.since(self.start) < WINDOW_EVERY {
                return;
            }
            if i > WINDOW_SLOTS {
                *self = Self::default();
                return;
            }
            self.done.rotate_right(1);
            if let Some(first) = self.done.first_mut() {
                *first = std::mem::take(&mut self.cur);
            }
            self.start = self.start + WINDOW_EVERY;
        }
    }
    fn add(&mut self, d: Dur, now: Time) {
        self.roll(now);
        if self.start.is_zero() {
            self.start = now;
        }
        self.cur.sum += d;
        self.cur.n = self.cur.n.saturating_add(1);
    }
    // Each complete slot has the same weight, however many replies it holds.
    fn mean(&self, slots: usize, since: Time) -> i64 {
        let (mut sum, mut count) = (0i64, 0i64);
        for (i, m) in (1i64..).zip(self.done.iter().take(slots)) {
            if m.n > 0 && !(self.start - WINDOW_EVERY * i).before(since) {
                sum = sum.saturating_add((m.sum / m.n).as_millis());
                count = count.saturating_add(1);
            }
        }
        sum.checked_div(count).unwrap_or(-1)
    }
}

#[derive(Default, Clone)]
struct Address {
    iface: String,
    ip: u32,
    at: Time,
    hostname: String,
}
struct Query {
    id: u16,
    port: u16,
    at: Time,
}
struct Echo {
    id: u16,
    seq: u16,
    src: u32,
    dst: u32,
    at: Time,
}
#[derive(Default)]
pub(crate) struct Client {
    address: Address,
    request: Address,
    name: Address,
    xid: u32,
    iface: String,
    seen: Time,
    pub(crate) dhcp_asked: Time,
    dhcp_answered: Time,
    pub(crate) dhcp_acked: Time,
    pub(crate) dhcp_open: bool,
    dhcp_discover: bool,
    router: u32,
    pub(crate) arp_asked: Time,
    pub(crate) arp_answered: Time,
    queries: Vec<Query>,
    pub(crate) timeouts: VecDeque<Time>,
    dns: Windows,
    echo: Option<Echo>,
    ping: Windows,
    pub(crate) join: Option<Join>,
    /// How many joins were seen.
    pub(crate) joins: i64,
}
impl Client {
    fn step(&mut self, step: Step, now: Time) {
        if let Some(j) = &mut self.join {
            j.step(step, now);
        }
    }
    pub(crate) fn expire(&mut self, now: Time) {
        self.queries.retain(|q| {
            if now.since(q.at) < DNS_AFTER {
                return true;
            }
            if self.timeouts.len() >= DNS_TIMEOUTS {
                self.timeouts.pop_front();
            }
            self.timeouts.push_back(q.at);
            false
        });
    }
    fn forget_checks(&mut self) {
        self.join = None;
        self.arp_asked = Time::ZERO;
        self.queries.clear();
        self.timeouts.clear();
        self.echo = None;
    }
    fn forget_address(&mut self) {
        self.address = Address::default();
        self.request = Address::default();
        self.name = Address::default();
    }
}

/// What an interface has shown about its network.
#[derive(Default)]
struct Net {
    /// the last router advertisement
    router6: Time,
    /// a DHCP server answered somebody
    dhcp: bool,
    /// Only addresses are watched for now.
    paused: bool,
}

#[derive(Default)]
pub(crate) struct Clients(pub(crate) BTreeMap<Mac, Client>, BTreeMap<String, Net>);

impl Clients {
    fn net(&mut self, iface: &str) -> &mut Net {
        self.1.entry(iface.into()).or_default()
    }
    /// A network with an IPv6 router and no DHCP server at all: A client that asks
    /// for an IPv4 address gets none, and misses nothing.
    pub(crate) fn only_ipv6(&self, iface: &str, now: Time) -> bool {
        self.1
            .get(iface)
            .is_some_and(|n| !n.dhcp && !n.router6.is_zero() && now.since(n.router6) <= ROUTER_FOR)
    }
    fn forget(&mut self, now: Time) {
        self.0.retain(|_, c| now.since(c.seen) <= FORGET_CLIENT);
    }
    pub(crate) fn client(&mut self, m: Mac, create: bool, now: Time) -> Option<&mut Client> {
        let [first, ..] = m;
        if first & 1 != 0 || m == [0; 6] {
            return None;
        }
        if create && self.0.len() >= MAX_CLIENTS && !self.0.contains_key(&m) {
            self.forget(now);
        }
        let c = if create && self.0.len() < MAX_CLIENTS {
            self.0.entry(m).or_default()
        } else {
            self.0.get_mut(&m)?
        };
        c.seen = now;
        Some(c)
    }

    fn ipv4(&mut self, iface: &str, m: Mac, ip: &[u8], out: bool, now: Time) -> Option<()> {
        let [v, ..] = ip else { return None };
        let hl = usize::from(v & 15) * 4;
        if v >> 4 != 4 || hl < 20 || be16(ip, 6)? & 0x1fff != 0 {
            return None;
        }
        let (header, p) = ip.get(hl..)?.split_first_chunk::<8>()?;
        match ip.get(9)? {
            1 => self.icmp(m, be32(ip, 12)?, be32(ip, 16)?, *header, out, now),
            17 => {
                let sport = be16(header, 0)?;
                let dport = be16(header, 2)?;
                match (out, sport, dport) {
                    (false, 68, 67) | (true, 67, 68) => self.dhcp(iface, m, p, out, now)?,
                    (false, port, 53) | (true, 53, port) => self.dns(m, port, p, out, now)?,
                    _ => {}
                }
            }
            _ => {}
        }
        Some(())
    }

    fn dhcp(&mut self, iface: &str, m: Mac, p: &[u8], out: bool, now: Time) -> Option<()> {
        let [op, htype, hlen, ..] = p else { return None };
        if be32(p, 236)? != 0x63825363 {
            return None;
        }
        // Answers can be broadcasts. Only a client can make its own request.
        let hw = *p.get(28..)?.first_chunk::<6>()?;
        if (!out && hw != m) || out != (*op == 2) {
            return None;
        }
        let mut requested = be32(p, 12)?; // ciaddr on renewal
        let (mut kind, mut router, mut hostname) = (0, 0, "");
        let mut options = p.get(240..)?;
        while let [tag, _, ..] = options {
            if *tag == 255 {
                break;
            }
            if *tag == 0 {
                options = options.get(1..)?;
                continue;
            }
            let [_, n, rest @ ..] = options else { break };
            let Some((v, next)) = rest.split_at_checked(usize::from(*n)) else { break };
            match (*tag, v) {
                (53, [k]) => kind = *k,
                (12, _) if !out => hostname = client_name(v),
                (50, _) if v.len() == 4 => requested = be32(v, 0)?,
                (3, _) if v.len() >= 4 => router = be32(v, 0)?,
                _ => {}
            }
            options = next;
        }
        if out && matches!(kind, 2 | 5 | 6) {
            self.net(iface).dhcp = true;
        }
        let c = self.client(hw, !out, now)?;
        if *htype == 1 && *hlen == 6 {
            let xid = be32(p, 4)?;
            match (out, kind) {
                (false, 3) if *op == 1 => {
                    c.request =
                        Address { iface: iface.into(), ip: requested, at: now, hostname: hostname.into() };
                    c.xid = xid;
                }
                // Only the client's DISCOVER, DECLINE or RELEASE retires an old lease.
                (false, 1 | 4 | 7) if *op == 1 => c.forget_address(),
                // A forwarded ACK can only confirm the requested address on the same
                // interface and in the same transaction.
                (true, 5)
                    if xid == c.xid
                        && c.request.iface == iface
                        && now.since(c.request.at) <= DHCP_AFTER
                        && be32(p, 16)? == c.request.ip =>
                {
                    c.address = std::mem::take(&mut c.request);
                    c.name = c.address.clone();
                }
                _ => {}
            }
        }
        match (out, kind) {
            (false, 1 | 3) => {
                c.dhcp_asked = now;
                c.dhcp_open = true;
                c.dhcp_discover = kind == 1;
                c.step(Step::DhcpAsked, now);
            }
            (false, 7) => {
                c.dhcp_asked = Time::ZERO;
                c.dhcp_answered = Time::ZERO;
                c.dhcp_acked = Time::ZERO;
                c.dhcp_open = false;
            }
            (true, 2 | 5 | 6) => {
                c.dhcp_answered = now;
                c.dhcp_open = kind == 2 && c.dhcp_open && !c.dhcp_discover;
                c.step(Step::DhcpAnswered, now);
                if kind == 5 {
                    c.dhcp_acked = now;
                    c.step(Step::DhcpAcked, now);
                }
                if kind != 6 && router != 0 {
                    c.router = router;
                }
            }
            _ => {}
        }
        Some(())
    }

    fn arp(&mut self, iface: &str, m: Mac, p: &[u8], out: bool, now: Time) -> Option<()> {
        if p.len() < 28 || be16(p, 2)? != 0x0800 {
            return None;
        }
        let c = self.client(m, !out, now)?;
        let op = be16(p, 6)?;
        let ip = be32(p, 14)?;
        if !out
            && matches!(op, 1 | 2)
            && be16(p, 0)? == 1
            && be16(p, 4)? == 0x0604
            && p.get(8..14)? == m
            && ip != 0
        {
            if c.address.iface != iface || c.address.ip != ip {
                c.name = Address::default();
            }
            c.address = Address { iface: iface.into(), ip, at: now, ..Default::default() };
            c.request = Address::default();
        }
        if c.router != 0 {
            if !out && op == 1 && be32(p, 24)? == c.router {
                c.arp_asked = now;
            }
            if out && op == 2 && ip == c.router {
                c.arp_answered = now;
            }
        }
        Some(())
    }

    fn dns(&mut self, m: Mac, port: u16, p: &[u8], out: bool, now: Time) -> Option<()> {
        let flags = be16(p, 2)?;
        if p.len() < 12 || flags & 0x7800 != 0 || out != (flags & 0x8000 != 0) {
            return None;
        }
        let id = be16(p, 0)?;
        let c = self.client(m, !out, now)?;
        c.expire(now);
        if out {
            let open = c.queries.len();
            c.queries.retain(|q| {
                if q.id != id || q.port != port {
                    return true;
                }
                if flags.trailing_zeros() >= 4 {
                    c.dns.add(now.since(q.at), now);
                }
                false
            });
            if c.queries.len() < open {
                c.step(Step::DnsAnswered, now);
            }
        } else if c.queries.len() < DNS_QUERIES {
            c.queries.push(Query { id, port, at: now });
            c.step(Step::DnsAsked, now);
        }
        Some(())
    }

    fn icmp(&mut self, m: Mac, src: u32, dst: u32, p: [u8; 8], out: bool, now: Time) {
        // A sleeping phone answers other hosts' pings late. Time only its own.
        let [kind, 0, _, _, a, b, hi, lo] = p else { return };
        if kind != if out { 0 } else { 8 } {
            return;
        }
        let Some(c) = self.client(m, false, now) else { return }; // ping alone creates no client
        let (id, seq) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([hi, lo]));
        if out {
            if let Some(e) = &c.echo {
                if (e.id, e.seq, e.src, e.dst) == (id, seq, dst, src) {
                    let d = now.since(e.at);
                    if d <= ECHO_UNTIL {
                        c.ping.add(d, now);
                    }
                    c.echo = None;
                }
            }
        } else if c.echo.as_ref().is_none_or(|e| now.since(e.at) > ECHO_UNTIL) {
            c.echo = Some(Echo { id, seq, src, dst, at: now });
        }
    }
}

fn be16(p: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*p.get(offset..)?.first_chunk()?))
}
fn be32(p: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*p.get(offset..)?.first_chunk()?))
}

// A client supplies the label for reporting. Never use it as an identity.
fn client_name(v: &[u8]) -> &str {
    if v.len() > 63 {
        return "";
    }
    let Ok(name) = std::str::from_utf8(v) else { return "" };
    if name.chars().all(crate::is_print) {
        name
    } else {
        ""
    }
}

/// A clone keeps the same readings. Packet threads and the reporting loop
/// share the watch, while only the main loop manages the taps.
#[derive(Clone, Default)]
pub struct Watch(Arc<Mutex<Clients>>);

impl Watch {
    pub(crate) fn clients(&self) -> MutexGuard<'_, Clients> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn frame(&self, iface: &str, f: &[u8], out: bool, now: Time) {
        if f.len() < 34 || iface.len() >= libc::IFNAMSIZ {
            return;
        }
        let Some((dst, rest)) = f.split_first_chunk::<6>() else { return };
        let Some((src, rest)) = rest.split_first_chunk::<6>() else { return };
        let Some((kind, p)) = rest.split_first_chunk() else { return };
        let m = if out { *dst } else { *src };
        let mut clients = self.clients();
        match u16::from_be_bytes(*kind) {
            0x0806 => {
                clients.arp(iface, m, p, out, now);
            }
            0x0800 => {
                clients.ipv4(iface, m, p, out, now);
            }
            // A router advertisement with a lifetime
            0x86dd
                if out
                    && p.get(6) == Some(&58)
                    && p.get(40) == Some(&134)
                    && be16(p, 46).is_some_and(|s| s != 0) =>
            {
                clients.net(iface).router6 = now;
            }
            _ => {}
        }
        // A frame may itself have created the client.
        if !out {
            let paused = clients.1.get(iface).is_some_and(|n| n.paused);
            if let Some(c) = clients.0.get_mut(&m) {
                iface.clone_into(&mut c.iface);
                if paused {
                    c.forget_checks();
                }
            }
        }
    }

    /// While paused only addresses come in. An ARP or DNS request would then look
    /// unanswered.
    pub(crate) fn pause(&self, iface: &str, on: bool) {
        let mut clients = self.clients();
        if std::mem::replace(&mut clients.net(iface).paused, on) == on {
            return;
        }
        for c in clients.0.values_mut().filter(|c| c.iface == iface) {
            c.forget_checks();
        }
    }

    pub fn lost(&self, iface: &str) {
        // Missed frames might include replies. Clear only this interface.
        for c in self.clients().0.values_mut().filter(|c| c.iface == iface) {
            c.forget_address();
            c.join = None;
            c.dhcp_open = false;
            c.arp_asked = Time::ZERO;
            c.queries.clear();
            c.echo = None;
        }
    }

    pub fn wired(&self, iface: &str, addr: &str, now: Time) -> (String, String) {
        self.station(iface, addr, FORGET_CLIENT.as_secs(), now)
    }

    pub fn station(&self, iface: &str, addr: &str, connected: i64, now: Time) -> (String, String) {
        let Some(mac) = parse_mac(addr) else { return Default::default() };
        let clients = self.clients();
        let Some(c) = clients.0.get(&mac) else { return Default::default() };
        let current = |a: &Address| {
            let age = now.since(a.at);
            (Dur::ZERO..=FORGET_CLIENT).contains(&age)
                && age.as_secs() <= connected
                && (a.iface == iface || vlan_of(&a.iface, iface))
        };
        let ip = Ipv4Addr::from(c.address.ip);
        if !current(&c.address)
            || matches!(ip.octets(), [0 | 224.., ..])
            || ip.is_loopback()
            || ip.is_link_local()
        {
            return Default::default();
        }
        (ip.to_string(), if current(&c.name) { c.name.hostname.clone() } else { String::new() })
    }

    pub fn check(&self, addr: &str, since: Time, now: Time) -> Checks {
        let mut res = Checks { dns_latency: -1, ping_rtt: -1, ..Default::default() };
        let Some(mac) = parse_mac(addr) else { return res };
        let mut clients = self.clients();
        let Some(c) = clients.0.get(&mac) else { return res };
        let only_ipv6 = clients.only_ipv6(&c.iface, now);
        let Some(c) = clients.client(mac, false, now) else { return res };
        let within =
            |at: Time, after: Dur, until: Dur| !at.before(since) && (after..=until).contains(&now.since(at));
        // Rounded join times let an earlier answer count, never an earlier request.
        let answered = |at: Time| !at.is_zero() && !at.before(since - SECOND * 15);
        res.no_ip = c.dhcp_open
            && !only_ipv6
            && !answered(c.dhcp_acked)
            && within(c.dhcp_asked, DHCP_AFTER, MINUTE * 2);
        res.no_dhcp = res.no_ip && !answered(c.dhcp_answered);
        res.no_arp = !answered(c.arp_answered)
            && !c.arp_asked.is_zero()
            && within(c.arp_asked, SECOND * 2 + MILLISECOND, MINUTE);
        c.expire(now);
        res.dns_timeouts = c
            .timeouts
            .iter()
            .filter(|at| within(**at, DNS_AFTER, DNS_AFTER + DNS_COUNTED))
            .count()
            .try_into()
            .unwrap_or_default();
        c.dns.roll(now);
        c.ping.roll(now);
        res.dns_latency = c.dns.mean(1, since);
        res.ping_rtt = c.ping.mean(WINDOW_SLOTS, since);
        res
    }

    pub fn clean(&self, now: Time) {
        self.clients().forget(now);
    }
}

#[cfg(test)]
#[path = "netcheck_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "robust_tests.rs"]
mod robust_tests;
