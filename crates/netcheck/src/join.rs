// SPDX-License-Identifier: GPL-2.0-or-later

//! How far a client got after it joined: an address, an answered DNS query.
//! Times and order follow the STA_ASSOC_TRACKER of ubnt_common on UAP firmware
//! 6.8.2 (docs/internals.md, "Events").

use crate::netcheck::{Client, DNS_AFTER, FORGET_CLIENT};
use crate::Watch;
use base::{net::mac_string, net::parse_mac, Dur, Time};

/// The firmware judges a connection this long after its last step.
const JUDGED_AFTER: Dur = Dur::secs(15);
const ARP_AFTER: Dur = Dur::secs(2);
/// hostapd's event and the first frames come from two sockets.
const EVENT_LATE: Dur = Dur::secs(1);

#[derive(Clone, Copy)]
pub(crate) enum Step {
    DhcpAsked,
    DhcpAnswered,
    DhcpAcked,
    DnsAsked,
    DnsAnswered,
}

/// The first time of each step since the join. Zero = not seen.
#[derive(Default)]
pub(crate) struct Join {
    iface: String,
    at: Time,
    dhcp_asked: Time,
    dhcp_answered: bool,
    dhcp_acked: Time,
    dns_asked: Time,
    dns_answered: Time,
    dns_responses: i64,
    failed: bool,
}

impl Join {
    pub(crate) fn on(&self, iface: &str) -> bool {
        self.iface == iface
    }

    pub(crate) fn step(&mut self, step: Step, now: Time) {
        let first = match step {
            Step::DhcpAsked => &mut self.dhcp_asked,
            Step::DhcpAnswered => {
                self.dhcp_answered = true;
                return;
            }
            Step::DhcpAcked => &mut self.dhcp_acked,
            Step::DnsAsked => &mut self.dns_asked,
            Step::DnsAnswered => {
                self.dns_responses = self.dns_responses.saturating_add(1);
                &mut self.dns_answered
            }
        };
        if first.is_zero() {
            *first = now;
        }
    }

    fn last_step(&self) -> Time {
        [self.dhcp_asked, self.dhcp_acked, self.dns_asked]
            .into_iter()
            .filter(|t| !t.is_zero())
            .fold(self.at, |a, b| if b.after(a) { b } else { a })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A DNS query was answered.
    Success,
    /// The same, after a failure was reported for this connection.
    Fixup,
    /// A DHCP request without an ACK. `silent`: no DHCP answer at all.
    NoAddress { silent: bool },
    /// DNS queries, none answered.
    NoDns { timeouts: i64 },
}

/// Only what was seen: None or 0 stands for a step that was not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    /// Counts the client's connections. A fixup has the number of its failure.
    pub number: i64,
    pub iface: String,
    pub mac: String,
    pub outcome: Outcome,
    /// From the join to the DHCP ACK.
    pub dhcp: Option<Dur>,
    /// From the join to the first DNS answer.
    pub dns: Option<Dur>,
    pub dns_responses: i64,
    /// Whether the gateway answered ARP. None = the client did not
    /// ask, or just now.
    pub gateway: Option<bool>,
}

impl Client {
    fn judge(&mut self, mac: [u8; 6], ipv4: bool, waits: bool, now: Time) -> Option<Connection> {
        let j = self.join.as_mut()?;
        if now.since(j.at) > FORGET_CLIENT {
            self.join = None;
            return None;
        }
        if waits {
            // These queries do not count after the login either.
            j.dns_asked = Time::ZERO;
        }
        let outcome = if j.dns_responses > 0 {
            if j.failed {
                Outcome::Fixup
            } else {
                Outcome::Success
            }
        } else if j.failed || now.since(j.last_step()) < JUDGED_AFTER {
            return None;
        } else if ipv4 && self.dhcp_open && !j.dhcp_asked.is_zero() && j.dhcp_acked.is_zero() {
            Outcome::NoAddress { silent: !j.dhcp_answered }
        } else if !j.dns_asked.is_zero() {
            let at = j.at;
            self.expire(now);
            let timeouts = self.timeouts.iter().filter(|t| !t.before(at)).count();
            Outcome::NoDns { timeouts: i64::try_from(timeouts).unwrap_or_default().max(1) }
        } else {
            return None; // it asked for nothing, so nothing is known
        };
        let j = self.join.as_mut()?;
        let after = |t: Time| (!t.is_zero()).then(|| t.since(j.at));
        let (asked, answered) = (self.arp_asked, self.arp_answered);
        let gateway = if !answered.is_zero() && !answered.before(j.at) {
            Some(true)
        } else {
            let silent = !asked.is_zero() && !asked.before(j.at) && now.since(asked) > ARP_AFTER;
            silent.then_some(false)
        };
        let found = Connection {
            number: self.joins,
            iface: j.iface.clone(),
            mac: mac_string(&mac),
            outcome,
            dhcp: after(j.dhcp_acked),
            dns: after(j.dns_answered),
            dns_responses: j.dns_responses,
            gateway,
        };
        j.failed = true;
        if j.dns_responses > 0 {
            self.join = None;
        }
        Some(found)
    }
}

impl Watch {
    /// A client joined. Needs the DNS frames, so not for an address watch.
    pub fn joined(&self, iface: &str, addr: &str, now: Time) {
        let Some(mac) = parse_mac(addr) else { return };
        let mut clients = self.clients();
        let Some(c) = clients.client(mac, true, now) else { return };
        let mut j = Join { iface: iface.into(), at: now, ..Join::default() };
        if !c.dhcp_asked.is_zero() && now.since(c.dhcp_asked) < EVENT_LATE {
            j.at = c.dhcp_asked;
            j.dhcp_asked = c.dhcp_asked;
            if !c.dhcp_acked.before(c.dhcp_asked) {
                j.dhcp_acked = c.dhcp_acked;
            }
        }
        c.join = Some(j);
        c.joins = c.joins.saturating_add(1);
    }

    pub fn left(&self, iface: &str, addr: &str) {
        let Some(mac) = parse_mac(addr) else { return };
        if let Some(c) = self.clients().0.get_mut(&mac) {
            // The leave can come after the join on another interface.
            c.join.take_if(|j| j.on(iface));
        }
    }

    /// The connections that can be judged now, at most `max`. Each comes once,
    /// and once more when an answer arrives after a failure. `waits` tells a guest
    /// before the login, whose DNS queries do not count.
    pub fn connections(&self, now: Time, max: usize, waits: impl Fn(&str, &str) -> bool) -> Vec<Connection> {
        let mut clients = self.clients();
        let ipv6: Vec<String> = clients
            .0
            .values()
            .filter_map(|c| c.join.as_ref())
            .filter(|j| clients.only_ipv6(&j.iface, now))
            .map(|j| j.iface.clone())
            .collect();
        let ipv4 = |c: &Client| c.join.as_ref().is_some_and(|j| !ipv6.contains(&j.iface));
        clients
            .0
            .iter_mut()
            .filter_map(|(mac, c)| {
                let waits = c.join.as_ref().is_some_and(|j| waits(&j.iface, &mac_string(mac)));
                c.judge(*mac, ipv4(c), waits, now)
            })
            .take(max)
            .collect()
    }
}

const _: () = assert!(JUDGED_AFTER.0 > DNS_AFTER.0, "a query must have timed out when it is judged");

#[cfg(test)]
#[path = "join_tests.rs"]
mod tests;
