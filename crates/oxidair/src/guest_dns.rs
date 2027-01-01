// SPDX-License-Identifier: GPL-2.0-or-later

use crate::guest::GuestRuntime;
use base::net::is_global_unicast;
use base::{clock, Dur, Time};
use std::net::IpAddr;
use translate::{guest_name, Guest};

/// For all names together.
const LOOKUP_LIMIT: Dur = Dur::secs(2);

#[derive(Default)]
pub(crate) struct GuestDns {
    pub(crate) name: String,
    names: Vec<String>,
    pub(crate) pre: Vec<IpAddr>,
    pub(crate) ips: Vec<IpAddr>,
    pub(crate) next: Time,
}

impl GuestRuntime {
    /// Resolves only in apply mode. Stable order avoids replacing the rules (and
    /// the shared LAN's DHCP bindings) when a server rotates its answers.
    pub(crate) fn resolve_guest(&mut self, g: &mut Guest) {
        let has_name = guest_name(&g.portal_host);
        if !g.portal || !has_name && g.pre_names.is_empty() {
            self.dns = GuestDns::default();
            return;
        }
        if self.dns.name != g.portal_host
            || self.dns.names != g.pre_names
            || !clock::now().before(self.dns.next)
        {
            let end = clock::now() + LOOKUP_LIMIT;
            let host = if has_name { std::slice::from_ref(&g.portal_host) } else { &[] };
            let ips = self.lookup_guest(end, host);
            let pre = self.lookup_guest(end, &g.pre_names);
            self.dns = GuestDns {
                name: g.portal_host.clone(),
                names: g.pre_names.clone(),
                pre,
                ips,
                next: clock::now() + Dur::secs(30),
            };
        }
        g.portal_ips.clone_from(&self.dns.ips);
        g.pre_ips.clone_from(&self.dns.pre);
    }

    fn lookup_guest(&self, end: Time, names: &[String]) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        for name in names {
            let left = end.since(clock::now());
            if left <= Dur::ZERO {
                break;
            }
            for ip in self.ap.guest_lookup(name, left) {
                // The AP's hosts file can return IPv4-mapped addresses.
                match ip.to_canonical() {
                    IpAddr::V4(v4) if is_global_unicast(v4) => ips.push(IpAddr::V4(v4)),
                    _ => {}
                }
            }
        }
        ips.sort_unstable();
        ips.dedup();
        ips
    }

    pub(crate) fn dns_changed(&mut self) -> bool {
        if !self.loaded
            || self.guests.is_empty()
            || self.dns.name.is_empty()
            || clock::now().before(self.dns.next)
        {
            return false;
        }
        let mut g = self.policy.clone();
        self.resolve_guest(&mut g);
        g.portal_ips != self.policy.portal_ips || g.pre_ips != self.policy.pre_ips
    }
}

#[cfg(test)]
#[path = "guest_dns_tests.rs"]
mod tests;
