// SPDX-License-Identifier: GPL-2.0-or-later

use crate::guest::GuestRuntime;
use base::{clock, log, Dur, Time};
use translate::{Cfg, Features, Plan, UCI};

#[derive(Clone, Default)]
pub(crate) struct RetryDelay {
    pub next: Time,
    pub delay: Dur,
}

impl RetryDelay {
    pub(crate) fn waiting(&self) -> bool {
        clock::now().before(self.next)
    }

    /// Notes a failure and reports whether it is the first in a row.
    pub(crate) fn failed(&mut self) -> bool {
        let first = self.delay == Dur::ZERO;
        self.delay = (self.delay * 2).clamp(Dur::secs(30), Dur::secs(600));
        self.next = clock::now() + self.delay;
        first
    }
}

impl GuestRuntime {
    pub(crate) fn check_bridge(&mut self, planned: bool) -> bool {
        if self.bridge_retry.waiting() {
            return false;
        }
        if let Err(e) = self.ap.check_vlans(planned) {
            if self.bridge_retry.failed() {
                log!("VLAN: local protection unavailable ({e}). Install kmod-nft-bridge. Existing VLAN WLANs stay on without local protection, new ones wait");
            }
            return false;
        }
        self.bridge_retry = RetryDelay::default();
        true
    }
}

/// The plan, without new VLAN WLANs while the AP cannot protect their bridges.
/// Without a guard it is only a look.
pub(crate) fn guarded_plan(guard: Option<&mut GuestRuntime>, cfg: &Cfg, cur: &UCI, f: &Features) -> Plan {
    let p = translate::plan(cfg, cur, f);
    let Some(guests) = guard.filter(|_| !p.no_radios && !p.wired_only) else { return p };
    guests.managed_vlans = p.managed_vlans;
    guests.vlan_pending = p.managed_vlans && !guests.check_bridge(true);
    if !guests.vlan_pending {
        return p;
    }
    translate::plan(cfg, cur, &Features { defer_vlans: true, ..f.clone() })
}

#[cfg(test)]
#[path = "vlan_guard_tests.rs"]
mod tests;
