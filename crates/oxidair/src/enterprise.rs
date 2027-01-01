// SPDX-License-Identifier: GPL-2.0-or-later

use crate::daemon::Daemon;
use base::{clock, log, Dur, Time};
use openwrt::Client;

// An empty radio list delays the whole plan. A failed capability probe
// delays only Enterprise WLANs. Both use the same retry timer.
//
// The first retry comes after ENTERPRISE_WAIT_MIN, each later one after twice
// the time, up to ENTERPRISE_WAIT_MAX.
pub(crate) const ENTERPRISE_WAIT_MIN: Dur = Dur::secs(30);
pub(crate) const ENTERPRISE_WAIT_MAX: Dur = Dur::secs(5 * 60);

/// Allow a device with no wireless configuration to take its wired settings
/// after two normal retries. Keep looking for radios in case they appear later.
pub(crate) const RADIO_WAIT_MAX: Dur = Dur::secs(90);

/// Why a plan, or a part of it, waits for the AP.
#[derive(Default)]
pub(crate) struct PlanWait {
    /// zero = no WLAN is waiting
    pub enterprise_wait: Dur,
    /// the next retry
    pub enterprise_next: Time,
    pub waiting_for_radios: bool,
    pub radio_wait_until: Time,
    pub wired_planned: bool,
    /// the missing read was a check of a confirmed apply
    pub after_apply_wait: bool,
}

impl PlanWait {
    fn start_retry(&mut self) {
        if self.enterprise_wait == Dur::ZERO {
            self.enterprise_wait = ENTERPRISE_WAIT_MIN;
            self.enterprise_next = clock::now() + self.enterprise_wait;
        }
    }

    pub(crate) fn wait_for_radios(&mut self) {
        if !self.waiting_for_radios {
            log!("PLAN: The AP reported no radios, waiting to plan again");
            self.waiting_for_radios = true;
            self.radio_wait_until = clock::now() + RADIO_WAIT_MAX;
            self.enterprise_wait = Dur::ZERO;
            self.start_retry();
        }
    }

    /// Takes over from a plan why an Enterprise WLAN is waiting (None = none
    /// is) and logs only when that starts or ends.
    pub(crate) fn note_enterprise(&mut self, deferred: Option<&str>) {
        if self.waiting_for_radios {
            log!("PLAN: The AP reports radios again");
            self.waiting_for_radios = false;
            (self.wired_planned, self.after_apply_wait) = (false, false);
            self.enterprise_wait = Dur::ZERO;
        }
        match deferred {
            None if self.enterprise_wait > Dur::ZERO => {
                self.enterprise_wait = Dur::ZERO;
                log!("ENTERPRISE: No WLAN is waiting for the AP's capabilities any more");
            }
            Some(why) if self.enterprise_wait == Dur::ZERO => {
                self.start_retry();
                log!("ENTERPRISE: The AP's capabilities could not be read ({why}). Live Enterprise WLANs keep their settings and new ones stay off until a read succeeds");
            }
            _ => {}
        }
    }
}

impl Daemon {
    /// Reads the capabilities again when a retry is due. Once the radios
    /// return, the rest of the plan can proceed even if Enterprise WLANs
    /// still have to wait.
    pub(crate) fn check_enterprise(&mut self, ap: &Client) -> bool {
        let wait = &self.core.wait;
        if wait.enterprise_wait == Dur::ZERO || clock::now().before(wait.enterprise_next) {
            return false;
        }
        let r = self.plan(ap, false);
        let wait = &mut self.core.wait;
        wait.enterprise_wait = (wait.enterprise_wait * 2).min(ENTERPRISE_WAIT_MAX);
        wait.enterprise_next = clock::now() + wait.enterprise_wait;
        let Ok(r) = r else { return false };
        if r.no_radios || r.wired_only && wait.wired_planned {
            return false;
        }
        if wait.after_apply_wait {
            // This is the missing check, not a new configuration. Leftover
            // changes still have to go through the two-try limit.
            wait.after_apply_wait = false;
            if r.wired_only {
                wait.wired_planned = true;
            } else {
                wait.note_enterprise(r.enterprise_deferred.as_deref());
                self.guests.synced(&mut self.core);
            }
            self.core.replan.after(r.ops.len());
            return false;
        }
        wait.waiting_for_radios || r.enterprise_deferred.is_none()
    }
}

#[cfg(test)]
#[path = "enterprise_tests.rs"]
mod tests;
