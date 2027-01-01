// SPDX-License-Identifier: GPL-2.0-or-later

//! What the state says about an apply that is not confirmed.

use crate::daemon::Core;
use crate::guest::GUEST_RETRY;
use base::clock::MINUTE;
use base::{clock, log, Dur, Time};
use device::{RollbackReason, Session};
use openwrt::{Client, Rollback};

pub(crate) const ROLLBACK_DELAY: Dur = Dur::secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApplyState {
    Confirmed,
    RetryOnStart,
    Refused,
    ControllerOutage,
}

/// Whether the settings can be planned now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pending {
    /// Nothing is left of an earlier apply.
    Settled,
    /// An earlier rollback can still come.
    Waiting,
    /// The timer has run. What the AP has now needs a health check.
    Check,
}

/// An interrupted first attempt may still have a live rollback timer.
/// Wait a full interval from startup, even if the AP clock changed.
pub(crate) fn arm_recovery(x: &mut Session) {
    if x.s.retry_on_start {
        x.recover_after = clock::now() + ROLLBACK_DELAY;
    }
}

pub(crate) fn retry_rollback(x: &mut Session, answered: bool, at: Time) -> bool {
    if !answered || !x.s.rolled_back || x.s.awaiting_replacement() {
        return false;
    }
    let early = if x.s.retry_on_start {
        x.recover_after.is_zero() || at.before(x.recover_after)
    } else {
        x.s.retry_after == 0 || at.as_unix() < x.s.retry_after
    };
    if early {
        return false;
    }
    x.retrying = true;
    true
}

impl Core {
    pub(crate) fn save_rollback(&mut self, state: ApplyState, reason: RollbackReason) -> bool {
        let x = &mut self.x;
        let now = clock::now();
        let rolled_back = state != ApplyState::Confirmed;
        x.refusal_repeats = 0;
        x.recover_after = Time::ZERO;
        let s = &mut x.s;
        s.rollback_reason = reason;
        s.rollback_at = if rolled_back { now.as_unix() } else { 0 };
        s.rollback_version.clear();
        s.rolled_back = rolled_back;
        s.retry_on_start = state == ApplyState::RetryOnStart;
        s.retry_after = if state == ApplyState::ControllerOutage { (now + MINUTE).as_unix() } else { 0 };
        self.save_rollback_state()
    }

    pub(crate) fn save_rollback_state(&self) -> bool {
        if let Err(e) = self.x.s.save(self.state_path()) {
            log!("saving rollback state: {e}");
            return false;
        }
        true
    }

    /// A replacement can arrive before an earlier timer fires, even after a
    /// daemon restart. Plan against settled UCI and withhold the version until then.
    pub(crate) fn defer_rollback(&mut self) {
        self.x.waiting_rollback = true;
        self.replan.at = clock::now() + GUEST_RETRY;
    }

    pub(crate) fn wait_for_rollback(&mut self, ap: &Client) -> Pending {
        let pending = match ap.check_rollback(clock::now()) {
            Ok(Rollback::None) => Pending::Settled,
            Ok(Rollback::Waiting) => Pending::Waiting,
            Ok(Rollback::Check { archived }) => {
                if archived {
                    log!("ROLLBACK: Could not restore the previous settings. The remaining files are in /etc/oxidair/failed-rollback. Checking the current configuration. Run oxidair -doctor.");
                }
                Pending::Check
            }
            Err(e) => {
                log!("checking pending rollback: {e}");
                Pending::Waiting
            }
        };
        if pending == Pending::Settled {
            self.x.waiting_rollback = false;
        } else {
            self.defer_rollback();
        }
        pending
    }

    pub(crate) fn begin_recovery_check(&mut self, ap: &Client) -> bool {
        if let Err(e) = ap.begin_recovery_check() {
            log!("recording recovery check: {e}");
            self.defer_rollback();
            return false;
        }
        self.x.waiting_rollback = false;
        true
    }
}

#[cfg(test)]
#[path = "rollback_tests.rs"]
pub(crate) mod tests;
