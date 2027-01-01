// SPDX-License-Identifier: GPL-2.0-or-later

use base::{clock, log, Dur, Time};

/// Changes left right after a confirmed apply mean the plan was made from a
/// reading of the AP that did not hold (its radios were starting) or that an
/// option does not stick. The first is repaired by planning again a little
/// later; for the second, at most two tries in a row.
#[derive(Default)]
pub(crate) struct Replan {
    /// zero = not wanted
    pub at: Time,
    pub tries: u32,
}

impl Replan {
    pub(crate) fn after(&mut self, left: usize) {
        if left == 0 {
            *self = Replan::default();
            return;
        }
        if self.tries >= 2 {
            return;
        }
        self.tries = self.tries.saturating_add(1);
        self.at = clock::now() + Dur::secs(30);
        log!("after apply: planning again in 30 s (try {} of 2)", self.tries);
    }

    /// Reports whether `sync_ap` ends after the plan. A plan without changes
    /// also ends the row of tries: The next change gets its own two.
    pub(crate) fn nothing_to_apply(&mut self, apply: bool, changes: usize) -> bool {
        if apply && changes == 0 {
            self.after(0);
        }
        !apply || changes == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two tries in a row used up, then a clean plan: The next change that leaves
    // something over is planned again. A log-only plan says nothing.
    #[test]
    fn tries_reset() {
        let mut r = Replan::default();
        for _ in 0..3 {
            r.at = Time::ZERO;
            r.after(1);
        }
        assert!(r.at.is_zero(), "a third try in a row");
        assert!(r.nothing_to_apply(false, 0) && r.nothing_to_apply(false, 1) && !r.nothing_to_apply(true, 1));
        assert_eq!(r.tries, 2, "only a plan without changes, while applying, ends the row");
        assert!(r.nothing_to_apply(true, 0));
        r.after(1);
        assert!(!r.at.is_zero(), "no try for a new change after a clean plan");
    }
}
