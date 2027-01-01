// SPDX-License-Identifier: GPL-2.0-or-later

//! Any frames of a client, one after the other, and the reports after them.

use super::tests::{run_filter, seeds, CLIENT, T};
use super::*;
use crate::tap::{ADDRESS_FILTER, FILTER};
use base::ignore;
use base::robust::{Counting, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn robust_frames() {
    Target::new("netcheck::Watch", seeds()).sequence().run(|p| {
        let w = Watch::default();
        let mut now = T;
        for (i, f) in p.iter().enumerate() {
            // The directions in both ways: The sender may be anybody
            w.frame("ap0", f, i % 3 == 0, now);
            w.frame("ap0-v20", f, f.get(6..12) != Some(&[2, 0, 0, 0, 0, 1]), now);
            ignore((
                w.check(CLIENT, T, now),
                w.station("ap0", CLIENT, 100, now),
                w.wired("ap0", CLIENT, now),
            ));
            now = now + [Dur::millis(7), Dur::secs(11), Dur::secs(-3), Dur(i64::MAX / 3)][f.len() % 4];
            for filter in [FILTER, ADDRESS_FILTER] {
                ignore(run_filter(filter, f, i % 2 == 0));
            }
        }
        w.lost("ap0");
        w.clean(now);
        ignore(w.check(CLIENT, T, now));
        assert!(w.clients().0.len() <= MAX_CLIENTS);
    });
}
