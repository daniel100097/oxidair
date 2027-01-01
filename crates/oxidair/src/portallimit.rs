// SPDX-License-Identifier: GPL-2.0-or-later

//! The portal cookie has no integrity check (the format is the controller's),
//! so the number of wrong cookies the daemon looks at is limited. A guest
//! makes one request, with a valid cookie, and its try is given back: Only
//! refused ones count. The same wrong cookie again (a page loaded again) is no
//! new guess and does not count either.
//!
//! Every source (the guest's MAC, or its address when the AP has no MAC for
//! it) has `PORTAL_TRIES` refused requests per `PORTAL_WINDOW`. After that it is
//! locked out until the window ends. Over all sources the first try of a
//! source and its later tries draw on two separate budgets. Someone with a few
//! sources uses up the second one only, and another guest still gets a first
//! try. The first budget runs out with more than `PORTAL_FIRST_BURST` new sources
//! at once, and stays out with more than one per `PORTAL_FIRST_EVERY` after that.

use base::clock::{MINUTE, SECOND};
use base::{log, Dur, Time};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Display;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

pub(crate) const PORTAL_TRIES: u32 = 5;
pub(crate) const PORTAL_WINDOW: Dur = Dur(15 * MINUTE.0);

pub(crate) const PORTAL_FIRST_BURST: u32 = 300;
pub(crate) const PORTAL_FIRST_EVERY: Dur = Dur(3 * SECOND.0);
pub(crate) const PORTAL_AGAIN_BURST: u32 = 20;
pub(crate) const PORTAL_AGAIN_EVERY: Dur = Dur(10 * SECOND.0);

pub(crate) const PORTAL_LOG_BURST: u32 = 5;
pub(crate) const PORTAL_LOG_EVERY: Dur = MINUTE;

/// A token bucket: Burst at once, then one per `every`.
struct Budget {
    burst: f64,
    left: f64,
    every: Dur,
    last: Time,
}

impl Budget {
    fn new(burst: u32, every: Dur) -> Budget {
        Budget { burst: burst.into(), left: burst.into(), every, last: Time::ZERO }
    }

    fn take(&mut self, now: Time) -> bool {
        if !self.last.is_zero() {
            let back = now.since(self.last).seconds() / self.every.seconds();
            self.left = self.burst.min(self.left + back.max(0.0));
        }
        self.last = now;
        if self.left < 1.0 {
            return false;
        }
        self.left -= 1.0;
        true
    }

    fn give_back(&mut self) {
        self.left = self.burst.min(self.left + 1.0);
    }
}

struct Refusals {
    n: u32,
    since: Time,
    /// of the last cookie that was looked at and refused
    last: Option<CookieSum>,
}

/// Stands for a cookie. The limiter never keeps the cookie itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CookieSum([u8; 32]);

pub(crate) fn sum_cookie(ec: &[u8]) -> CookieSum {
    CookieSum(Sha256::digest(ec).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Take {
    Refused,
    /// The cookie of the last refusal once more.
    Again,
    /// It counts as refused until `give_back` is called.
    Counted,
}

/// Limits refused portal callbacks and their log lines. A source gets an entry
/// only with a token of the first budget and loses it after `PORTAL_WINDOW`, so
/// there are never more than about 600 entries.
pub(crate) struct PortalLimit(Mutex<Limits>);

struct Limits {
    sources: HashMap<String, Refusals>,
    first: Budget,
    again: Budget,
    logs: Budget,
    unlogged: u64,
}

impl PortalLimit {
    pub(crate) fn new() -> PortalLimit {
        PortalLimit(Mutex::new(Limits {
            sources: HashMap::new(),
            first: Budget::new(PORTAL_FIRST_BURST, PORTAL_FIRST_EVERY),
            again: Budget::new(PORTAL_AGAIN_BURST, PORTAL_AGAIN_EVERY),
            logs: Budget::new(PORTAL_LOG_BURST, PORTAL_LOG_EVERY),
            unlogged: 0,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Limits> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks to look at a cookie.
    pub(crate) fn take(&self, src: &str, sum: CookieSum, now: Time) -> Take {
        let mut guard = self.lock();
        let l = &mut *guard;
        l.sources.retain(|_, s| now.since(s.since) < PORTAL_WINDOW);
        let Some(s) = l.sources.get_mut(src) else {
            if !l.first.take(now) {
                return Take::Refused;
            }
            l.sources.insert(src.into(), Refusals { n: 1, since: now, last: None });
            return Take::Counted;
        };
        if s.n >= PORTAL_TRIES {
            return Take::Refused;
        }
        if s.last == Some(sum) {
            return Take::Again;
        }
        if !l.again.take(now) {
            return Take::Refused;
        }
        s.n = s.n.saturating_add(1);
        Take::Counted
    }

    /// Notes a cookie that was looked at and refused. One refused unread
    /// must not get here: Its repeat would be a free guess.
    pub(crate) fn refused(&self, src: &str, sum: CookieSum) {
        if let Some(s) = self.lock().sources.get_mut(src) {
            s.last = Some(sum);
        }
    }

    /// Returns the counted try of a valid cookie. Earlier refused ones stay
    /// counted, so a valid cookie does not buy new tries.
    pub(crate) fn give_back(&self, src: &str) {
        let mut guard = self.lock();
        let l = &mut *guard;
        let Some(s) = l.sources.get_mut(src) else { return };
        s.n = s.n.saturating_sub(1);
        if s.n > 0 {
            l.again.give_back();
            return;
        }
        l.sources.remove(src);
        l.first.give_back();
    }

    /// Logs a refusal, at most `PORTAL_LOG_BURST` at once and then one per
    /// `PORTAL_LOG_EVERY`.
    pub(crate) fn log_refused(&self, from: IpAddr, why: impl Display, now: Time) {
        let mut l = self.lock();
        if !l.logs.take(now) {
            l.unlogged = l.unlogged.saturating_add(1);
            return;
        }
        log!("PORTAL: redirect from {from} refused: {why} ({} more not logged)", l.unlogged);
        l.unlogged = 0;
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::arithmetic_side_effects, reason = "tests")]

    use super::*;
    use base::clock::HOUR;

    const START: Time = Time::unix(1_000_000);

    /// Every try has a new cookie.
    struct Tries(PortalLimit, u32);
    impl Tries {
        fn new() -> Tries {
            Tries(PortalLimit::new(), 0)
        }
        fn take(&mut self, src: u32, at: Time) -> bool {
            self.1 += 1;
            self.0.take(&source(src), sum_cookie(self.1.to_string().as_bytes()), at) != Take::Refused
        }
        fn give_back(&self, src: u32) {
            self.0.give_back(&source(src));
        }
    }
    fn source(i: u32) -> String {
        format!("source {i}")
    }

    #[test]
    fn window() {
        let mut l = Tries::new();
        for i in 0..PORTAL_TRIES {
            assert!(l.take(1, START), "try {i} refused");
        }
        assert!(!l.take(1, START + PORTAL_WINDOW - SECOND), "not locked out");
        assert!(l.take(1, START + PORTAL_WINDOW), "still locked out after the window");
    }

    #[test]
    fn a_valid_cookie_buys_no_tries() {
        let mut l = Tries::new();
        let mut n = 0;
        for _ in 0..50 {
            n += u32::from(l.take(1, START));
            if l.take(1, START) {
                l.give_back(1);
            }
        }
        assert_eq!(n, PORTAL_TRIES);
    }

    #[test]
    fn same_cookie() {
        let (l, a, b) = (PortalLimit::new(), sum_cookie(b"a"), sum_cookie(b"b"));
        let check = |sum, want| assert_eq!(l.take("s", sum, START), want);
        check(a, Take::Counted);
        l.refused("s", a);
        for _ in 0..2 * PORTAL_AGAIN_BURST {
            check(a, Take::Again);
        }
        check(b, Take::Counted); // another one counts
        l.refused("s", b);
        while l.lock().again.take(START) {}
        check(a, Take::Refused); // refused unread, so its repeat is no known cookie
        check(a, Take::Refused);
        check(b, Take::Again);
        l.lock().sources.get_mut("s").unwrap().n = PORTAL_TRIES;
        check(b, Take::Refused); // locked out
    }

    /// Further tries of all sources share one budget. It leaves the first
    /// tries alone, comes back over time and is not used up by valid cookies.
    #[test]
    fn further_tries() {
        let mut l = Tries::new();
        fn again(l: &mut Tries, from: u32, n: u32, at: Time) -> u32 {
            (from..from + n).map(|i| u32::from(l.take(i, at))).sum()
        }
        const N: u32 = 2 * PORTAL_AGAIN_BURST;
        assert_eq!(again(&mut l, 0, N, START), N, "first tries");
        for _ in 0..N {
            assert!(l.take(0, START), "a valid cookie used up the further tries");
            l.give_back(0);
        }
        assert_eq!(again(&mut l, 0, N, START), PORTAL_AGAIN_BURST, "further tries at once");
        assert_eq!(again(&mut l, N, N, START), N, "first tries after the further ones ran out");
        assert_eq!(again(&mut l, N, N, START + PORTAL_AGAIN_EVERY * 3), 3, "further tries came back");
    }

    /// A whole /24 that never stops does not take a new guest's first try.
    #[test]
    fn one_subnet_cannot_lock_out_others() {
        let mut l = Tries::new();
        for s in 0..3600u32 {
            let at = START + Dur::secs(s.into());
            for i in 0..4 {
                l.take((s * 4 + i) % 253, at);
            }
            if s % 10 == 0 {
                assert!(l.take(5000, at), "a guest was refused after {s} s");
                l.give_back(5000);
            }
        }
    }

    #[test]
    fn bounded() {
        let mut l = Tries::new();
        let limit = i64::from(PORTAL_FIRST_BURST) + PORTAL_WINDOW.0 / PORTAL_FIRST_EVERY.0 + 1;
        let mut looked = 0;
        for i in 0..200_000u32 {
            // an hour of new sources
            looked += i64::from(l.take(i, START + Dur::millis(18) * i.into()));
            assert!(i64::try_from(l.0.lock().sources.len()).unwrap() <= limit);
        }
        assert!(
            looked <= i64::from(PORTAL_FIRST_BURST) + HOUR.0 / PORTAL_FIRST_EVERY.0 + 1,
            "{looked} tries in an hour"
        );
    }

    #[test]
    fn log_lines() {
        let l = PortalLimit::new();
        let from = "192.0.2.1".parse().unwrap();
        let ((), out) = log::capture(|| {
            for _ in 0..1000 {
                l.log_refused(from, "test", START);
            }
            l.log_refused(from, "test", START + PORTAL_LOG_EVERY);
        });
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 6, "{PORTAL_LOG_BURST} at once, then one");
        assert_eq!(
            lines.last(),
            Some(&"PORTAL: redirect from 192.0.2.1 refused: test (995 more not logged)")
        );
    }
}
