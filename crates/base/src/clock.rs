// SPDX-License-Identifier: GPL-2.0-or-later

//! Points in time and durations. A time taken with `now` also has a reading of
//! the monotonic clock, and differences use it: Setting the wall clock does not
//! change them.

use std::cell::Cell;
use std::fmt;
use std::ops::{Add, AddAssign, Div, Mul, Neg, Sub, SubAssign};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A signed length of time in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dur(pub i64);

pub const MILLISECOND: Dur = Dur(1_000_000);
pub const SECOND: Dur = Dur(1_000_000_000);
pub const MINUTE: Dur = Dur::secs(60);
pub const HOUR: Dur = Dur::secs(3600);

impl Dur {
    pub const ZERO: Dur = Dur(0);
    pub const fn secs(n: i64) -> Dur {
        Dur(n.saturating_mul(SECOND.0))
    }
    pub const fn millis(n: i64) -> Dur {
        Dur(n.saturating_mul(MILLISECOND.0))
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "for reports: 2^53 ns are 104 days, then the last digits go"
    )]
    pub fn seconds(self) -> f64 {
        self.0 as f64 / 1e9
    }
    pub const fn as_secs(self) -> i64 {
        self.0 / 1_000_000_000
    }
    pub const fn as_millis(self) -> i64 {
        self.0 / 1_000_000
    }
    /// For the standard library. Less than nothing is nothing.
    pub fn std(self) -> Duration {
        Duration::from_nanos(u64::try_from(self.0).unwrap_or(0))
    }
    pub fn round(self, to: Dur) -> Dur {
        if to.0 <= 0 {
            return self;
        }
        let half = to.0 / 2;
        let up = self.0.saturating_add(if self.0 < 0 { half.saturating_neg() } else { half });
        Dur(up.saturating_sub(up.checked_rem(to.0).unwrap_or(0)))
    }
}
impl From<Duration> for Dur {
    fn from(d: Duration) -> Dur {
        Dur(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
    }
}
impl Add for Dur {
    type Output = Dur;
    fn add(self, o: Dur) -> Dur {
        Dur(self.0.saturating_add(o.0))
    }
}
impl Sub for Dur {
    type Output = Dur;
    fn sub(self, o: Dur) -> Dur {
        Dur(self.0.saturating_sub(o.0))
    }
}
impl AddAssign for Dur {
    fn add_assign(&mut self, o: Dur) {
        *self = *self + o;
    }
}
impl SubAssign for Dur {
    fn sub_assign(&mut self, o: Dur) {
        *self = *self - o;
    }
}
impl Neg for Dur {
    type Output = Dur;
    fn neg(self) -> Dur {
        Dur(self.0.saturating_neg())
    }
}
impl Mul<i64> for Dur {
    type Output = Dur;
    fn mul(self, n: i64) -> Dur {
        Dur(self.0.saturating_mul(n))
    }
}
impl Div<i64> for Dur {
    type Output = Dur;
    fn div(self, n: i64) -> Dur {
        Dur(self.0.checked_div(n).unwrap_or(0))
    }
}

/// `1h2m3s`, `1.5s`, `20ms`, `0s`.
impl fmt::Display for Dur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SEC: u64 = 1_000_000_000;
        let n = self.0.unsigned_abs();
        if self.0 < 0 {
            f.write_str("-")?;
        }
        match n {
            0 => f.write_str("0s"),
            1..1_000 => write!(f, "{n}ns"),
            1_000..1_000_000 => write!(f, "{}µs", decimal(n / 1_000, n % 1_000, 3)),
            1_000_000..SEC => write!(f, "{}ms", decimal(n / 1_000_000, n % 1_000_000, 6)),
            _ => {
                let (secs, frac) = (n / SEC, n % SEC);
                let (hours, minutes) = (secs / 3600, secs / 60 % 60);
                if hours > 0 {
                    write!(f, "{hours}h")?;
                }
                if secs >= 60 {
                    write!(f, "{minutes}m")?;
                }
                write!(f, "{}s", decimal(secs % 60, frac, 9))
            }
        }
    }
}

/// `whole.frac` with `frac` of so many digits, without zeros at the end.
fn decimal(whole: u64, frac: u64, digits: usize) -> String {
    if frac == 0 {
        return whole.to_string();
    }
    format!("{whole}.{}", format!("{frac:0digits$}").trim_end_matches('0'))
}

/// A point in time. `Time::ZERO` means "never".
#[derive(Clone, Copy, Debug)]
pub struct Time {
    wall: i64,         // ns since 1970, i64::MIN = zero time
    mono: Option<i64>, // ns since the start of the program
}

/// As `same`: two readings of this program compare by the monotonic clock.
impl PartialEq for Time {
    fn eq(&self, o: &Time) -> bool {
        self.same(*o)
    }
}
impl PartialOrd for Time {
    fn partial_cmp(&self, o: &Time) -> Option<std::cmp::Ordering> {
        Some(self.order(*o))
    }
}

impl Default for Time {
    fn default() -> Self {
        Time::ZERO
    }
}

impl Time {
    pub const ZERO: Time = Time { wall: i64::MIN, mono: None };
    pub const fn unix(secs: i64) -> Time {
        Time { wall: secs.saturating_mul(SECOND.0), mono: None }
    }
    pub const fn unix_milli(ms: i64) -> Time {
        Time { wall: ms.saturating_mul(MILLISECOND.0), mono: None }
    }
    pub fn is_zero(self) -> bool {
        self.wall == i64::MIN
    }
    pub fn as_unix(self) -> i64 {
        self.wall.div_euclid(SECOND.0)
    }
    pub fn as_unix_milli(self) -> i64 {
        self.wall.div_euclid(MILLISECOND.0)
    }
    /// The time from `o` to this one.
    pub fn since(self, o: Time) -> Dur {
        match (self.mono, o.mono) {
            (Some(a), Some(b)) => Dur(a.saturating_sub(b)),
            _ => Dur(self.wall.saturating_sub(o.wall)),
        }
    }
    pub fn before(self, o: Time) -> bool {
        self.order(o).is_lt()
    }
    pub fn after(self, o: Time) -> bool {
        self.order(o).is_gt()
    }
    pub fn same(self, o: Time) -> bool {
        self.order(o).is_eq()
    }
    /// Without the monotonic reading.
    pub fn wall(self) -> Time {
        Time { mono: None, ..self }
    }
    pub fn earlier(self, o: Time) -> Time {
        if o.before(self) {
            o
        } else {
            self
        }
    }
    fn order(self, o: Time) -> std::cmp::Ordering {
        match (self.mono, o.mono) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => self.wall.cmp(&o.wall),
        }
    }
    /// strftime in the zone of the router.
    pub fn local(self, format: &str) -> String {
        self.strftime(format, false)
    }
    pub fn utc(self, format: &str) -> String {
        self.strftime(format, true)
    }
    #[expect(unsafe_code, reason = "the C library knows the time zone")]
    fn strftime(self, format: &str, utc: bool) -> String {
        let Ok(format) = std::ffi::CString::new(format) else { return String::new() };
        let mut buf = [0u8; 128];
        // 32-bit routers have a 32-bit time_t in this interface: it ends in 2038.
        let secs = libc::time_t::try_from(self.as_unix()).unwrap_or(libc::time_t::MAX);
        // SAFETY: tm is plain numbers and a pointer, for which zero is valid.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if utc {
            // SAFETY: both point to live values of the right type.
            unsafe { libc::gmtime_r(&raw const secs, &raw mut tm) };
        } else {
            // SAFETY: as above.
            unsafe { libc::localtime_r(&raw const secs, &raw mut tm) };
        }
        // SAFETY: buf is as long as told, format ends with a zero byte, tm is filled.
        let n = unsafe { libc::strftime(buf.as_mut_ptr().cast(), buf.len(), format.as_ptr(), &raw const tm) };
        String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned()
    }
}
impl Add<Dur> for Time {
    type Output = Time;
    fn add(self, d: Dur) -> Time {
        if self.is_zero() {
            return self;
        }
        Time { wall: self.wall.saturating_add(d.0), mono: self.mono.map(|m| m.saturating_add(d.0)) }
    }
}
impl Sub<Dur> for Time {
    type Output = Time;
    fn sub(self, d: Dur) -> Time {
        self.add(Dur(d.0.saturating_neg()))
    }
}

thread_local! {
    static FROZEN: Cell<Option<Time>> = const { Cell::new(None) };
}

fn start() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

/// The time now, or the simulated one of a test.
pub fn now() -> Time {
    if let Some(t) = FROZEN.get() {
        return t;
    }
    let wall = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => Dur::from(d).0,
        Err(e) => Dur::from(e.duration()).0.saturating_neg(),
    };
    // One second ahead, so that the first reading is not 0.
    Time { wall, mono: Some(SECOND.0.saturating_add(Dur::from(start().elapsed()).0)) }
}
pub fn since(t: Time) -> Dur {
    now().since(t)
}
/// Sleeps, or moves the simulated clock of a test.
pub fn sleep(d: Dur) {
    match FROZEN.get() {
        Some(t) => FROZEN.set(Some(t + d)),
        None => std::thread::sleep(d.std()),
    }
}

/// A simulated clock for the thread of a test. It ends with the guard.
pub struct Frozen(());

pub fn freeze(at: Time) -> Frozen {
    FROZEN.set(Some(at));
    Frozen(())
}
impl Frozen {
    pub fn set(&self, at: Time) {
        FROZEN.set(Some(at));
    }
    pub fn advance(&self, d: Dur) {
        FROZEN.set(FROZEN.get().map(|t| t + d));
    }
}
impl Drop for Frozen {
    fn drop(&mut self) {
        FROZEN.set(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_as_text() {
        for (d, s) in [
            (Dur(0), "0s"),
            (Dur(1), "1ns"),
            (Dur(1_100), "1.1µs"),
            (Dur::millis(20), "20ms"),
            (Dur(2_200_000), "2.2ms"),
            (Dur::secs(3) + Dur::millis(300), "3.3s"),
            (Dur::secs(65), "1m5s"),
            (Dur::secs(4 * 60) + Dur::millis(5_001), "4m5.001s"),
            (Dur::secs(5 * 3600 + 6 * 60 + 7), "5h6m7s"),
            (Dur::secs(3600), "1h0m0s"),
            (-Dur::secs(90), "-1m30s"),
        ] {
            assert_eq!(d.to_string(), s);
        }
        assert_eq!(Dur::millis(1499).round(SECOND), SECOND);
        assert_eq!(Dur::millis(1500).round(SECOND), Dur::secs(2));
    }

    #[test]
    fn a_frozen_clock() {
        let t = Time::unix(1_800_000_000);
        let c = freeze(t);
        assert_eq!(now().as_unix(), 1_800_000_000);
        sleep(SECOND);
        c.advance(MINUTE);
        assert_eq!(since(t), Dur::secs(61));
        assert_eq!(t.utc("%Y-%m-%d %H:%M:%S"), "2027-01-15 08:00:00");
        drop(c);
        let a = now();
        assert!(!now().before(a) && Time::ZERO.is_zero() && Time::ZERO.before(a));
    }
}
