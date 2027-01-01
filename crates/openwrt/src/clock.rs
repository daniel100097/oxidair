// SPDX-License-Identifier: GPL-2.0-or-later

//! The AP's clock against the controller's.

use crate::client::Client;
use base::clock::{MINUTE, SECOND};
use base::{err, quote, Dur, Result, Time};

/// How far the AP's clock may be from the controller's before the daemon
/// repairs it. UniFi's roam announcements are dropped when the clocks differ by
/// more than a minute, so this stays well below.
pub const CLOCK_TOLERANCE: Dur = Dur(30 * SECOND.0);

/// The pause between two repairs: OpenWrt's ntpd needs a few seconds to step
/// the clock after a restart.
const CLOCK_RETRY: Dur = Dur(2 * MINUTE.0);

/// Decides how to repair a wrong clock on the AP.
///
/// Why it exists: on an AP that gets its address by DHCP, OpenWrt starts the
/// jailed ntpd before the lease arrives. The jail then holds the empty
/// resolv.conf of that moment for good, ntpd never resolves its servers, and
/// the clock stays where the last shutdown left it. Restarting the service
/// gives it a jail with the real resolv.conf. If that does not help (no NTP
/// server reachable from the AP's network), the controller's own time is
/// set, which is what the AP is compared against anyway.
#[derive(Debug, Default)]
pub struct ClockGuard {
    last: Time,
    tries: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockRepair {
    /// restart the time service
    Restart,
    /// set the clock from the controller's time
    Set,
}

impl ClockGuard {
    /// `offset` is the AP's clock minus the controller's; `now` only measures
    /// the pause between repairs and must come from `clock::now`, whose
    /// monotonic part survives a clock step.
    pub fn next(&mut self, offset: Dur, now: Time) -> Option<ClockRepair> {
        if offset.0.unsigned_abs() <= CLOCK_TOLERANCE.0.unsigned_abs() {
            self.tries = 0;
            return None;
        }
        if self.tries > 0 && now.since(self.last) < CLOCK_RETRY {
            return None;
        }
        self.last = now;
        self.tries = self.tries.saturating_add(1);
        Some(if self.tries == 1 { ClockRepair::Restart } else { ClockRepair::Set })
    }
}

impl Client {
    /// The AP's own time. A daemon running on the AP reads its own clock; only
    /// a daemon on another machine asks the AP.
    pub fn clock(&self) -> Result<Time> {
        if self.is_local() {
            return Ok(base::clock::now());
        }
        let out = self.run("date +%s")?;
        let secs = String::from_utf8_lossy(&out).trim().parse();
        secs.map(Time::unix).map_err(|_| err!("date +%s: {}", quote(&out)))
    }

    /// Restarts OpenWrt's ntpd.
    pub fn restart_time_service(&self) -> Result<()> {
        self.run("/etc/init.d/sysntpd restart")?;
        Ok(())
    }

    pub fn set_clock(&self, t: Time) -> Result<()> {
        self.run(&format!("date -u -s @{} >/dev/null", t.as_unix()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_guard() {
        let now = base::clock::now();
        let mut g = ClockGuard::default();
        assert_eq!(g.next(Dur::secs(20), now), None, "within tolerance");
        assert_eq!(g.next(-MINUTE * 49, now), Some(ClockRepair::Restart), "first repair");
        assert_eq!(g.next(-MINUTE * 49, now + Dur::secs(30)), None, "ntpd gets time to step the clock");
        assert_eq!(g.next(-MINUTE * 49, now + CLOCK_RETRY), Some(ClockRepair::Set), "restart did not help");
        assert_eq!(g.next(SECOND, now + CLOCK_RETRY + MINUTE), None, "repaired");
        // wrong again later (next boot of the jail problem): start over
        assert_eq!(g.next(MINUTE * 5, now + MINUTE * 60), Some(ClockRepair::Restart));
    }

    #[test]
    fn asks_the_ap() {
        let cl = Client::func(|cmd, _| match cmd {
            "date +%s" => Ok(b"1800000000\n".to_vec()),
            _ => Err(err!("{cmd}").into()),
        });
        assert_eq!(cl.clock().unwrap().as_unix(), 1_800_000_000);
        assert_eq!(cl.set_clock(Time::unix(5)).unwrap_err().to_string(), "date -u -s @5 >/dev/null");
        assert_eq!(
            Client::func(|_, _| Ok(b"x\n".to_vec())).clock().unwrap_err().to_string(),
            "date +%s: \"x\\n\""
        );
    }
}
