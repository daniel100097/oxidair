// SPDX-License-Identifier: GPL-2.0-or-later

use crate::scan::Scanner;
use base::clock::{MINUTE, SECOND};
use base::{clock, ignore, log, Dur, Time};
use openwrt::{pick_channel, Client};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use translate::AutoChannel;

// A radio on "auto" that hostapd's channel selection leaves without a
// channel gets one from the daemon: see crates/openwrt/src/acs.rs.

/// How long a radio must stay without a channel before the daemon chooses
/// one. A radio is in that state for some seconds every time it starts.
const ACS_WAIT: Dur = MINUTE;

#[derive(Default)]
pub(crate) struct Acs {
    /// by UCI wifi-device; kept in the state directory
    pub picks: BTreeMap<String, AutoChannel>,
    pub path: PathBuf,
    /// first look that found the radio without a channel
    since: BTreeMap<String, Time>,
    /// "no channel fits" already logged
    none: BTreeSet<String>,
    /// An apply is being tried again with a channel from the daemon
    /// (`Daemon::sync_ap`), so a second failure is not tried a third time.
    pub retry: bool,
}

impl Acs {
    pub(crate) fn load(&mut self, path: &Path) {
        self.path = path.into();
        if let Some(picks) = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            self.picks = picks;
        }
    }

    /// Looks for radios whose automatic channel selection has failed and
    /// chooses a channel for those that stayed that way since an earlier look.
    /// It returns true when it chose one, so the caller plans again.
    pub(crate) fn check(&mut self, ap: &Client, scans: &Scanner) -> bool {
        self.pick(ap, scans, ACS_WAIT)
    }

    /// `check` with the time a radio must have been without a channel; 0 =
    /// choose at once (after an apply whose health check has already waited).
    pub(crate) fn pick(&mut self, ap: &Client, scans: &Scanner, wait: Dur) -> bool {
        let Ok(fails) = ap.acs_failures() else { return false };
        let (now, mut chosen) = (clock::now(), false);
        for f in &fails {
            let seen = self.since.contains_key(&f.section);
            let first = *self.since.entry(f.section.clone()).or_insert(now);
            if !seen && wait > Dur::ZERO {
                continue;
            }
            let without = now.since(first);
            if without < wait {
                continue;
            }
            let (radio, long) = (format!("{} ({}, {})", f.section, f.band, f.ht_mode), without.round(SECOND));
            let channel = pick_channel(f, &scans.bss_per_channel());
            if channel == 0 {
                if self.none.insert(f.section.clone()) {
                    log!("AUTO CHANNEL: {radio} has been without a channel for {long} (hostapd's channel selection failed) and no channel fits that width without radar detection: left as it is");
                }
                continue;
            }
            log!("AUTO CHANNEL: {radio} has been without a channel for {long} (hostapd's channel selection failed): the daemon takes channel {channel} for it");
            self.picks.insert(f.section.clone(), AutoChannel { channel, htmode: f.ht_mode.clone() });
            self.since.remove(&f.section);
            chosen = true;
        }
        let Acs { since, none, .. } = self;
        since.retain(|sec, _| {
            let failing = fails.iter().any(|f| f.section == *sec);
            if !failing {
                none.remove(sec);
            }
            failing
        });
        if chosen && !self.path.as_os_str().is_empty() {
            self.save();
        }
        chosen
    }

    fn save(&self) {
        let Ok(json) = serde_json::to_string(&self.picks) else { return };
        ignore(device::write_file_atomic(&self.path, base::json::escape(&json).as_bytes(), 0o600));
    }
}
