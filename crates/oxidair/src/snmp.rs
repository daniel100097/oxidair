// SPDX-License-Identifier: GPL-2.0-or-later

use crate::active::{read_file, text};
use crate::daemon::Daemon;
use base::{clock, log, Dur, Time};
use openwrt::Client;
use translate::parse_cfg;

impl Daemon {
    /// A management-only reply can advance cfgversion before the full settings
    /// arrive. Also retry a failed removal on ordinary informs, even on a noop.
    pub(crate) fn check_snmp(&mut self, ap: &Client, saved: bool) {
        let due = !self.snmp_retry_at.is_zero() && !clock::now().before(self.snmp_retry_at);
        if saved || due {
            self.sync_snmp(ap);
        }
    }

    /// The controller's snmp.* -> snmpd (crates/openwrt/src/snmp.rs).
    pub(crate) fn sync_snmp(&mut self, ap: &Client) {
        let later = clock::now() + Dur::secs(30);
        if !self.snmp_retry_at.is_zero() {
            self.snmp_retry_at = later;
        }
        let Ok(b) = read_file(&self.core.cfg_path()) else { return };
        let conf = openwrt::snmp_config(&parse_cfg(&text(b))).unwrap_or_else(|e| {
            // A previous community must not stay active after an invalid update.
            log!("SNMP: {e}, disabling managed SNMP");
            String::new()
        });
        let (changed, done) = ap.sync_snmp(&conf);
        self.snmp_retry_at = if done.is_err() && conf.is_empty() { later } else { Time::ZERO };
        match done {
            Err(e) => log!("SNMP: {e}"),
            Ok(()) if changed && !conf.is_empty() => log!("SNMP: agent configured (snmpd)"),
            Ok(()) if changed => log!("SNMP: off"),
            Ok(()) => {}
        }
    }
}

#[cfg(test)]
#[path = "snmp_tests.rs"]
mod tests;
