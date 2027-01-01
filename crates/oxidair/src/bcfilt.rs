// SPDX-License-Identifier: GPL-2.0-or-later

use crate::traffic::PolicyRetry;
use base::{clock, log, Dur, Time};
use openwrt::{Client, Snapshot};
use std::collections::BTreeMap;
use translate::{BroadcastFilter, WLANKey};

/// Reuse the AP snapshots and link checks for rate limits. A scheduled
/// WLAN can reappear with another interface index between informs.
#[derive(Clone, Default)]
pub(crate) struct BroadcastState {
    pub retry: PolicyRetry,
    pub policy: BTreeMap<WLANKey, BroadcastFilter>,
    /// What the kernel has. None = not known: An earlier daemon can have left a table
    pub last: Option<String>,
    pub applied: Time,
}

impl BroadcastState {
    pub(crate) fn reconcile(&mut self, ap: &Client, s: Option<&Snapshot>) {
        let mut rules = String::new();
        if !self.policy.is_empty() {
            let Some(s) = s else { return };
            rules = match s.broadcast_rules(&self.policy) {
                Ok(rules) => rules,
                Err(e) => {
                    if !self.retry.wait_for(&e.to_string()) && self.retry.failed() {
                        log!("Broadcast control: {e}");
                    }
                    return;
                }
            };
        }
        if self.retry.wait_for(&rules) {
            return;
        }
        if self.last.as_ref() == Some(&rules)
            && (rules.is_empty() || clock::since(self.applied) < Dur::secs(5 * 60))
        {
            return;
        }
        let done = if rules.is_empty() {
            ap.run("if nft list table bridge unifi_bcfilt >/dev/null 2>&1; then nft delete table bridge unifi_bcfilt; fi")
        } else {
            ap.run_stdin("nft -f -", rules.as_bytes())
        };
        if let Err(e) = done {
            if self.retry.failed() {
                log!("Broadcast control unavailable: {e}. Check kmod-nft-bridge, retrying automatically");
            }
            return;
        }
        self.retry = PolicyRetry::default();
        (self.last, self.applied) = (Some(rules), clock::now());
    }
}

#[cfg(test)]
#[path = "bcfilt_tests.rs"]
mod tests;
