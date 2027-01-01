// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{collect::sort_vaps, Radio, Snapshot, Survey};
use base::{clock, Dur};
use std::collections::{BTreeMap, BTreeSet};

/// Measured from the last successful observation. Carrying a VAP into a
/// partial report must never renew its lease.
pub const REPORT_GRACE: Dur = clock::MINUTE;

#[derive(Default)]
struct Seen<'a> {
    devices: Option<BTreeSet<&'a str>>,
    ifaces: BTreeSet<&'a str>,
    indices: BTreeSet<i64>,
    bssids: BTreeSet<&'a str>,
}
impl<'a> Seen<'a> {
    fn new(s: &'a Snapshot) -> Self {
        let mut seen = Self {
            devices: s.devices_read.then(|| s.devices.iter().map(String::as_str).collect()),
            ..Default::default()
        };
        for v in s.radios.iter().flat_map(|r| &r.vaps) {
            seen.add(v);
        }
        seen
    }
    fn add(&mut self, v: &'a Radio) {
        self.ifaces.insert(&v.iface);
        self.indices.insert(v.if_index);
        self.bssids.insert(&v.bssid);
    }
    // A WLAN removed from iwinfo is gone immediately. Only one still
    // listed but unreadable is missing.
    fn has_vap(&self, v: &Radio) -> bool {
        self.devices.as_ref().is_some_and(|devs| !devs.contains(v.iface.as_str()))
            || self.ifaces.contains(v.iface.as_str())
            || v.if_index > 0 && self.indices.contains(&v.if_index)
            || !v.bssid.is_empty() && self.bssids.contains(v.bssid.as_str())
    }
}

impl Snapshot {
    /// Retry missing system data and previously readable BSSes. Some
    /// drivers list interfaces that can never be read.
    pub fn partial_report(&self, prev: Option<&Snapshot>) -> bool {
        if !self.uptime_read || !self.devices_read {
            return true;
        }
        let Some(prev) = prev else { return false };
        let seen = Seen::new(self);
        prev.radios.iter().flat_map(|r| &r.vaps).any(|v| !seen.has_vap(v))
    }

    /// Fill gaps in the inform only. Policy and health checks always use
    /// current readings, including successful empty station lists.
    pub fn keep_missing(&mut self, prev: Option<&Snapshot>) {
        let Some(prev) = prev else { return };
        if self.uptime_read && prev.uptime_read && self.uptime < prev.uptime {
            return;
        }
        if !self.uptime_read {
            if self.estimated_boot.is_zero() {
                self.estimated_boot = if prev.estimated_boot.is_zero() {
                    prev.time - Dur::secs(prev.uptime)
                } else {
                    prev.estimated_boot
                };
            }
            self.uptime = self.time.since(self.estimated_boot).as_secs();
        }
        let mut seen = Seen::new(self);
        let mut active: BTreeSet<_> = self
            .radios
            .iter()
            .flat_map(|r| &r.vaps)
            .flat_map(|v| &v.stations)
            .map(|s| s.mac.as_str())
            .collect();
        let mut held = Vec::new();
        for old in &prev.radios {
            for v in &old.vaps {
                if seen.has_vap(v) {
                    continue;
                }
                let last = if v.last_read.is_zero() { prev.time } else { v.last_read };
                if self.time.since(last) >= REPORT_GRACE {
                    continue;
                }
                seen.add(v);
                let mut copy = v.clone();
                copy.last_read = last;
                // A roam observed on a working BSS takes precedence.
                copy.stations.retain(|s| !active.contains(s.mac.as_str()));
                active.extend(v.stations.iter().map(|s| s.mac.as_str()));
                held.push((old, copy));
            }
        }
        let mut sections = BTreeMap::new();
        let mut phys = BTreeMap::new();
        for (i, r) in self.radios.iter().enumerate() {
            sections.entry(r.section.clone()).or_insert(i);
            phys.entry(r.phy.clone()).or_insert(i);
        }
        for (old, v) in held {
            let index = if !old.section.is_empty() {
                sections.get(&old.section)
            } else if !old.phy.is_empty() {
                phys.get(&old.phy)
            } else {
                None
            };
            let index = if let Some(&i) = index {
                i
            } else {
                let i = self.radios.len();
                sections.entry(old.section.clone()).or_insert(i);
                phys.entry(old.phy.clone()).or_insert(i);
                self.radios.push(Radio::default());
                i
            };
            if let Some(r) = self.radios.get_mut(index) {
                if r.vaps.is_empty() {
                    *r = old.header();
                    r.survey = Survey::default();
                }
                r.vaps.push(v);
            }
        }
        for r in &mut self.radios {
            sort_vaps(&mut r.vaps);
        }
        self.sort_radios();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Station;
    use base::Time;
    #[test]
    fn report_grace_and_roam() {
        let mut old = Snapshot {
            time: Time::unix(100),
            uptime: 70,
            uptime_read: true,
            devices_read: true,
            ..Default::default()
        };
        let mut vap = Radio { iface: "wlan0".into(), ..Default::default() };
        vap.stations.push(Station { mac: "02:00:00:00:00:01".into(), ..Default::default() });
        old.radios.push(Radio { phy: "phy0".into(), vaps: vec![vap.clone()], ..Default::default() });
        let mut new = Snapshot {
            time: Time::unix(130),
            devices: vec![vap.iface.clone()],
            devices_read: true,
            ..Default::default()
        };
        assert!(new.partial_report(Some(&old)));
        vap.iface = "wlan1".into();
        new.radios.push(Radio { phy: "phy0".into(), vaps: vec![vap], ..Default::default() });
        new.keep_missing(Some(&old));
        assert_eq!(new.uptime, 100);
        assert_eq!(new.radios[0].vaps[0].stations, Vec::<Station>::new());
        assert_eq!(new.radios[0].vaps[1].stations.len(), 1);
        let mut later = Snapshot {
            time: Time::unix(160),
            devices_read: true,
            devices: vec!["wlan0".into()],
            ..Default::default()
        };
        later.keep_missing(Some(&new));
        assert_eq!(later.radios, Vec::<Radio>::new());
        assert_eq!(later.uptime, 130);
    }
}
