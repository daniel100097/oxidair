// SPDX-License-Identifier: GPL-2.0-or-later

//! Clients with a weak signal: the minimum RSSI and the Roaming Assistant.

use base::{clock, log, Dur, StrMap, Time};
use openwrt::{Client, RoamAssist, Snapshot};
use std::collections::{BTreeMap, BTreeSet};
use translate::{parse_cfg, Cfg};

const LOW_RSSI_FOR: Dur = Dur::secs(30);

#[derive(Default)]
pub(crate) struct SignalRules {
    /// BSSID and MAC -> first reading below the minimum
    pub low_rssi: BTreeMap<String, Time>,
    pub roam: RoamAssist,
    roam_err: String,
}

impl SignalRules {
    /// Sends clients with a weak signal away. Only what was read just now
    /// counts: After a failed reading the times begin again. Log-only mode
    /// sends nobody. `settings` are those that are on the air.
    pub(crate) fn signal_rules(&mut self, ap: &Client, s: Option<&Snapshot>, settings: &str, act: bool) {
        if !act {
            self.low_rssi.clear();
            self.roam = RoamAssist::default();
            return;
        }
        let Some(s) = s else { return };
        let cfg = parse_cfg(settings);
        self.min_rssi_kick(ap, s, &cfg);
        self.roam_assist(ap, s, &cfg);
    }

    /// UniFi minimum RSSI also drops connected clients that stay below it
    /// (hostapd's rssi_reject_assoc_rssi only refuses new ones): below the
    /// radio's minimum on every reading for 30 s -> disconnect.
    fn min_rssi_kick(&mut self, ap: &Client, s: &Snapshot, c: &Cfg) {
        let mut min: BTreeMap<&str, i64> = BTreeMap::new();
        for i in 1..=8 {
            let p = format!("stamgr.{i}.");
            if c.s(&format!("{p}minrssi.status")) != "true" {
                continue;
            }
            let Some(v) = c.s(&format!("{p}minrssi.rssi")).parse::<i64>().ok().filter(|v| *v != 0) else {
                continue;
            };
            min.insert(c.s(&format!("{p}radio")), if v > 0 { v.saturating_sub(95) } else { v });
        }
        let mut seen = BTreeSet::new();
        for r in &s.radios {
            let Some(&m) = min.get(r.band.as_str()) else { continue };
            for v in r.vaps.iter().filter(|v| v.mode != "Client") {
                // ("Client" is our own mesh uplink)
                for st in v.stations.iter().filter(|st| st.signal != 0 && st.signal < m) {
                    let k = format!("{} {}", v.bssid, st.mac); // another BSS starts anew
                    seen.insert(k.clone());
                    let since = *self.low_rssi.entry(k.clone()).or_insert_with(clock::now);
                    if clock::since(since) >= LOW_RSSI_FOR {
                        log!("MIN RSSI: {} at {} dBm < {m} on {}: disconnecting", st.mac, st.signal, r.band);
                        if let Err(e) = ap.kick_from(&v.iface, &st.mac) {
                            log!("min rssi kick: {e}");
                        }
                        self.low_rssi.remove(&k);
                    }
                }
            }
        }
        self.low_rssi.retain(|k, _| seen.contains(k));
    }

    /// The WLANs' Roaming Assistant (wireless.N.btm_disassoc.*): a BSS
    /// transition request after five fresh weak readings, at most once a
    /// minute; never a disconnect (crates/openwrt/src/roam.rs).
    fn roam_assist(&mut self, ap: &Client, s: &Snapshot, c: &Cfg) {
        let SignalRules { roam, roam_err, .. } = self;
        let (send, no_wnm) = roam.step(&translate::roam_assist(c), s, clock::now(), |iface: &str| {
            let bi = ap.bss_info(iface);
            let e = bi.as_ref().err().map_or_else(String::new, ToString::to_string);
            if !e.is_empty() && e != *roam_err {
                log!("roaming assistant: {e}");
            }
            *roam_err = e;
            bi
        });
        for r in &no_wnm {
            log!(
                "ROAM ASSIST: {} at {} dBm <= {} on {} ({}): no BSS transition support, left alone",
                r.mac,
                r.signal,
                r.threshold,
                r.iface,
                r.ssid
            );
        }
        for r in &send {
            log!(
                "ROAM ASSIST: {} at {} dBm <= {} on {} ({}): BSS transition request",
                r.mac,
                r.signal,
                r.threshold,
                r.iface,
                r.ssid
            );
            if let Err(e) = ap.bss_transition(r) {
                log!("roaming assistant: {e}");
            }
        }
    }
}

#[cfg(test)]
#[path = "rssi_tests.rs"]
mod tests;
