// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{actions::valid_mac, rrm::primary_freq, scan::freq_channel, Bss};
use crate::{Neighbor, Radio, RoamingPeers, ScanResult, Snapshot};
use base::Time;
use base::{
    clock::HOUR,
    net::{mac_string, parse_mac},
    Dur,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

impl RoamingPeers {
    /// Append a bounded set of untrusted observations. Even a configured
    /// peer without a frequency reserves its BSSID.
    pub fn report(
        &self,
        s: &Snapshot,
        v: &Radio,
        band: &str,
        results: &BTreeMap<String, ScanResult>,
        now: Time,
    ) -> Vec<Neighbor> {
        let mut nb = self.neighbors(s, &v.ssid, &v.iface);
        if results.is_empty() || !(1..=32).contains(&v.ssid.len()) {
            return nb;
        }
        // U7PG2 budgets the two scanned bands separately.
        let limit = match band {
            "ng" => 2,
            "na" => 3,
            _ => return nb,
        };
        let mut seen = BTreeSet::new();
        for r in &s.radios {
            seen.insert(r.bssid.to_lowercase());
            seen.extend(r.vaps.iter().map(|v| v.bssid.to_lowercase()));
        }
        seen.extend(self.0.iter().filter_map(|p| parse_mac(&p.bssid).map(|mac| mac_string(&mac))));
        for target in ["ng", "na"] {
            if band == "na" && target == "ng" {
                continue;
            }
            let Some(res) = results.get(target) else { continue };
            let mut best: Vec<&Bss> = Vec::with_capacity(limit);
            for b in &res.bss {
                if b.ssid != v.ssid
                    || !b.ess
                    || !(-127..0).contains(&b.signal)
                    || !valid_mac(&b.bssid)
                    || seen.contains(&b.bssid)
                    || !scan_channel(b, target)
                    || !scan_security(&v.encryption, b)
                {
                    continue;
                }
                let at = if b.seen.is_zero() { res.time } else { b.seen };
                let age = now.since(at);
                if !(Dur::ZERO..HOUR).contains(&age) || !(-1..(HOUR - age).as_millis()).contains(&b.age_ms) {
                    continue;
                }
                // Retain only the top few, even on a crowded channel.
                let i = best
                    .partition_point(|a| a.signal > b.signal || a.signal == b.signal && a.bssid < b.bssid);
                if i < limit {
                    best.insert(i, b);
                    best.truncate(limit);
                }
            }
            for b in best {
                if seen.insert(b.bssid.clone()) {
                    nb.push(Neighbor {
                        bssid: b.bssid.clone(),
                        ssid: v.ssid.clone(),
                        freq: b.freq,
                        channel: b.channel,
                        band: target.into(),
                        observed: true,
                        ..Neighbor::default()
                    });
                }
            }
        }
        nb
    }
}

fn scan_channel(b: &Bss, band: &str) -> bool {
    let ch = b.channel;
    if !primary_freq(b.freq) || ch != freq_channel(b.freq) {
        return false;
    }
    if band == "ng" {
        return b.freq < 3000 && (1..=13).contains(&ch);
    }
    b.freq >= 5000 && (ch <= 144 && ch % 4 == 0 || ch >= 149 && ch % 4 == 1)
}

// A PSK-only BSS cannot serve a transition WLAN's SAE stations.
fn scan_security(auth: &str, b: &Bss) -> bool {
    let has = |k: &str| b.akms.iter().any(|a| a == k);
    match auth {
        "open" => b.security == "open" && b.akms.is_empty(),
        "802.1x" | "eap" => b.security == "wpaeap" && b.ccmp && has("802.1X"),
        "psk" | "sae" | "psk+sae" | "sae+psk" => {
            b.security == "wpapsk"
                && b.ccmp
                && auth.contains("psk") == has("PSK")
                && auth.contains("sae") == has("SAE")
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "rrm_scan_tests.rs"]
mod tests;
