// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    client::sh_quote,
    scan::{channel_freq, first_line, freq_channel},
    Snapshot,
};
use base::{
    bail, json,
    net::{ifname_ok, mac_string, parse_mac},
    quote,
    text::{hex, unhex},
    Result,
};
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub bssid: String,
    pub ssid: String,
    pub freq: i64,
    pub channel: i64,
    pub band: String,
    pub(crate) local_iface: String,
    pub(crate) observed: bool,
}

// Global operating classes for 20 MHz channels, IEEE 802.11 Annex E, table E-4.
fn op_class(freq: i64, ch: i64) -> u8 {
    if freq < 3000 {
        return 81;
    }
    match ch {
        36..=48 => 115,
        52..=64 => 118,
        100..=144 => 121,
        149..=177 => 125,
        _ => 0,
    }
}

/// The hex body of a Neighbor Report element as hostapd expects it.
pub fn neighbor_element(n: &Neighbor) -> Result<String> {
    let Some(mut el) = unhex(&n.bssid.replace(':', "")).filter(|m| m.len() == 6) else {
        bail!("bad bssid {}", quote(&n.bssid));
    };
    let class = op_class(n.freq, n.channel);
    let Some(channel) = u8::try_from(n.channel).ok().filter(|c| *c != 0 && class != 0) else {
        bail!("no operating class for {} MHz ch {}", n.freq, n.channel);
    };
    // Reachable, security, key scope, QoS, RRM, HT and (on 5 GHz) VHT.
    // A matching beacon alone cannot establish any of these.
    let (info, phy): (u32, u8) = if n.observed {
        (2, 0)
    } else if n.freq > 5000 {
        (0x18af, 9)
    } else {
        (0x08af, 7)
    };
    el.extend(info.to_le_bytes());
    el.extend([class, channel, phy]);
    Ok(hex(&el))
}

fn own_report(out: &str) -> Option<[String; 3]> {
    let mut value = Vec::new();
    for f in json::object(out, "own").ok()? {
        if f.is("value") {
            f.set(&mut value).ok()?;
        }
    }
    value.try_into().ok()
}

// Prefer the hardware's real operating class and optional subelements. A
// local radio without 11k falls back to the snapshot like a remote one.
fn local_report(out: &[u8], n: &Neighbor) -> Option<[String; 3]> {
    let entry = own_report(&json::repair(out))?;
    let [mac, ssid, el] = &entry;
    if !mac.eq_ignore_ascii_case(&n.bssid) || *ssid != n.ssid {
        return None;
    }
    let bytes = unhex(el)?;
    if bytes.len() < 13 || !mac_string(bytes.get(..6)?).eq_ignore_ascii_case(&n.bssid) {
        return None;
    }
    Some(entry)
}

fn current_reports(text: &str, own: &str) -> Vec<Vec<String>> {
    let mut list = Vec::<Vec<String>>::new();
    if let Ok(fields) = json::object(text, "cur") {
        for f in fields {
            if f.is("list") {
                base::ignore(f.set(&mut list));
            }
        }
    }
    list.retain(|entry| entry.first().is_some_and(|b| !b.eq_ignore_ascii_case(own)));
    list
}

fn same_nr(a: &[Vec<String>], b: &[[String; 3]]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(entry, [mac, ssid, el])| {
            let [m, s, e] = entry.as_slice() else {
                return false;
            };
            m.eq_ignore_ascii_case(mac) && s == ssid && e.eq_ignore_ascii_case(el)
        })
}

impl crate::Client {
    /// hostapd forgets the list on restart. Replace only a changed list.
    pub fn sync_neighbors(&self, iface: &str, nbrs: &[Neighbor]) -> Result<bool> {
        if !ifname_ok(iface) {
            bail!("rrm: bad interface {}", quote(iface));
        }
        let out = self
            .run(&format!(
                "ubus call hostapd.{iface} rrm_nr_get_own; echo @@; ubus call hostapd.{iface} rrm_nr_list"
            ))
            .map_err(|e| base::err!("rrm {iface}: {e}"))?;
        let text = json::repair(&out);
        let (ours, current, _) = base::text::cut(&text, "@@");
        let Some(own) = own_report(ours) else {
            bail!("rrm {iface}: no own neighbour entry (802.11k off in hostapd?)");
        };
        let [bssid, ssid, _] = &own;
        let mut want = Vec::new();
        for n in nbrs {
            // The interface may have been reused after the snapshot.
            if n.ssid != *ssid {
                continue;
            }
            if ifname_ok(&n.local_iface) {
                if let Ok(reply) = self.run(&format!("ubus call hostapd.{} rrm_nr_get_own", n.local_iface)) {
                    if let Some(entry) = local_report(&reply, n) {
                        want.push(entry);
                        continue;
                    }
                }
            }
            if let Ok(el) = neighbor_element(n) {
                want.push([n.bssid.to_lowercase(), n.ssid.clone(), el]);
            }
        }
        if same_nr(&current_reports(current, bssid), &want) {
            return Ok(false);
        }
        // OpenWrt prepends entries. Keep our entry first, then supply
        // the others in reverse preference order.
        want.reverse();
        want.insert(0, own);
        let js = json::marshal(&serde_json::json!({"list":want}));
        if let Err(f) = self.run(&format!("ubus call hostapd.{iface} rrm_nr_set {}", sh_quote(&js))) {
            bail!("rrm_nr_set {iface}: {f} ({})", first_line(&String::from_utf8_lossy(&f.out)));
        }
        Ok(true)
    }
}

/// Only local configuration may supply fixed roaming peers.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct RoamingPeers(pub Vec<RoamingPeer>);
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct RoamingPeer {
    pub ssid: String,
    pub bssid: String,
    pub freq: i64,
    pub akms: Option<Vec<String>>,
}

fn akm_name(a: &str) -> String {
    let name = a.trim().to_uppercase();
    if name == "WPA-PSK" {
        "PSK".into()
    } else if let Some(rest) = name.strip_prefix("FT-") {
        format!("FT/{rest}")
    } else {
        name
    }
}

pub(crate) fn primary_freq(freq: i64) -> bool {
    let ch = freq_channel(freq);
    ch != 0 && channel_freq(ch, freq) == freq && op_class(freq, ch) != 0
}

pub(crate) fn station_mac(s: &str) -> bool {
    parse_mac(s).is_some_and(|[first, ..]| first & 1 == 0)
}

/// Bad BSSIDs and frequencies still constrain fast transition. Retain the
/// original JSON value for each diagnostic, including quotes and spaces.
pub fn parse_roaming_peers(b: &[u8]) -> Result<(RoamingPeers, Vec<String>)> {
    let doc = json::repair(b);
    let entries = json::list(&doc, "[]jsontext.Value").map_err(|why| {
        // The error tells malformed JSON from a wrong top-level type.
        match serde_json::from_str::<&serde_json::value::RawValue>(&doc) {
            Err(e) => crate::collect::json_error(&doc, e),
            Ok(_) => why,
        }
    })?;
    let mut peers = Vec::new();
    let mut notes = Vec::new();
    for (i, e) in (1_usize..).zip(entries) {
        let fields = e.object().unwrap_or_default();
        let field = |key: &str| fields.iter().rev().find(|f| f.is(key));
        let mut p = RoamingPeer::default();
        if field("ssid").is_none_or(|f| f.set(&mut p.ssid).is_err()) || p.ssid.is_empty() {
            notes.push(format!("Skipping entry {i}: No ssid"));
            continue;
        }
        if let Some(f) = field("akms") {
            if f.set(&mut p.akms).is_err() {
                notes.push(format!("Skipping entry {i}: Bad akms {}", f.raw));
                continue;
            }
            for a in p.akms.iter_mut().flatten() {
                *a = akm_name(a);
            }
        }
        let bssid = field("bssid");
        if bssid.is_none_or(|f| f.set(&mut p.bssid).is_err()) || !station_mac(&p.bssid) {
            notes.push(format!(
                "Entry {i} is no neighbour: Bad or missing bssid {}",
                bssid.map_or("null", |f| f.raw)
            ));
            p.bssid.clear();
        }
        if let Some(f) = field("freq") {
            if f.set(&mut p.freq).is_err() || p.freq != 0 && !primary_freq(p.freq) {
                notes.push(format!("Entry {i} is no neighbour: Bad freq {}", f.raw));
                p.freq = 0;
            }
        }
        peers.push(p);
    }
    Ok((RoamingPeers(peers), notes))
}

impl RoamingPeers {
    /// Restrict mixed deployments only for peers that explicitly advertise
    /// a base key type without its fast transition variant.
    pub fn ft_limits(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let (mut no_psk, mut no_sae) = (BTreeSet::new(), BTreeSet::new());
        for p in &self.0 {
            let has = |a: &str| p.akms.iter().flatten().any(|k| k == a);
            if has("PSK") && !has("FT/PSK") {
                no_psk.insert(p.ssid.clone());
            }
            if has("SAE") && !has("FT/SAE") {
                no_sae.insert(p.ssid.clone());
            }
        }
        (no_psk, no_sae)
    }

    pub fn neighbors(&self, s: &Snapshot, ssid: &str, iface: &str) -> Vec<Neighbor> {
        let mut seen: BTreeSet<_> =
            s.radios.iter().flat_map(|r| &r.vaps).map(|v| v.bssid.to_lowercase()).collect();
        let mut nb = Vec::new();
        for p in &self.0 {
            if p.ssid != ssid || !primary_freq(p.freq) {
                continue;
            }
            let Some(mac) = parse_mac(&p.bssid).filter(|[first, ..]| first & 1 == 0) else { continue };
            let bssid = mac_string(&mac);
            if !seen.insert(bssid.clone()) {
                continue;
            }
            nb.push(Neighbor {
                bssid,
                ssid: ssid.into(),
                freq: p.freq,
                channel: freq_channel(p.freq),
                band: if p.freq >= 5000 { "na" } else { "ng" }.into(),
                ..Neighbor::default()
            });
        }
        nb.extend(own_other_bands(s, ssid, iface));
        nb
    }
}

/// The same SSID on our other radios, so a client on 2.4 GHz can find 5 GHz.
pub fn own_other_bands(s: &Snapshot, ssid: &str, iface: &str) -> Vec<Neighbor> {
    let mut nb = Vec::new();
    for r in &s.radios {
        if r.channel <= 0 || r.vaps.iter().any(|v| v.iface == iface) {
            continue;
        }
        for v in &r.vaps {
            if v.mode == "Master" && v.ssid == ssid && !v.bssid.is_empty() {
                let reference = if r.band == "na" { 5180 } else { 2412 };
                nb.push(Neighbor {
                    local_iface: v.iface.clone(),
                    bssid: v.bssid.clone(),
                    ssid: ssid.into(),
                    freq: channel_freq(r.channel, reference),
                    channel: r.channel,
                    band: r.band.clone(),
                    observed: false,
                });
            }
        }
    }
    nb
}

#[cfg(test)]
#[path = "rrm_tests.rs"]
mod tests;
