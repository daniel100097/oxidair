// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    actions::mac_ok, client::sh_quote, rrm::station_mac, satisfaction::rejoined, scan::first_line, Snapshot,
    Station,
};
use base::{
    bail,
    clock::MINUTE,
    err, json,
    net::{ifname_ok, mac_string},
    quote,
    text::unhex,
    Dur, Result, Time,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

pub const ROAM_EVERY: Dur = MINUTE;
pub const ROAM_IDLE: Dur = Dur::secs(15);

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct BSSInfo {
    pub wnm: BTreeMap<String, bool>,
    pub neighbors: Vec<Vec<String>>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct BTMRequest {
    pub iface: String,
    pub ssid: String,
    pub mac: String,
    pub signal: i64,
    pub threshold: i64,
    pub neighbors: Vec<String>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Association {
    iface: String,
    bssid: String,
    ssid: String,
    mac: String,
    if_index: i64,
}

#[derive(Default, Clone, Copy)]
struct History {
    last: Time,
    sent: Time,
    retry: Time,
    connected: i64,
    rx: i64,
    weak: u8,
    threshold: i64,
    no_wnm: bool,
}

impl History {
    // The driver can repeat the last signal long after a client left.
    // Count five fresh weak readings from one association.
    fn sample(&mut self, st: &Station, t: i64, now: Time) -> bool {
        let elapsed = now.since(self.last);
        if self.threshold != t || rejoined(self.connected, st.connected, elapsed) || st.rx_packets < self.rx {
            *self = Self { threshold: t, ..Self::default() };
        }
        let fresh = st.rx_packets > self.rx || st.inactive < elapsed.as_millis();
        self.last = now;
        self.connected = st.connected;
        self.rx = st.rx_packets;
        if !st.authorized
            || st.signal == 0
            || st.signal > t
            || !(0..ROAM_IDLE.as_millis()).contains(&st.inactive)
        {
            self.weak = 0;
            return false;
        }
        if !fresh || self.no_wnm {
            return false;
        }
        self.weak = self.weak.saturating_add(1);
        self.weak >= 5 && now.since(self.sent) >= ROAM_EVERY
    }
}

/// Keep only associations in the most recent reading.
#[derive(Default)]
pub struct RoamAssist {
    stations: BTreeMap<Association, History>,
}

impl RoamAssist {
    /// Read each due interface once. Only recommend other APs on this SSID.
    pub fn step(
        &mut self,
        thr: &BTreeMap<String, i64>,
        s: &Snapshot,
        now: Time,
        mut info: impl FnMut(&str) -> Result<BSSInfo>,
    ) -> (Vec<BTMRequest>, Vec<BTMRequest>) {
        let mut next = BTreeMap::new();
        let own: BTreeSet<_> =
            s.radios.iter().flat_map(|r| &r.vaps).map(|v| v.bssid.to_lowercase()).collect();
        let (mut send, mut unsupported) = (Vec::new(), Vec::new());
        for (i, r) in s.radios.iter().enumerate() {
            for v in &r.vaps {
                if v.mode != "Master" {
                    continue;
                }
                let Some(&t) = thr.get(&format!("{}|wifi{i}", v.ssid)) else { continue };
                let mut read = None;
                for st in &v.stations {
                    let key = Association {
                        iface: v.iface.clone(),
                        bssid: v.bssid.clone(),
                        ssid: v.ssid.clone(),
                        mac: st.mac.clone(),
                        if_index: v.if_index,
                    };
                    // A duplicate row for an existing association sees its new
                    // history. A first sighting starts afresh for each row.
                    let previous = self.stations.get(&key).copied();
                    let h = next.entry(key).or_insert_with(|| previous.unwrap_or_default());
                    if previous.is_none() {
                        *h = History::default();
                    }
                    if !h.sample(st, t, now) || now.before(h.retry) {
                        continue;
                    }
                    let Ok(bi) = read.get_or_insert_with(|| info(&v.iface)) else { continue };
                    let Some(&wnm) = bi.wnm.get(&st.mac) else { continue };
                    let mut req = BTMRequest {
                        iface: v.iface.clone(),
                        ssid: v.ssid.clone(),
                        mac: st.mac.clone(),
                        signal: st.signal,
                        threshold: t,
                        neighbors: Vec::new(),
                    };
                    if !wnm {
                        h.no_wnm = true;
                        unsupported.push(req);
                        continue;
                    }
                    req.neighbors = bi
                        .neighbors
                        .iter()
                        .filter_map(|row| {
                            let [mac, ssid, raw] = row.as_slice() else { return None };
                            if *ssid != v.ssid
                                || own.contains(&mac.to_lowercase())
                                || !station_mac(mac)
                                || !(26..=510).contains(&raw.len())
                            {
                                return None;
                            }
                            let el = unhex(raw)?;
                            mac_string(el.get(..6)?).eq_ignore_ascii_case(mac).then(|| raw.clone())
                        })
                        .take(6)
                        .collect();
                    if req.neighbors.is_empty() {
                        h.retry = now + Dur::secs(5);
                    } else {
                        h.sent = now;
                        send.push(req);
                    }
                }
            }
        }
        self.stations = next;
        (send, unsupported)
    }
}

impl crate::Client {
    pub fn bss_info(&self, iface: &str) -> Result<BSSInfo> {
        if !ifname_ok(iface) {
            bail!("bad interface {}", quote(iface));
        }
        let cmd = format!(
            "ubus call hostapd.{iface} get_clients; echo @@; \
            ubus call hostapd.{iface} rrm_nr_list 2>/dev/null; true"
        );
        let out = self.run(&cmd).map_err(|e| err!("hostapd {iface}: {e}"))?;
        let text = json::repair(&out);
        let (clients, nr, _) = base::text::cut(&text, "@@");
        parse_bss_info(clients, nr).map_err(|e| err!("hostapd {iface} get_clients: {e}"))
    }

    pub fn bss_transition(&self, r: &BTMRequest) -> Result<()> {
        if r.neighbors.is_empty() {
            bail!("bss transition: no candidates");
        }
        if !ifname_ok(&r.iface) || !mac_ok(&r.mac) {
            bail!("bss transition: bad interface {} or MAC {}", quote(&r.iface), quote(&r.mac));
        }
        self.stations.sent_roam(&r.mac);
        let cmd = format!(
            "ubus call hostapd.{} bss_transition_request {}",
            r.iface,
            sh_quote(&btm_request_json(r))
        );
        if let Err(f) = self.run(&cmd) {
            bail!(
                "bss_transition_request {} {}: {f} ({})",
                r.iface,
                r.mac,
                first_line(&String::from_utf8_lossy(&f.out))
            );
        }
        Ok(())
    }
}

fn parse_bss_info(clients: &str, nr: &str) -> Result<BSSInfo> {
    let mut wnm = BTreeMap::new();
    let fields =
        json::object(clients, "struct { Clients map[string]struct { ExtCapab []int } }").map_err(|why| {
            match serde_json::from_str::<&serde_json::value::RawValue>(clients) {
                Err(e) => crate::collect::json_error(clients, e),
                Ok(_) => why,
            }
        })?;
    for f in fields {
        if !f.is("clients") {
            continue;
        }
        for client in f.object()? {
            let mut caps = Vec::<i64>::new();
            for entry in client.object()? {
                if entry.is("extended_capabilities") {
                    entry.set(&mut caps)?;
                }
            }
            // Extended capabilities bit 19 announces BSS transition.
            wnm.insert(client.name.to_lowercase(), caps.get(2).is_some_and(|c| c & 8 != 0));
        }
    }
    let mut neighbors = Vec::new();
    if let Ok(fields) = json::object(nr, "list") {
        for f in fields {
            if f.is("list") && f.set(&mut neighbors).is_err() {
                neighbors.clear();
                break;
            }
        }
    }
    Ok(BSSInfo { wnm, neighbors })
}

// No timer: hostapd would kick the client and drop its PMKSA cache entry.
// Never omit MBO fields, OpenWrt 25.12 reads them uninitialised otherwise.
fn btm_request_json(r: &BTMRequest) -> String {
    let mut request = serde_json::json!({"addr":r.mac,"disassociation_imminent":true,"validity_period":30,
    "abridged":!r.neighbors.is_empty(),"mbo_reason":5,"cell_pref":1,"reassoc_delay":0});
    if let (false, serde_json::Value::Object(fields)) = (r.neighbors.is_empty(), &mut request) {
        fields.insert("neighbors".into(), serde_json::json!(r.neighbors));
    }
    json::marshal(&request)
}

#[cfg(test)]
#[path = "roam_tests.rs"]
mod tests;
