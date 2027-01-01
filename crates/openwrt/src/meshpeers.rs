// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    actions::valid_mac,
    collect::keyvals,
    meshparent::{mesh_element_serial, SerialUse},
    Client, Snapshot,
};
use base::{
    clock::now,
    json,
    text::{unbase64, unhex},
    Dur, Time,
};
use translate::MESH_DOWN_IFNAME;

impl Snapshot {
    /// Only read stations already in the snapshot. No scan or association
    /// data in the dump. A missing socket leaves the bridge lookup in place.
    pub(crate) fn mesh_peers(&mut self, cl: &Client, dir: &str) {
        let until = now() + Dur::millis(500);
        for v in self.radios.iter_mut().flat_map(|r| &mut r.vaps) {
            if let (true, [p]) = (v.mesh_uplink, v.stations.as_mut_slice()) {
                p.mesh_serial = parent_serial(dir, &v.iface, &v.ssid, &p.mac, until).unwrap_or_default();
            }
            for child in &mut v.children {
                if now().after(until) {
                    return;
                }
                child.station.mesh_serial = cl.child_serial(&child.station.mac).unwrap_or_default();
            }
        }
    }
}

fn parent_serial(dir: &str, iface: &str, ssid: &str, bssid: &str, until: Time) -> Option<String> {
    if !valid_mac(bssid) || ssid.is_empty() {
        return None;
    }
    let c = ftrelay::control(dir, iface).ok()?;
    // BSS CURRENT can return the first scan entry instead. Ask for the
    // associated BSSID, SSID, probe response and beacon under one deadline.
    c.set_write_timeout(Some(until.since(now()).std())).ok()?;
    c.send(format!("BSS {bssid} MASK=0x801403").as_bytes()).ok()?;
    c.set_read_timeout(Some(until.since(now()).std())).ok()?;
    let mut reply = [0; 16384];
    let n = c.recv(&mut reply).ok()?;
    if n == reply.len() {
        return None;
    }
    let text = String::from_utf8_lossy(reply.get(..n)?);
    let row = keyvals(&text);
    if row.get("bssid") != Some(&bssid) || row.get("ssid") != Some(&ssid) {
        return None;
    }
    let mut serial = String::new();
    for field in ["ie", "beacon_ie"] {
        let ies = unhex(row.get(field).copied().unwrap_or_default())?;
        let mac = mesh_element_serial(&ies, SerialUse::Parent);
        if !mac.is_empty() {
            if !serial.is_empty() && serial != mac {
                return None;
            }
            serial = mac;
        }
    }
    Some(serial)
}

impl Client {
    fn child_serial(&self, sta: &str) -> Option<String> {
        if !valid_mac(sta) {
            return None;
        }
        let data = self
            .run(&format!(r#"ubus -t 1 call hostapd.{MESH_DOWN_IFNAME} get_sta_ies '{{"address":"{sta}"}}'"#))
            .ok()?;
        if data.len() > 16384 {
            return None;
        }
        let mut assoc = Vec::new();
        for f in json::object(&json::repair(&data), "reply").ok()? {
            if f.is("assoc_ie") {
                if f.raw.starts_with('"') {
                    assoc = unbase64(&serde_json::from_str::<String>(f.raw).ok()?)?;
                } else {
                    assoc.clear();
                    f.set(&mut assoc).ok()?;
                }
            }
        }
        Some(mesh_element_serial(&assoc, SerialUse::Child))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "meshpeers_tests.rs"]
mod tests;
