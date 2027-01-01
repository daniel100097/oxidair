// SPDX-License-Identifier: GPL-2.0-or-later

use base::{net::mac_string, text::unhex};

/// Preferred parents, in order, or an empty list for Auto.
pub fn mesh_serials(serials: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for s in serials {
        let h = s.trim().replace([':', '-', '.'], "");
        if h.len() != 12 {
            continue;
        }
        if let Some(b) = unhex(&h) {
            let mac = mac_string(&b);
            if !out.contains(&mac) {
                out.push(mac);
            }
        }
    }
    out
}

/// A supplicant scan result. Only the passphrase proves the parent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshBSS {
    pub id: i64,
    pub bssid: String,
    pub ssid: String,
    pub flags: String,
    pub level: i64,
    pub age: i64,
    pub ies: Vec<u8>,
}

/// A valid id and canonical BSSID are required. The supplicant may omit
/// age, in which case this entry cannot be used as a fresh candidate.
pub fn parse_mesh_bss(reply: &str) -> Option<MeshBSS> {
    let mut b = MeshBSS { age: -1, ..Default::default() };
    let mut id = None;
    for line in reply.split('\n') {
        let (k, v, _) = base::text::cut(line, "=");
        match k {
            "id" => id = v.parse::<i64>().ok().filter(|n| *n >= 0),
            "bssid" => v.clone_into(&mut b.bssid),
            "ssid" => v.clone_into(&mut b.ssid),
            "flags" => v.clone_into(&mut b.flags),
            "level" => b.level = if v.trim() == v { crate::collect::atoi(v) } else { 0 },
            "age" if v.bytes().all(|c| c.is_ascii_digit()) => {
                if let Ok(age) = v.parse::<i32>() {
                    b.age = i64::from(age);
                }
            }
            // The complete bytes before an error count.
            "ie" => {
                let (pairs, _) = v.as_bytes().as_chunks::<2>();
                b.ies = pairs
                    .iter()
                    .map_while(|pair| {
                        let [hi, lo] = pair.map(|c| char::from(c).to_digit(16));
                        u8::try_from((hi? << 4) | lo?).ok()
                    })
                    .collect();
            }
            _ => {}
        }
    }
    b.id = id?;
    crate::actions::mac_ok(&b.bssid).then_some(b)
}

fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let [id, n, rest @ ..] = bytes else {
        return None;
    };
    let (body, next) = rest.split_at_checked(usize::from(*n))?;
    Some((*id, body, next))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SerialUse {
    Preference,
    Parent,
    Child,
}

// The supplicant prefers the last serial of the first matching element.
// For topology insist on a single claim and the right role.
pub(crate) fn mesh_element_serial(mut ies: &[u8], usage: SerialUse) -> String {
    let role = match usage {
        SerialUse::Preference | SerialUse::Parent => 0x08,
        SerialUse::Child => 0x04,
    };
    let topology = usage != SerialUse::Preference;
    let mut serial = String::new();
    while !ies.is_empty() {
        let Some((id, body, rest)) = tlv(ies) else {
            return String::new();
        };
        ies = rest;
        let [0x00, 0x15, 0x6d, 0x00, 0x01, 0x01, flags, id1, n, _, _, subfields @ ..] = body else {
            continue;
        };
        if id != 0xdd || flags & 0x0c != role {
            continue;
        }
        if (*id1, *n) != (1, 2) {
            return String::new();
        }
        let mut fields = subfields;
        while !fields.is_empty() {
            let Some((tag, value, next)) = tlv(fields) else {
                return String::new();
            };
            fields = next;
            if tag == 0x81 {
                if value.len() != 6 || topology && !serial.is_empty() {
                    return String::new();
                }
                serial = mac_string(value);
                if !crate::actions::valid_mac(&serial) {
                    return String::new();
                }
            }
        }
        if !topology {
            break;
        }
    }
    serial
}

fn mesh_rank(bssid: &str, ies: &[u8], serials: &[String]) -> usize {
    let serial = mesh_element_serial(ies, SerialUse::Preference);
    serials
        .iter()
        .position(|s| serial == *s || serial.is_empty() && crate::unifi::bssid_of_device(bssid, s))
        .unwrap_or(serials.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    Preference,
    Failover,
}

/// A move to a more preferred parent, or whether the current one is first.
pub fn pick_parent(seen: &[MeshBSS], present: &str, ssid: &str, serials: &[String]) -> (String, bool) {
    choose_parent(seen, present, ssid, serials, Selection::Preference)
}

/// Even the first choice can fail. Try the best remaining parent heard in the new scan.
pub fn other_parent(seen: &[MeshBSS], present: &str, ssid: &str, serials: &[String]) -> String {
    choose_parent(seen, present, ssid, serials, Selection::Failover).0
}

fn choose_parent(
    seen: &[MeshBSS],
    present: &str,
    ssid: &str,
    serials: &[String],
    selection: Selection,
) -> (String, bool) {
    let failed = selection == Selection::Failover;
    let mut now = mesh_rank(present, &[], serials);
    // Supplicant retains stale entries. A candidate may be at most five
    // seconds older than the current parent, and strong enough for 5 GHz.
    let mut oldest = seen
        .iter()
        .find(|b| b.bssid == present && b.ssid == ssid)
        .map_or(120, |b| b.age.saturating_add(5).min(120));
    let mut rank = serials.len();
    if failed {
        rank = rank.saturating_add(1); // include unlisted parents, even on Auto
        oldest = oldest.min(12);
    }
    let (mut best, mut level) = ("", 0);
    for b in seen {
        if b.ssid != ssid || failed && !b.flags.contains("[WPA2-PSK-CCMP]") {
            continue;
        }
        let r = mesh_rank(&b.bssid, &b.ies, serials);
        if b.bssid == present {
            now = r;
        } else if (-82..0).contains(&b.level)
            && (0..=oldest).contains(&b.age)
            && (r < rank || r == rank && b.level > level)
        {
            (best, level, rank) = (&b.bssid, b.level, r);
        }
    }
    if failed || rank < now {
        (best.to_owned(), false)
    } else {
        (String::new(), now == 0)
    }
}

#[cfg(test)]
#[path = "meshparent_tests.rs"]
mod tests;
