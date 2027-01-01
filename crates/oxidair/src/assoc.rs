// SPDX-License-Identifier: GPL-2.0-or-later

//! The event STA_ASSOC_TRACKER: how far a client got after it joined. Network
//! fills "WiFi Connectivity" from it (docs/internals.md, "Events").

use crate::leaves::ClientWatch;
use base::{Dur, Time};
use device::Session;
use netcheck::{Connection, Outcome};
use openwrt::{CfgInfo, Snapshot};
use std::collections::BTreeMap;

/// Queues the connections that can be judged. Without -experience-checks there
/// are none: The daemon then sees no DNS and could only ever report failures.
pub(crate) fn notify(w: &ClientWatch, x: &mut Session, s: &Snapshot, info: &CfgInfo, now: Time) {
    let Some(taps) = &w.taps else { return };
    if !x.s.adopted || !x.has_capability("notif") || !x.has_capability("notif-assoc-stat") {
        return;
    }
    let waits =
        |iface: &str, mac: &str| s.vap_names.get(iface).is_some_and(|vap| info.waits_for_login(vap, mac));
    for c in taps.watch.connections(now, x.event_room(), waits) {
        if let Some(event) = payload(&c, s) {
            x.notify(event, now);
        }
    }
}

/// None for a client that is gone: The controller needs the VAP, and ignores a
/// failure without the signal.
fn payload(c: &Connection, s: &Snapshot) -> Option<BTreeMap<String, String>> {
    let vap = s.radios.iter().flat_map(|r| &r.vaps).find(|v| v.iface == c.iface)?;
    let name = s.vap_names.get(&c.iface).filter(|n| !n.is_empty())?;
    let station = vap.stations.iter().find(|t| t.mac.eq_ignore_ascii_case(&c.mac))?;
    let signal = if station.signal_avg < 0 { station.signal_avg } else { station.signal };
    let mut m: BTreeMap<String, String> = BTreeMap::new();
    let mut put = |k: &str, v: String| drop(m.insert(k.into(), v));
    put("message_type", "STA_ASSOC_TRACKER".into());
    put("mac", c.mac.clone());
    put("vap", name.clone());
    if signal < 0 {
        put("avg_rssi", signal.to_string());
    }
    let event = match c.outcome {
        Outcome::Success => "success",
        Outcome::Fixup => "fixup",
        Outcome::NoAddress { silent } => {
            put("ip_failures", "1".into());
            if silent {
                put("dhcp_noresp", "1".into());
            }
            "failure"
        }
        Outcome::NoDns { timeouts } => {
            put("dns_timeouts", timeouts.to_string());
            put("dns_resp_seen", "no".into());
            "failure"
        }
    };
    put("event_type", event.into());
    put("event_id", c.number.to_string()); // joins a fixup to its failure
                                           // Zero counts as "not seen" in the controller.
    let usecs = |d: Dur| (d.0 / 1000).max(1).to_string();
    if let Some(d) = c.dhcp {
        put("ip_assign_type", "dhcp".into());
        put("ip_delta", usecs(d));
    }
    if let Some(d) = c.dns {
        put("traffic_delta", usecs(d));
        put("dns_responses", c.dns_responses.to_string());
        put("dns_resp_seen", "yes".into());
    }
    if let Some(seen) = c.gateway {
        put("arp_reply_gw_seen", if seen { "yes" } else { "no" }.into());
    }
    Some(m)
}

#[cfg(test)]
#[path = "assoc_tests.rs"]
mod tests;
