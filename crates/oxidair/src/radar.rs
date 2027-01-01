// SPDX-License-Identifier: GPL-2.0-or-later

use crate::bssevents::BssEvents;
use base::{clock, log, Time};
use crossbeam_channel::{bounded, Receiver, Sender};
use openwrt::{Radio, Snapshot};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A radar channel stays blocked for 30 minutes. A second detection within
/// a minute (another BSS, or the driver reporting it again) is the same one.
const RADAR_REPEAT: base::Dur = clock::MINUTE;

#[derive(Debug)]
pub(crate) struct RadarFound {
    vap: String, // name in vap_table
    freq: i64,   // primary channel, which can be 36 to 48 on a 160 MHz channel
}

impl RadarFound {
    fn channel(&self) -> i64 {
        self.freq.saturating_sub(5000) / 5
    }

    pub(crate) fn payload(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("event_string".into(), "EVT_AP_RadarDetected".into()),
            ("vap".into(), self.vap.clone()),
            ("channel".into(), self.channel().to_string()),
            ("freq".into(), self.freq.to_string()),
        ])
    }
}

struct RadarVap {
    radio: String,
    name: String,
}

struct Detections {
    events: Sender<RadarFound>,
    vaps: BTreeMap<String, RadarVap>,
    last: BTreeMap<(String, i64), Time>,
}

impl Detections {
    fn detected(&mut self, iface: &str, freq: i64) {
        let Some(v) = self.vaps.get(iface) else { return };
        let now = clock::now();
        self.last.retain(|_, at| now.since(*at) < RADAR_REPEAT);
        let key = (v.radio.clone(), freq);
        if self.last.contains_key(&key) {
            return;
        }
        self.last.insert(key, now);
        let r = RadarFound { vap: v.name.clone(), freq };
        log!("DFS: radar on channel {} ({freq} MHz), seen by {iface}", r.channel());
        // When the loop has not looked for a long time keep the older ones.
        base::ignore(self.events.try_send(r));
    }
}

// Automatic channels can be unknown until the check before the first beacon.
// A 160 MHz channel starting at 36 also covers channels with radar detection.
fn radar_channel(r: &Radio) -> bool {
    r.band == "na"
        && (r.channel == 0 || (52..=144).contains(&r.channel) || (r.width == 160 && r.channel < 52))
}

pub(crate) fn parse_radar(msg: &str) -> Option<i64> {
    let msg = msg.strip_suffix('\n').unwrap_or(msg);
    if !matches!(msg.as_bytes(), [b'<', b'0'..=b'9', b'>', ..]) || msg.contains(['\r', '\n', '\0']) {
        return None;
    }
    let rest = msg.get(3..)?.strip_prefix("DFS-RADAR-DETECTED ")?;
    let freq = rest.split_whitespace().find_map(|f| f.strip_prefix("freq="))?.parse::<i64>().ok()?;
    ((5180..=5885).contains(&freq) && freq % 5 == 0).then_some(freq)
}

pub(crate) struct RadarWatch {
    // Drop the subscriptions before the receiver.
    subscriptions: BssEvents,
    detections: Arc<Mutex<Detections>>,
    events: Receiver<RadarFound>,
}

impl RadarWatch {
    pub(crate) fn new(dir: &str) -> Self {
        let (tx, events) = bounded(16);
        let detections =
            Arc::new(Mutex::new(Detections { events: tx, vaps: BTreeMap::new(), last: BTreeMap::new() }));
        let state = Arc::clone(&detections);
        let subscriptions = BssEvents::new(
            dir,
            "DFS: no radar events",
            move |iface, msg| {
                if let Some(freq) = parse_radar(msg) {
                    state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).detected(iface, freq);
                }
            },
            None,
        );
        Self { subscriptions, detections, events }
    }

    pub(crate) fn found(&self) -> Receiver<RadarFound> {
        self.events.clone()
    }

    pub(crate) fn follow(&mut self, snap: &Snapshot) {
        let mut vaps = BTreeMap::new();
        for r in snap.radios.iter().filter(|r| radar_channel(r)) {
            let radio = if r.section.is_empty() { &r.phy } else { &r.section };
            for v in &r.vaps {
                if let Some(name) = snap.vap_names.get(&v.iface).filter(|n| !n.is_empty()) {
                    vaps.insert(v.iface.clone(), RadarVap { radio: radio.clone(), name: name.clone() });
                }
            }
        }
        let want = vaps.keys().cloned().collect();
        // subscribe may end old readers. Do not keep the callback locked.
        self.detections.lock().unwrap_or_else(std::sync::PoisonError::into_inner).vaps = vaps;
        self.subscriptions.subscribe(&want);
    }
}

#[cfg(test)]
#[path = "radar_tests.rs"]
mod tests;
