// SPDX-License-Identifier: GPL-2.0-or-later

//! Hostapd tells us about every leave while subscribed. The station lists
//! cover gaps. A move to another AP or interface and a client sent away by
//! the daemon are never drops.

use super::{lock, stayed, BTreeMap, Dur, SatResult, SatState, SatTracker, StationSink, Time};
use crate::Snapshot;
use base::clock;

const MOVE_SPAN: Dur = Dur::secs(10);
const KICK_SPAN: Dur = Dur::secs(10);
const ROAM_SPAN: Dur = Dur::secs(30);
const MAX_STATES: usize = 1024;

pub(super) struct SatJoin {
    iface: String,
    pub(super) at: Time,
}
pub(super) struct SatMove {
    at: Time,
    pub(super) until: Time,
}

pub(super) fn told(events: &BTreeMap<String, Time>, iface: &str, since: Time) -> bool {
    events.get(iface).is_some_and(|at| !at.after(since))
}

impl SatState {
    pub(super) fn leave(&mut self, moved: &mut BTreeMap<String, SatMove>, mac: &str, from: Time, to: Time) {
        self.leaves = self.leaves.saturating_add(1);
        self.charged = true;
        if moved.get(mac).is_some_and(|m| !m.at.after(to) && !m.until.before(from)) {
            moved.remove(mac);
            self.excuse();
        }
    }

    pub(super) fn excuse(&mut self) {
        if self.charged {
            self.charged = false;
            self.leaves = self.leaves.saturating_sub(1);
            self.counted = self.counted.min(self.leaves);
        }
    }
}

impl StationSink {
    /// Call before scoring a reading. Missing interfaces say nothing about
    /// clients until their connected times can be read again.
    pub(crate) fn note_leaves(&self, s: &Snapshot) {
        let mut on = BTreeMap::new();
        for v in s.radios.iter().flat_map(|r| &r.vaps) {
            let clients: BTreeMap<_, _> =
                v.stations.iter().map(|st| (st.mac.as_str(), st.connected)).collect();
            on.insert(v.iface.as_str(), clients);
        }
        let ports = s.fdb.iter().filter(|e| !e.local).map(|e| (e.mac.to_lowercase(), e.port)).collect();
        let mut t = lock(&self.0);
        t.ports = ports;
        let SatTracker { ports, states, moved, events, .. } = &mut *t;
        for ((iface, mac), c) in states {
            let p = ports.get(mac).copied().unwrap_or_default();
            if let Some(list) = on.get(iface.as_str()) {
                if list.contains_key(mac.as_str()) {
                    if p != 0 && !c.gone {
                        c.port = p;
                    }
                    continue;
                }
                if !c.gone {
                    c.gone = true;
                    c.by_event = false;
                    c.gone_at = s.time;
                    if !told(events, iface, c.last) {
                        c.leave(moved, mac, c.last, s.time);
                    }
                }
            }
            if !c.gone || !c.charged {
                continue;
            }
            // The bridge learned the client on another port, or the client
            // has just appeared on another interface of this AP.
            if (p != 0 && c.port != 0 && p != c.port)
                || on.iter().any(|(&other, list)| {
                    other != iface
                        && list.get(mac.as_str()).is_some_and(|&up| !stayed(up, s.time.since(c.last)))
                })
            {
                c.excuse();
            }
        }
    }

    pub fn station_events(&self, iface: &str, on: bool, at: Time) {
        let mut t = lock(&self.0);
        if on {
            t.events.insert(iface.into(), at);
        } else {
            t.events.remove(iface);
        }
    }
    pub fn station_joined(&self, iface: &str, mac: &str, at: Time) {
        let mut t = lock(&self.0);
        if t.joined.len() < MAX_STATES || t.joined.contains_key(mac) {
            t.joined.insert(mac.into(), SatJoin { iface: iface.into(), at });
        }
        for ((other, addr), c) in &mut t.states {
            if addr == mac && other != iface && c.gone && at.since(c.gone_at) <= MOVE_SPAN {
                c.excuse();
            }
        }
    }
    pub fn station_left(&self, iface: &str, mac: &str, at: Time) {
        let mut t = lock(&self.0);
        let SatTracker { states, joined, moved, .. } = &mut *t;
        let key = (iface.into(), mac.into());
        if states.len() >= MAX_STATES && !states.contains_key(&key) {
            return;
        }
        // A client may join and leave between two readings. Give an older
        // reading a full score if no score was computed before the event.
        let c = states.entry(key).or_insert_with(|| SatState {
            last: at,
            window_at: at,
            hist_next: at,
            res: SatResult::FULL,
            ..Default::default()
        });
        c.leave(moved, mac, at, at);
        c.gone = true;
        c.by_event = true;
        c.gone_at = at;
        if joined.get(mac).is_some_and(|j| j.iface != iface && at.since(j.at) <= MOVE_SPAN) {
            c.excuse();
        }
    }
    pub fn sent_away(&self, mac: &str) {
        self.sent_away_at(mac, clock::now(), KICK_SPAN);
    }
    pub(crate) fn sent_roam(&self, mac: &str) {
        self.sent_away_at(mac, clock::now(), ROAM_SPAN);
    }
    fn sent_away_at(&self, mac: &str, now: Time, span: Dur) {
        let mut t = lock(&self.0);
        let mac = mac.to_lowercase();
        if t.moved.len() < MAX_STATES || t.moved.contains_key(&mac) {
            t.moved.insert(mac, SatMove { at: now, until: now + span });
        }
    }
}
