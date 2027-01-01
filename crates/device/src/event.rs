// SPDX-License-Identifier: GPL-2.0-or-later

//! Event notifications: an inform of its own, outside the regular ones, with
//! inform_as_notif, notif_reason "event" and the event in notif_payload
//! (docs/internals.md, "Events").

use crate::Session;
use base::clock::MINUTE;
use base::{err, Dur, Result, Time};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MAX_EVENTS: usize = 16;
/// An older event is dropped: the inform carries no time for it.
const EVENT_AGE: Dur = Dur(10 * MINUTE.0);
const EVENT_TRIES: u32 = 3;

pub(crate) struct Event {
    payload: BTreeMap<String, String>,
    at: Time,
    tries: u32,
}

/// The fields of a regular inform that a UniFi AP repeats in an event inform.
/// The radio, VAP, port and capability fields are not among them.
pub(crate) const EVENT_FIELDS: [&str; 24] = [
    "mac",
    "serial",
    "model",
    "model_display",
    "board_rev",
    "hash_id",
    "hostname",
    "bootrom_version",
    "version",
    "uptime",
    "time",
    "inform_url",
    "inform_ip",
    "ip",
    "netmask",
    "state",
    "cfgversion",
    "default",
    "locating",
    "isolated",
    "selfrun_beacon",
    "guest_token",
    "guest_kicks",
    "inform_min_interval",
];

impl Session {
    /// Queues an event for the controller. Its values are strings, as a UniFi
    /// AP sends them.
    pub fn notify(&mut self, payload: BTreeMap<String, String>, now: Time) {
        if self.events.len() < MAX_EVENTS {
            self.events.push_back(Event { payload, at: now, tries: 0 });
        }
    }

    /// How many events that can wait are taken now. Half of the queue stays
    /// free for one that cannot, such as radar.
    pub fn event_room(&self) -> usize {
        (MAX_EVENTS / 2).saturating_sub(self.events.len())
    }

    /// Whether the controller named this capability in mgmt_cfg.
    pub fn has_capability(&self, name: &str) -> bool {
        let lines = self.s.mgmt_cfg.split('\n').filter_map(|l| l.trim().strip_prefix("capability="));
        lines.flat_map(|v| v.split(',')).any(|c| c == name)
    }

    /// Whether the next inform should be an event. After a start and after an
    /// event that failed, a regular inform must succeed first, so an event the
    /// controller refuses never holds up the regular informs.
    pub fn event_ready(&mut self, now: Time) -> bool {
        if !self.s.adopted || !self.has_capability("notif") {
            self.events.clear();
        }
        while self.events.front().is_some_and(|e| now.since(e.at) > EVENT_AGE) {
            self.events.pop_front();
        }
        !self.events.is_empty() && self.events_open
    }

    /// Builds the inform for the oldest queued event.
    pub fn event_payload(&self, now: Time) -> Result<Vec<u8>> {
        let event = self.events.front().ok_or_else(|| err!("no event is waiting"))?;
        let mut extra = self.last_extra.clone();
        if let Some(up) = extra.get("uptime").and_then(Value::as_i64) {
            extra.insert("uptime".into(), json!(up.saturating_add(now.since(self.last_extra_at).as_secs())));
        }
        let mut m = self.fields(now, extra)?;
        m.retain(|k, _| EVENT_FIELDS.contains(&k.as_str()));
        m.insert("inform_as_notif".into(), json!(true));
        m.insert("notif_reason".into(), json!("event"));
        m.insert("notif_payload".into(), json!(event.payload));
        Ok(base::json::marshal(&Value::Object(m)).into_bytes())
    }

    /// Records whether the controller answered an inform.
    pub fn inform_done(&mut self, was_event: bool, ok: bool) {
        if !was_event {
            self.events_open |= ok;
            return;
        }
        // Without an event: removed from the controller meanwhile
        let Some(event) = self.events.front_mut() else { return };
        if !ok {
            self.events_open = false;
            event.tries = event.tries.saturating_add(1);
        }
        if ok || event.tries >= EVENT_TRIES {
            self.events.pop_front();
        }
    }

    /// Whether to inform again right away. The answer to an event does not
    /// cancel what the regular reply before it asked for.
    pub fn keep_immediate(&mut self, was_event: bool, immediate: bool) -> bool {
        if !was_event {
            self.hurry = immediate;
        }
        immediate || self.hurry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{new_session, TempDir, NEW_KEY};
    use base::clock::SECOND;

    fn radar_event(channel: &str) -> BTreeMap<String, String> {
        [("event_string", "EVT_AP_RadarDetected"), ("vap", "ath1"), ("channel", channel), ("freq", "5260")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into()
    }

    fn event_session(dir: &TempDir) -> Session {
        let mut x = new_session(dir);
        (x.s.adopted, x.s.key) = (true, NEW_KEY.into());
        x.s.mgmt_cfg = "capability=notif,notif-assoc-stat\ncfgversion=1111222233334444\n".into();
        x.s.cfg_version = "1111222233334444".into();
        (x.s.hash_id, x.s.guest_token) = ("0123456789abcdef".into(), "AB".into());
        (x.wifi_caps, x.fw_caps) = (1, 1);
        x
    }

    #[test]
    fn an_event_inform() {
        let dir = TempDir::new();
        let mut x = event_session(&dir);
        let extra = json!({"uptime": 5000, "ip": "192.0.2.7", "netmask": "255.255.255.0", "radio_table": [1],
            "radio_table_stats": [1], "vap_table": [1], "sys_stats": 1, "num_sta": 3});
        let extra = extra.as_object().unwrap();
        let mut now = Time::unix(1_800_000_000);
        x.boot = now;
        x.notify(radar_event("52"), now);
        assert!(!x.event_ready(now), "event before the first regular inform");
        x.payload(now, Some(extra.clone())).unwrap();
        x.inform_done(false, true);
        now = now + SECOND * 4;
        assert!(x.event_ready(now), "event not ready");
        x.s.cfg_version = "5555".into(); // a reply in between
        let js = x.event_payload(now).unwrap();
        let m: Value = serde_json::from_slice(&js).unwrap();
        assert!(m["inform_as_notif"] == true && m["notif_reason"] == "event", "not marked as an event: {m}");
        assert_eq!(m["notif_payload"], json!(radar_event("52")));
        assert_eq!(
            (&m["uptime"], &m["ip"], &m["cfgversion"], &m["default"]),
            (&json!(5004), &json!("192.0.2.7"), &json!("5555"), &json!(false))
        );
        for k in m.as_object().unwrap().keys() {
            let known = ["inform_as_notif", "notif_reason", "notif_payload"].contains(&k.as_str());
            assert!(known || EVENT_FIELDS.contains(&k.as_str()), "field {k} does not belong in an event");
        }
        x.inform_done(true, true);
        assert!(!x.event_ready(now), "sent twice");
        let js = x.payload(now, Some(extra.clone())).unwrap();
        let m: Value = serde_json::from_slice(&js).unwrap();
        assert!(
            m.get("inform_as_notif").is_none() && m["vap_table"] == json!([1]),
            "the next regular inform: {m}"
        );
    }

    // A controller that refuses the event still gets every regular inform.
    #[test]
    fn a_refused_event() {
        let dir = TempDir::new();
        let mut x = event_session(&dir);
        let now = Time::unix(1_800_000_000);
        x.inform_done(false, true);
        x.notify(radar_event("52"), now);
        let mut sent = 0;
        for _ in 0..10 {
            if !x.event_ready(now) {
                x.inform_done(false, true);
                continue;
            }
            sent += 1;
            x.inform_done(true, false);
            assert!(!x.event_ready(now), "two events in a row after a failure");
        }
        assert_eq!(sent, EVENT_TRIES);
        x.inform_done(true, false); // nothing waits any more
        assert!(x.event_payload(now).is_err());
    }

    #[test]
    fn dropped_events() {
        let now = Time::unix(1_800_000_000);
        type Change = fn(&mut Session, &mut Time);
        let cases: [(&str, Change); 5] = [
            ("not adopted", |x, _| x.s.adopted = false),
            ("no notif capability", |x, _| x.s.mgmt_cfg = "capability=notif-assoc-stat\n".into()),
            ("older than EVENT_AGE", |_, now| *now = *now + EVENT_AGE + SECOND),
            ("no mgmt_cfg from UniFi", |x, _| x.s.mgmt_cfg.clear()),
            ("no answer since the start", |x, _| x.events_open = false),
        ];
        let dir = TempDir::new();
        for (name, change) in cases {
            let (mut x, mut at) = (event_session(&dir), now);
            x.inform_done(false, true);
            x.notify(radar_event("52"), at);
            assert!(x.event_ready(at), "{name}: not ready before the change");
            change(&mut x, &mut at);
            assert!(!x.event_ready(at), "{name}: still sent");
        }
        let mut x = event_session(&dir);
        for _ in 0..MAX_EVENTS + 5 {
            x.notify(radar_event("52"), now);
        }
        assert_eq!(x.events.len(), MAX_EVENTS);
    }

    #[test]
    fn hurry_outlives_an_event() {
        let mut x = Session::default();
        assert!(x.keep_immediate(false, true) && x.keep_immediate(true, false));
        assert!(
            !x.keep_immediate(false, false) && !x.keep_immediate(true, false) && x.keep_immediate(true, true)
        );
    }
}
