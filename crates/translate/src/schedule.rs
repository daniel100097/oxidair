// SPDX-License-Identifier: GPL-2.0-or-later

use crate::Cfg;
use std::collections::BTreeMap;

/// The broadcast or blackout windows for one AP interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schedule {
    /// The UCI wifi-iface section.
    pub section: String,
    /// true: up only in the windows.
    pub on_during: bool,
    /// Day (mon..sun) -> "HHMM-HHMM".
    pub windows: BTreeMap<&'static str, Vec<String>>,
}

use base::StrMap;

// Preserve the controller's accepted range (including hours 24 through 29).
fn window(value: &str) -> bool {
    let valid = |s: &str| matches!(s.as_bytes(), [b'0'..=b'2', b'0'..=b'9', b'0'..=b'5', b'0'..=b'9']);
    value.split_once('-').is_some_and(|(start, end)| valid(start) && valid(end))
}

pub(crate) fn wlan_schedule(cfg: &Cfg, w: &str, section: &str) -> Option<Schedule> {
    if cfg.s(&format!("{w}schedule_enabled")) != "enabled" {
        return None;
    }
    let mut windows = BTreeMap::new();
    for day in ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] {
        let mut times: Vec<String> = (0..32)
            .filter_map(|i| cfg.get(&format!("{w}schedule_{day}.{i}")))
            .filter(|v| window(v))
            .cloned()
            .collect();
        if !times.is_empty() {
            times.sort();
            windows.insert(day, times);
        }
    }
    // UniFi sets schedule_invert for WiFi Blackout Schedule.
    Some(Schedule {
        section: section.into(),
        on_during: cfg.s(&format!("{w}schedule_invert")) != "enabled",
        windows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_cfg;

    #[test]
    fn windows() {
        let c = parse_cfg(
            "wireless.6.schedule_enabled=enabled
wireless.6.schedule_mon.0=0800-0900
wireless.6.schedule_mon.1=1800-1900
wireless.6.schedule_sun.0=bad",
        );
        let s = wlan_schedule(&c, "wireless.6.", "sec").unwrap();
        assert!(s.on_during);
        assert_eq!(s.windows["mon"], ["0800-0900", "1800-1900"]);
        assert!(!s.windows.contains_key("sun"));
        assert!(
            wlan_schedule(&parse_cfg("wireless.1.schedule_enabled=disabled"), "wireless.1.", "x").is_none()
        );
    }

    #[test]
    fn blackout() {
        let mut c = parse_cfg(
            "wireless.1.schedule_enabled=enabled
wireless.1.schedule_invert=enabled
wireless.1.schedule_mon.0=0300-0530",
        );
        let s = wlan_schedule(&c, "wireless.1.", "sec").unwrap();
        assert!(!s.on_during);
        assert_eq!(s.windows["mon"], ["0300-0530"]);
        c.insert("wireless.1.schedule_invert".into(), "disabled".into());
        assert!(wlan_schedule(&c, "wireless.1.", "sec").unwrap().on_during);
    }
}
