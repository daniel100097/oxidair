// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, winners, Cfg};
use base::StrMap;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Steering {
    pub mode: String,
    pub devnames: Vec<String>,
}

pub fn band_steering(cfg: &Cfg) -> Steering {
    let mode = cfg.s("bandsteering.mode");
    if cfg.s("bandsteering.status") != "enabled" || mode == "off" {
        return Steering::default();
    }
    let mut devnames = Vec::new();
    for g in indices(cfg, "bandsteering") {
        if cfg.s(&format!("bandsteering.{g}.status")) != "enabled" {
            continue;
        }
        let p = format!("bandsteering.{g}.vap");
        for v in indices(cfg, &p) {
            let d = cfg.s(&format!("{p}.{v}.devname"));
            if !d.is_empty() {
                devnames.push(d.to_owned());
            }
        }
    }
    if devnames.is_empty() {
        return Steering::default();
    }
    devnames.sort();
    Steering { mode: mode.into(), devnames }
}

/// Roaming Assistant thresholds by SSID and radio. Positive thresholds
/// measure RSSI above the noise floor, just like Minimum RSSI.
pub fn roam_assist(cfg: &Cfg) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for (n, key) in winners(cfg) {
        let p = format!("wireless.{n}.btm_disassoc");
        if cfg.s(&format!("{p}.status")) != "enabled" {
            continue;
        }
        let threshold = match cfg.get(&format!("{p}.threshold")) {
            None => -75,
            Some(raw) => match raw.parse::<i64>() {
                Ok(n @ -127..=-1) => n,
                Ok(n @ 1..=94) => n.saturating_sub(95),
                _ => continue,
            },
        };
        out.insert(format!("{}|{}", key.ssid, key.radio), threshold);
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_cfg, parse_uci, plan, testutil::*, Features};

    #[test]
    fn groups() {
        let c = parse_cfg(
            "bandsteering.status=enabled
bandsteering.mode=prefer_5g
bandsteering.1.status=enabled
bandsteering.1.vap.1.devname=wifi0ap0
bandsteering.1.vap.2.devname=wifi1ap2",
        );
        let s = band_steering(&c);
        assert_eq!(s.mode, "prefer_5g");
        assert_eq!(s.devnames, ["wifi0ap0", "wifi1ap2"]);
        assert_eq!(band_steering(&parse_cfg("bandsteering.status=disabled")), Steering::default());
    }

    #[test]
    fn thresholds() {
        let c = parse_cfg(
            "wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.5.ssid=home
wireless.5.parent=wifi1
wireless.5.btm_disassoc.status=enabled
wireless.5.btm_disassoc.threshold=-75
wireless.6.ssid=iot
wireless.6.parent=wifi1
wireless.6.btm_disassoc.status=enabled
wireless.6.btm_disassoc.threshold=20
wireless.7.ssid=guest
wireless.7.parent=wifi1
wireless.7.btm_disassoc.status=disabled
wireless.7.btm_disassoc.threshold=-70",
        );
        assert_eq!(roam_assist(&c), BTreeMap::from([("home|wifi1".into(), -75), ("iot|wifi1".into(), -75)]));
    }

    #[test]
    fn same_ssid_twice() {
        let mut c = parse_cfg(
            "wireless.1.ssid=a
wireless.1.parent=wifi1
wireless.2.ssid=a
wireless.2.parent=wifi1
wireless.2.btm_disassoc.status=enabled
wireless.2.btm_disassoc.threshold=-70",
        );
        assert!(roam_assist(&c).is_empty());
        put(&mut c, [("aaa.2.wpa.psk", "password-one")]);
        assert_eq!(roam_assist(&c)["a|wifi1"], -70);
    }

    #[test]
    fn default_threshold() {
        let mut c = parse_cfg(
            "wireless.1.ssid=example
wireless.1.parent=wifi0
wireless.1.btm_disassoc.status=enabled",
        );
        assert_eq!(roam_assist(&c)["example|wifi0"], -75);
        for bad in ["", "0", "95", "-128", "-70; reboot"] {
            put(&mut c, [("wireless.1.btm_disassoc.threshold", bad)]);
            assert!(roam_assist(&c).is_empty());
        }
        let u = parse_uci(CUR);
        let f = Features::default();
        for status in ["", "disabled"] {
            let off = parse_cfg(&format!("{CFG}wireless.1.btm_disassoc.status={status}"));
            assert!(roam_assist(&off).is_empty());
            assert_eq!(plan(&off, &u, &f), plan(&parse_cfg(CFG), &u, &f));
        }
    }
}
