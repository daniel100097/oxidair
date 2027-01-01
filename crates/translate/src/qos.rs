// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, Cfg};
use base::StrMap;
use serde::{Deserialize, Serialize};
use std::num::IntErrorKind;

/// Per-client user group limits in kbps. Zero means unlimited. The field
/// names also occur in traffic_policy on older installations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct VAPLimit {
    pub devname: String,
    pub down_kbps: i64,
    pub up_kbps: i64,
}

// A number out of range counts as the largest or smallest one.
pub(crate) fn max_speed(s: &str) -> i64 {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.starts_with('+') {
        return 0;
    }
    let magnitude = match digits.parse::<u64>() {
        Ok(v) => v,
        Err(e) if *e.kind() == IntErrorKind::PosOverflow => u64::MAX,
        Err(_) => return 0,
    };
    if s.starts_with('-') {
        i64::try_from(magnitude).map_or(i64::MIN, i64::saturating_neg)
    } else {
        i64::try_from(magnitude).unwrap_or(i64::MAX)
    }
}

pub fn qos_limits(cfg: &Cfg) -> Vec<VAPLimit> {
    if cfg.s("qos.status") != "enabled" {
        return Vec::new();
    }
    let mut out = Vec::new();
    for n in indices(cfg, "qos.vap") {
        let p = format!("qos.vap.{n}");
        let down_kbps = max_speed(cfg.s(&format!("{p}.dwnlink.maxspeed")));
        let up_kbps = indices(cfg, &format!("{p}.uplink"))
            .into_iter()
            .map(|u| max_speed(cfg.s(&format!("{p}.uplink.{u}.maxspeed"))))
            .filter(|&v| v > 0)
            .min()
            .unwrap_or_default();
        let devname = cfg.s(&format!("{p}.devname"));
        if (down_kbps > 0 || up_kbps > 0) && !devname.is_empty() {
            out.push(VAPLimit { devname: devname.into(), down_kbps, up_kbps });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speed_syntax_and_range() {
        for (s, want) in [
            ("-9223372036854775809", i64::MIN),
            ("9223372036854775808", i64::MAX),
            ("+9223372036854775808", i64::MAX),
            ("++1", 0),
            ("-+1", 0),
            ("9223372036854775808x", 0),
            ("18446744073709551616x", i64::MAX),
        ] {
            assert_eq!(max_speed(s), want, "{s}");
        }
    }

    #[test]
    fn lowest_positive_uplink() {
        let c = crate::parse_cfg(
            "qos.status=enabled
qos.vap.1.devname=ath1
qos.vap.1.dwnlink.maxspeed=150
qos.vap.1.uplink.1.maxspeed=30
qos.vap.1.uplink.2.maxspeed=0
qos.vap.1.uplink.3.maxspeed=25
qos.vap.2.dwnlink.maxspeed=10
qos.vap.3.devname=ath3
qos.vap.3.dwnlink.maxspeed=10; bad",
        );
        assert_eq!(
            serde_json::json!(qos_limits(&c)),
            serde_json::json!([{"Devname":"ath1","DownKbps":150,"UpKbps":25}])
        );
    }
}
