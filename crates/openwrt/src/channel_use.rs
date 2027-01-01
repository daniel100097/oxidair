// SPDX-License-Identifier: GPL-2.0-or-later

use crate::unifi::ReportRow;
use crate::{pct, Radio, Survey};
use serde_json::Value;

/// Use the in-use entry matching iwinfo. Zero is a measurement, a missing
/// counter cannot be subtracted. Leave room for multiplication by 200 in pct.
pub(crate) fn current_survey(data: &str, freq: i64) -> Survey {
    let mut s = Survey { busy: -1, rx: -1, tx: -1, ..Default::default() };
    let mut in_use = false;
    for line in data.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let (key, value) = (key.trim(), value.trim());
        if key == "frequency" {
            if in_use {
                break;
            }
            in_use = freq > 0
                && value
                    .strip_suffix(" MHz [in use]")
                    .is_some_and(|mhz| mhz.strip_suffix(".0").unwrap_or(mhz) == freq.to_string());
            continue;
        }
        if !in_use {
            continue;
        }
        let Some(n) = value
            .strip_suffix(" ms")
            .filter(|v| v.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v < 1 << 55)
        else {
            continue;
        };
        match key {
            "channel active time" => s.active = n,
            "channel busy time" => s.busy = n,
            "channel receive time" if !s.bss_rx => s.rx = n,
            "channel BSS receive time" => {
                s.rx = n;
                s.bss_rx = true;
            }
            "channel transmit time" => s.tx = n,
            _ => (),
        }
    }
    s
}

impl Radio {
    /// Network copies the utilization fields from athstats when cu_total
    /// exists. A gap in comparable readings leaves PHY rates unpenalized.
    pub(super) fn channel_use(
        &self,
        prev: Option<&Radio>,
        radio: &mut Value,
        ath: &mut Value,
        stats: &mut Value,
    ) -> i64 {
        let Some(old) = prev else { return 100 };
        if self.phy != old.phy
            || self.band != old.band
            || self.channel != old.channel
            || self.channel == 0
            || self.freq != old.freq
            || self.width != old.width
            || self.ext_channel != old.ext_channel
        {
            return 100;
        }
        let (a, b) = (old.survey, self.survey);
        let active = b.active.wrapping_sub(a.active);
        let busy = b.busy.wrapping_sub(a.busy);
        if a.active <= 0 || active <= 0 || a.busy < 0 || busy < 0 || busy > active {
            return 100;
        }
        let total = pct(busy, active);
        ath.put("cu_total", total.into());
        stats.put("cu_total", total.into());
        let rx = b.rx.wrapping_sub(a.rx);
        let tx = b.tx.wrapping_sub(a.tx);
        if a.bss_rx != b.bss_rx || a.rx < 0 || a.tx < 0 || rx < 0 || tx < 0 || rx > busy.saturating_sub(tx) {
            return 100;
        }
        // Network stacks the shares. Rounding them independently can put
        // their sum one point above the rounded total.
        let transmit = pct(tx, active);
        let receive = total.saturating_sub(transmit).min(pct(rx, active));
        let other = total.saturating_sub(transmit).saturating_sub(receive);
        for row in [ath, stats] {
            row.put("cu_self_rx", receive.into());
            row.put("cu_self_tx", transmit.into());
            row.put("cu_interf", other.into());
        }
        radio.put("cu_interf", other.into());
        100i64.saturating_sub(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Snapshot, StationSink};
    use serde_json::json;

    #[test]
    fn read_current_survey() {
        let text = "frequency: 5180 MHz [in use]
noise: -99 dBm
channel active time: 1000 ms
channel busy time: 500 ms
channel receive time: 140 ms
channel transmit time: 0 ms
channel BSS receive time: 80 ms
Survey data from wlan0
frequency: 5200 MHz
channel active time: 9999 ms";
        let normal = Survey { active: 1000, busy: 500, rx: 80, tx: 0, bss_rx: true };
        for (from, to, want) in [
            ("5180", "5180.0", normal),
            ("5180", "5200", Survey { busy: -1, rx: -1, tx: -1, ..Default::default() }),
            ("BSS receive", "other", Survey { rx: 140, bss_rx: false, ..normal }),
            ("500 ms", "18446744073709551615 ms", Survey { busy: -1, ..normal }),
            ("transmit time", "other", Survey { tx: -1, ..normal }),
        ] {
            assert_eq!(current_survey(&text.replacen(from, to, 1), 5180), want);
        }
    }

    #[test]
    fn channel_use() {
        let start = Radio {
            phy: "phy0".into(),
            section: "radio0".into(),
            band: "na".into(),
            channel: 36,
            freq: 5180,
            width: 80,
            survey: Survey { active: 1000, busy: 200, rx: 20, tx: 10, ..Default::default() },
            ..Default::default()
        };
        let prev = Snapshot { uptime: 500, radios: vec![start.clone()], ..Default::default() };
        for case in [
            "normal",
            "rounding",
            "idle",
            "retune",
            "width",
            "extension",
            "new phy",
            "reset",
            "stuck",
            "impossible busy",
            "missing tx",
            "different rx",
            "overlap",
        ] {
            let mut r = Radio {
                survey: Survey { active: 2000, busy: 600, rx: 120, tx: 60, ..Default::default() },
                ..start.clone()
            };
            match case {
                "rounding" => {
                    r.survey = Survey { active: 1200, busy: 202, rx: 21, tx: 11, ..Default::default() }
                }
                "idle" => r.survey = Survey { active: 1001, ..start.survey },
                "retune" => {
                    r.channel = 40;
                    r.freq = 5200;
                }
                "width" => r.width = 40,
                "extension" => r.ext_channel = -1,
                "new phy" => r.phy = "phy1".into(),
                "reset" => r.survey.busy = 1,
                "stuck" => r.survey = start.survey,
                "impossible busy" => r.survey.busy = 1400,
                "missing tx" => r.survey.tx = -1,
                "different rx" => r.survey.bss_rx = true,
                "overlap" => r.survey.rx = 420,
                _ => (),
            }
            let want = match case {
                "normal" => json!([40, 10, 5, 25]),
                "rounding" => json!([1, 0, 1, 0]),
                "idle" => json!([0, 0, 0, 0]),
                "missing tx" | "different rx" | "overlap" => json!([40, null, null, null]),
                _ => json!([null, null, null, null]),
            };
            let mut s = Snapshot { uptime: 501, radios: vec![r], ..Default::default() };
            let f = s.fields(
                Some(&prev),
                &crate::CfgInfo::default(),
                &std::collections::BTreeMap::new(),
                &StationSink::default(),
            );
            let radio = &f["radio_table"][0];
            for row in [&radio["athstats"], &f["radio_table_stats"][0]] {
                for (i, key) in ["cu_total", "cu_self_rx", "cu_self_tx", "cu_interf"].iter().enumerate() {
                    assert_eq!(row.get(key), (!want[i].is_null()).then_some(&want[i]), "{case}: {key}");
                }
                assert_eq!(radio.get("cu_interf"), row.get("cu_interf"));
            }
        }
    }
}
