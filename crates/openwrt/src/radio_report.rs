// SPDX-License-Identifier: GPL-2.0-or-later

use crate::Radio;

impl Radio {
    pub(crate) fn vap_radio_fields(&self, row: &mut serde_json::Value) {
        if let Some(row) = row.as_object_mut() {
            if self.tx_measured {
                row.insert("tx_power".into(), self.tx_power.into());
            }
            if self.width > 0 {
                row.insert("bw".into(), self.width.into());
            }
            if self.ext_channel != 0 {
                row.insert("extchannel".into(), self.ext_channel.into());
            }
        }
    }
}

use crate::atoi32;

pub(crate) fn mode_width(mode: &str) -> i64 {
    match mode {
        "NOHT" | "HT20" | "VHT20" | "HE20" | "EHT20" => 20,
        "HT40" | "HT40+" | "HT40-" | "VHT40" | "HE40" | "EHT40" => 40,
        "VHT80" | "HE80" | "EHT80" => 80,
        "VHT160" | "HE160" | "EHT160" => 160,
        "EHT320" => 320,
        _ => 0,
    }
}

impl Radio {
    // A channel switch can happen between iw and iwinfo. Use iw's
    // operating width only when primary and frequency still agree.
    pub(crate) fn operating_width(&mut self, mode: &str, channel: &str) {
        self.width = mode_width(mode);
        let mut f = channel.split_whitespace().map(atoi32);
        let (Some(primary), Some(freq), Some(width), Some(center), None) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            return;
        };
        if primary <= 0
            || freq <= 0
            || primary != self.channel
            || freq != self.freq
            || !matches!(width, 20 | 40 | 80 | 160 | 320)
        {
            return;
        }
        let offset = center.saturating_sub(freq);
        if offset.abs() >= width / 2 || offset.saturating_add(width / 2).saturating_sub(10) % 20 != 0 {
            return;
        }
        self.width = width;
        if width == 40 {
            self.ext_channel = offset / 10;
        }
    }

    pub(crate) fn power_limits(&mut self, list: &str, power: &str) {
        for dbm in crate::collect::power_levels(list).filter(|n| *n != 255) {
            if !self.tx_range || dbm < self.tx_min {
                self.tx_min = dbm;
            }
            if !self.tx_range || dbm > self.tx_max {
                self.tx_max = dbm;
            }
            self.tx_range = true;
        }
        // A frequency maximum alone cannot set low or medium presets.
        if self.tx_range || self.freq <= 0 {
            return;
        }
        let mut f = power.split_whitespace();
        let (Some("*"), Some(mhz), Some("MHz"), Some(ch), Some(dbm), Some(unit)) =
            (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            return;
        };
        let primary = ch.strip_prefix('[').and_then(|v| v.strip_suffix(']')).and_then(|v| v.parse().ok());
        let Some(dbm) = dbm.strip_prefix('(').and_then(|n| n.parse::<f64>().ok()) else { return };
        if unit.starts_with("dBm)")
            && primary == Some(self.channel)
            && i32::try_from(self.freq).is_ok_and(|freq| mhz.parse().ok() == Some(f64::from(freq)))
            && (0.0..255.0).contains(&dbm)
        {
            // The frequency limit is rounded down to whole dBm.
            let Some(limit) = base::json::int(dbm) else { return };
            self.tx_max = limit;
            self.tx_max_only = true;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn channel_script() {
        let block = crate::collect_script()
            .split_once("echo \"=== apvlans\";")
            .unwrap()
            .1
            .split_once("devices=$(ubus call iwinfo devices")
            .unwrap()
            .0;
        let iw = r#"Interface phy0-ap0
	ssid === board
	type AP
	channel 6 (2437.0 MHz), width: 40 MHz, center1: 2447 MHz
Interface phy0-ap0-v20
	type AP/VLAN
Interface phy1-ap0
	channel 36 (5180 MHz), width: 80+80 MHz, center1: 5210 MHz, center2: 5775 MHz
Interface $bad
	channel 6 (2437 MHz), width: 40 MHz, center1: 2447 MHz"#;
        let out = std::process::Command::new("sh")
            .args(["-c", &format!("iwdev=$1\n{block}"), "probe", iw])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"phy0-ap0-v20\n=== channel phy0-ap0\n6 2437 40 2447\n");
    }
}
