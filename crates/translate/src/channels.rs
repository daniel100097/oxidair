// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::Opts;
use crate::{Cfg, Features, Op, Plan, UCI};
use base::StrMap;
use std::collections::{BTreeMap, BTreeSet};

/// The channel width in MHz an htmode asks for (HT40+, VHT80, HE160, EHT320...).
pub fn ht_width(htmode: &str) -> i64 {
    let mut w: i64 = 0;
    for c in htmode.bytes() {
        if c.is_ascii_digit() {
            w = w.saturating_mul(10).saturating_add(i64::from(c.wrapping_sub(b'0')));
        } else if w > 0 {
            break;
        }
    }
    match w {
        160.. => 160,
        80.. => 80,
        40.. => 40,
        _ => 20,
    }
}

/// The channels of the width-MHz block that holds channel c in the 5 GHz
/// channel plan (36-144 and 149-177, each in steps of 20 MHz).
pub fn block5(c: i64, width: i64) -> Vec<i64> {
    let base = if c >= 149 { 149 } else { 36 };
    let n = (width / 20).max(1);
    let number = c.saturating_sub(base) / 4;
    let first = number.saturating_sub(number.checked_rem(n).unwrap_or(0));
    (0..n).map(|i| base.saturating_add(first.saturating_add(i).saturating_mul(4))).collect()
}

const AUTO24: &str = "1 6 11";

impl Plan {
    #[expect(clippy::too_many_arguments, reason = "all of one radio")]
    pub(crate) fn auto_channels(
        &mut self,
        cfg: &Cfg,
        p: &str,
        cur: &UCI,
        k: &str,
        want: &mut Opts,
        band: &str,
        sec: &str,
        f: &Features,
    ) {
        if want.s("channel").is_empty() {
            return;
        }
        let old = |opt: &str| cur.s(&format!("{k}{opt}"));
        let ht = match want.s("htmode") {
            "" => old("htmode"),
            ht => ht,
        }
        .to_string();
        let owned = old("uow_channels") == "1";
        if want.s("channel") == "auto" {
            if band == "2g" {
                want.set("channels", AUTO24);
            }
            let dfs = band == "5g" && cfg.s(&format!("{p}acsdfs")) == "disabled";
            let blocked = cfg.s(&format!("{p}blklst"));
            if dfs || !blocked.is_empty() {
                let known = f.channels.get(cfg.s(&format!("{p}phyname")));
                let channels = known.map_or_else(Vec::new, |c| allowed_channels(c, band, &ht, blocked, dfs));
                if channels.is_empty() {
                    want.remove("channels");
                    want.remove("channel");
                    want.remove("htmode");
                    self.note(format!(
                        "radio {sec}: no usable automatic channels found, leaving channel settings unchanged"
                    ));
                    return;
                }
                want.set("channels", channels.join(" "));
                want.set("uow_channels", "1");
            }
            if let Some(a) = f.auto_channel.get(sec).filter(|a| a.channel > 0 && a.htmode == ht) {
                let ch = a.channel.to_string();
                if want.s("channels").is_empty() || want.s("channels").split_whitespace().any(|c| c == ch) {
                    self.note(format!("radio {sec}: automatic channel asked for, but hostapd's channel selection failed on this radio: channel {ch}, chosen by the daemon"));
                    want.set("channel", ch);
                }
            }
        }
        for opt in ["channels", "uow_channels"] {
            let old = old(opt);
            if !old.is_empty() && want.s(opt).is_empty() && (owned || opt == "channels" && old == AUTO24) {
                self.ops.push(Op::del(format!("{k}{opt}"), old));
            }
        }
    }

    /// A 6 GHz radio gets MHz in place of a channel number. Channel 2 has its
    /// own frequency outside the regular 20 MHz grid.
    pub(crate) fn radio_channel(
        &mut self,
        c: &Cfg,
        p: &str,
        band: &str,
        available: Option<&BTreeMap<i64, bool>>,
    ) -> String {
        let raw = c.s(&format!("{p}freq"));
        if band != "6g" || raw.is_empty() {
            return c.s(&format!("{p}channel")).into();
        }
        if raw == "0" {
            return "auto".into();
        }
        let channel = match raw.parse::<i64>() {
            Ok(mhz) if mhz.to_string() != raw => None,
            Ok(5935) => Some(2),
            // Channel 1 is 5955 MHz, 5 is 5975, up to 233.
            Ok(mhz) => mhz
                .checked_sub(5950)
                .filter(|above| (5..=1165).contains(above) && above % 20 == 5)
                .map(|above| above / 5),
            Err(_) => None,
        };
        match channel {
            Some(ch) if available.is_none_or(|a| a.is_empty() || a.contains_key(&ch)) => ch.to_string(),
            _ => {
                self.note(format!("{p}freq: invalid or unavailable 6 GHz frequency, channel left unchanged"));
                String::new()
            }
        }
    }
}

pub(crate) fn allowed_channels(
    channels: &BTreeMap<i64, bool>,
    band: &str,
    ht: &str,
    raw: &str,
    no_dfs: bool,
) -> Vec<String> {
    let blocked: BTreeSet<i64> = raw.split(',').filter_map(|s| s.trim().parse().ok()).collect();
    let ok = |n: &i64| channels.get(n).is_some_and(|dfs| !blocked.contains(n) && (!*dfs || !no_dfs));
    let usable = |n: &i64| match band {
        "2g" => matches!(n, 1 | 6 | 11),
        "5g" => *n >= 36 && block5(*n, ht_width(ht)).iter().all(ok),
        _ => true,
    };
    channels.keys().filter(|n| ok(n) && usable(n)).map(i64::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{has_note, map, op, put, replan};
    use crate::{parse_cfg, plan, AutoChannel};

    fn channels<const N: usize>(list: [(i64, bool); N]) -> BTreeMap<i64, bool> {
        list.into()
    }

    fn chosen(radio: &str, channel: i64, htmode: &str) -> BTreeMap<String, AutoChannel> {
        [(radio.into(), AutoChannel { channel, htmode: htmode.into() })].into()
    }

    // Automatic channel on 2.4 GHz is kept to 1, 6 and 11. A channel from the
    // controller takes the list away again.
    #[test]
    fn auto_on_24_ghz() {
        let mut cur = map([
            ("wireless.radio0", "wifi-device"),
            ("wireless.radio0.band", "2g"),
            ("wireless.radio0.channel", "auto"),
            ("wireless.radio0.htmode", "HT20"),
            ("wireless.radio0.disabled", "0"),
        ]);
        let mut cfg = map([
            ("radio.1.phyname", "wifi0"),
            ("radio.1.ieee_mode", "11nght20"),
            ("radio.1.channel", "auto"),
            ("radio.1.status", "enabled"),
        ]);
        const KEY: &str = "wireless.radio0.channels";
        let f = Features::default();
        assert_eq!(op(&plan(&cfg, &cur, &f), KEY).map(Op::value), Some("1 6 11"));
        put(&mut cur, [(KEY, "1 6 11")]);
        assert_eq!(op(&plan(&cfg, &cur, &f), KEY), None, "already set");
        put(&mut cfg, [("radio.1.channel", "6")]);
        let r = plan(&cfg, &cur, &f);
        assert!(op(&r, KEY).is_some_and(Op::is_del), "a fixed channel must remove the list");
    }

    // A channel the daemon chose replaces "auto" while the htmode is the one it
    // was chosen for. A channel set in the controller always wins.
    #[test]
    fn chosen_by_the_daemon() {
        let mut cur = map([
            ("wireless.radio1", "wifi-device"),
            ("wireless.radio1.band", "5g"),
            ("wireless.radio1.channel", "auto"),
            ("wireless.radio1.htmode", "HT40"),
            ("wireless.radio1.disabled", "0"),
        ]);
        let mut cfg = map([
            ("radio.1.phyname", "wifi1"),
            ("radio.1.ieee_mode", "11naht40"),
            ("radio.1.channel", "auto"),
            ("radio.1.status", "enabled"),
        ]);
        #[track_caller]
        fn check(cfg: &Cfg, cur: &UCI, f: &Features, channel: &str, note: bool) {
            let r = plan(cfg, cur, f);
            let got = op(&r, "wireless.radio1.channel").map_or("", Op::value);
            assert_eq!((got, has_note(&r, "chosen by the daemon")), (channel, note), "{:?}", r.notes);
        }
        let mut f = Features::default();
        check(&cfg, &cur, &f, "", false);
        f.auto_channel = chosen("radio1", 36, "HT40");
        check(&cfg, &cur, &f, "36", true);
        // already on it: nothing to change, the note stays
        put(&mut cur, [("wireless.radio1.channel", "36")]);
        check(&cfg, &cur, &f, "", true);
        // chosen for another width: back to auto
        f.auto_channel = chosen("radio1", 165, "HT20");
        check(&cfg, &cur, &f, "auto", false);
        // the controller names a channel
        f.auto_channel = chosen("radio1", 36, "HT40");
        put(&mut cfg, [("radio.1.channel", "149")]);
        check(&cfg, &cur, &f, "149", false);
    }

    #[test]
    fn restrictions() {
        let mut cur = map([
            ("wireless.r", "wifi-device"),
            ("wireless.r.band", "5g"),
            ("wireless.r.channel", "auto"),
            ("wireless.r.htmode", "HT40"),
            ("wireless.r.disabled", "0"),
        ]);
        let mut cfg = map([
            ("radio.1.phyname", "wifi1"),
            ("radio.1.channel", "auto"),
            ("radio.1.ieee_mode", "11naht40"),
        ]);
        let known = channels([
            (36, false),
            (40, false),
            (44, false),
            (48, false),
            (52, true),
            (56, true),
            (149, false),
        ]);
        let mut f = Features { channels: [("wifi1".into(), known)].into(), ..Features::default() };
        assert_eq!(plan(&cfg, &cur, &f).ops, []);
        f.auto_channel = chosen("r", 36, "HT40");
        put(
            &mut cfg,
            [("radio.1.blklst", "40,evil\nset wireless.r.channel=36"), ("radio.1.acsdfs", "disabled")],
        );
        replan(&cfg, &mut cur, &f);
        assert_eq!((cur.s("wireless.r.channels"), cur.s("wireless.r.channel")), ("44 48", "auto"));
        put(&mut cfg, [("radio.1.acsdfs", "enabled")]);
        replan(&cfg, &mut cur, &f);
        assert_eq!(cur.s("wireless.r.channels"), "44 48 52 56");
        put(&mut cfg, [("radio.1.blklst", "36,44,52")]);
        let r = plan(&cfg, &cur, &f);
        assert!(r.ops.is_empty() && !r.notes.is_empty(), "{r:?}");
        put(&mut cfg, [("radio.1.channel", "36")]);
        replan(&cfg, &mut cur, &f);
        assert_eq!((cur.s("wireless.r.channels"), cur.s("wireless.r.uow_channels")), ("", ""));
        let on_24 = channels([(1, false), (2, false), (6, false), (13, false)]);
        assert_eq!(allowed_channels(&on_24, "2g", "HT20", "1", false), ["6"]);
    }

    #[test]
    fn no_channel_left_keeps_the_width() {
        let cur = map([
            ("wireless.r", "wifi-device"),
            ("wireless.r.band", "5g"),
            ("wireless.r.channel", "36"),
            ("wireless.r.htmode", "HT20"),
            ("wireless.r.disabled", "0"),
        ]);
        let cfg = map([
            ("radio.1.phyname", "wifi1"),
            ("radio.1.channel", "auto"),
            ("radio.1.ieee_mode", "11naht40"),
            ("radio.1.acsdfs", "disabled"),
        ]);
        let f =
            Features { channels: [("wifi1".into(), channels([(36, false)]))].into(), ..Features::default() };
        let r = plan(&cfg, &cur, &f);
        assert!(r.ops.is_empty() && !r.notes.is_empty(), "{r:?}");
    }

    #[test]
    fn six_ghz() {
        let mut f = Features {
            phys: Some(map([("wifi2", "6g")])),
            sections: map([("wifi2", "radio2")]),
            ..Features::default()
        };
        let mut c = parse_cfg(
            "radio.3.phyname=wifi2\nradio.3.status=enabled\nradio.3.ieee_mode=11axhe80\nradio.3.freq=6135\n",
        );
        #[track_caller]
        fn check(c: &Cfg, f: &Features, want: &str) {
            let mut u = map([
                ("wireless.radio2", "wifi-device"),
                ("wireless.radio2.band", f.phys.as_ref().unwrap().s("wifi2")),
                ("wireless.radio2.channel", "21"),
                ("wireless.radio2.htmode", "HE80"),
            ]);
            replan(c, &mut u, f);
            assert_eq!(u.s("wireless.radio2.channel"), want, "freq {}", c.s("radio.3.freq"));
        }
        check(&c, &f, "37");
        put(&mut c, [("radio.3.channel", "1")]);
        for (freq, channel) in [
            ("0", "auto"),
            ("5935", "2"),
            ("5955", "1"),
            ("7115", "233"),
            ("5950", "21"),
            ("5960", "21"),
            ("7135", "21"),
            ("5180", "21"),
            ("6135\nfoo", "21"),
            ("", "1"),
        ] {
            put(&mut c, [("radio.3.freq", freq)]);
            check(&c, &f, channel);
        }
        put(&mut c, [("radio.3.freq", "6135")]);
        f.channels = [("wifi2".into(), channels([(1, false)]))].into();
        check(&c, &f, "21");
        f.phys = Some(map([("wifi2", "5g")]));
        check(&c, &f, "1");
    }
}
