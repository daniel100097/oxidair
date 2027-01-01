// SPDX-License-Identifier: GPL-2.0-or-later

use crate::qos::max_speed;
use crate::translate::list_eq;
use crate::{Cfg, Op, Plan, UCI};
use base::text::list;
use base::StrMap;
use std::collections::BTreeMap;

const OFDM_RATES: [i64; 8] = [6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000];
/// The 802.11b rates and the OFDM rates.
const ALL_RATES: [i64; 12] = [1000, 2000, 5500, 11000, 6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000];

/// OpenWrt's supported_rates and basic_rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rates {
    pub(crate) supported: Vec<String>,
    pub(crate) basic: Vec<String>,
}

/// Maps a WLAN's minimum data rate (wireless.N.minrate_data,
/// beacon_rate/mgmt_rate, minrate_cck_rates.status, kbps) to OpenWrt's
/// per-iface supported_rates and basic_rate. None = the band's defaults.
pub(crate) fn wlan_rates(cfg: &Cfg, w: &str, band: &str) -> Option<Rates> {
    let get = |opt: &str| cfg.s(&format!("{w}{opt}"));
    let mut min = max_speed(get("minrate_data"));
    let cck = band == "2g" && get("minrate_cck_rates.status") != "false";
    let (all, lowest) = if cck { (&ALL_RATES[..], 1000) } else { (&OFDM_RATES[..], 6000) };
    if min <= lowest && (band != "2g" || cck) {
        return None; // defaults
    }
    min = min.max(lowest);
    let mut sup: Vec<i64> = all.iter().copied().filter(|r| *r >= min).collect();
    sup.sort_unstable();
    let first = *sup.first()?;
    let mgmt = max_speed(get("mgmt_rate"));
    let basic = if sup.contains(&mgmt) { mgmt } else { first };
    Some(Rates { supported: sup.iter().map(i64::to_string).collect(), basic: vec![basic.to_string()] })
}

pub(crate) struct WlanRate {
    pub(crate) ssid: String,
    /// None: the band's defaults.
    pub(crate) rates: Option<Rates>,
    /// 2g, 5g, 6g
    pub(crate) band: String,
}

/// Sets a radio's supported_rates/basic_rate from its WLANs' minimum rates:
/// only when every WLAN on the radio raised its minimum (then the lowest of
/// them applies, so no WLAN gets stricter than it asked). Otherwise the radio
/// keeps the defaults. Per-WLAN rates need per-BSS beacon rates (nl80211
/// BEACON_RATE_LEGACY), which e.g. ath10k lacks.
///
/// The defaults are UniFi's, and on 2.4 GHz those have the 802.11b rates
/// (1 Mbit/s beacons and management frames: wireless.N.beacon_rate=1000,
/// minrate_cck_rates.status=true). OpenWrt's own default leaves them out
/// (legacy_rates 0: 6 Mbit/s and up), so a 2.4 GHz radio with a WLAN on the
/// defaults gets legacy_rates 1. Without them no client could join the
/// 2.4 GHz WLANs of a Linksys E4200 v2 (mwl8k): a Raspberry Pi 3B+ got as far
/// as "authenticated" three times in three tries, and joined at once with
/// them, on the same channel.
pub(crate) fn radio_rate_ops(rr: &BTreeMap<String, Vec<WlanRate>>, cur: &UCI, r: &mut Plan) -> Vec<Op> {
    let mut ops = Vec::new();
    for (sec, ws) in rr {
        let mut pick: Option<&Rates> = None;
        let (mut raised, mut dflt) = (Vec::new(), Vec::new());
        for w in ws {
            let Some(rates) = &w.rates else {
                dflt.push(&w.ssid);
                continue;
            };
            raised.push(&w.ssid);
            // more rates = lower minimum
            if pick.is_none_or(|p| rates.supported.len() > p.supported.len()) {
                pick = Some(rates);
            }
        }
        if !dflt.is_empty() {
            pick = None;
            if !raised.is_empty() {
                r.note(format!(
                    "{sec}: minimum data rate of {} not applied: rates are per radio here and {} use the defaults",
                    list(raised),
                    list(&dflt)
                ));
            }
        }
        let k = format!("wireless.{sec}.");
        let legacy = format!("{k}legacy_rates");
        if !dflt.is_empty() && ws.first().is_some_and(|w| w.band == "2g") && cur.s(&legacy) != "1" {
            let old = cur.s(&legacy);
            ops.push(Op::set(legacy, "1", old));
        }
        for (opt, want) in
            [("supported_rates", pick.map(|p| &p.supported)), ("basic_rate", pick.map(|p| &p.basic))]
        {
            let key = format!("{k}{opt}");
            let old = cur.get(&key);
            match want {
                None => ops.extend(old.map(|old| Op::del(key, old))),
                Some(want) => {
                    let old = old.map_or("", String::as_str);
                    if !list_eq(old, want) {
                        ops.push(Op::list(key, want.clone(), old));
                    }
                }
            }
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_cfg, parse_uci};

    fn rates(supported: &[&str], basic: &str) -> Option<Rates> {
        let supported: Vec<String> = supported.iter().map(ToString::to_string).collect();
        (!supported.is_empty()).then(|| Rates { supported, basic: vec![basic.into()] })
    }

    fn radio0<const N: usize>(ws: [(&str, Option<Rates>, &str); N]) -> BTreeMap<String, Vec<WlanRate>> {
        let ws = ws.map(|(ssid, rates, band)| WlanRate { ssid: ssid.into(), rates, band: band.into() });
        [("radio0".into(), ws.into())].into()
    }

    #[test]
    fn of_a_wlan() {
        let c = parse_cfg(
            "w.minrate_data=12000\nw.mgmt_rate=12000\nw.minrate_cck_rates.status=false
d.minrate_data=1000\nd.minrate_cck_rates.status=true\nn.minrate_data=24000\nn.mgmt_rate=24000\n",
        );
        let from12 = ["12000", "18000", "24000", "36000", "48000", "54000"];
        assert_eq!(wlan_rates(&c, "w.", "2g"), rates(&from12, "12000"));
        assert_eq!(wlan_rates(&c, "d.", "2g"), None, "2g default");
        assert_eq!(wlan_rates(&c, "x.", "5g"), None, "5g default");
        assert_eq!(wlan_rates(&c, "n.", "5g"), rates(&["24000", "36000", "48000", "54000"], "24000"));
    }

    #[test]
    fn of_a_radio() {
        let mut r = Plan::default();
        let from12 = rates(&["12000", "18000", "24000", "36000", "48000", "54000"], "12000");
        let from24 = rates(&["24000", "36000", "48000", "54000"], "24000");
        let mut rr = radio0([("a", from12, "5g"), ("b", from24, "5g")]);
        let ops = radio_rate_ops(&rr, &parse_uci("wireless.radio0=wifi-device\n"), &mut r);
        let first: Vec<&str> = ops.iter().map(|op| op.values()[0].as_str()).collect();
        assert_eq!(first, ["12000", "12000"], "all raised: the lowest");
        let default = WlanRate { ssid: "c".into(), rates: None, band: "5g".into() };
        rr.get_mut("radio0").unwrap().push(default);
        let cur = parse_uci("wireless.radio0.supported_rates='12000'\nwireless.radio0.basic_rate='12000'\n");
        let ops = radio_rate_ops(&rr, &cur, &mut r);
        assert!(ops.len() == 2 && ops[0].is_del(), "one on the defaults: {ops:?}");
        assert_eq!(r.notes, ["radio0: minimum data rate of [a b] not applied: rates are per radio here and [c] use the defaults"]);
    }

    // A 2.4 GHz radio with a WLAN on UniFi's default rates gets the 802.11b
    // rates, which OpenWrt leaves out by default.
    #[test]
    fn legacy() {
        let legacy = |rr, cur: &str| {
            let ops = radio_rate_ops(&rr, &parse_uci(cur), &mut Plan::default());
            ops.iter().find(|o| o.key == "wireless.radio0.legacy_rates").map(|o| o.value().to_string())
        };
        const PLAIN: &str = "wireless.radio0=wifi-device\n";
        assert_eq!(legacy(radio0([("a", None, "2g")]), PLAIN).as_deref(), Some("1"));
        assert_eq!(legacy(radio0([("a", None, "2g")]), "wireless.radio0.legacy_rates='1'\n"), None);
        assert_eq!(legacy(radio0([("a", None, "5g")]), PLAIN), None);
        // every WLAN raised its minimum (no 802.11b rates asked for): the lists rule
        let raised = rates(&["6000", "9000"], "6000");
        assert_eq!(legacy(radio0([("a", raised, "2g")]), PLAIN), None);
    }
}
