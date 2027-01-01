// SPDX-License-Identifier: GPL-2.0-or-later

use crate::duplicate::wlan_ssid;
use crate::meshdown::owns_mesh_down;
use crate::translate::{ap_radios, indices};
use crate::{Cfg, Op, Plan, MESH_DOWN_SECTION, UCI};
use base::StrMap;
use std::collections::{BTreeMap, BTreeSet};

/// The UniFi's per-radio station manager (docs/internals.md), sent with the
/// site's advanced features on:
///
/// ```text
/// stamgr.<n>.radio=ng|na|6e
/// stamgr.<n>.minrssi.status=true|false  stamgr.<n>.minrssi.rssi=<dBm>
/// stamgr.<n>.loadbalance.status=true|false  stamgr.<n>.loadbalance.maxsta=<n>
/// ```
///
/// Minimum RSSI -> the radio's rssi_reject_assoc_rssi (hostapd refuses weaker
/// clients. The daemon also drops connected ones, crate oxidair). Load balancing ->
/// maxassoc on the radio's UniFi-managed interfaces (unifi_* and any
/// interface carrying a UniFi SSID).
pub(crate) fn plan_stamgr(cfg: &Cfg, cur: &UCI, r: &mut Plan) -> Vec<Op> {
    let radios = ap_radios(cur);
    // radio section -> value
    let mut min_rssi = BTreeMap::new();
    let mut max_sta = BTreeMap::new();
    for i in 1..=8 {
        let get = |opt: &str| cfg.s(&format!("stamgr.{i}.{opt}"));
        let radio = get("radio");
        if radio.is_empty() {
            continue;
        }
        let band = match radio {
            "ng" => "2g",
            "na" => "5g",
            "6e" => "6g",
            _ => "",
        };
        let Some(sec) = radios.get(band).filter(|sec| !sec.is_empty()) else {
            r.note(format!("stamgr.{i}: no {radio} radio here"));
            continue;
        };
        if get("minrssi.status") == "true" {
            if let Some(v) = get("minrssi.rssi").parse::<i64>().ok().filter(|v| *v != 0) {
                // RSSI above the noise floor -> dBm
                min_rssi.insert(*sec, if v > 0 { v.saturating_sub(95) } else { v }.to_string());
            }
        }
        if get("loadbalance.status") == "true" {
            if let Some(v) = get("loadbalance.maxsta").parse::<i64>().ok().filter(|v| *v > 0) {
                max_sta.insert(*sec, v.to_string());
            }
        }
    }
    // interfaces the UniFi manages: named unifi_*, or carrying one of its
    // SSIDs (a WLAN adopted onto an existing section, like ap0/ap1 here)
    let ssids: BTreeSet<&str> =
        indices(cfg, "wireless").into_iter().map(|n| wlan_ssid(cfg, n)).filter(|s| !s.is_empty()).collect();
    let mut ops = Vec::new();
    let mut set = |key: String, want: Option<&String>| {
        let old = cur.get(&key);
        match want {
            Some(want) if old != Some(want) => {
                ops.push(Op::set(key, want, old.map_or("", String::as_str)));
            }
            None => ops.extend(old.map(|old| Op::del(key, old))),
            _ => {}
        }
    };
    let mut secs: Vec<&str> = radios.values().copied().collect();
    secs.sort_unstable();
    for sec in secs {
        set(format!("wireless.{sec}.rssi_reject_assoc_rssi"), min_rssi.get(sec));
        for (k, v) in cur {
            let s = k.strip_prefix("wireless.").unwrap_or(k);
            if v != "wifi-iface" || s == MESH_DOWN_SECTION && !owns_mesh_down(cur) {
                continue;
            }
            let get = |opt: &str| cur.s(&format!("{k}.{opt}"));
            if (s.starts_with("unifi_") || ssids.contains(get("ssid")))
                && get("device") == sec
                && get("mode") == "ap"
            {
                set(format!("{k}.maxassoc"), max_sta.get(sec));
            }
        }
    }
    ops
}

/// radio.outdoor (Indoor/Outdoor in the UniFi). OpenWrt keeps the kernel's
/// channel rules per country only. What changes is the environment byte of the
/// Country IE clients see (country3 'O' = 0x4f, with the Country IE on).
/// Indoor = OpenWrt's default (both unset).
pub(crate) fn plan_outdoor(cfg: &Cfg, cur: &UCI, r: &mut Plan) -> Vec<Op> {
    let out = match cfg.s("radio.outdoor") {
        "" => return Vec::new(),
        v => v == "enabled",
    };
    let mut ops = Vec::new();
    for (k, _) in cur.iter().filter(|(_, v)| *v == "wifi-device") {
        for (opt, want) in [("country3", "0x4f"), ("ieee80211d", "1")] {
            let key = format!("{k}.{opt}");
            let old = cur.s(&key);
            if out && old != want {
                ops.push(Op::set(key, want, old));
            } else if !out && old == want && cur.s(&format!("{k}.country3")) == "0x4f" {
                // only undo outdoor mode
                ops.push(Op::del(key, old));
            }
        }
    }
    if out && !ops.is_empty() {
        r.note("outdoor mode: Country IE environment 'O'; channel limits stay the country's (OpenWrt has no outdoor channel table)");
    }
    crate::sort_ops(&mut ops);
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{map, put};

    #[test]
    fn station_manager() {
        let cur = map([
            ("wireless.radio0", "wifi-device"),
            ("wireless.radio0.band", "2g"),
            ("wireless.radio1", "wifi-device"),
            ("wireless.radio1.band", "5g"),
            ("wireless.unifi_radio1_2", "wifi-iface"),
            ("wireless.unifi_radio1_2.device", "radio1"),
            ("wireless.unifi_radio1_2.mode", "ap"),
            ("wireless.default_radio1", "wifi-iface"),
            ("wireless.default_radio1.device", "radio1"),
            ("wireless.default_radio1.mode", "ap"),
            // a UniFi WLAN adopted onto an existing section (the OnHub's ap1)
            ("wireless.ap1", "wifi-iface"),
            ("wireless.ap1.device", "radio1"),
            ("wireless.ap1.mode", "ap"),
            ("wireless.ap1.ssid", "home"),
            ("wireless.radio0.rssi_reject_assoc_rssi", "-70"),
        ]);
        let cfg = map([
            ("stamgr.2.radio", "na"),
            ("stamgr.2.minrssi.status", "true"),
            ("stamgr.2.minrssi.rssi", "-75"),
            ("stamgr.2.loadbalance.status", "true"),
            ("stamgr.2.loadbalance.maxsta", "30"),
            ("wireless.1.ssid", "home"),
            ("stamgr.1.radio", "ng"),
            ("stamgr.1.minrssi.status", "false"),
            ("stamgr.1.minrssi.rssi", "-70"),
        ]);
        let mut r = Plan::default();
        // Interfaces that the UniFi does not manage are left alone.
        assert_eq!(
            plan_stamgr(&cfg, &cur, &mut r),
            [
                Op::del("wireless.radio0.rssi_reject_assoc_rssi", "-70"), // switched off in the UniFi
                Op::set("wireless.radio1.rssi_reject_assoc_rssi", "-75", ""),
                Op::set("wireless.ap1.maxassoc", "30", ""),
                Op::set("wireless.unifi_radio1_2.maxassoc", "30", ""),
            ]
        );
        // RSSI given above the noise floor
        let cfg = map([
            ("stamgr.1.radio", "ng"),
            ("stamgr.1.minrssi.status", "true"),
            ("stamgr.1.minrssi.rssi", "20"),
        ]);
        assert_eq!(
            plan_stamgr(&cfg, &cur, &mut r),
            [Op::set("wireless.radio0.rssi_reject_assoc_rssi", "-75", "-70")]
        );
    }

    #[test]
    fn outdoor() {
        let mut cur = map([("wireless.radio0", "wifi-device"), ("wireless.radio1", "wifi-device")]);
        let mut r = Plan::default();
        let ops = plan_outdoor(&map([("radio.outdoor", "enabled")]), &cur, &mut r);
        assert_eq!((ops.len(), &ops[0]), (4, &Op::set("wireless.radio0.country3", "0x4f", "")));
        put(&mut cur, [("wireless.radio0.country3", "0x4f"), ("wireless.radio0.ieee80211d", "1")]);
        let indoor = map([("radio.outdoor", "disabled")]);
        let ops = plan_outdoor(&indoor, &cur, &mut r);
        assert!(ops.len() == 2 && ops.iter().all(Op::is_del), "back indoor: {ops:?}");
        let cur = map([("wireless.radio0", "wifi-device"), ("wireless.radio0.ieee80211d", "1")]);
        assert_eq!(plan_outdoor(&indoor, &cur, &mut r), [], "indoor already");
    }
}
