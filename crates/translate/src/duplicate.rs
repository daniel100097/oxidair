// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, Cfg, Features};
use base::{text::atoi, StrMap};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The controller's SSID and radio name distinguish WLANs.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct WLANKey {
    #[serde(rename = "SSID")]
    pub ssid: String,
    #[serde(rename = "Radio")]
    pub radio: String,
}

/// Keep one entry per SSID and radio, the same one as the plan. Mesh VAPs
/// lose to every other entry and only remain in the map when alone.
pub fn winners(cfg: &Cfg) -> BTreeMap<String, WLANKey> {
    let mut best = BTreeMap::new();
    let mut vlan = None;
    for n in indices(cfg, "wireless") {
        let ssid = wlan_ssid(cfg, n);
        if ssid.is_empty() {
            continue;
        }
        let key = WLANKey { ssid: ssid.into(), radio: cfg.s(&format!("wireless.{n}.parent")).into() };
        best.entry(key)
            .and_modify(|old: &mut &str| {
                let nets =
                    vlan.get_or_insert_with(|| crate::vlan::vlan_networks(cfg, &Features::default()).0);
                *old = prefer_wlan(cfg, nets, old, n);
            })
            .or_insert(n);
    }
    best.into_iter().map(|(k, n)| (n.into(), k)).collect()
}

pub(crate) fn wlan_ssid<'a>(cfg: &'a Cfg, n: &str) -> &'a str {
    match cfg.s(&format!("wireless.{n}.ssid")) {
        "" => cfg.s(&format!("aaa.{n}.ssid")),
        s => s,
    }
}

/// Prefer enabled, supported, protected, then lower index. Ranking uses
/// the config alone so every caller gets the same answer across probes.
pub(crate) fn prefer_wlan<'a>(cfg: &Cfg, vlan_net: &Cfg, a: &'a str, b: &'a str) -> &'a str {
    let rank = |n: &str| {
        let w = format!("wireless.{n}.");
        let aaa = format!("aaa.{n}.");
        if mesh_vap(cfg, &w) {
            return None;
        }
        let enabled =
            cfg.s(&format!("{w}status")) != "disabled" && cfg.s(&format!("{aaa}status")) != "disabled";
        let network = vlan_net.s(cfg.s(&format!("{w}devname")));
        let enc = if crate::enterprise::enterprise_requested(cfg, &aaa) {
            let radio = cfg.s(&format!("{w}parent"));
            let f = Features {
                radius: true,
                eap_sha256: true,
                dynamic_vlan: true,
                apvlan: Some(std::collections::BTreeSet::from([radio.into()])),
                ..Default::default()
            };
            crate::enterprise::enterprise(cfg, n, "", network, &["1".into()], &f).map_or("", |x| x.0)
        } else {
            crate::encryption(cfg, &aaa).0
        };
        let supported =
            !enc.is_empty() && crate::ppsk::private_keys(cfg, n, enc, network, &Features::default()).is_ok();
        Some((enabled, supported, supported && enc != "none"))
    };
    let (ra, rb) = (rank(a), rank(b));
    if rb > ra || rb == ra && atoi(b) < atoi(a) {
        b
    } else {
        a
    }
}

pub(crate) fn mesh_vap(cfg: &Cfg, w: &str) -> bool {
    cfg.s(&format!("{w}usage")) == "uplink"
        || cfg.s(&format!("{w}vwire")) == "enabled"
        || cfg.s(&format!("{w}vport")) == "enabled"
}
