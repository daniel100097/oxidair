// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, winners, Cfg, Features, Plan, WLANKey, UCI};
use base::StrMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Sources of group frames towards one WLAN.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BroadcastFilter {
    #[serde(rename = "ARP")]
    pub arp: bool,
    #[serde(rename = "Sources")]
    pub sources: Vec<String>,
}

/// Individual, nonzero Ethernet addresses in controller syntax only.
pub fn broadcast_source(s: &str) -> bool {
    s.len() == 17
        && s.split(':').all(|pair| pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit()))
        && s.get(..2).and_then(|b| u8::from_str_radix(b, 16).ok()).is_some_and(|b| b & 1 == 0)
        && s != "00:00:00:00:00:00"
}

fn broadcast_filter(cfg: &Cfg, w: &str) -> BroadcastFilter {
    let prefix = format!("{w}bcfilt");
    if cfg.s(&format!("{prefix}.status")) != "enabled" {
        return BroadcastFilter::default();
    }
    let mut sources = Vec::new();
    for n in indices(cfg, &prefix) {
        let mac = cfg.s(&format!("{prefix}.{n}.mac"));
        if cfg.s(&format!("{prefix}.{n}.status")) == "enabled" && broadcast_source(mac) {
            sources.push(mac.to_ascii_lowercase());
        }
    }
    sources.sort();
    sources.dedup();
    BroadcastFilter { arp: cfg.s(&format!("{w}l2_isolation")) != "enabled", sources }
}

/// An empty or unreadable list cannot tell us which gateway to allow.
pub fn broadcast_filters(cfg: &Cfg) -> BTreeMap<WLANKey, BroadcastFilter> {
    let mut out = BTreeMap::new();
    for (n, key) in winners(cfg) {
        let w = format!("wireless.{n}.");
        if cfg.s(&format!("{w}status")) == "disabled"
            || cfg.s(&format!("aaa.{n}.status")) == "disabled"
            || crate::duplicate::mesh_vap(cfg, &w)
        {
            continue;
        }
        let b = broadcast_filter(cfg, &w);
        if !b.sources.is_empty() {
            out.insert(key, b);
        }
    }
    out
}

impl Plan {
    pub(crate) fn filter_local(
        &mut self,
        cfg: &Cfg,
        w: &str,
        k: &str,
        network: &str,
        cur: &UCI,
        f: &Features,
    ) -> bool {
        if cfg.s(&format!("{w}bcfilt.status")) != "enabled" {
            return false;
        }
        // With hairpin forwarding disabled by a local override, ap_isolate
        // would cut ordinary clients off from one another.
        let local = !cur.s(&format!("{k}multicast_to_unicast")).is_empty()
            || !cur.s(&format!("{k}multicast_to_unicast_all")).is_empty()
            || cur.iter().any(|(key, v)| {
                v == "device"
                    && key.starts_with("network.")
                    && cur.s(&format!("{key}.name")) == format!("br-{network}")
                    && !cur.s(&format!("{key}.multicast_to_unicast")).is_empty()
            });
        let why = if broadcast_filter(cfg, w).sources.is_empty() {
            "no usable source, skipping broadcast control"
        } else if !f.bridge_filter {
            "broadcast control needs nftables bridge support"
        } else if !f.bridge_multicast || local {
            "local forwarding left unchanged"
        } else {
            return true;
        };
        self.notes.push(format!("{w}bcfilt: {why}"));
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{plan, testutil::*};

    #[test]
    fn broadcast_control() {
        let f = Features { bridge_filter: true, bridge_multicast: true, ..Default::default() };
        let mut c = test_cfg(&[
            TestWLAN::open("test"),
            TestWLAN { radio: 1, isolate: true, ..TestWLAN::open("test") },
        ]);
        let mut u = test_uci();
        let before = plan(&c, &u, &f);
        put(
            &mut c,
            [
                ("wireless.1.bcfilt.status", "disabled"),
                ("wireless.1.bcfilt.1.status", "enabled"),
                ("wireless.1.bcfilt.1.mac", "02:00:00:00:00:AB"),
            ],
        );
        assert_eq!(plan(&c, &u, &f), before);
        assert!(broadcast_filters(&c).is_empty());
        apply_ops(&mut u, &before.ops);
        put(
            &mut c,
            [
                ("wireless.1.bcfilt.status", "enabled"),
                ("wireless.1.bcfilt.2.status", "disabled"),
                ("wireless.1.bcfilt.2.mac", "02:00:00:00:00:02"),
                ("wireless.1.bcfilt.3.status", "enabled"),
                ("wireless.1.bcfilt.3.mac", "02:00:00:00:00:ab"),
                ("wireless.1.bcfilt.4.status", "enabled"),
                ("wireless.1.bcfilt.4.mac", "02:00:00:00:00:ac\nflush ruleset"),
                ("wireless.2.bcfilt.status", "enabled"),
            ],
        );
        let unavailable = plan(&c, &u, &Features::default());
        assert!(unavailable.ops.is_empty() && has_note(&unavailable, "nftables"));
        put(&mut u, [("network.br.multicast_to_unicast", "0")]);
        assert_eq!(plan(&c, &u, &f).ops, []);
        u.remove("network.br.multicast_to_unicast");
        let key = |radio: &str| WLANKey { ssid: "test".into(), radio: radio.into() };
        let policy = broadcast_filters(&c);
        assert_eq!(policy.len(), 1);
        assert!(policy[&key("wifi0")].arp);
        assert_eq!(policy[&key("wifi0")].sources, ["02:00:00:00:00:ab"]);
        put(
            &mut c,
            [("wireless.2.bcfilt.1.status", "enabled"), ("wireless.2.bcfilt.1.mac", "02:00:00:00:00:03")],
        );
        let policy = broadcast_filters(&c);
        assert_eq!(policy.len(), 2);
        assert!(!policy[&key("wifi1")].arp);
        let r = plan(&c, &u, &f);
        assert_eq!(r.ops.len(), 1);
        assert_eq!(r.ops[0].values(), ["ap_isolate=1"]);
        apply_ops(&mut u, &r.ops);
        assert_eq!(plan(&c, &u, &f).ops, []);
        c.remove("wireless.1.bcfilt.status");
        c.remove("wireless.2.bcfilt.status");
        let r = plan(&c, &u, &f);
        apply_ops(&mut u, &r.ops);
        assert_eq!(plan(&c, &u, &f).ops, []);
        assert!(broadcast_filters(&c).is_empty());
    }
}
