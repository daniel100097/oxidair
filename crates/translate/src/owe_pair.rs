// SPDX-License-Identifier: GPL-2.0-or-later

use crate::owe::{ordinary_owe, owe};
use crate::{encryption, indices, mac_acl, mesh_vap, wlan_ssid, Cfg, Features, Policy};
use base::StrMap;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OweRole {
    Invalid,
    Open,
    Hidden,
}

/// OpenWrt 25 can create a hidden OWE BSS and its open peer from one
/// wifi-iface. Collapse only reciprocal requests that describe that pair.
pub(crate) fn owe_pairs(cfg: &Cfg, f: &Features, vlan: &Cfg) -> BTreeMap<String, OweRole> {
    let mut roles = BTreeMap::new();
    let ids = indices(cfg, "wireless");
    let mut by_dev = BTreeMap::new();
    for &n in &ids {
        let d = cfg.s(&format!("wireless.{n}.devname"));
        by_dev.entry(d).and_modify(|id| *id = "").or_insert(n);
    }
    for &n in &ids {
        let peer = cfg.s(&format!("aaa.{n}.owe_devname"));
        if peer.is_empty() {
            continue;
        }
        roles.insert(n.into(), OweRole::Invalid);
        if let Some(&m) = by_dev.get(peer).filter(|m| !m.is_empty()) {
            roles.insert(m.into(), OweRole::Invalid);
        }
    }
    if !f.owe_transition || !f.owe {
        return roles;
    }
    for &n in &ids {
        let a = format!("aaa.{n}.");
        let w = format!("wireless.{n}.");
        let get = |prefix: &str, opt: &str| cfg.s(&format!("{prefix}{opt}"));
        let peer = get(&a, "owe_devname");
        let d = get(&w, "devname");
        let Some(&m) = by_dev.get(peer) else { continue };
        if peer.is_empty()
            || d.is_empty()
            || m == n
            || m.is_empty()
            || by_dev.get(d) != Some(&n)
            || get(&a, "devname") != d
        {
            continue;
        }
        let b = format!("aaa.{m}.");
        let v = format!("wireless.{m}.");
        let ssid = wlan_ssid(cfg, n);
        let radio = get(&w, "parent");
        if get(&b, "devname") != peer
            || get(&b, "owe_devname") != d
            || get(&b, "wpa.key.1.mgmt") != "OWE"
            || radio != get(&v, "parent")
            || f.phys.as_ref().is_some_and(|p| p.s(radio) == "6g")
            || get(&w, "hide_ssid") == "true"
            || get(&a, "hide_ssid") == "true"
            || get(&v, "hide_ssid") != "true" && get(&b, "hide_ssid") != "true"
            || !(1..=29).contains(&ssid.len())
            || vlan.s(d) != vlan.s(peer)
            || !get(&a, "wpa").is_empty()
            || !matches!(get(&a, "wpa3.transition"), "" | "enabled")
            || !matches!(get(&b, "wpa3.transition"), "" | "enabled")
        {
            continue;
        }
        let hidden = format!("{ssid}OWE");
        let same = |id: &str| {
            let s = wlan_ssid(cfg, id);
            s == ssid || s == hidden
        };
        if !same(m)
            || ids
                .iter()
                .any(|&id| id != n && id != m && cfg.s(&format!("wireless.{id}.parent")) == radio && same(id))
            || !simple_owe(cfg, &a, &w)
            || !simple_owe(cfg, &b, &v)
        {
            continue;
        }
        // Check both security configurations independently of their pairing.
        // encryption and owe read only the corresponding aaa/wireless keys.
        let mut c = Cfg::new();
        for p in [&a, &b, &v] {
            for (key, value) in crate::under(cfg, p) {
                if (p == &a || p == &b) && matches!(key, "owe_devname" | "wpa3.transition")
                    || p == &a && key == "wpa3.support"
                {
                    continue;
                }
                c.insert(format!("{p}{key}"), value.into());
            }
        }
        if encryption(&c, &a).0 != "none" || owe(&c, &b, &v, f).0 != "owe" {
            continue;
        }
        roles.insert(n.into(), OweRole::Open);
        roles.insert(m.into(), OweRole::Hidden);
    }
    roles
}

fn simple_owe(cfg: &Cfg, a: &str, w: &str) -> bool {
    let aaa = |opt: &str| cfg.s(&format!("{a}{opt}"));
    let wlan = |opt: &str| cfg.s(&format!("{w}{opt}"));
    mac_acl(cfg, wlan("devname")).0 == Policy::None
        && !mesh_vap(cfg, w)
        && wlan("status") != "disabled"
        && aaa("status") != "disabled"
        && wlan("schedule_enabled") != "enabled"
        && wlan("l2_isolation") != "enabled"
        && ordinary_owe(cfg, a, w)
        && aaa("wpa.psk_file.status") != "enabled"
        && aaa("owe_transition_ifname").is_empty()
        && aaa("radius.macacl.status") != "enabled"
}
