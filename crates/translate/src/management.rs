// SPDX-License-Identifier: GPL-2.0-or-later

//! Network Override: The AP's own address in a tagged VLAN.
//!
//! The controller then has eth0.<vid> in br0, with the WLANs of that VLAN, and
//! eth0 with the untagged WLANs in br-trunk. On OpenWrt network.lan keeps the
//! address, its DHCP client and its firewall zone, and moves to a bridge of its
//! own, `MGMT_BRIDGE`. br-lan goes on under `LAN_NET`, without an address.

use crate::network::{static_address, uplink_bridge, StaticAddress};
use crate::vlan::{valid_vlan_id, Bridge};
use crate::{indices, Cfg, Features, Plan, UCI};
use base::StrMap;
use std::collections::BTreeSet;

/// Not br-uow*: The rules for those keep everybody away from the AP.
pub const MGMT_BRIDGE: &str = "br-oxmgmt";
/// The device section of `MGMT_BRIDGE`.
pub const MGMT_DEVICE: &str = "network.uowmgmt";
/// The interface on br-lan while the AP's address is elsewhere.
pub(crate) const LAN_NET: &str = "uowlan";
pub(crate) const LAN_INTERFACE: &str = "network.uowlan";

/// Where the controller wants the AP's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    Untagged,
    Vlan(String),
    /// Nothing that can be followed: The address stays where it is.
    Unclear,
}

/// eth0, eth1: The cable ports of a UniFi AP.
fn cable(name: &str) -> bool {
    name.strip_prefix("eth").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn wanted(cfg: &Cfg) -> Wanted {
    let name = uplink_bridge(cfg);
    let found =
        indices(cfg, "bridge").into_iter().rev().find(|b| cfg.s(&format!("bridge.{b}.devname")) == name);
    let Some(b) = found else { return Wanted::Unclear };
    let prefix = format!("bridge.{b}.port");
    let mut ids = BTreeSet::new();
    for p in indices(cfg, &prefix) {
        let port = cfg.s(&format!("{prefix}.{p}.devname"));
        match port.split_once('.') {
            None if cable(port) => return Wanted::Untagged,
            Some((base, id)) if cable(base) => _ = ids.insert(id),
            _ => {} // a WLAN, or a wireless uplink
        }
    }
    match ids.into_iter().collect::<Vec<_>>().as_slice() {
        [id] if valid_vlan_id(id) && *id != "1" => Wanted::Vlan(id.to_string()),
        _ => Wanted::Unclear,
    }
}

/// The port and the VLAN of `MGMT_BRIDGE` while network.lan is on it.
pub(crate) fn current(cur: &UCI) -> Option<(&str, &str)> {
    if cur.s(MGMT_DEVICE) != "device" || cur.s("network.lan.device") != MGMT_BRIDGE {
        return None;
    }
    let port = cur.s(&format!("{MGMT_DEVICE}.ports")).trim_matches('\'');
    port.rsplit_once('.').filter(|(_, id)| valid_vlan_id(id))
}

/// Where the AP's address is after a plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Management {
    /// "" = on br-lan
    pub vid: String,
    /// The cable port, without the VLAN. Empty while the present one stays.
    pub port: String,
    /// It is another network than before.
    pub moves: bool,
    /// The controller asks for something else. Its address is not for the
    /// network that the AP stays in.
    pub refused: bool,
}

impl Management {
    /// The network of an untagged WLAN.
    pub(crate) fn lan_net(&self) -> &'static str {
        if self.vid.is_empty() {
            "lan"
        } else {
            LAN_NET
        }
    }

    /// Nothing moves.
    pub(crate) fn stay(cfg: &Cfg, cur: &UCI) -> Management {
        let vid = current(cur).map_or("", |(_, id)| id).to_string();
        let refused = match wanted(cfg) {
            Wanted::Untagged => !vid.is_empty(),
            Wanted::Vlan(id) => id != vid,
            // Settings without bridges say nothing against the LAN
            Wanted::Unclear => !vid.is_empty() || !indices(cfg, "bridge").is_empty() && tagged_uplink(cfg),
        };
        Management { vid, refused, ..Management::default() }
    }

    pub(crate) fn plan(cfg: &Cfg, cur: &UCI, f: &Features, br: &Bridge<'_>, r: &mut Plan) -> Management {
        let stay = Management::stay(cfg, cur);
        if f.keep_management {
            return stay;
        }
        let mut want = match wanted(cfg) {
            Wanted::Vlan(id) => id,
            Wanted::Untagged => String::new(),
            Wanted::Unclear => {
                if stay.refused {
                    r.note(
                        "Network Override: the VLAN in the settings is not usable: the AP keeps its network",
                    );
                }
                return stay;
            }
        };
        if !want.is_empty()
            && (f.mesh_uplink || !f.mesh_down.is_empty() || cur.contains_key("wireless.unifi_mesh"))
        {
            // The watchers tell cables from the wireless uplink by br-lan and
            // the gateway behind it.
            r.note(format!("Network Override: VLAN {want} left off, not possible together with the wireless uplink (mesh_uplink, mesh_downlink): the AP stays in the untagged network"));
            want.clear();
            if stay.vid.is_empty() {
                return stay;
            }
            return Management { moves: true, refused: true, ..Management::default() };
        }
        if want == stay.vid {
            return match current(cur) {
                // The user can name another port at any time
                Some((port, _))
                    if !f.uplink_port.is_empty()
                        && port != "br-lan"
                        && port != f.uplink_port
                        && br.ports.contains(&f.uplink_port) =>
                {
                    Management { port: f.uplink_port.clone(), moves: true, ..stay }
                }
                _ => stay,
            };
        }
        if want.is_empty() {
            return Management { moves: true, ..Management::default() };
        }
        match Self::obstacle(cfg, cur, f, br, &want) {
            Ok(port) => Management { vid: want, port, moves: true, refused: false },
            Err(why) => {
                r.note(format!("Network Override: VLAN {want} left off, {why}: the AP keeps its network"));
                stay
            }
        }
    }

    /// The cable port for the VLAN, or why the address cannot move there.
    fn obstacle(cfg: &Cfg, cur: &UCI, f: &Features, br: &Bridge<'_>, vid: &str) -> Result<String, String> {
        let no = |why: &str| Err(why.to_string());
        if f.swconfig {
            return no("the switch of this router is set up with swconfig and lets through only the VLANs that it was given");
        }
        if cur.s("network.lan") != "interface" || br.key.is_empty() {
            return no("there is no interface lan on a bridge br-lan");
        }
        if cur.s("network.lan.proto") == "none" {
            return no("network.lan has no address of its own");
        }
        let now = current(cur);
        let device = cur.s("network.lan.device");
        let native = device == "br-lan" || device == "br-lan.1" && !br.managed.is_empty();
        if now.is_none() && !native {
            return no("network.lan is not on br-lan");
        }
        if !br.user_vlans.is_empty() || br.other_lan {
            return no("other settings in /etc/config/network use br-lan");
        }
        let named = |name: &str| {
            let option =
                |k: &str| matches!(k.rsplit_once('.'), Some((section, "name")) if section != MGMT_DEVICE);
            cur.iter().any(|(k, v)| v == name && option(k))
        };
        if named(MGMT_BRIDGE) || cur.get(LAN_INTERFACE).is_some_and(|_| now.is_none()) {
            return no("its names are taken in /etc/config/network");
        }
        let port = match (f.uplink_port.as_str(), now, f.switch_uplink.as_str(), br.ports.as_slice()) {
            ("", Some((port, _)), ..) if port != "br-lan" => port,
            ("", _, "", [only]) => only,
            ("", _, "", _) => {
                return no("the port with the cable is not known (option uplink_port)");
            }
            ("", _, port, _) | (port, ..) => port,
        };
        if !br.ports.iter().any(|p| p == port) {
            return Err(format!("the port {port} is not in br-lan"));
        }
        if port.contains('.') {
            return Err(format!("{port} is itself a VLAN of a switch"));
        }
        if br.used_elsewhere.contains(&format!("{port}.{vid}")) {
            return Err(format!("{port}.{vid} is in use in /etc/config/network"));
        }
        if matches!(static_address(cfg), StaticAddress::Invalid) {
            return no("its fixed address is not usable");
        }
        Ok(port.to_string())
    }
}

/// The controller's own bridge has a cable port with a tag, usable or not.
fn tagged_uplink(cfg: &Cfg) -> bool {
    let name = uplink_bridge(cfg);
    indices(cfg, "bridge").into_iter().filter(|b| cfg.s(&format!("bridge.{b}.devname")) == name).any(|b| {
        let prefix = format!("bridge.{b}.port");
        indices(cfg, &prefix).iter().any(|p| {
            cfg.s(&format!("{prefix}.{p}.devname")).split_once('.').is_some_and(|(base, _)| cable(base))
        })
    })
}

#[cfg(test)]
#[path = "management_tests.rs"]
pub(crate) mod tests;
