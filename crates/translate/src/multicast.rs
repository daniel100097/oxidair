// SPDX-License-Identifier: GPL-2.0-or-later

use crate::management::{Management, LAN_INTERFACE, MGMT_DEVICE};
use crate::{diff, list_eq, vlan::is_uow_vlan, Cfg, Features, Op, Opts, Plan, UCI};
use base::{net::ifname_ok, text::hex, StrMap};
use std::collections::{BTreeMap, BTreeSet};

/// Snooping belongs to the bridge. netifd already sets multicast_to_unicast
/// on AP ports. Setting it on a wifi-iface also requests copies from hostapd
/// for every station on 25.12, even those that never joined.
#[derive(Default)]
pub(crate) struct MulticastWLANs(BTreeMap<String, Group>);

#[derive(Default)]
struct Group {
    requested: bool,
    other: bool,
}

impl MulticastWLANs {
    #[expect(
        clippy::too_many_arguments,
        reason = "use the planner's per-WLAN inputs without copying its state"
    )]
    pub(crate) fn add(
        &mut self,
        cfg: &Cfg,
        w: &str,
        network: &str,
        cur: &UCI,
        section: &str,
        dynamic: bool,
        vids: &[String],
    ) {
        let network = if network.is_empty() { "lan" } else { network };
        let group = self.0.entry(network.into()).or_default();
        let requested = cfg.s(&format!("{w}mcast.enhance")) == "1";
        group.requested |= requested;
        // A local override can control hairpin forwarding. Dynamic VLANs
        // share their bridge with stations from other BSSes.
        group.other |= !requested
            || dynamic
            || ["multicast_to_unicast", "multicast_to_unicast_all"]
                .iter()
                .any(|o| !cur.s(&format!("wireless.{section}.{o}")).is_empty());
        if dynamic {
            for id in vids {
                self.0.entry(format!("uow{id}")).or_default().other = true;
            }
        }
    }

    /// Networks where hostapd should pass intra-BSS traffic through the
    /// bridge. netifd leaves hairpin off for isolated clients.
    pub(crate) fn plan(
        &self,
        cur: &UCI,
        f: &Features,
        vids: &[String],
        vlan_ops: &[Op],
        management: &Management,
        r: &mut Plan,
    ) -> BTreeSet<String> {
        let mut devices = Cfg::new();
        let mut local_vlans = false;
        for (k, v) in cur {
            if !k.starts_with("network.") {
                continue;
            }
            if v == "device"
                && cur.s(&format!("{k}.name")) == "br-lan"
                && cur.s(&format!("{k}.type")) == "bridge"
            {
                devices.insert("lan".into(), k.clone());
            }
            // netifd can enable filtering implicitly.
            if v == "bridge-vlan"
                && cur.s(&format!("{k}.device")) == "br-lan"
                && !is_uow_vlan(k, "network.uowbv")
            {
                local_vlans = true;
            }
        }
        for id in vids {
            let own = *id == management.vid;
            let dev = if own { MGMT_DEVICE.into() } else { format!("network.uowvlan{id}") };
            devices.insert(format!("uow{id}"), dev);
        }
        let lan_key = if management.vid.is_empty() {
            "network.lan.device".to_string()
        } else {
            format!("{LAN_INTERFACE}.device")
        };
        let mut enabled = BTreeSet::new();
        let mut keep = BTreeSet::new();
        for (network, group) in &self.0 {
            if !group.requested {
                continue;
            }
            let dev = devices.s(network);
            let port_key = format!("{dev}.ports");
            let filter_key = format!("{dev}.vlan_filtering");
            let mut ports = multicast_ports(cur.s(&port_key));
            let mut filtering = cur.s(&filter_key);
            let mut lan = cur.s(&lan_key);
            for op in vlan_ops {
                if op.key == port_key {
                    ports = op.values().to_vec();
                } else if op.key == filter_key {
                    filtering = op.value();
                } else if op.key == lan_key {
                    lan = op.value();
                }
            }
            let local = |opt: &str| !matches!(cur.s(&format!("{dev}.{opt}")), "" | "1");
            let why = if !f.bridge_multicast || dev.is_empty() {
                "bridge multicast conversion unavailable"
            } else if group.other || !f.mesh_down.is_empty() || cur.s("wireless.unifi_mesh") == "wifi-iface" {
                "shared bridge or local Wi-Fi settings"
            } else if network == "lan" && (lan != "br-lan" || local_vlans) || !matches!(filtering, "" | "0") {
                "VLAN filtering or nonstandard LAN bridge"
            } else if ports.is_empty() {
                "no usable wired ports"
            } else if local("multicast_to_unicast") || local("multicast_querier") || local("igmp_snooping") {
                "local bridge settings"
            } else if !r.multicast_wired(cur, network, &ports, &mut keep) {
                "invalid port or local wired port settings"
            } else {
                ""
            };
            if !why.is_empty() {
                r.note(format!("{network}: multicast enhancement left off: {why}"));
                continue;
            }
            enabled.insert(network.clone());
            if cur.s(&format!("{dev}.igmp_snooping")).is_empty() {
                let opts = Opts::from([("igmp_snooping", "1"), ("uow_snooping", "1")]);
                r.ops.extend(diff(&format!("{dev}."), &opts, cur));
            }
        }
        for (network, dev) in devices {
            if !enabled.contains(&network) && cur.s(&format!("{dev}.uow_snooping")) == "1" {
                for opt in ["igmp_snooping", "uow_snooping"] {
                    let k = format!("{dev}.{opt}");
                    if cur.s(&k) == "1" {
                        r.ops.push(Op::del(k, "1"));
                    }
                }
            }
        }
        for (k, v) in cur {
            if v == "device"
                && k.starts_with("network.uowmcast")
                && cur.s(&format!("{k}.uow_router")) == "1"
                && !keep.contains(k)
            {
                r.ops.push(Op::del(k, v));
            }
        }
        enabled
    }
}

// uci show quotes each item of a multi-value ports option separately.
fn multicast_ports(raw: &str) -> Vec<String> {
    let ports: Vec<String> = raw.replace('\'', "").split_whitespace().map(str::to_owned).collect();
    if raw != ports.join(" ") && !list_eq(raw, &ports) {
        return Vec::new();
    }
    ports
}

impl Plan {
    /// Send groups to every wired port even without a membership report.
    /// Otherwise snooping can swallow IPv6 neighbour solicitations. Check
    /// the entire bridge before adding or retaining any devices.
    fn multicast_wired(
        &mut self,
        cur: &UCI,
        network: &str,
        ports: &[String],
        keep: &mut BTreeSet<String>,
    ) -> bool {
        let prefix = format!("network.uowmcast{}", network.strip_prefix("uow").unwrap_or(network));
        let mut want = BTreeMap::new();
        for port in ports {
            if !ifname_ok(port) || port.starts_with(['.', '-']) {
                return false;
            }
            // Keep the original single-port section. Other names depend on
            // the port so reordering does not recreate unrelated devices.
            let mut key = format!("{prefix}_{}", hex(port.as_bytes()));
            if cur.s(&format!("{prefix}.name")) == port || ports.len() == 1 && cur.s(&key).is_empty() {
                key.clone_from(&prefix);
            }
            let mut local = false;
            for (k, v) in cur {
                if v != "device" || !k.starts_with("network.") || cur.s(&format!("{k}.name")) != port {
                    continue;
                }
                if k.starts_with("network.uowmcast") && cur.s(&format!("{k}.uow_router")) == "1" {
                    continue;
                }
                if cur.s(&format!("{k}.multicast_router")) != "2" {
                    return false;
                }
                local = true;
            }
            if local {
                continue;
            }
            if !cur.s(&key).is_empty()
                && (cur.s(&key) != "device" || cur.s(&format!("{key}.uow_router")) != "1")
            {
                return false;
            }
            want.insert(key, port.as_str());
        }
        for (key, port) in want {
            if cur.s(&key).is_empty() {
                self.ops.push(Op::add(&key, "device"));
            }
            let opts = Opts::from([("name", port), ("multicast_router", "2"), ("uow_router", "1")]);
            self.ops.extend(diff(&format!("{key}."), &opts, cur));
            keep.insert(key);
        }
        true
    }
}
#[cfg(test)]
#[path = "multicast_tests.rs"]
mod tests;
