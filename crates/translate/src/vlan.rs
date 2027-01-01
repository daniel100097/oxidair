// SPDX-License-Identifier: GPL-2.0-or-later

//! A tagged WLAN belongs to the controller's br0.<vid> by the bridge
//! port list. On OpenWrt it uses br-uow<vid> over an 802.1Q device,
//! with proto none. Wi-Fi alone never needs to change br-lan.
//!
//! In-wall switches need bridge-vlan sections on br-lan when a downlink
//! changes the native VLAN or excludes a network. Keep the known uplink
//! native on VLAN 1 and move network.lan and Wi-Fi to br-lan.<vid>.

use crate::management::{wanted, Management, Wanted, LAN_INTERFACE, MGMT_BRIDGE, MGMT_DEVICE};
use crate::network::uplink_bridge;
use crate::ppsk::{has_tagged_key, private_keys, PrivateKey};
use crate::{encryption, indices, Cfg, Features, Op, Plan, UCI};
use base::StrMap;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn valid_vlan_id(id: &str) -> bool {
    !id.starts_with(['0', '+']) && matches!(id.parse::<u16>(), Ok(1..=4094))
}

/// VAP devname -> VLAN id. VLAN 1 belongs to network.lan. With Network
/// Override the WLANs of the AP's own VLAN are in the bridge without a number.
pub(crate) fn bridge_vlans(cfg: &Cfg) -> Cfg {
    let vaps: BTreeSet<_> = indices(cfg, "wireless")
        .into_iter()
        .map(|n| cfg.s(&format!("wireless.{n}.devname")))
        .filter(|d| !d.is_empty())
        .collect();
    let own = match wanted(cfg) {
        Wanted::Vlan(id) => id,
        _ => String::new(),
    };
    let mut out = Cfg::new();
    for b in indices(cfg, "bridge") {
        let name = cfg.s(&format!("bridge.{b}.devname"));
        let id = match name.rsplit_once('.') {
            Some((_, id)) => id,
            None if name == uplink_bridge(cfg) => &own,
            None => continue,
        };
        if !valid_vlan_id(id) || id == "1" {
            continue;
        }
        let prefix = format!("bridge.{b}.port");
        for p in indices(cfg, &prefix) {
            let d = cfg.s(&format!("{prefix}.{p}.devname"));
            if vaps.contains(d) {
                out.insert(d.into(), id.into());
            }
        }
    }
    out
}

/// The network for each VAP, plus all VLANs needed by VAPs and private keys.
pub(crate) fn vlan_networks(cfg: &Cfg, f: &Features) -> (Cfg, Vec<String>) {
    let mut net_of = Cfg::new();
    let mut seen = BTreeSet::new();
    for (dev, id) in bridge_vlans(cfg) {
        net_of.insert(dev, format!("uow{id}"));
        seen.insert(id);
    }
    for n in indices(cfg, "wireless") {
        let (enc, _) = encryption(cfg, &format!("aaa.{n}."));
        let network = net_of.s(cfg.s(&format!("wireless.{n}.devname")));
        if let Ok(keys) = private_keys(cfg, n, enc, network, f) {
            seen.extend(keys.into_iter().map(|k| k.vid).filter(|id| !id.is_empty()));
        }
    }
    (net_of, seen.into_iter().collect())
}

#[derive(Default)]
struct SwitchPlan {
    vlan_on: bool,
    // The sorted keys also give the additional wired VLANs.
    bv_members: BTreeMap<String, Vec<String>>,
    disabled_ports: BTreeSet<String>,
    exclude_vlan1: BTreeSet<String>,
    tag_vlan1: BTreeSet<String>,
    filter: BTreeSet<String>,
    notes: Vec<String>,
}

fn switch_port_plan(cfg: &Cfg, uplink: &str, switch_ports: &BTreeMap<i64, String>) -> SwitchPlan {
    let mut sp = SwitchPlan {
        vlan_on: cfg.s("switch.status") == "enabled" && cfg.s("switch.vlan.status") == "enabled",
        ..Default::default()
    };
    if uplink.is_empty() || switch_ports.is_empty() {
        if sp.vlan_on
            || indices(cfg, "switch.port").into_iter().any(|n| {
                let port = |opt: &str| cfg.s(&format!("switch.port.{n}.{opt}"));
                port("status") == "disabled"
                    || port("opmode") == "disabled"
                    || port("autoneg") == "disabled"
                    || !port("dot1x.mode").is_empty()
            })
        {
            sp.notes.push("switch: uplink or downlink ports are not known, port settings skipped (swconfig jacks are read-only)".into());
        }
        return sp;
    }
    let mut vlans = Vec::new();
    let mut vlan1_disabled = false;
    if sp.vlan_on {
        for k in indices(cfg, "switch.vlan") {
            let prefix = format!("switch.vlan.{k}.");
            let id = cfg.s(&format!("{prefix}id"));
            if !valid_vlan_id(id) {
                continue;
            }
            if cfg.s(&format!("{prefix}status")) == "disabled" {
                vlan1_disabled |= id == "1";
            } else {
                vlans.push((prefix, id));
            }
        }
    }
    let mut seen = BTreeSet::new();
    for (idx, ifname) in switch_ports {
        if ifname.is_empty() || ifname == uplink {
            continue;
        }
        let port = |opt: &str| cfg.s(&format!("switch.port.{idx}.{opt}"));
        let auth = port("dot1x.mode");
        let requires_auth =
            cfg.s("switch.dot1x.status") == "enabled" && !matches!(auth, "" | "force_authorized");
        if requires_auth {
            sp.notes.push(format!("switch port {idx}: wired 802.1X unavailable, keeping port off"));
        }
        if requires_auth || port("status") == "disabled" || port("opmode") == "disabled" {
            sp.disabled_ports.insert(ifname.clone());
            sp.exclude_vlan1.insert(ifname.clone());
            sp.notes.push(format!("switch port {idx} ({ifname}): disabled (removed from br-lan)"));
            continue;
        }
        if port("autoneg") == "disabled"
            || port("flowctrl") == "enabled"
            || !port("egress_rate_limit_kbps").is_empty()
        {
            sp.notes.push(format!("switch port {idx}: link settings and rate limits must be set in OpenWrt"));
        }
        if !sp.vlan_on {
            continue;
        }
        if vlan1_disabled {
            sp.exclude_vlan1.insert(ifname.clone());
            sp.filter.insert(ifname.clone());
        }
        // Network omits overrides for Allow All. Inherit global modes only
        // for an explicit switch port with no overrides. Never fill gaps in
        // a custom profile, even if the same VLAN occurs twice.
        let mut custom = false;
        let mut excluded = BTreeSet::new();
        for (prefix, id) in &vlans {
            if let Some(mode) = cfg.get(&format!("{prefix}port.{idx}.mode")) {
                custom = true;
                if !matches!(mode.as_str(), "tagged" | "untagged") {
                    excluded.insert(*id);
                }
            }
        }
        let inherit = port("opmode") == "switch" && !custom;
        let pvid = port("pvid");
        for (prefix, vid) in &vlans {
            let id = *vid;
            let enabled = cfg.s(&format!("{prefix}status")) == "enabled";
            let mode = if excluded.contains(id) {
                "exclude"
            } else if inherit && enabled {
                let mode = cfg.s(&format!("{prefix}mode"));
                if valid_vlan_id(pvid) && pvid != "1" {
                    match (id == pvid, mode) {
                        (true, "tagged") => "untagged",
                        (false, "untagged") => "exclude",
                        _ => mode,
                    }
                } else {
                    mode
                }
            } else {
                cfg.s(&format!("{prefix}port.{idx}.mode"))
            };
            if mode.is_empty() {
                if custom && id != "1" && enabled {
                    sp.filter.insert(ifname.clone());
                }
                continue;
            }
            // A plain bridge already passes native LAN and all tags. Keep
            // the members in case another port needs filtering.
            if (id == "1" && mode != "untagged") || (id != "1" && mode != "tagged") {
                sp.filter.insert(ifname.clone());
            }
            if id == "1" {
                match mode {
                    "untagged" => {
                        // With only Default, Network 10.6.111 distinguishes
                        // Block All from Allow All by this single override.
                        if custom && vlans.len() == 1 {
                            sp.filter.insert(ifname.clone());
                        }
                    }
                    "tagged" => {
                        sp.tag_vlan1.insert(ifname.clone());
                    }
                    _ => {
                        sp.exclude_vlan1.insert(ifname.clone());
                    }
                }
                continue;
            }
            if !matches!(mode, "untagged" | "tagged") || !seen.insert((ifname, id)) {
                continue;
            }
            let members = sp.bv_members.entry(id.into()).or_default();
            if mode == "untagged" {
                sp.exclude_vlan1.insert(ifname.clone());
                members.push(format!("{ifname}:u*"));
                sp.notes
                    .push(format!("switch port {idx} ({ifname}): native vlan {id} (bridge-vlan on br-lan)"));
            } else {
                members.push(format!("{ifname}:t"));
                if !inherit {
                    sp.notes.push(format!("switch port {idx} ({ifname}): tagged vlan {id}"));
                }
            }
        }
    }
    sp
}
fn port_list(value: &str) -> Vec<String> {
    value.replace('\'', "").split_whitespace().map(str::to_owned).collect()
}

pub(crate) fn is_uow_vlan(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Default)]
pub(crate) struct Bridge<'a> {
    pub(crate) key: &'a str,
    pub(crate) ports: Vec<String>,
    pub(crate) used_elsewhere: BTreeSet<String>,
    legacy: BTreeSet<String>,
    pub(crate) managed: BTreeSet<String>,
    pub(crate) user_vlans: BTreeSet<&'a str>,
    pub(crate) other_lan: bool,
}

impl<'a> Bridge<'a> {
    pub(crate) fn read(cur: &'a UCI) -> Self {
        // Deterministic first matching device, even with other sections
        // named br-lan or a bridge device without a ports option.
        let mut br = Self::default();
        for (k, v) in cur {
            if k.starts_with("network.") && v == "br-lan" {
                if let Some(sec) = k.strip_suffix(".name").filter(|s| cur.s(s) == "device") {
                    br.key = sec;
                    br.ports = port_list(cur.s(&format!("{sec}.ports")));
                    break;
                }
            }
        }
        for (key, value) in cur {
            let Some(s) = key.strip_prefix("network.") else { continue };
            let Some((sec, opt)) = s.split_once('.') else {
                if value == "bridge-vlan" {
                    if is_uow_vlan(s, "uowbv") {
                        br.managed.insert(key.clone());
                    } else if cur.s(&format!("{key}.device")) == "br-lan" {
                        br.user_vlans.insert(cur.s(&format!("{key}.vlan")).trim_matches('\''));
                    }
                }
                continue;
            };
            let section = format!("network.{sec}");
            let kind = cur.s(&section);
            if opt == "ports" && kind == "device" && is_uow_vlan(sec, "uowvlan") {
                br.legacy.extend(port_list(value).into_iter().filter(|p| !p.contains('.')));
                continue;
            }
            if sec == "lan" {
                if opt == "ifname" && port_list(value).iter().any(|p| p == "br-lan") {
                    br.other_lan = true;
                }
                continue;
            }
            if section == br.key
                || [MGMT_DEVICE, LAN_INTERFACE].contains(&section.as_str())
                || ["uowvlan", "uow", "uowbv"].iter().any(|prefix| is_uow_vlan(sec, prefix))
            {
                continue;
            }
            // A port or its tagged subinterface in another interface
            // or device belongs to the user.
            if matches!((kind, opt), ("interface", "device" | "ifname") | ("device", "ports" | "ifname")) {
                for dev in port_list(value) {
                    br.other_lan |= dev == "br-lan";
                    if let Some((base, _)) = dev.split_once('.') {
                        if !base.is_empty() {
                            br.used_elsewhere.insert(base.into());
                        }
                    }
                    br.used_elsewhere.insert(dev);
                }
            }
        }
        br
    }

    /// Keep a record of removed ports in the same UCI transaction as the
    /// bridge. Restore only recorded ports and legacy uowvlan members.
    fn plan_ports(
        &self,
        cur: &UCI,
        f: &Features,
        sp: &SwitchPlan,
        uplink: &str,
        ops: &mut Vec<Op>,
    ) -> (Vec<String>, BTreeSet<String>) {
        let key = format!("{}.uow_removed_ports", self.key);
        let removed = if self.key.is_empty() { Vec::new() } else { port_list(cur.s(&key)) };
        let prev: BTreeSet<_> = removed.iter().cloned().collect();
        if self.key.is_empty() || uplink.is_empty() || f.switch_ports.is_empty() {
            return (self.ports.clone(), prev);
        }
        let mut next = prev.clone();
        let mut ports = Vec::new();
        for p in &self.ports {
            if p != uplink && sp.disabled_ports.contains(p) {
                next.insert(p.clone());
            } else {
                ports.push(p.clone());
                next.remove(p);
            }
        }
        for p in prev.union(&self.legacy) {
            if p.is_empty()
                || p == uplink
                || sp.disabled_ports.contains(p)
                || !f.switch_ports.values().any(|name| name == p)
            {
                continue;
            }
            if !self.used_elsewhere.contains(p) && !ports.contains(p) {
                ports.push(p.clone());
            }
            next.remove(p);
        }
        if ports != self.ports {
            if ports.is_empty()
                || self.ports.iter().any(|p| p == uplink) && !ports.iter().any(|p| p == uplink)
            {
                ports.clone_from(&self.ports);
                next = prev;
            } else {
                let key = format!("{}.ports", self.key);
                ops.push(Op::list(&key, ports.clone(), cur.s(&key)));
            }
        }
        if removed.iter().ne(next.iter()) {
            if !next.is_empty() {
                ops.push(Op::list(&key, next.iter().cloned().collect(), cur.s(&key)));
            } else if let Some(old) = cur.get(&key) {
                ops.push(Op::del(key, old));
            }
        }
        (ports, next)
    }
}

/// Keep options in controller-independent order, with their previous
/// values for the UCI plan text.
fn options(ops: &mut Vec<Op>, cur: &UCI, section: &str, values: &[(&str, &str)]) {
    for &(opt, value) in values {
        let key = format!("{section}.{opt}");
        let old = cur.s(&key);
        if old != value {
            ops.push(Op::set(key, value, old));
        }
    }
}

fn plan_bridge_vlan(
    vid: &str,
    ports: Vec<String>,
    cur: &UCI,
    want: &mut BTreeSet<String>,
    ops: &mut Vec<Op>,
) {
    let sec = format!("network.uowbv{vid}");
    want.insert(sec.clone());
    if cur.s(&sec) != "bridge-vlan" {
        ops.push(Op::add(&sec, "bridge-vlan"));
    }
    options(ops, cur, &sec, &[("device", "br-lan"), ("vlan", vid)]);
    let key = format!("{sec}.ports");
    let old = cur.s(&key);
    if port_list(old) != ports {
        ops.push(Op::list(key, ports, old));
    }
}

/// Only a VLAN with a usable parent can be assigned to a station. Return
/// unchanged bridges as well as those created in this plan.
pub(crate) fn plan_vlans(
    cfg: &Cfg,
    cur: &UCI,
    f: &Features,
    r: &mut Plan,
    wifi_ids: &[String],
) -> (Vec<Op>, Vec<String>, Management) {
    if f.refused_bridge {
        // defer_vlans has already restricted wifi_ids to existing bridges.
        return (Vec::new(), wifi_ids.to_vec(), Management::stay(cfg, cur));
    }
    let br = Bridge::read(cur);
    // A first-port guess is sufficient for Wi-Fi only. Switch management
    // requires an explicit uplink or the gateway's FDB entry.
    let wifi_port =
        if f.uplink_port.is_empty() { br.ports.first().map_or("", String::as_str) } else { &f.uplink_port };
    let sw_port = if f.uplink_port.is_empty() { f.switch_uplink.as_str() } else { &f.uplink_port };
    let mut sp = switch_port_plan(cfg, sw_port, &f.switch_ports);
    r.notes.append(&mut sp.notes);
    let mgmt = Management::plan(cfg, cur, f, &br, r);
    let mut ops = Vec::new();
    let mut want = BTreeSet::new();
    let (ports, removed) = br.plan_ports(cur, f, &sp, sw_port, &mut ops);
    let uplink_in_br = !sw_port.is_empty() && br.ports.iter().any(|p| p == sw_port);
    // Excluding every tagged network still requires ingress filtering.
    let needs_filter = sp.vlan_on && ports.iter().any(|p| sp.filter.contains(p));
    let user_bridge = !br.user_vlans.is_empty() || br.other_lan;
    let filtering = format!("{}.vlan_filtering", br.key);
    let mut keep = false;
    // The interface on br-lan or br-lan.1, which carries the untagged network
    let elsewhere = cur.s("network.lan.device") == MGMT_BRIDGE;
    let native = if elsewhere { format!("{LAN_INTERFACE}.device") } else { "network.lan.device".into() };
    let mut lan_device = match cur.s(&native) {
        "br-lan.1" => "br-lan.1",
        _ => "br-lan",
    };
    if user_bridge {
        if !br.user_vlans.is_empty() && needs_filter {
            r.note("switch: br-lan already has non-uow bridge-vlan sections: skipped");
        }
        if br.other_lan && needs_filter {
            r.note("switch: another network section uses br-lan directly: bridge-vlan skipped");
        }
        // netifd enables filtering implicitly for bridge-vlan sections.
        keep = !br.key.is_empty()
            && (cur.s(&filtering) == "1" || cur.s(&filtering).is_empty() && !br.user_vlans.is_empty());
        want.extend(br.managed.iter().cloned());
    } else if needs_filter && !br.key.is_empty() && uplink_in_br && !f.switch_ports.is_empty() {
        keep = true;
        if cur.s(&filtering) != "1" {
            r.note("switch: port settings enable VLAN filtering on br-lan and turn off multicast enhancement on the LAN");
            ops.push(Op::set(&filtering, "1", cur.s(&filtering)));
        }
        lan_device = "br-lan.1";
        let lan = cur.s("network.lan.device");
        if mgmt.vid.is_empty()
            && cur.s("network.lan") == "interface"
            && (lan == "br-lan" || lan.is_empty() && cur.s("network.lan.ifname").is_empty())
        {
            ops.push(Op::set("network.lan.device", "br-lan.1", lan));
        }
        // VLAN 1 stays native on the uplink, whatever mode the downlinks use.
        let mut native = vec![format!("{sw_port}:u*")];
        for p in &ports {
            if p == sw_port || sp.disabled_ports.contains(p) {
                continue;
            }
            if sp.tag_vlan1.contains(p) {
                native.push(format!("{p}:t"));
            } else if !sp.exclude_vlan1.contains(p) {
                native.push(format!("{p}:u*"));
            }
        }
        plan_bridge_vlan("1", native, cur, &mut want, &mut ops);
        let own = Some(&mgmt.vid).filter(|id| !id.is_empty());
        let ids: BTreeSet<_> = wifi_ids.iter().chain(sp.bv_members.keys()).chain(own).collect();
        for id in ids {
            if id == "1" {
                continue;
            }
            let mut members = vec![format!("{sw_port}:t")];
            for m in sp.bv_members.get(id).into_iter().flatten() {
                let name = m.split_once(':').map_or(m.as_str(), |(p, _)| p);
                if ports.iter().any(|p| p == name) && !members.iter().skip(1).any(|p| p == m) {
                    members.push(m.clone());
                }
            }
            if members.len() > 1 || wifi_ids.contains(id) || own == Some(id) {
                plan_bridge_vlan(id, members, cur, &mut want, &mut ops);
            }
        }
    } else if !br.managed.is_empty() && (!uplink_in_br || f.switch_ports.is_empty()) {
        // Wait for the port map before changing existing bridge membership.
        keep = true;
        want.extend(br.managed.iter().cloned());
        if uplink_in_br {
            for id in wifi_ids.iter().chain(Some(&mgmt.vid).filter(|id| !id.is_empty())) {
                if id != "1" && !want.contains(&format!("network.uowbv{id}")) {
                    plan_bridge_vlan(id, vec![format!("{sw_port}:t")], cur, &mut want, &mut ops);
                }
            }
        }
    } else if !br.managed.is_empty() && !br.key.is_empty() {
        // Revert to plain br-lan when no downlink needs filtering.
        if let Some(old) = cur.get(&filtering) {
            ops.push(Op::del(filtering, old));
        }
        lan_device = "br-lan";
        if mgmt.vid.is_empty()
            && cur.s("network.lan") == "interface"
            && cur.s("network.lan.device") == "br-lan.1"
        {
            ops.push(Op::set("network.lan.device", "br-lan", "br-lan.1"));
        }
    } else if needs_filter
        && !br.key.is_empty()
        && !sw_port.is_empty()
        && !f.switch_ports.is_empty()
        && !uplink_in_br
    {
        r.note(format!("switch: uplink port {sw_port} is not in br-lan: bridge-vlan skipped"));
    }
    plan_management(cur, &mgmt, &br, f, (!user_bridge).then_some(keep), lan_device, &mut ops);
    if mgmt.moves {
        r.note(if mgmt.vid.is_empty() {
            "Network Override: the AP's address moves to the untagged network".into()
        } else {
            format!("Network Override: the AP's address moves to VLAN {}", mgmt.vid)
        });
    }
    let mut ready = Vec::new();
    for id in wifi_ids {
        if id == "1" {
            continue;
        }
        let dev = format!("network.uowvlan{id}");
        let iface = format!("network.uow{id}");
        if *id == mgmt.vid {
            // One bridge can have the VLAN. The WLANs go on by their interface.
            ready.push(id.clone());
            want.insert(iface.clone());
            if cur.s(&iface) != "interface" {
                ops.push(Op::add(&iface, "interface"));
            }
            options(&mut ops, cur, &iface, &[("device", MGMT_BRIDGE), ("proto", "none")]);
            continue;
        }
        let key = format!("{dev}.ports");
        let old = cur.s(&key);
        let current = old.trim_matches('\'');
        let tagged = current.strip_suffix(&format!(".{id}"));
        let old_port = tagged.unwrap_or(current);
        let on_lan = tagged == Some("br-lan");
        // On user-filtered bridges, br-lan.<vid> carries traffic only when
        // their bridge-vlan includes it. Keep an existing attachment there.
        let managed = want.contains(&format!("network.uowbv{id}"));
        let on_user_bridge = user_bridge && !br.user_vlans.contains(id.as_str()) && !managed && !on_lan;
        let parent = if keep && !on_user_bridge {
            if !user_bridge && !managed {
                r.note(format!("vlan {id}: bridge-vlan active but uplink port is not known: not set up"));
                continue;
            }
            format!("br-lan.{id}")
        } else {
            // A disabled first port disappears from the next reading.
            // Keep the VLAN on the uplink across that change.
            let port = if !sw_port.is_empty()
                && (sp.disabled_ports.contains(wifi_port)
                    || removed.contains(old_port)
                    || !removed.is_empty() && old_port == sw_port)
            {
                sw_port
            } else {
                wifi_port
            };
            if port.is_empty() {
                r.note(format!("vlan {id}: no br-lan port found in the network config: not set up"));
                continue;
            }
            format!("{port}.{id}")
        };
        ready.push(id.clone());
        want.insert(dev.clone());
        want.insert(iface.clone());
        if f.defer_vlans {
            // Running VLANs must follow bridge mode changes even while new
            // WLANs wait for the local bridge rules.
            if removed.contains(old_port) && !sw_port.is_empty()
                || tagged.is_some() && on_lan != (parent == format!("br-lan.{id}"))
            {
                ops.push(Op::list(key, vec![parent], old));
            }
            continue;
        }
        let name = format!("br-uow{id}");
        if cur.s(&dev) != "device" {
            ops.push(Op::add(&dev, "device"));
            r.note(format!("vlan {id}: bridge {name} over {parent}, no address on the AP"));
        }
        options(&mut ops, cur, &dev, &[("name", &name), ("type", "bridge")]);
        if port_list(old) != [parent.as_str()] {
            ops.push(Op::list(key, vec![parent], old));
        }
        if cur.s(&iface) != "interface" {
            ops.push(Op::add(&iface, "interface"));
        }
        options(&mut ops, cur, &iface, &[("device", &name), ("proto", "none")]);
    }
    // Only retire stale sections of a kind we create. UCI is key-sorted.
    for (key, kind) in cur {
        let Some(sec) = key.strip_prefix("network.") else { continue };
        if want.contains(key) {
            continue;
        }
        let prefix = match kind.as_str() {
            "interface" => "uow",
            "device" => "uowvlan",
            "bridge-vlan" => "uowbv",
            _ => continue,
        };
        if is_uow_vlan(sec, prefix) {
            ops.push(Op::del(key, kind));
        }
    }
    (ops, ready, mgmt)
}

/// The bridge with the AP's address, and the interface that br-lan keeps
/// without it.
fn plan_management(
    cur: &UCI,
    mgmt: &Management,
    br: &Bridge<'_>,
    f: &Features,
    filtering: Option<bool>,
    lan_device: &str,
    ops: &mut Vec<Op>,
) {
    let lan = cur.s("network.lan.device");
    // Without it the AP would still have an IPv6 address on br-lan
    let (ipv6, mark) = (format!("{}.ipv6", br.key), format!("{}.uow_ipv6", br.key));
    if mgmt.vid.is_empty() {
        if lan == MGMT_BRIDGE {
            ops.push(Op::set("network.lan.device", lan_device, lan));
        }
        for section in [MGMT_DEVICE, LAN_INTERFACE] {
            if let Some(kind) = cur.get(section) {
                ops.push(Op::del(section, kind));
            }
        }
        if cur.s(&mark) == "1" {
            for key in [ipv6, mark] {
                if let Some(old) = cur.get(&key) {
                    ops.push(Op::del(key, old));
                }
            }
        }
        return;
    }
    let key = format!("{MGMT_DEVICE}.ports");
    let old = cur.s(&key);
    let known = if f.uplink_port.is_empty() { &f.switch_uplink } else { &f.uplink_port };
    let parent = match filtering {
        Some(true) => Some("br-lan"),
        Some(false) if !mgmt.port.is_empty() => Some(mgmt.port.as_str()),
        // br-lan no longer filters
        Some(false) if old.trim_matches('\'').starts_with("br-lan.") && !known.is_empty() => {
            Some(known.as_str())
        }
        // the user's own settings there, or nothing to change
        _ => None,
    };
    let parent = parent.map(|port| format!("{port}.{}", mgmt.vid));
    if cur.s(MGMT_DEVICE) != "device" {
        ops.push(Op::add(MGMT_DEVICE, "device"));
    }
    options(ops, cur, MGMT_DEVICE, &[("name", MGMT_BRIDGE), ("type", "bridge")]);
    if !f.mac.is_empty() {
        options(ops, cur, MGMT_DEVICE, &[("macaddr", &f.mac)]);
    }
    if let Some(parent) = parent.filter(|p| port_list(old) != [p.as_str()]) {
        ops.push(Op::list(key, vec![parent], old));
    }
    if cur.s(LAN_INTERFACE) != "interface" {
        ops.push(Op::add(LAN_INTERFACE, "interface"));
    }
    options(ops, cur, LAN_INTERFACE, &[("device", lan_device), ("proto", "none")]);
    if lan != MGMT_BRIDGE {
        ops.push(Op::set("network.lan.device", MGMT_BRIDGE, lan));
    }
    if !br.key.is_empty() && cur.s(&ipv6).is_empty() {
        options(ops, cur, br.key, &[("ipv6", "0"), ("uow_ipv6", "1")]);
    }
}

/// Existing tagged WLANs may continue on the same VLAN across an upgrade.
/// New WLANs and station VLANs wait for the AP's bridge rules.
pub(crate) fn existing_vlan(
    cur: &UCI,
    iface: &str,
    network: &str,
    keys: &[PrivateKey],
    dynamic: bool,
    vids: &[String],
) -> bool {
    if network.is_empty() && !has_tagged_key(keys) && !dynamic {
        return true;
    }
    if iface.is_empty() || cur.s(&format!("wireless.{iface}.disabled")) == "1" {
        return false;
    }
    if !network.is_empty() {
        let id = network.strip_prefix("uow").unwrap_or(network);
        return cur.s(&format!("wireless.{iface}.network")) == network && vids.iter().any(|v| v == id);
    }
    let existing = |id: &str| cur.s(&format!("wireless.uowppsk_{iface}_v{id}.network")) == format!("uow{id}");
    keys.iter().all(|k| k.vid.is_empty() || existing(&k.vid))
        && (!dynamic || vids.iter().all(|id| existing(id)))
}
#[cfg(test)]
#[path = "vlan_tests.rs"]
mod tests;
