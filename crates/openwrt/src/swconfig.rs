// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{atoi, auto_number, parse_fdb, LLDPNeighbor, Port, SecMap, Snapshot};
use base::net::{mac_string, parse_mac};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

crate::collect::reading!(BoardPort { num: i64, device: String, role: String, index: i64 });
crate::collect::reading!(Board { #[slice] ports: Vec<BoardPort> });

#[derive(Default)]
struct SwitchReading {
    ports: BTreeMap<i64, Port>,
    pvid: BTreeMap<i64, i64>,
    // Negative VLANs mark tagged memberships.
    vlans: BTreeMap<i64, Vec<i64>>,
}

// Replace the CPU-facing interfaces only when board metadata and live
// readings agree. Incomplete swconfig data must leave Linux ports alone.
pub(crate) fn with_legacy_switches(mut native: Vec<Port>, secs: &SecMap<'_>) -> Vec<Port> {
    let Ok(boards) = crate::collect::decode::<BTreeMap<String, Option<Board>>>(secs.get("switchmeta")) else {
        return native;
    };
    let mut hardware = Vec::new();
    let mut cpus = BTreeSet::new();
    for (name, board) in boards {
        let Some(board) = board else { continue };
        let mut cpu = Vec::new();
        let mut nums = Vec::new();
        let mut external = Vec::new();
        for p in board.ports {
            if !p.device.is_empty() {
                cpu.push(p.device);
                nums.push(p.num);
            } else if matches!(p.role.as_str(), "lan" | "wan") {
                external.push(p);
            }
        }
        if cpu.is_empty() || external.is_empty() {
            continue;
        }
        let mut reading = parse_switch_reading(secs.get(&format!("swconfig {name}")));
        // The printed jack number, rather than the switch port number,
        // determines order. Cables can move without renumbering the jacks.
        external.sort_by(|a, b| (&a.role, a.index, a.num).cmp(&(&b.role, b.index, b.num)));
        let learned = bridge_vlans(secs, &cpu, reading.cpu_untagged(&nums));
        let mut ports = Vec::new();
        for jack in external {
            // Removing the port also rejects duplicate board assignments.
            let Some(mut p) = reading.ports.remove(&jack.num) else {
                ports.clear();
                break;
            };
            p.switch.clone_from(&name);
            p.switch_port = jack.num;
            p.switch_cpu.clone_from(&cpu);
            p.name = jack.role;
            if jack.index > 0 {
                p.name.push_str(&jack.index.to_string());
            } else if p.name == "lan" {
                p.name.push_str(&jack.num.to_string());
            }
            let vs = reading.vlans.get(&jack.num).map_or_default(Vec::as_slice);
            // The ARL has no per-address VLAN. A sole untagged PVID is
            // sufficient, otherwise require an FDB hit on a member VLAN.
            if let [v] = vs {
                if *v > 0 && reading.pvid.get(&jack.num) == Some(v) {
                    p.switch_vlan = *v;
                }
            }
            let members: BTreeSet<_> = vs.iter().map(|n| n.wrapping_abs()).collect();
            for mac in &p.switch_macs {
                if let Some(&(vid, _)) = learned.get(mac) {
                    if members.contains(&vid) {
                        p.switch_mac_vlan.insert(mac.clone(), vid);
                    }
                }
            }
            ports.push(p);
        }
        if !ports.is_empty() {
            cpus.extend(cpu);
            hardware.extend(ports);
        }
    }
    if hardware.is_empty() {
        return native;
    }
    native.retain(|p| !cpus.contains(&p.name));
    let mut counts = BTreeMap::new();
    for p in native.iter().chain(&hardware) {
        let count = counts.entry(p.name.clone()).or_insert(0usize);
        *count = count.saturating_add(1);
    }
    for mut p in hardware {
        if counts.get(&p.name).is_some_and(|&n| n > 1) {
            p.name = format!("{}/{}/{}", p.switch, p.name, p.switch_port);
        }
        native.push(p);
    }
    native
}

fn bridge_vlans(secs: &SecMap<'_>, cpu: &[String], untagged: i64) -> BTreeMap<String, (i64, i64)> {
    let mut out = BTreeMap::new();
    for &name in &secs.order {
        let Some(br) = name.strip_prefix("brif ") else { continue };
        let mut ports = BTreeMap::new();
        for line in secs.get(name).lines() {
            let mut f = line.split_whitespace();
            let (Some(n), Some(dev), None) = (f.next(), f.next(), f.next()) else { continue };
            let Some(port) = auto_number(n).filter(|n| i32::try_from(*n).is_ok()) else { continue };
            for c in cpu {
                if dev == c && untagged > 0 {
                    ports.insert(port, untagged);
                } else if let Some(v) = dev
                    .strip_prefix(c)
                    .and_then(|v| v.strip_prefix('.'))
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| (1..=4094).contains(v))
                {
                    ports.insert(port, v);
                }
            }
        }
        if ports.is_empty() {
            continue;
        }
        let mut fdb = secs.get(&format!("brfdb {br}"));
        if br == "br-lan" && fdb.is_empty() {
            fdb = secs.get("fdb");
        }
        for e in parse_fdb(fdb) {
            let Some(&v) = ports.get(&e.port) else { continue };
            // The youngest entry wins across bridges.
            if !e.local && out.get(&e.mac).is_none_or(|&(_, age)| age > e.age) {
                out.insert(e.mac, (v, e.age));
            }
        }
    }
    out
}

impl SwitchReading {
    fn cpu_untagged(&self, nums: &[i64]) -> i64 {
        let mut found = 0;
        for &v in nums.iter().filter_map(|n| self.vlans.get(n)).flatten().filter(|&&v| v > 0) {
            if found != 0 && found != v {
                return 0;
            }
            found = v;
        }
        found
    }
}

fn parse_switch_reading(b: &str) -> SwitchReading {
    enum Block {
        Port(i64),
        Vlan(i64),
        None,
    }
    let mut block = Block::None;
    let mut out = SwitchReading::default();
    let mut macs = BTreeMap::<i64, Vec<String>>::new();
    let mut links = BTreeSet::new();
    for line in b.lines() {
        let mut f = line.split_whitespace();
        let (Some(key), Some(val)) = (f.next(), f.next()) else { continue };
        if matches!(key, "Port" | "VLAN") && val.ends_with(':') {
            let Some(id) = val.strip_suffix(':').and_then(|v| v.parse::<i64>().ok()).filter(|&v| v >= 0)
            else {
                continue;
            };
            if key == "Port" {
                if let (Some("MAC"), Some(addr), None) = (f.next(), f.next(), f.next()) {
                    if let Some(mac) = parse_mac(addr).filter(|m| m.first().is_some_and(|b| b & 1 == 0)) {
                        macs.entry(id).or_default().push(mac_string(&mac));
                    }
                    continue;
                }
                block = Block::Port(id);
            } else {
                block = Block::Vlan(id);
            }
            continue;
        }
        match block {
            Block::Port(port) => {
                let p = out.ports.entry(port).or_default();
                match key {
                    "link:" => {
                        for field in std::iter::once(val).chain(f) {
                            match field {
                                "link:up" | "link:down" => {
                                    p.up = field == "link:up";
                                    links.insert(port);
                                }
                                "full-duplex" => p.full_duplex = true,
                                _ => {
                                    if let Some(s) = field.strip_prefix("speed:") {
                                        p.speed = atoi(s.split_once("base").map_or(s, |(num, _)| num));
                                    }
                                }
                            }
                        }
                    }
                    "pvid:" => {
                        out.pvid.insert(port, atoi(val));
                    }
                    "RxGoodByte" if val == ":" => {
                        if let Some(v) = f.next() {
                            p.rx_bytes = atoi(v);
                        }
                    }
                    "TxByte" if val == ":" => {
                        if let Some(v) = f.next() {
                            p.tx_bytes = atoi(v);
                        }
                    }
                    _ => {}
                }
            }
            Block::Vlan(vid) if vid >= 0 => match key {
                "vid:" => block = Block::Vlan(atoi(val)),
                "ports:" => {
                    for v in std::iter::once(val).chain(f) {
                        if let Ok(n) = v.trim_end_matches(['t', 'u']).parse() {
                            out.vlans.entry(n).or_default().push(if v.ends_with('t') {
                                vid.wrapping_neg()
                            } else {
                                vid
                            });
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    out.ports.retain(|id, p| {
        p.switch_macs = macs.remove(id).unwrap_or_default();
        links.contains(id)
    });
    out
}

impl Snapshot {
    pub(crate) fn switch_mac_port(&self, mac: &str) -> Option<&Port> {
        let mut jacks = self.ports.iter().filter(|p| {
            !p.switch.is_empty() && p.up && p.switch_macs.iter().any(|m| m.eq_ignore_ascii_case(mac))
        });
        let first = jacks.next()?;
        jacks.next().is_none().then_some(first)
    }

    pub(crate) fn switch_mac_rows(&self, p: &Port) -> Vec<Value> {
        if !p.up || p.switch.is_empty() || p.switch_macs.is_empty() {
            return vec![];
        }
        // Index conflicting observations once, instead of walking the
        // full ARL and station list again for each learned address.
        let mut skip: BTreeSet<_> = self
            .radios
            .iter()
            .flat_map(|r| &r.vaps)
            .flat_map(|v| &v.stations)
            .map(|s| s.mac.as_str())
            .collect();
        for other in self.ports.iter().filter(|q| q.up && !q.switch.is_empty() && q.name != p.name) {
            skip.extend(other.switch_macs.iter().map(String::as_str));
        }
        skip.extend([self.mac.as_str(), "00:00:00:00:00:00"]);
        p.switch_macs
            .iter()
            .filter_map(|mac| {
                if !skip.insert(mac.as_str()) {
                    return None;
                }
                let vlan = p.switch_mac_vlan.get(mac).copied().filter(|&v| v != 0).unwrap_or(p.switch_vlan);
                // No FDB evidence for the VLAN of an address on a trunk.
                (vlan > 0).then(|| json!({"mac":mac,"age":0,"vlan":vlan,"static":false}))
            })
            .collect()
    }

    pub(crate) fn switch_uplink_known(&self) -> bool {
        self.ports.iter().any(|p| p.name == self.uplink_name && p.up) || self.gateway_port().is_some()
    }

    pub(crate) fn switch_lldp_port(&self, n: &LLDPNeighbor) -> Option<&Port> {
        let p = self.switch_mac_port(&n.chassis_id)?;
        p.switch_cpu
            .iter()
            .any(|cpu| n.port == *cpu || n.port.strip_prefix(cpu).is_some_and(|v| v.starts_with('.')))
            .then_some(p)
    }

    // Some chassis IDs are not frame source addresses. Attribute one
    // such neighbour to a known uplink only if no other one fits it.
    pub(crate) fn switch_lldp_fallback(&self, up: Option<&Port>) -> &str {
        let Some(up) = up.filter(|p| !p.switch.is_empty() && p.up) else { return "" };
        let mut lost = "";
        for n in self.lldp.iter().filter(|n| up.on_switch_cpu(&n.port)) {
            match self.switch_lldp_port(n) {
                Some(p) if p.name == up.name => return "",
                Some(_) => {}
                None if n.chassis_id == lost => {}
                None if !lost.is_empty() => return "",
                None => lost = &n.chassis_id,
            }
        }
        lost
    }
}

impl Port {
    pub(crate) fn on_switch_cpu(&self, dev: &str) -> bool {
        let dev = dev.split_once('.').map_or(dev, |(base, _)| base);
        self.switch_cpu.iter().any(|c| c == dev)
    }
}

#[cfg(test)]
#[path = "swconfig_tests.rs"]
pub(crate) mod tests;
