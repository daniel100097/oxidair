// SPDX-License-Identifier: GPL-2.0-or-later

use crate::collect::mgmt_vlan;
use crate::{anomalies_bar_chart, sat_freq, Port, Radio, RadioCaps, Snapshot, Station, StationSink, VapTx};
use base::{net::parse_mac, Dur, StrMap, Time};
use serde_json::json;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use translate::MGMT_BRIDGE;

/// Only ever update JSON objects. In particular a malformed or absent
/// optional table cannot turn assignment into a panic.
pub(super) trait ReportRow {
    fn put(&mut self, key: &str, value: Value);
}
impl ReportRow for Value {
    fn put(&mut self, key: &str, value: Value) {
        if let Some(fields) = self.as_object_mut() {
            fields.insert(key.into(), value);
        }
    }
}

type WiredInfo = dyn Fn(&str, &str, Time) -> (String, String) + Send + Sync;
type StationInfo = dyn Fn(&str, &str, i64, Time) -> (String, String) + Send + Sync;

/// The WLAN ids, names and policies in system_cfg, with per-report observations.
#[derive(Default, Clone)]
pub struct CfgInfo {
    pub wired_info: Option<Arc<WiredInfo>>,
    pub model: String,
    pub station_info: Option<Arc<StationInfo>>,
    pub ids: BTreeMap<String, String>,
    pub radio_ids: BTreeMap<String, String>,
    pub dev_name: BTreeMap<String, String>,
    pub scan_hints: BTreeSet<String>,
    pub guest_vap: BTreeSet<String>,
    pub authorized: BTreeSet<String>,
    /// The guest WLANs have a login page.
    pub portal: bool,
    pub port_vlan: BTreeMap<i64, i64>,
    pub port_name: BTreeMap<i64, String>,
}

impl CfgInfo {
    /// A guest before the login. Our own rules take its DNS queries away from
    /// other servers, and some stay without an answer.
    pub fn waits_for_login(&self, vname: &str, mac: &str) -> bool {
        self.portal && self.guest_vap.contains(vname) && !self.authorized.contains(&mac.to_lowercase())
    }
}

pub fn info_from_cfg(system_cfg: &str) -> CfgInfo {
    let cfg = translate::parse_cfg(system_cfg);
    let mut info = CfgInfo { port_name: crate::port_names(&cfg), ..Default::default() };
    for (n, wlan) in translate::winners(&cfg) {
        let k = format!("{}|{}", wlan.ssid, wlan.radio);
        if cfg.s(&format!("aaa.{n}.11k.status")) == "enabled"
            || (cfg.s(&format!("aaa.{n}.bss_transition")) == "enabled"
                && cfg.s(&format!("wireless.{n}.btm_disassoc.status")) == "enabled")
        {
            info.scan_hints.insert(k.clone());
        }
        let dev = cfg.s(&format!("wireless.{n}.devname"));
        if !dev.is_empty() {
            info.dev_name.insert(k.clone(), dev.into());
        }
        // An explicitly empty id prevents fallback to another radio's id.
        let id = cfg.s(&format!("wireless.{n}.id"));
        info.radio_ids.insert(k, id.into());
        if !id.is_empty() {
            info.ids.entry(wlan.ssid).or_insert_with(|| id.into());
        }
    }
    let guests = translate::guest_policy(&cfg);
    info.portal = guests.portal;
    info.guest_vap = guests.devnames.into_iter().collect();
    if cfg.s("switch.status") == "enabled" && cfg.s("switch.vlan.status") == "enabled" {
        for (k, v) in &cfg {
            let Some(mid) = k.strip_prefix("switch.port.").and_then(|k| k.strip_suffix(".pvid")) else {
                continue;
            };
            let (Ok(idx), Ok(vid)) = (mid.parse::<i64>(), v.parse::<i64>()) else { continue };
            if idx > 0 && idx.to_string() == mid && (1..=4094).contains(&vid) && vid.to_string() == *v {
                info.port_vlan.insert(idx, vid);
            }
        }
    }
    info
}

/// Only a unique match can identify the parent.
pub(crate) fn parent_device(bssid: &str, neigh: &BTreeMap<String, String>) -> String {
    let mut found = String::new();
    for mac in neigh.keys() {
        if !mac.eq_ignore_ascii_case(bssid) && bssid_of_device(bssid, mac) {
            if !found.is_empty() && !mac.eq_ignore_ascii_case(&found) {
                return String::new();
            }
            found = mac.to_lowercase();
        }
    }
    found
}

/// Byte zero includes local/index bits. At most one of the last three
/// bytes can be raised by 1 through 15, with wrap at 256.
pub(crate) fn bssid_of_device(bssid: &str, mac: &str) -> bool {
    let (Some(b), Some(m)) = (parse_mac(bssid), parse_mac(mac)) else {
        return false;
    };
    let [_, b1, b2, b3, b4, b5] = b;
    let [_, m1, m2, m3, m4, m5] = m;
    let delta = [b3.wrapping_sub(m3), b4.wrapping_sub(m4), b5.wrapping_sub(m5)];
    b1 == m1 && b2 == m2 && delta.iter().all(|&d| d <= 15) && delta.iter().filter(|&&d| d > 0).count() <= 1
}

/// Rounded to whole percent. 0.8% own airtime is 1%.
pub(crate) fn pct(a: i64, b: i64) -> i64 {
    if b <= 0 || a < 0 {
        return 0;
    }
    let (a, b) = (i128::from(a), i128::from(b));
    let rounded =
        a.saturating_mul(200).saturating_add(b).checked_div(b.saturating_mul(2)).unwrap_or_default();
    i64::try_from(rounded.min(100)).unwrap_or_default()
}

impl Snapshot {
    pub(crate) fn station(&self, mac: &str) -> Option<&Station> {
        self.radios.iter().flat_map(|r| &r.vaps).flat_map(|v| &v.stations).find(|st| st.mac == mac)
    }

    /// Multiple radios may share a wiphy. Match the wifi-device first.
    pub(crate) fn radio(&self, r: &Radio) -> Option<&Radio> {
        if !r.section.is_empty() {
            return self.radios.iter().find(|old| old.section == r.section);
        }
        self.radios.iter().find(|old| !r.phy.is_empty() && old.phy == r.phy)
    }

    pub fn radio_names(&self) -> BTreeMap<String, String> {
        self.radios
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let band = match r.band.as_str() {
                    "ng" => "2g",
                    "6e" => "6g",
                    _ => "5g",
                };
                (format!("wifi{i}"), band.into())
            })
            .collect()
    }
    pub fn radio_sections(&self) -> BTreeMap<String, String> {
        self.radios
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.section.is_empty())
            .map(|(i, r)| (format!("wifi{i}"), r.section.clone()))
            .collect()
    }
    pub fn radio_tx_power(&self) -> BTreeMap<String, (i64, i64)> {
        self.radios
            .iter()
            .enumerate()
            .filter(|(_, r)| r.tx_max > 0 && !r.tx_max_only)
            .map(|(i, r)| (format!("wifi{i}"), (r.tx_min, r.tx_max)))
            .collect()
    }
    pub fn describe(&self) -> models::AP {
        let mut d = models::AP::default();
        for r in &self.radios {
            if !d.bands.contains(&r.band) {
                d.bands.push(r.band.clone());
            }
            d.nss = d.nss.max(r.nss);
            d.gen = d.gen.max(if r.he {
                6
            } else if r.vht {
                5
            } else {
                4
            });
        }
        d
    }

    /// A mesh child often only learns the parent from the forwarding database.
    pub fn neighbours(&self) -> BTreeMap<String, String> {
        self.fdb
            .iter()
            .filter(|e| !e.local)
            .map(|e| (e.mac.to_lowercase(), String::new()))
            .chain(self.arp.iter().map(|(mac, ip)| (mac.to_lowercase(), ip.clone())))
            .collect()
    }

    pub(crate) fn gateway_port(&self) -> Option<&Port> {
        if self.gateway.is_empty() {
            return None;
        }
        for (mac, ip) in &self.arp {
            if ip != &self.gateway {
                continue;
            }
            if let Some(p) = self.switch_mac_port(mac) {
                return Some(p);
            }
            for e in self.fdb.iter().filter(|e| !e.local && &e.mac == mac) {
                if let Some(p) = self.ports.iter().find(|p| p.up && p.bridge_port == e.port) {
                    return Some(p);
                }
            }
        }
        None
    }
    pub(crate) fn known_uplink_port(&self) -> Option<&Port> {
        self.ports
            .iter()
            .find(|p| !self.uplink_name.is_empty() && p.name == self.uplink_name)
            .or_else(|| {
                // The gateway is in the AP's own VLAN then, and not in the FDB
                // of br-lan. On a br-lan that filters VLANs it is.
                let (port, _) = self.mgmt_port.rsplit_once('.')?;
                self.ports.iter().find(|p| p.name == port)
            })
            .or_else(|| self.gateway_port())
    }
    fn uplink_port(&self) -> Option<&Port> {
        self.known_uplink_port().or_else(|| {
            let mut up = self.ports.iter().filter(|p| p.up);
            up.clone().rev().find(|p| p.name.starts_with("lan")).or_else(|| up.next())
        })
    }

    /// Do not write bridge VLANs to swconfig jacks. They are not netdevs.
    pub fn uplink_port_name(&self) -> &str {
        self.known_uplink_port().filter(|p| p.switch.is_empty()).map_or("", |p| &p.name)
    }
    pub fn switch_jack(&self, name: &str) -> bool {
        self.ports.iter().any(|p| !p.switch.is_empty() && p.name == name)
    }

    /// Report, LLDP and bridge plans share port numbers. Anchor an in-wall
    /// model on its fixed rear jack so a cable move keeps the same settings.
    fn numbered_ports(&self) -> Vec<(i64, &Port)> {
        let rear = self.rear_uplink > 0;
        let mut physical = self.ports.iter().filter(|p| p.physical()).peekable();
        if rear && physical.peek().is_none() {
            return vec![];
        }
        let fixed = if rear {
            physical.clone().find(|p| {
                if self.uplink_name.is_empty() {
                    matches!(p.name.as_str(), "wan" | "wan0")
                } else {
                    p.name == self.uplink_name
                }
            })
        } else {
            None
        };
        let anchor = fixed.or_else(|| self.uplink_port());
        let ports =
            anchor.into_iter().chain(physical.filter(|p| !anchor.is_some_and(|a| std::ptr::eq(a, *p))));
        let mut rows: Vec<_> = ports
            .enumerate()
            .map(|(i, p)| {
                let i = i64::try_from(i).unwrap_or(i64::MAX);
                let idx = if rear && anchor.is_some() && i < self.rear_uplink {
                    if i == 0 {
                        self.rear_uplink
                    } else {
                        i
                    }
                } else {
                    i.saturating_add(1)
                };
                (idx, p)
            })
            .collect();
        rows.sort_by_key(|(idx, _)| *idx);
        rows
    }

    /// Only known uplinks can be excluded safely. Swconfig jacks are monitored only.
    pub fn downlink_ports(&self) -> BTreeMap<i64, String> {
        let mut out = BTreeMap::new();
        let Some(up) = self.known_uplink_port() else { return out };
        for (idx, p) in self.numbered_ports() {
            if !p.switch.is_empty() {
                return BTreeMap::new();
            }
            if p.name != up.name {
                out.insert(idx, p.name.clone());
            }
        }
        out
    }
}

impl Port {
    fn physical(&self) -> bool {
        (!self.mac.is_empty() || !self.switch.is_empty()) && !self.name.starts_with("teql")
    }
}

impl Snapshot {
    /// Keep the youngest FDB entry for each MAC, in first-seen order. Linux's
    /// brforward has no VLAN, so fall back to the port's native VLAN.
    pub(crate) fn port_macs(&self, p: &Port, native: i64) -> Vec<Value> {
        let mut ages = BTreeMap::<&str, i64>::new();
        let mut order = Vec::new();
        for e in &self.fdb {
            if e.port == p.bridge_port && !e.local && e.mac != self.mac {
                ages.entry(&e.mac).and_modify(|age| *age = (*age).min(e.age)).or_insert_with(|| {
                    order.push(e.mac.as_str());
                    e.age
                });
            }
        }
        order
            .into_iter()
            .filter(|mac| self.station(mac).is_none())
            .map(|mac| {
                let vlan = p.switch_mac_vlan.get(mac).copied().filter(|&v| v != 0).unwrap_or(native);
                json!({"mac":mac,"age":ages.get(mac),"vlan":vlan,"static":false})
            })
            .collect()
    }
}

impl Snapshot {
    #[expect(clippy::cast_precision_loss, reason = "percentages are reported with one decimal place")]
    fn system_fields(&self, prev: Option<&Snapshot>) -> Value {
        let [one, five, fifteen] = self.load;
        let mut cpu = 0.0;
        if let Some(old) = prev.filter(|p| p.cpu_total > 0 && self.cpu_total > p.cpu_total) {
            let dt = self.cpu_total.saturating_sub(old.cpu_total);
            let di = self.cpu_idle.wrapping_sub(old.cpu_idle);
            if (0..=dt).contains(&di) {
                cpu = 100.0 * dt.saturating_sub(di) as f64 / dt as f64;
            }
        }
        let mem = if self.mem_total > 0 { 100.0 * self.mem_used as f64 / self.mem_total as f64 } else { 0.0 };
        // Network graphs these percentages as strings from system-stats.
        let mut m = json!({
            "uptime":self.uptime,"ip":self.ip,"netmask":self.netmask,"uplink":"eth0","has_eth1":false,
            "sys_stats":{"loadavg_1":format!("{one:.2}"),"loadavg_5":format!("{five:.2}"),
                "loadavg_15":format!("{fifteen:.2}"),"mem_total":self.mem_total,"mem_used":self.mem_used,"mem_buffer":self.mem_buf},
            "system-stats":{"cpu":format!("{cpu:.1}"),"mem":format!("{mem:.1}"),"uptime":self.uptime.to_string()}
        });
        if self.wifi6e {
            m.put("support_wifi6e", true.into());
        }
        if !self.gateway.is_empty() {
            m.put("gateway_ip", self.gateway.clone().into());
        }
        m
    }

    fn port_fields(&self, m: &mut Value, info: &CfgInfo) {
        let numbered = self.numbered_ports();
        let up = self.uplink_port();
        if let Some(p) = up {
            // The controller merges this into the stored uplink. Clear old
            // mesh signal fields when a wireless child returns to Ethernet.
            m.put("if_table",json!([{
                "name":"eth0","mac":self.mac,"ip":self.ip,"netmask":self.netmask,"up":p.up,
                "speed":p.speed,"full_duplex":p.full_duplex,"num_port":numbered.len().max(1),
                "rx_bytes":p.rx_bytes,"tx_bytes":p.tx_bytes,"rx_packets":p.rx_pkts,"tx_packets":p.tx_pkts,
                "rx_errors":p.rx_errors,"tx_errors":p.tx_errors,"rx_dropped":p.rx_dropped,"tx_dropped":p.tx_dropped,
                "rx_multicast":p.rx_multicast,"signal":0,"rssi":0,"is_mesh_v3":false
            }]));
        }
        if numbered.is_empty() {
            return;
        }
        let known_up = self.switch_uplink_known();
        let mut rows = Vec::with_capacity(numbered.len());
        for (i, &(idx, p)) in numbered.iter().enumerate() {
            let name =
                info.port_name.get(&idx).filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| {
                    match (self.rear_uplink > 0, i) {
                        (true, _) if idx == self.rear_uplink => "PoE In + Data".into(),
                        (false, 0) => "Main".into(),
                        (false, 1) => "Secondary".into(),
                        _ => format!("Port {idx}"),
                    }
                });
            let uplink = p.up && up.is_some_and(|u| u.name == p.name);
            let mut row = json!({
                "port_idx":idx,"name":name,"media":"GE","ifname":p.name,"poe_caps":0,
                "port_poe":false,"speed_caps":1048623,"enable":!p.admin_down,"autoneg":true,"op_mode":"switch",
                "up":p.up,"speed":if p.up{p.speed.max(0)}else{0},"full_duplex":p.up&&p.full_duplex,"is_uplink":uplink,
                "rx_bytes":p.rx_bytes,"tx_bytes":p.tx_bytes,"rx_packets":p.rx_pkts,"tx_packets":p.tx_pkts,
                "rx_errors":p.rx_errors,"tx_errors":p.tx_errors,"rx_dropped":p.rx_dropped,"tx_dropped":p.tx_dropped,
                "rx_multicast":p.rx_multicast
            });
            if p.hardware_packets {
                row.put("tx_multicast", p.tx_multicast.into());
                row.put("rx_broadcast", p.rx_broadcast.into());
                row.put("tx_broadcast", p.tx_broadcast.into());
            }
            if !uplink && known_up && (!p.switch.is_empty() || p.bridge_port > 0 || self.rear_uplink > 0) {
                let mut macs = vec![];
                if p.up {
                    if !p.switch.is_empty() {
                        macs = self.switch_mac_rows(p);
                    } else if p.bridge_port > 0 {
                        macs =
                            self.port_macs(p, info.port_vlan.get(&idx).copied().unwrap_or_default().max(1));
                    }
                    self.add_wired_addresses(&mut macs, p, info);
                }
                row.put("mac_table_count", macs.len().into());
                row.put("mac_table", Value::Array(macs));
            }
            rows.push(row);
        }
        m.put("port_table", Value::Array(rows));
        m.put("has_eth1", (numbered.len() > 1).into());
        let mut lldp = vec![];
        let known = self.known_uplink_port();
        let lost = self.switch_lldp_fallback(known);
        let mut seen = BTreeSet::new();
        for n in &self.lldp {
            let local = if let Some(p) = self.switch_lldp_port(n) {
                &p.name
            } else if let Some(p) =
                known.filter(|p| !lost.is_empty() && lost == n.chassis_id && p.on_switch_cpu(&n.port))
            {
                &p.name
            } else {
                &n.port
            };
            // Each VLAN device on a switch CPU port hears the same neighbour.
            if local != &n.port && !seen.insert((local, &n.chassis_id, &n.port_id)) {
                continue;
            }
            for (idx, p) in &numbered {
                if &p.name != local {
                    continue;
                }
                let mut row = json!({"local_port_idx":idx,"local_port_name":local,"is_wired":true,"chassis_id":n.chassis_id,"port_id":n.port_id});
                if !n.chassis_des.is_empty() {
                    row.put("chassis_descr", n.chassis_des.clone().into());
                }
                if !n.port_descr.is_empty() {
                    row.put("port_descr", n.port_descr.clone().into());
                }
                lldp.push(row);
            }
        }
        if !lldp.is_empty() {
            m.put("lldp_table", Value::Array(lldp));
        }
    }

    /// Build the fields Network reads and keep the VAP names and transmit
    /// totals with this reading for the next inform.
    pub fn fields(
        &mut self,
        prev: Option<&Snapshot>,
        info: &CfgInfo,
        caps: &BTreeMap<String, RadioCaps>,
        stations: &StationSink,
    ) -> Map<String, Value> {
        let prev = prev.filter(|p| self.uptime >= p.uptime); // Reboot resets every baseline.
        let mut m = self.system_fields(prev);
        self.port_fields(&mut m, info);
        stations.note_leaves(self);
        self.vap_names.clear();
        let wired = self.uplink_port().zip(self.gateway_port()).is_some_and(|(up, gw)| std::ptr::eq(up, gw));
        let mesh_neighbours = (!wired
            && self.radios.iter().flat_map(|r| &r.vaps).any(|v| v.mode == "Client"))
        .then(|| self.neighbours());
        let mut radios = Vec::new();
        let mut stats = Vec::new();
        let mut vaps = Vec::new();
        let mut total = ClientTotal::default();
        let mut next_ath = 0usize;
        let report = Report {
            time: self.time,
            arp: &self.arp,
            arp_on: &self.arp_on,
            mgmt_vlan: mgmt_vlan(&self.mgmt_port),
            prev,
            info,
            stations,
        };
        for (i, r) in self.radios.iter_mut().enumerate() {
            let name = format!("wifi{i}");
            let (mut row, mut ath, mut rs, avail) =
                r.radio_fields(&name, caps.get(&r.band), prev.and_then(|s| s.radio(r)));
            let mut clients = ClientTotal::default();
            // The VAP and its parent radio are both needed for mesh reports.
            let mut current = std::mem::take(&mut r.vaps);
            for v in &mut current {
                let key = format!("{}|{name}", v.ssid);
                let fallback = format!("ath{next_ath}");
                next_ath = next_ath.saturating_add(1);
                if v.mode == "Client" {
                    // A client interface may coexist with a wired uplink. Only
                    // seeing the gateway on that port proves the link is wired.
                    let Some(neigh) = mesh_neighbours.as_ref() else { continue };
                    m.put("uplink", fallback.clone().into());
                    if let Some(obj) = m.as_object_mut() {
                        obj.remove("uplink_bssid");
                    }
                    if let [parent] = v.stations.as_slice() {
                        if v.mesh_uplink && crate::actions::valid_mac(&parent.mac) {
                            m.put("uplink_bssid", parent.mac.clone().into());
                        }
                    }
                    vaps.push(uplink_vap(&fallback, &name, r, v, neigh));
                    continue;
                }
                let vname = info.dev_name.get(&key).filter(|d| !d.is_empty()).unwrap_or(&fallback);
                self.vap_names.insert(v.iface.clone(), vname.clone());
                if v.iface == translate::MESH_DOWN_IFNAME {
                    vaps.push(crate::meshdown::downlink_vap(vname, &name, r, v));
                    continue;
                }
                let id = info.radio_ids.get(&key).map_or_else(|| info.ids.s(&v.ssid), String::as_str);
                let (vap, count) = report.vap(v, &r.band, &name, vname, id, avail);
                clients.add(count);
                vaps.push(vap);
            }
            r.vaps = current;
            total.add(clients);
            rs.put("num_sta", clients.n.into());
            rs.put("user-num_sta", clients.n.into());
            rs.put("satisfaction", clients.score().into());
            ath.put("satisfaction", clients.score().into());
            row.put("athstats", ath);
            radios.push(row);
            stats.push(rs);
        }
        if m.get("uplink").and_then(Value::as_str) != Some("eth0") {
            if let Some(net) = m.get_mut("if_table").and_then(Value::as_array_mut).and_then(|a| a.first_mut())
            {
                net.put("up", false.into());
            }
            if let Some(ports) = m.get_mut("port_table").and_then(Value::as_array_mut) {
                for port in ports {
                    port.put("is_uplink", false.into());
                }
            }
            for v in &mut vaps {
                if v.get("usage").and_then(Value::as_str) == Some("downlink") {
                    v.put("up", false.into());
                    v.put("state", "INIT".into());
                }
            }
        }
        if total.n > 0 {
            m.put("satisfaction", total.score().into());
        }
        stations.clean(self.time);
        // These three are null without rows, not empty lists.
        let table = |v: Vec<Value>| if v.is_empty() { Value::Null } else { Value::Array(v) };
        m.put("radio_table", table(radios));
        m.put("radio_table_stats", table(stats));
        m.put("vap_table", table(vaps));
        m.put("num_sta", total.n.into());
        m.put("user-num_sta", total.n.into());
        m.put("stat", json!({"user-num_sta":total.n}));
        match m {
            Value::Object(fields) => fields,
            _ => Map::new(),
        }
    }
}

#[derive(Default, Copy, Clone)]
struct ClientTotal {
    n: i64,
    sum: i64,
}
impl ClientTotal {
    fn add(&mut self, other: Self) {
        self.n = self.n.saturating_add(other.n);
        self.sum = self.sum.saturating_add(other.sum);
    }
    fn score(self) -> i64 {
        self.sum.checked_div(self.n).map_or(-1, |mean| mean.clamp(60, 100))
    }
}

impl Radio {
    fn radio_fields(
        &self,
        name: &str,
        caps: Option<&RadioCaps>,
        prev: Option<&Radio>,
    ) -> (Value, Value, Value, i64) {
        let mut row = json!({"name":name,"radio":self.band,"channel":self.channel,"nss":self.nss,"radio_caps":0,"is_11ac":self.vht,"is_11ax":self.he});
        if self.width > 0 {
            row.put("ht", self.width.to_string().into());
        }
        if self.tx_range {
            row.put("min_txpower", self.tx_min.into());
        }
        if self.tx_range || self.tx_max_only {
            row.put("max_txpower", self.tx_max.into());
        }
        // 11ac/ax alone only give the controller an 80 MHz option.
        if self.w160 {
            row.put("has_ht160", true.into());
        }
        if let Some(c) = caps {
            row.put("ieee_modes", c.ieee_modes.into());
            row.put("radio_caps", c.radio_caps.into());
            row.put("radio_caps2", c.radio_caps2.into());
            if self.band == "na" {
                row.put("has_dfs", c.has_dfs.into());
                row.put("has_fccdfs", c.has_fcc_dfs.into());
            }
        }
        let mut ath = json!({"name":name,"ast_txto":0,"ast_cst":0,"ast_be_xmit":0});
        let mut stats = json!({"name":name,"radio":self.band,"channel":self.channel,"guest-num_sta":0,"noise":self.noise});
        if self.tx_measured {
            row.put("tx_power", self.tx_power.into());
            row.put("tx_power_mode", "custom".into());
            stats.put("tx_power", self.tx_power.into());
        }
        let avail = self.channel_use(prev, &mut row, &mut ath, &mut stats);
        (row, ath, stats, avail)
    }

    fn stat(&self, key: &str) -> i64 {
        self.stats.get(key).copied().unwrap_or_default()
    }
    fn read_at(&self, time: Time) -> Time {
        if self.last_read.is_zero() {
            time
        } else {
            self.last_read
        }
    }
}

struct Report<'a> {
    time: Time,
    arp: &'a BTreeMap<String, String>,
    arp_on: &'a BTreeMap<(String, String), String>,
    /// 0 = the AP is on br-lan
    mgmt_vlan: i64,
    prev: Option<&'a Snapshot>,
    info: &'a CfgInfo,
    stations: &'a StationSink,
}

impl Report<'_> {
    /// The address of a client on the bridge that it is on now. An entry on
    /// another one of our bridges is from the network that it has left.
    fn address(&self, mac: &str, vid: i64) -> String {
        let bridge = match vid {
            0 => "br-lan".into(),
            v if v == self.mgmt_vlan => MGMT_BRIDGE.into(),
            v => format!("br-uow{v}"),
        };
        match self.arp_on.get(&(mac.to_lowercase(), bridge)) {
            Some(ip) => ip.clone(),
            None if self.arp_on.keys().any(|(m, _)| m.eq_ignore_ascii_case(mac)) => String::new(),
            None => self.arp.s(mac).into(),
        }
    }

    /// Interface renames keep totals. Recreated BSSes start over, even
    /// when the name and clients are unchanged.
    fn vap_baseline(&self, v: &Radio) -> (VapTx, BTreeMap<&str, &Station>, Time) {
        if let Some(s) = self.prev {
            for old in s.radios.iter().flat_map(|r| &r.vaps) {
                if old.if_index == v.if_index
                    && old.bssid == v.bssid
                    && (v.if_index != 0 || v.iface == old.iface)
                {
                    let clients = old.stations.iter().map(|st| (st.mac.as_str(), st)).collect();
                    return (old.tx, clients, old.read_at(s.time));
                }
            }
        }
        Default::default()
    }

    fn vap(
        &self,
        v: &mut Radio,
        band: &str,
        name: &str,
        vname: &str,
        id: &str,
        avail: i64,
    ) -> (Value, ClientTotal) {
        let guest = self.info.guest_vap.contains(vname);
        let (mut tx, old, baseline) = self.vap_baseline(v);
        let at = v.read_at(self.time);
        let mut stas = Vec::with_capacity(v.stations.len());
        let mut anomalies = Vec::with_capacity(v.stations.len());
        let mut sum = 0i64;
        let mut sig = 0i64;
        for st in &v.stations {
            sig = sig.wrapping_add(st.signal);
            let d = old.get(st.mac.as_str()).map_or_default(|last| sta_mov(st, last, at.since(baseline)));
            tx.packets = tx.packets.wrapping_add(d.packets);
            tx.retries = tx.retries.wrapping_add(d.retries);
            tx.failed = tx.failed.wrapping_add(d.failed);
            tx.success = tx.success.wrapping_add(d.success);
            let mut row = station_row(st, v, band, guest, d);
            if guest {
                // Portal authorization is independent of WPA authorization.
                row.put("authorized", self.info.authorized.contains(&st.mac.to_lowercase()).into());
            }
            let (mut ip, hostname) =
                self.info.station_info.as_ref().map_or_default(|f| f(&v.iface, &st.mac, st.connected, at));
            if !hostname.is_empty() {
                row.put("hostname", hostname.into());
            }
            if ip.is_empty() {
                ip = self.address(&st.mac, if st.vlan == 0 { v.bridge_vlan } else { st.vlan });
            }
            if !ip.is_empty() {
                row.put("ip", ip.into());
            }
            let nss = self.stations.client_nss(&st.mac, st.nss, at);
            if nss > 0 {
                row.put("nss", nss.into());
            }
            let waits = self.info.waits_for_login(vname, &st.mac);
            let sr =
                self.stations.score(&v.iface, st, sat_freq(v.freq, band), avail, at, &self.info.model, waits);
            row.put("satisfaction", sr.reported.into());
            row.put("satisfaction_real", sr.real.into());
            row.put("satisfaction_now", sr.now.into());
            row.put("satisfaction_reason", sr.reason.into());
            row.put("satisfaction_reason_now", sr.reason_now.into());
            row.put("anomalies", sr.anomalies.into());
            row.put("anomalies_now", sr.anomalies_now.into());
            anomalies.push(sr.anomalies);
            sum = sum.saturating_add(sr.real);
            stas.push(row);
        }
        v.tx = tx;
        let n = i64::try_from(stas.len()).unwrap_or(i64::MAX);
        let clients = ClientTotal { n, sum };
        let up = !matches!(
            v.bss_status.as_str(),
            "UNINITIALIZED" | "COUNTRY_UPDATE" | "ACS" | "HT_SCAN" | "DFS" | "NO_IR" | "DISABLED"
        );
        let mut row = json!({
            "name":vname,"radio_name":name,"radio":band,"essid":v.ssid,"bssid":v.bssid,"channel":v.channel,
            "state":if up{"RUN"}else{"INIT"},"up":up,"usage":if guest{"guest"}else{"user"},"is_guest":guest,"num_sta":n,
            "rx_bytes":v.stat("rx_bytes"),"tx_bytes":v.stat("tx_bytes"),
            "rx_packets":v.stat("rx_packets"),"tx_packets":v.stat("tx_packets"),
            "rx_errors":v.stat("rx_errors"),"tx_errors":v.stat("tx_errors"),
            "rx_dropped":v.stat("rx_dropped"),"tx_dropped":v.stat("tx_dropped"),
            "ccq":1000,"tx_retries":tx.retries,"tx_combined_retries":tx.retries,
            "wifi_tx_attempts":tx.success,"wifi_tx_dropped":tx.failed,"tx_total":tx.packets,"tx_success":tx.success,
            "anomalies_bar_chart":anomalies_bar_chart(&anomalies),
            "satisfaction":clients.score(),"satisfaction_real":sum.checked_div(n).unwrap_or(-1).min(100)
        });
        row.put("sta_table", Value::Array(stas));
        v.vap_radio_fields(&mut row);
        if n > 0 {
            row.put("avg_client_signal", sig.checked_div(n).unwrap_or_default().into());
            row.put("anomalies", anomalies.into_iter().fold(0, |mask, bits| mask | bits).into());
        }
        if !id.is_empty() {
            row.put("id", id.into());
        }
        (row, clients)
    }
}

/// Connected time is rounded to seconds. A new association can already
/// have larger counters than the previous one.
fn sta_mov(st: &Station, prev: &Station, elapsed: Dur) -> VapTx {
    if st.connected < prev.connected
        || st.connected < elapsed.as_secs().saturating_sub(1)
        || st.tx_packets < prev.tx_packets
        || st.tx_retries < prev.tx_retries
        || st.tx_failed < prev.tx_failed
    {
        return VapTx::default();
    }
    let packets = st.tx_packets.wrapping_sub(prev.tx_packets);
    let failed = st.tx_failed.wrapping_sub(prev.tx_failed);
    VapTx {
        packets,
        failed,
        retries: st.tx_retries.wrapping_sub(prev.tx_retries),
        success: packets.wrapping_sub(failed).max(0),
    }
}

fn station_row(st: &Station, v: &Radio, band: &str, guest: bool, d: VapTx) -> Value {
    // Network adds drops and retries to successful transmissions. All
    // counters use the AP's perspective, tx goes to the client.
    let mut row = json!({
        "mac":st.mac,"authorized":st.authorized,"signal":st.signal,"noise":st.noise,"rssi":st.signal.wrapping_sub(st.noise),
        "tx_rate":st.tx_rate,"rx_rate":st.rx_rate,"tx_bytes":st.tx_bytes,"rx_bytes":st.rx_bytes,
        "tx_packets":st.tx_packets,"rx_packets":st.rx_packets,"tx_retries":st.tx_retries,
        "wifi_tx_attempts":st.tx_packets.wrapping_sub(st.tx_failed).max(0),"wifi_tx_attempts_mov":d.success,
        "tx_retries_mov":d.retries,"wifi_tx_dropped":st.tx_failed,"wifi_tx_dropped_mov":d.failed,
        "tx_retry_burst_count":0,"tx_mcs":st.tx_mcs,"uptime":st.connected,"idletime":st.inactive/1000,
        "is_11n":st.ht,"is_11ac":st.vht,"is_11ax":st.he,"channel":v.channel,"radio":band,
        "essid":v.ssid,"bssid":v.bssid,"state":15,"state_ht":st.ht,"is_guest":guest
    });
    if v.tx_measured {
        row.put("tx_power", v.tx_power.wrapping_mul(2).into());
    } // half dB
    let vid = if st.vlan == 0 { v.bridge_vlan } else { st.vlan };
    if vid > 0 {
        row.put("vlan_id", vid.into());
    }
    if st.ft {
        row.put("is_11r", true.into());
    }
    if let Some(save) = st.power_save {
        row.put("state_pwrmgt", save.into());
        if save {
            row.put("state", 31.into());
        }
    }
    // Without this width index the controller guesses 20 MHz.
    if let Some(width) = [20, 40, 80, 160].iter().position(|&w| w == st.mhz) {
        row.put("chwidth", width.into());
    }
    row
}

fn uplink_vap(vname: &str, name: &str, r: &Radio, v: &Radio, neigh: &BTreeMap<String, String>) -> Value {
    let mut row = json!({
        "name":vname,"radio_name":name,"radio":r.band,"essid":v.ssid,"bssid":v.bssid,
        "channel":r.channel,"tx_power":r.tx_power,"state":"RUN","up":true,"usage":"uplink",
        "is_guest":false,"is_wds":true,"num_sta":0,"sta_table":[],
        "rx_bytes":v.stat("rx_bytes"),"tx_bytes":v.stat("tx_bytes"),"rx_packets":v.stat("rx_packets"),"tx_packets":v.stat("tx_packets")
    });
    let Some(p) = v.stations.first() else {
        row.put("up", false.into());
        row.put("state", "INIT".into());
        return row;
    };
    let rssi = p.signal.wrapping_sub(p.noise);
    let mut sta = json!({
        "mac":p.mac,"ap_mac":p.mac,"bssid":v.bssid,"essid":v.ssid,"signal":p.signal,"noise":p.noise,"rssi":rssi,
        "tx_rate":p.tx_rate,"rx_rate":p.rx_rate,"tx_bytes":p.tx_bytes,"rx_bytes":p.rx_bytes,
        "tx_packets":p.tx_packets,"rx_packets":p.rx_packets,"uptime":p.connected,"idletime":p.inactive/1000,
        "channel":r.channel,"radio":r.band,"is_11ac":p.vht,"is_11n":p.ht,"authorized":true,"state":15
    });
    // The site mesh ESSID carries no device MAC. The controller resolves the
    // parent from serialno and matches ap_mac with its vwire VAP.
    let dev = if !p.mesh_serial.is_empty() {
        p.mesh_serial.clone()
    } else if v.uplink_macs.is_empty() {
        parent_device(&p.mac, neigh)
    } else {
        let mut neighbours = neigh.clone();
        for mac in &v.uplink_macs {
            neighbours.entry(mac.clone()).or_default();
        }
        parent_device(&p.mac, &neighbours)
    };
    if !dev.is_empty() {
        sta.put("serialno", dev.into());
    }
    row.put("sta_table", Value::Array(vec![sta]));
    row.put("num_sta", 1.into());
    row.put("ap_mac", p.mac.clone().into());
    row.put("signal", p.signal.into());
    row.put("rssi", rssi.into());
    row.put("noise", p.noise.into());
    row.put("tx_rate", p.tx_rate.into());
    row.put("rx_rate", p.rx_rate.into());
    row.put("uptime", p.connected.into());
    row
}

#[cfg(test)]
#[path = "unifi_tests.rs"]
mod tests;
