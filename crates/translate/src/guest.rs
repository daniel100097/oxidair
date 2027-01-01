// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{guest_domains, guest_name, indices, vlan::bridge_vlans, Cfg, Op, Plan, UCI};
use base::{net::is_global_unicast, StrMap, Url};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// A WLAN of the controller on one radio of the AP.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VAP {
    pub ssid: String,
    /// The wifi-device.
    pub device: String,
    pub guest: bool,
    /// The AP's schedule switches it on and off.
    pub scheduled: bool,
}

fn null_vec<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

/// Guest WLANs, the address sets they must respect, and the captive portal.
/// The recorded test cases use null for a list that is not there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Guest {
    #[serde(deserialize_with = "null_vec")]
    pub devnames: Vec<String>,
    #[serde(deserialize_with = "null_vec")]
    pub restricted: Vec<String>,
    #[serde(deserialize_with = "null_vec")]
    pub pre_allow: Vec<String>,
    #[serde(deserialize_with = "null_vec")]
    pub pre_names: Vec<String>,
    #[serde(rename = "PreIPs", deserialize_with = "null_vec")]
    pub pre_ips: Vec<IpAddr>,
    pub portal: bool,
    #[serde(rename = "PortalURL")]
    pub portal_url: String,
    pub portal_host: String,
    #[serde(rename = "PortalIPs", deserialize_with = "null_vec")]
    pub portal_ips: Vec<IpAddr>,
    #[serde(rename = "PortalTCP", deserialize_with = "null_vec")]
    pub portal_tcp: Vec<SocketAddr>,
    /// With the portal on the AP needs its own address on each guest VLAN.
    #[serde(rename = "VLANs", deserialize_with = "null_vec")]
    pub vlans: Vec<String>,
    /// IPv4 addresses named in settings, unavailable for the AP to take.
    #[serde(deserialize_with = "null_vec")]
    pub hosts: Vec<String>,
}

/// Include disabled WLANs but omit radios the AP does not report. Keep
/// original order. Prefer enabled entries, then guests, for the same BSS.
pub fn vaps(cfg: &Cfg, sections: &BTreeMap<String, String>) -> Vec<VAP> {
    let guests: BTreeSet<_> = indices(cfg, "aaa")
        .into_iter()
        .filter(|n| cfg.s(&format!("aaa.{n}.is_guest")) == "true")
        .map(|n| cfg.s(&format!("aaa.{n}.devname")))
        .collect();
    let mut out: Vec<(VAP, (bool, bool))> = Vec::new();
    for n in indices(cfg, "wireless") {
        let w = |key: &str| cfg.s(&format!("wireless.{n}.{key}"));
        let ssid = crate::wlan_ssid(cfg, n);
        let device = sections.s(w("parent"));
        if ssid.is_empty() || device.is_empty() {
            continue;
        }
        let on = w("status") != "disabled" && cfg.s(&format!("aaa.{n}.status")) != "disabled";
        let guest = !w("devname").is_empty() && guests.contains(w("devname"));
        let v = VAP {
            ssid: ssid.into(),
            device: device.into(),
            guest,
            scheduled: on && w("schedule_enabled") == "enabled",
        };
        let rank = (on, guest);
        if let Some(old) = out.iter_mut().find(|(o, _)| o.device == device && o.ssid == ssid) {
            if rank > old.1 {
                *old = (v, rank);
            }
        } else {
            out.push((v, rank));
        }
    }
    out.into_iter().map(|(v, _)| v).collect()
}

impl Plan {
    /// A schedule can renumber all subsequent interfaces. Give every guest
    /// on the radio its own name, stable across schedule and order changes.
    pub(crate) fn name_scheduled_guests(&mut self, cur: &UCI, vaps: &[VAP]) {
        let scheduled: BTreeSet<_> =
            self.required_aps.values().filter(|v| v.scheduled).map(|v| &v.device).collect();
        let taken: BTreeSet<_> = cur
            .iter()
            .filter(|(k, _)| matches!(k.rsplit_once('.'), Some((_, "name" | "ifname"))))
            .map(|(_, v)| v)
            .collect();
        let mut names = (0..).map(|n: usize| format!("wlan-uow{n}")).filter(|name| !taken.contains(name));
        for (sec, ap) in &self.required_aps {
            let key = format!("wireless.{sec}.ifname");
            if scheduled.contains(&ap.device)
                && cur.s(&key).is_empty()
                && vaps.iter().any(|v| v.guest && v.device == ap.device && v.ssid == ap.ssid)
            {
                if let Some(name) = names.next() {
                    self.ops.push(Op::add(key, name));
                }
            }
        }
    }
}

/// Read the guest VAPs and ipsets from system_cfg.
pub fn guest_policy(cfg: &Cfg) -> Guest {
    let mut g = Guest::default();
    for n in indices(cfg, "aaa") {
        let get = |opt: &str| cfg.s(&format!("aaa.{n}.{opt}"));
        let d = get("devname");
        if get("is_guest") == "true" && get("status") != "disabled" && !d.is_empty() {
            g.devnames.push(d.into());
        }
    }
    g.devnames.sort();
    g.devnames.dedup();
    for n in indices(cfg, "ipset") {
        let target = match cfg.s(&format!("ipset.{n}.name")) {
            "guest_restricted" => &mut g.restricted,
            "guest_pre_allow" => &mut g.pre_allow,
            _ => continue,
        };
        let p = format!("ipset.{n}.entry");
        *target = indices(cfg, &p)
            .into_iter()
            .map(|e| cfg.s(&format!("{p}.{e}.value")))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if cfg.s("redirector.status") == "enabled" {
        g.portal = true;
        g.portal_url = cfg.s("redirector.url").into();
        if let Ok(url) = Url::parse(&g.portal_url) {
            g.portal_host = url.hostname().into();
        }
        for n in indices(cfg, "ebtables") {
            if cfg.s(&format!("ebtables.{n}.status")) != "disabled" {
                if let Some(dest) = portal_destination(cfg.s(&format!("ebtables.{n}.cmd"))) {
                    g.portal_tcp.push(dest);
                }
            }
        }
        g.pre_names = guest_domains(cfg);
        g.pre_allow.retain(|v| {
            if !guest_name(v) {
                return true;
            }
            g.pre_names.push(v.to_ascii_lowercase());
            false
        });
        g.pre_names.sort();
        g.pre_names.dedup();
        let vids = bridge_vlans(cfg);
        g.vlans = g.devnames.iter().filter_map(|d| vids.get(d).cloned()).collect();
        g.vlans.sort();
        g.vlans.dedup();
    }
    if !g.vlans.is_empty() {
        // Guest ranges can name individual hosts on the guests' own network.
        for (k, v) in cfg {
            if !k.starts_with("ipset.") && v.parse::<Ipv4Addr>().is_ok() {
                g.hosts.push(v.clone());
            }
        }
        g.hosts.extend(g.portal_tcp.iter().map(|d| d.ip().to_string()));
        g.hosts.sort();
        g.hosts.dedup();
    }
    if !g.devnames.is_empty() && g.restricted.is_empty() {
        // The controller default is RFC1918 plus multicast.
        g.restricted =
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"].map(String::from).into();
    }
    g
}

/// Network 10.6 sends both orders. Only a single TCP destination in an
/// unconditional GUESTIN accept rule counts.
fn portal_destination(cmd: &str) -> Option<SocketAddr> {
    let cmd = cmd.strip_suffix(" -j ACCEPT")?;
    let (addr, port) = if let Some(rest) =
        cmd.strip_prefix("-t nat -A GUESTIN -p 0x800 --ip-proto 6 --ip-dport ")
    {
        let (port, addr) = rest.split_once(" --ip-dst ")?;
        (addr, port)
    } else {
        cmd.strip_prefix("-t nat -I GUESTIN -p 0x800 --ip-dst ")?.split_once(" --ip-proto 6 --ip-dport ")?
    };
    let ip = addr.parse::<Ipv4Addr>().ok()?;
    if !is_global_unicast(ip) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port != 0).then_some(SocketAddr::new(ip.into(), port))
}

#[cfg(test)]
#[path = "guest_tests.rs"]
mod tests;
