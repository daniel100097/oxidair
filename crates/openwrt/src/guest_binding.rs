// SPDX-License-Identifier: GPL-2.0-or-later

//! Which station a guest's login belongs to, and the grants that the rules
//! hold for six seconds.

use crate::actions::mac_ok;
use crate::guest_arp::parse_number;
use crate::guest_sys::interface_of;
use crate::guest_time::guest_seconds;
use crate::guest_vlan::vlan_bridge_ok;
use crate::Client;
use base::error::ignore;
use base::json::{self, Field, FromJson};
use base::net::{ifname_ok, is_global_unicast};
use base::text::cut;
use base::{bail, clock, Dur, Result, Time};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use translate::MGMT_BRIDGE;

/// The boot ID scopes the kernel's association time to a single AP boot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestStation {
    pub iface: String,
    pub boot: String,
    pub since: String,
    pub ip: Option<Ipv4Addr>,
    /// on a guest VLAN, where ip can be missing or forged
    pub vlan: bool,
    /// on br-lan, and the AP has no neighbour entry: ip is not known now
    pub missing: bool,
}

impl GuestStation {
    pub fn id(&self) -> String {
        let ip = self.ip.map_or_else(|| "invalid IP".into(), |ip| ip.to_string());
        [&self.iface, &self.boot, &self.since, ip.as_str()].join("/")
    }

    /// Reports whether this still is the station of a login with this ID, and
    /// returns it with the address of the login. With two addresses on br-lan
    /// only the one bound at login counts. On a VLAN the neighbour table does
    /// not count: The kernel forgets a guest that the AP has no traffic with,
    /// and any host there can write another address into it. Access is for the
    /// interface, the MAC and the address together, so nobody else gets it.
    pub fn keeps(&self, id: &str) -> Option<GuestStation> {
        let mut s = self.clone();
        if s.vlan || s.ip.is_none() {
            s.ip = id.rsplit('/').next().and_then(|ip| ip.parse().ok());
        }
        (s.ip.is_some() && s.id() == id).then_some(s)
    }
}

#[derive(Clone, Debug)]
pub struct GuestGrant {
    pub station: GuestStation,
    pub end: Time,
}

/// Include non-guest BSSes when detecting duplicate associations.
pub(crate) const GUEST_STATION_SCRIPT: &str = r#"set -e
cat /proc/sys/kernel/random/boot_id
cat /proc/net/arp
[ ! -d /sys/class/net/br-oxmgmt/bridge ] || echo moved
for obj in $(ubus list 'hostapd.*'); do
  dev="${obj#hostapd.}"
  br=$(readlink "/sys/class/net/$dev/master") || br=
  printf '\nBSS %s %s\n' "$dev" "${br##*/}"
  ubus call "$obj" get_clients
  printf '\nIW\n'
  iw dev "$dev" station dump
done
"#;

/// Names the bridge whose neighbours a device of /proc/net/arp has. Under VLAN
/// filtering the address of br-lan is on br-lan.1.
fn neighbor_table(dev: &str) -> &str {
    match dev {
        "br-lan.1" => "br-lan",
        _ => dev,
    }
}

/// The IPv4 neighbours on one bridge.
#[derive(Default)]
struct Neighbors {
    ips: BTreeMap<String, Ipv4Addr>,
    owners: BTreeMap<Ipv4Addr, String>,
    ambiguous: BTreeSet<String>,
}

/// `[0-9]+\.[0-9]+s`
fn station_since(s: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let parts = s.strip_suffix('s').and_then(|s| s.split_once('.'));
    parts.is_some_and(|(a, b)| digits(a) && digits(b))
}

/// The stations by MAC, and the interfaces that hostapd serves.
type Stations = (BTreeMap<String, GuestStation>, Vec<String>);

pub(crate) fn parse_guest_stations(data: &str) -> Result<Stations> {
    let Some((boot, first)) = data.split_once('\n').filter(|(boot, _)| boot.len() == 36) else {
        bail!("missing AP boot ID");
    };
    let mut sections = first.split("\nBSS ");
    // A client keeps its entry on a bridge that it has left, for example
    // after a change to a WLAN on another VLAN. Only the bridge of its
    // interface counts.
    let mut tables: BTreeMap<&str, Neighbors> = BTreeMap::new();
    // With Network Override br-lan is a network without an address of the AP
    let mut moved = false;
    for line in sections.next().unwrap_or_default().split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        moved |= f == ["moved"];
        let [ip, _, "0x2", mac, _, dev] = *f.as_slice() else { continue };
        let mac = mac.to_lowercase();
        let Some(ip) = ip.parse().ok().filter(|ip| is_global_unicast(*ip) && mac_ok(&mac)) else { continue };
        let t = tables.entry(neighbor_table(dev)).or_default();
        if let Some(prev) = t.owners.insert(ip, mac.clone()).filter(|prev| *prev != mac) {
            t.ambiguous.extend([prev, mac.clone()]);
        }
        if t.ips.insert(mac.clone(), ip).is_some_and(|old| old != ip) {
            t.ambiguous.insert(mac);
        }
    }
    let mut stations = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut up = Vec::new();
    let mut bss = sections.peekable();
    if bss.peek().is_none() {
        bail!("No BSS in the hostapd station dump");
    }
    for sec in bss {
        let (head, rest, _) = cut(sec, "\n");
        let (iface, bridge, _) = cut(head, " ");
        let parsed = rest.split_once("\nIW\n").filter(|_| ifname_ok(iface));
        let parsed = parsed.and_then(|(body, dump)| Some((parse_clients(body).ok()??, dump)));
        let Some((clients, dump)) = parsed else { bail!("invalid hostapd station dump") };
        if bridge.is_empty() {
            // netifd makes the bridge again. Its guests come back with it
            continue;
        }
        up.push(iface.to_string());
        let near = tables.get(bridge);
        let mut since: BTreeMap<String, &str> = BTreeMap::new();
        let mut current = String::new();
        for line in dump.split('\n') {
            let mut w = line.split_whitespace();
            if let (Some("Station"), Some(mac)) = (w.next(), w.next()) {
                current = mac.to_lowercase();
            }
            if let Some(v) = line.trim().strip_prefix("associated at [boottime]:") {
                since.insert(current.clone(), v.trim());
            }
        }
        for (addr, c) in clients {
            let mac = addr.to_lowercase();
            if !c.assoc {
                continue;
            }
            if !seen.insert(mac.clone()) {
                stations.remove(&mac);
                continue;
            }
            let own = if moved { MGMT_BRIDGE } else { "br-lan" };
            let vlan = vlan_bridge_ok(bridge) || moved && bridge == "br-lan";
            let ambiguous = near.is_some_and(|n| n.ambiguous.contains(&mac));
            let ip = near.and_then(|n| n.ips.get(&mac)).copied().filter(|_| !ambiguous);
            let since = since.get(&mac).copied().unwrap_or_default();
            if c.authorized && (ip.is_some() || vlan || bridge == own) && station_since(since) {
                let missing = !vlan && ip.is_none() && !ambiguous;
                let (iface, boot, since) = (iface.into(), boot.into(), since.into());
                stations.insert(mac, GuestStation { iface, boot, since, ip, vlan, missing });
            }
        }
    }
    Ok((stations, up))
}

#[derive(Default)]
struct Association {
    assoc: bool,
    authorized: bool,
}

impl FromJson for Association {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        for f in f.object()? {
            if f.is("assoc") {
                f.set(&mut self.assoc)?;
            } else if f.is("authorized") {
                f.set(&mut self.authorized)?;
            }
        }
        Ok(())
    }
}

/// The clients in hostapd's answer, None when there is no list.
fn parse_clients(body: &str) -> Result<Option<BTreeMap<String, Association>>> {
    let mut clients = None;
    for f in json::object(body, "hostapd")? {
        if f.is("clients") {
            f.set(&mut clients)?;
        }
    }
    Ok(clients)
}

/// Replace only the timed set in one transaction. A stalled daemon cannot leave
/// a long-lived grant on the AP. A guest in its last second is left out, the
/// others keep their access.
pub(crate) fn guest_grant_rules(grants: &BTreeMap<String, GuestGrant>, now: Time) -> Result<String> {
    let mut b = String::from("flush set bridge unifi_guest authorized\n");
    for (mac, g) in grants {
        let s = &g.station;
        let Some(ip) = s.ip.filter(|ip| is_global_unicast(*ip) && mac_ok(mac) && ifname_ok(&s.iface)) else {
            bail!("invalid guest binding");
        };
        let Ok(seconds) = guest_seconds(g.end.since(now).min(Dur::secs(6))) else { continue };
        _ = writeln!(
            b,
            "add element bridge unifi_guest authorized {{ \"{}\" . {mac} . {ip} timeout {seconds}s }}",
            s.iface
        );
    }
    Ok(b)
}

impl Client {
    /// Returns the associated stations by MAC and the interfaces that hostapd
    /// serves now. A missing interface says nothing about its guests. A station
    /// on a VLAN has no IP when the AP has no clear neighbour entry.
    pub fn guest_stations(&self) -> Result<Stations> {
        let out = self.run(GUEST_STATION_SCRIPT)?;
        parse_guest_stations(&json::repair(&out))
    }

    /// Returns the SSID of the WLAN that a station is on, "" when it is on none.
    pub fn station_ssid(&self, mac: &str) -> String {
        if !mac_ok(mac) {
            return String::new();
        }
        let out = base::exec::either(self.run(&format!(
            "for o in $(ubus list 'hostapd.*'); do\n  ubus call $o get_clients 2>/dev/null | grep -qi '\"{mac}\"' && {{ ubus call $o get_status; break; }}\ndone"
        )));
        let text = json::repair(&out);
        let mut ssid = String::new();
        for f in json::object(&text, "hostapd").unwrap_or_default() {
            if f.is("ssid") {
                ignore(f.set(&mut ssid)); // none that can be read: none
            }
        }
        ssid
    }

    pub fn set_guest_grants(&self, grants: &BTreeMap<String, GuestGrant>) -> Result<()> {
        let rules = guest_grant_rules(grants, clock::now())?;
        self.run_stdin("nft -f -", rules.as_bytes())?;
        Ok(())
    }
}

/// Returns the MACs that this host's neighbour table has for the IPv4 address of
/// a client, none when it has no complete entry. `local` is the address that the
/// client is connected to. Only the interface with that address counts: A host
/// on another one can use the same address.
pub fn neighbor_macs(ip: IpAddr, local: IpAddr) -> Vec<String> {
    let Some(dev) = interface_of(local) else { return Vec::new() };
    let table = std::fs::read("/proc/net/arp").unwrap_or_default();
    macs_on(&String::from_utf8_lossy(&table), ip, &dev)
}

pub(crate) fn macs_on(table: &str, ip: IpAddr, dev: &str) -> Vec<String> {
    let mut macs = Vec::new();
    for line in table.split('\n') {
        // IP, HW type, flags, HW address, mask, device
        let f: Vec<&str> = line.split_whitespace().collect();
        let [a, _, flags, mac, _, on] = *f.as_slice() else { continue };
        let mac = mac.to_lowercase();
        let complete = parse_number(flags).is_some_and(|f| f & 2 != 0);
        if on == dev
            && a.parse::<IpAddr>().ok() == Some(ip.to_canonical())
            && complete
            && mac_ok(&mac)
            && mac != "00:00:00:00:00:00"
        {
            macs.push(mac);
        }
    }
    macs
}

#[cfg(test)]
#[path = "guest_binding_tests.rs"]
mod tests;
