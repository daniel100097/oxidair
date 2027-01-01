// SPDX-License-Identifier: GPL-2.0-or-later

use crate::actions::mac_ok;
use crate::guest_vlan::vlan_id_ok;
use crate::Client;
use base::json::{self, Field, FromJson};
use base::net::ifname_ok;
use base::text::cut;
use base::{bail, err, Error, Result};

// Why kick_guests disconnected nobody. With the first two hostapd is not ready:
// netifd can report an interface before hostapd has it under that name.
pub const ERR_GUEST_NOT_SERVED: &str = "not served by hostapd";
pub const ERR_GUEST_OTHER_SSID: &str = "hostapd has another SSID on it";
pub const ERR_GUEST_NONE: &str = "no stations";
pub const ERR_GUEST_VLAN: &str = "on a VLAN bridge, where guests need no binding";
pub const ERR_GUEST_ELSEWHERE: &str = "on another bridge";

impl Client {
    /// Disconnects the stations of a guest interface, without a ban, so that
    /// they rejoin and ask for a lease again. An interface that hostapd serves
    /// with another SSID is left alone: An ordinary WLAN can have the name. The
    /// number is that of the stations that hostapd took, also when others
    /// failed. `vlan` is the id of a VLAN whose guests are meant, "" for those on
    /// br-lan.
    pub fn kick_guests(&self, iface: &str, ssid: &str, vlan: &str) -> (usize, Result<()>) {
        let (n, of) = match self.kick_clients(iface, ssid, vlan) {
            Ok(r) => r,
            Err(e) => return (0, Err(e)),
        };
        if n < of {
            return (n, Err(err!("{} of {of} stations could not be disconnected", of.saturating_sub(n))));
        }
        (n, Ok(()))
    }

    /// How many were disconnected, and how many there are.
    fn kick_clients(&self, iface: &str, ssid: &str, vlan: &str) -> Result<(usize, usize)> {
        if !ifname_ok(iface) || !vlan.is_empty() && !vlan_id_ok(vlan) {
            bail!("bad interface name");
        }
        let macs = self.guests_of(iface, ssid, vlan)?;
        if macs.is_empty() {
            return Err(Error::mark(ERR_GUEST_NONE));
        }
        for m in &macs {
            self.stations.sent_away(m);
        }
        let list = macs.join(" ");
        let out = self.run(&format!(
            r#"n=0; for m in {list}; do ubus call hostapd.{iface} del_client "{{\"addr\":\"$m\",\"reason\":3,\"deauth\":true,\"ban_time\":0}}" >/dev/null 2>&1 && n=$((n+1)); done; echo $n"#
        ))?;
        let n = String::from_utf8_lossy(&out).trim().parse::<usize>().ok().filter(|n| *n <= macs.len());
        match n {
            Some(n) => Ok((n, macs.len())),
            None => bail!("no count from the disconnect script"),
        }
    }

    /// Lists the stations of an interface that has this SSID.
    fn guests_of(&self, iface: &str, ssid: &str, vlan: &str) -> Result<Vec<String>> {
        let bridge = match vlan {
            "" => "*/br-uow[0-9]*) echo vlan; exit 0;; */br-lan) [ ! -d /sys/class/net/br-oxmgmt/bridge ] || { echo vlan; exit 0; };;".to_string(),
            id => format!("*/br-uow{id}) ;; *) echo elsewhere; exit 0;;"),
        };
        let out = self.run(&format!(
            r#"case "$(readlink /sys/class/net/{iface}/master)" in {bridge} esac
l=$(ubus list) || exit 1
echo "$l" | grep -qxF hostapd.{iface} || {{ echo none; exit 0; }}
ubus call hostapd.{iface} get_status && echo "=== clients" && ubus call hostapd.{iface} get_clients"#
        ))?;
        let out = json::repair(&out);
        match out.trim() {
            "vlan" => return Err(Error::mark(ERR_GUEST_VLAN)),
            "elsewhere" => return Err(Error::mark(ERR_GUEST_ELSEWHERE)),
            "none" => return Err(Error::mark(ERR_GUEST_NOT_SERVED)),
            _ => {}
        }
        let (status, clients, _) = cut(&out, "=== clients\n");
        let Ok(Some((on, mut macs))) = parse_answers(status, clients) else {
            bail!("no station list from hostapd");
        };
        if on != ssid {
            return Err(Error::mark(ERR_GUEST_OTHER_SSID));
        }
        macs.retain(|m| mac_ok(m));
        macs.sort_unstable();
        macs.dedup();
        Ok(macs)
    }
}

/// The MACs of the stations, whatever hostapd says of each.
#[derive(Default)]
struct Stations(Vec<String>);

impl FromJson for Stations {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        let stations = f.object()?;
        self.0.extend(stations.into_iter().map(|f| f.name.to_lowercase()));
        Ok(())
    }
}

/// The SSID and the stations, None without a list.
fn parse_answers(status: &str, clients: &str) -> Result<Option<(String, Vec<String>)>> {
    let (mut ssid, mut list) = (String::new(), None::<Stations>);
    for f in json::object(status, "hostapd")? {
        if f.is("ssid") {
            f.set(&mut ssid)?;
        }
    }
    for f in json::object(clients, "hostapd")? {
        if f.is("clients") {
            f.set(&mut list)?;
        }
    }
    Ok(list.map(|l| (ssid, l.0)))
}

#[cfg(test)]
#[path = "guestkick_tests.rs"]
mod tests;
