// SPDX-License-Identifier: GPL-2.0-or-later

//! What `oxidair -doctor` and `oxidair -plan` need beside the ordinary reading.

use crate::client::Client;
use crate::collect::{decode, reading};
use base::Result;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Reads what "oxidair -doctor" and "oxidair -plan" need beside the ordinary reading of
/// the AP. It only reads: No ping, no neighbour flush (as the guest LAN script
/// does) and no test interface (as ftrelay::probe makes).
const SETUP_SCRIPT: &str = r#"[ -e /sys/class/net/br-lan ] && echo bridge
for c in hostapd hostapd_cli apk nft; do command -v $c >/dev/null 2>&1 && echo "have $c"; done
for f in /etc/rc.d/S[0-9]*oxidair; do
  [ -e "$f" ] && { echo boot; break; }
done
grep -qs '/veth[.]ko' /lib/modules/*/modules.builtin && echo "have veth"
for f in /sys/module/veth /sys/class/net/uowft[0-9]* /lib/modules/*/veth.ko /lib/apk/packages/kmod-veth.list /usr/lib/opkg/info/kmod-veth.list; do
  [ -e "$f" ] && { echo "have veth"; break; }
done
hostapd -v 2>&1 | grep -q 'hostapd v' && echo "have hostapd_runs"
for f in /lib/apk/packages/wpad*.list /lib/apk/packages/hostapd*.list /usr/lib/opkg/info/wpad*.list /usr/lib/opkg/info/hostapd*.list; do
  case $f in *hostapd-common.list|*hostapd-utils.list) continue;; esac
  [ -e "$f" ] && { f=${f##*/}; echo "wpad ${f%.list}"; break; }
done
{ df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { print "free", f+0 }'
ip -4 route show default 2>/dev/null | awk '$1=="default" { for (i=2; i<NF; i++) { if ($i=="via") gw=$(i+1); if ($i=="dev") dev=$(i+1) } print "route", dev, gw; exit }'
for i in /sys/class/net/br-oxmgmt/brif/*.[0-9]*; do [ -e "$i" ] && [ ! -e "/sys/class/net/${i##*/}/phy80211" ] && echo "mgmt ${i##*/}"; done
{ [ -d /sys/class/net/br-oxmgmt/bridge ] && ip -4 addr show br-oxmgmt || { ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan 2>/dev/null; }; } | sed -n 's/.*inet \([0-9./]*\).*/net \1/p'
for i in $(ubus call network.wireless status 2>/dev/null | jsonfilter -e "@.*.interfaces[@.section='unifi_mesh'].ifname" 2>/dev/null); do
  for b in /sys/class/net/br-lan /sys/class/net/br-uow[0-9]*; do
    [ -e "$b/address" ] && grep -qsxf $b/address /sys/class/net/$i/address && { echo "meshmac ${b##*/}"; break; }
  done
done
echo wireless
ubus call network.wireless status 2>/dev/null
true"#;

/// The script, for tests with a stand-in AP.
pub fn setup_script() -> &'static str {
    SETUP_SCRIPT
}

/// What the AP has installed and how its LAN is set up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Setup {
    /// br-lan exists
    pub bridge: bool,
    /// hostapd or wpad
    pub hostapd: bool,
    /// package hostapd-utils
    pub hostapd_cli: bool,
    /// package nftables
    pub nft: bool,
    /// the package manager is apk, not opkg
    pub apk: bool,
    /// the service is enabled at boot
    pub boot: bool,
    /// the veth driver is built in, loaded or in use, or its module or package is installed
    pub veth: bool,
    /// hostapd -v prints its version
    pub hostapd_runs: bool,
    /// the installed wpad or hostapd package
    pub wpad: String,
    /// the same, if it is a basic one
    pub basic_wpad: String,
    /// free flash space (/overlay, or / without one)
    pub free_kb: i64,
    /// interface of the IPv4 default route
    pub route_dev: String,
    /// its gateway, "" without one
    pub gateway: String,
    /// wifi-devices that netifd has given up setting up
    pub failed_radios: Vec<String>,
    /// IPv4 addresses of br-lan.1 and br-lan, or of the AP's own VLAN
    pub nets: Vec<(Ipv4Addr, u8)>,
    /// the port of the AP's own VLAN, as eth0.20, "" = it is on br-lan
    pub mgmt_port: String,
    /// a bridge with the MAC address of the wireless uplink, "" = none
    pub mesh_mac: String,
}

fn parse_setup(out: &str) -> Setup {
    let out = format!("\n{out}");
    let (lines, status, _) = base::text::cut(&out, "\nwireless\n");
    let mut s = Setup { failed_radios: failed_radios(status), ..Setup::default() };
    for line in lines.split('\n') {
        let mut f = line.split_whitespace();
        let (Some(kind), value) = (f.next(), f.next()) else { continue };
        let Some(value) = value else {
            s.bridge |= kind == "bridge";
            s.boot |= kind == "boot";
            continue;
        };
        match (kind, value) {
            ("have", "hostapd") => s.hostapd = true,
            ("have", "hostapd_runs") => s.hostapd_runs = true,
            ("have", "hostapd_cli") => s.hostapd_cli = true,
            ("have", "nft") => s.nft = true,
            ("have", "apk") => s.apk = true,
            ("have", "veth") => s.veth = true,
            ("free", kb) => s.free_kb = base::text::atoi(kb),
            ("mgmt", port) => s.mgmt_port = port.into(),
            ("meshmac", bridge) => s.mesh_mac = bridge.into(),
            ("wpad", package) => {
                s.wpad = package.into();
                if package.contains("-basic") {
                    s.basic_wpad = package.into();
                }
            }
            ("route", dev) => {
                s.route_dev = dev.into();
                if let Some(gw) = f.next() {
                    s.gateway = gw.into();
                }
            }
            ("net", net) => s.nets.extend(prefix(net)),
            _ => {}
        }
    }
    s
}

/// "192.0.2.2/24"
fn prefix(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, bits) = s.split_once('/')?;
    if !bits.bytes().all(|b| b.is_ascii_digit()) || bits.len() > 1 && bits.starts_with('0') {
        return None;
    }
    Some((ip.parse().ok()?, bits.parse().ok().filter(|b| *b <= 32)?))
}

/// The wifi-devices that netifd has given up setting up. "up": false alone says
/// little: A radio is down for some seconds each time it starts.
pub(crate) fn failed_radios(status: &str) -> Vec<String> {
    reading!(Radio { disabled: bool, retry_setup_failed: bool });
    let st: BTreeMap<String, Option<Radio>> = decode(status).unwrap_or_default();
    let st = st.into_iter().map(|(sec, r)| (sec, r.unwrap_or_default()));
    st.filter(|(_, r)| r.retry_setup_failed && !r.disabled).map(|(sec, _)| sec).collect()
}

impl Setup {
    /// The bridge with the AP's own address.
    pub fn own_bridge(&self) -> &'static str {
        if self.mgmt_port.is_empty() {
            "br-lan"
        } else {
            translate::MGMT_BRIDGE
        }
    }

    /// Whether guests on the shared LAN can be let in, as far as this can be
    /// read without asking the gateway: The IPv4 default route goes through
    /// br-lan or br-lan.1, and br-lan has an address in the gateway's subnet.
    /// The error says what is missing. The daemon also needs the gateway's
    /// neighbour entry and bridge port.
    pub fn guest_lan(&self) -> Result<(), String> {
        if self.route_dev.is_empty() {
            return Err("There is no IPv4 default route".into());
        }
        let own = self.own_bridge();
        if self.route_dev != own && self.route_dev != "br-lan.1" {
            return Err(format!("The IPv4 default route goes through {}, not through {own}", self.route_dev));
        }
        let Ok(gw) = self.gateway.parse::<IpAddr>() else {
            return Err("The IPv4 default route has no gateway address".into());
        };
        let near = |(ip, bits): &(Ipv4Addr, u8)| match gw {
            IpAddr::V4(gw) => {
                let mask = u32::MAX.checked_shl(32u32.saturating_sub(u32::from(*bits))).unwrap_or(0);
                *bits >= 8 && u32::from(*ip) & mask == u32::from(gw) & mask
            }
            IpAddr::V6(_) => false,
        };
        if self.nets.iter().any(near) {
            return Ok(());
        }
        Err(format!("{own} has no IPv4 address in the subnet of the gateway {}", self.gateway))
    }
}

impl Client {
    pub fn setup(&self) -> Result<Setup> {
        Ok(parse_setup(&base::json::repair(&self.run(SETUP_SCRIPT)?)))
    }
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
