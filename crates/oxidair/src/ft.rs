// SPDX-License-Identifier: GPL-2.0-or-later

//! 802.11r with UniFi APs: see crate ftrelay.

use crate::active::read_file;
use crate::daemon::Daemon;
use base::net::{ifname_ok, parse_mac};
use base::{exec, ignore, log, Error, Result};
use ftrelay::{parse_hostapd, Relay, BSS, MAC};
use openwrt::{parse_roaming_peers, Client, RoamingPeers};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// The relay of this AP.
pub(crate) struct Ft {
    relay: Relay,
    /// what the relay served at the last look, for the log
    serving: String,
    problem: String,
}

/// Whether the relay could run here, for a plan that is only shown: Nothing is
/// started, and no interface is made to find out.
pub(crate) fn relay_possible(ap: &Client, on: bool) -> bool {
    on && ap.setup().is_ok_and(|s| s.veth)
}

/// Finds out whether the relay can run here and starts it. The relay needs
/// the daemon on the AP itself: it works on the AP's own interfaces.
pub(crate) fn start_ft(ap: &Arc<Client>, verbose: bool) -> Option<Ft> {
    if let Err(e) = ftrelay::probe() {
        log!("FT: no fast roaming to and from UniFi APs: {e}");
        return None;
    }
    let ap = ap.clone();
    let kick = move |iface: &str, client: MAC| {
        if !ifname_ok(iface) {
            return;
        }
        ap.stations.sent_away(&client.to_string());
        // reason 8: the client left the BSS
        let cmd = format!(
            r#"ubus call hostapd.{iface} del_client '{{"addr":"{client}","reason":8,"deauth":false,"ban_time":0}}'"#
        );
        if let Err(e) = ap.run(&cmd) {
            log!("ROAM: dropping {client} from {iface}: {e}");
        }
    };
    let relay = Relay::new(verbose, "/var/run/hostapd", kick);
    Some(Ft { relay, serving: String::new(), problem: String::new() })
}

/// When netifd renumbers an existing BSS, the interface keeps its address
/// even if the generated hostapd file lists a new one. Relay frames and
/// subscriptions must use the address actually on the air.
fn live_ft_bss(config: Vec<BSS>, live: &BTreeMap<String, MAC>) -> Vec<BSS> {
    config
        .into_iter()
        .filter_map(|b| {
            let bssid =
                *live.get(&b.iface).filter(|MAC(m)| *m != [0; 6] && m.first().is_some_and(|b| b & 1 == 0))?;
            Some(BSS { bssid, ..b })
        })
        .collect()
}

/// The interfaces that are up, with their Ethernet addresses.
fn interfaces(sys: &Path) -> Result<BTreeMap<String, MAC>> {
    let mut out = BTreeMap::new();
    for dev in std::fs::read_dir(sys).map_err(|e| Error::io("open", sys, &e))? {
        let dev = dev?;
        let read = |file| std::fs::read_to_string(dev.path().join(file)).unwrap_or_default();
        // IFF_UP is the lowest bit of the flags, a hexadecimal number
        let flags = read("flags");
        let flags = flags.trim().strip_prefix("0x").and_then(|f| u32::from_str_radix(f, 16).ok());
        if flags.is_none_or(|f| f & 1 == 0) {
            continue;
        }
        // An interface can go away while this looks at it
        if let Some(mac) = parse_mac(read("address").trim()) {
            out.insert(dev.file_name().to_string_lossy().into_owned(), MAC(mac));
        }
    }
    Ok(out)
}

impl Ft {
    /// Points the relay at the BSSes hostapd runs right now. Called after
    /// every Wi-Fi change and every few informs: hostapd needs some seconds to
    /// bring a changed BSS up, and a network reload takes the relay's bridge
    /// port away.
    fn sync(&mut self, ap: &Client) {
        let out = exec::either(ap.run("cat /var/run/hostapd-*.conf 2>/dev/null"));
        let done = match interfaces(Path::new("/sys/class/net")) {
            Ok(live) => self.relay.sync(live_ft_bss(parse_hostapd(&String::from_utf8_lossy(&out)), &live)),
            Err(e) => {
                ignore(self.relay.sync(Vec::new()));
                Err(e)
            }
        };
        let mut names: Vec<String> = self
            .relay
            .serving()
            .iter()
            .map(|b| format!("{} ({}, on {})", b.iface, b.bssid, b.bridge))
            .collect();
        names.sort();
        let serving = names.join(", ");
        if serving != self.serving {
            if serving.is_empty() {
                log!("FT: no WLAN with the controller's fast-roaming key is up: relay idle");
            } else {
                log!("FT: relaying 802.11r key exchange and roam announcements for {serving}");
            }
            self.serving = serving;
        }
        let problem = done.err().map_or_else(String::new, |e| e.to_string());
        if problem != self.problem {
            if !problem.is_empty() {
                log!("FT: {problem}");
            }
            self.problem = problem;
        }
    }

    pub(crate) fn close(&mut self) {
        self.relay.close();
    }
}

impl Daemon {
    pub(crate) fn sync_ft(&mut self, ap: &Client) {
        if let Some(ft) = &mut self.ft {
            ft.sync(ap);
        }
    }
}

/// Only an administrator can supply remote BSSes. Never import the old
/// ft_peers.json cache: its entries came from unauthenticated scan results.
pub(crate) fn load_roaming_peers(dir: &Path) -> RoamingPeers {
    let read = match read_file(&dir.join("roaming_peers.json")) {
        Err(e) if e.not_exist() => return RoamingPeers::default(),
        read => read.and_then(|b| parse_roaming_peers(&b)),
    };
    match read {
        Err(e) => {
            log!("ignoring roaming_peers.json: {e}");
            RoamingPeers::default()
        }
        Ok((peers, notes)) => {
            for n in notes {
                log!("roaming_peers.json: {n}");
            }
            peers
        }
    }
}

#[cfg(test)]
impl Ft {
    /// For tests: a relay that never started, and what it served at the last look.
    pub(crate) fn serving(what: &str) -> Ft {
        Ft { relay: Relay::default(), serving: what.into(), problem: String::new() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_bss() {
        let bss = |iface: &str, bssid| BSS {
            iface: iface.into(),
            bssid: MAC([2, 0, 0, 0, 0, bssid]),
            bridge: "br-lan".into(),
            ..BSS::default()
        };
        let config = vec![bss("phy0-ap1", 1), bss("old", 0), bss("missing", 0), bss("group", 0)];
        // (`interfaces` leaves out what is down or has no address)
        let live = [("phy0-ap1", [2, 0, 0, 0, 0, 2]), ("old", [0; 6]), ("group", [3, 0, 0, 0, 0, 2])];
        let live = live.map(|(name, mac)| (name.to_string(), MAC(mac))).into();
        let got = live_ft_bss(config, &live);
        assert_eq!(got.len(), 1, "relay did not follow the live BSS");
        assert!(got[0] == bss("phy0-ap1", 2));
    }

    #[test]
    fn what_is_up() {
        let dir = crate::tool_tests::TempDir::new();
        for (name, flags, address) in [
            ("phy0-ap0", "0x1003", "02:00:00:00:00:01"),
            ("phy1-ap0", "0x1002", "02:00:00:00:00:02"),
            ("tunl0", "0x1", "0.0.0.0"),
            ("gone", "", ""),
        ] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("flags"), format!("{flags}\n")).unwrap();
            std::fs::write(dir.join(name).join("address"), format!("{address}\n")).unwrap();
        }
        let up = [("phy0-ap0".to_string(), MAC([2, 0, 0, 0, 0, 1]))];
        assert!(interfaces(&dir).unwrap().into_iter().eq(up));
        assert!(interfaces(&dir.join("no")).is_err());
    }
}
