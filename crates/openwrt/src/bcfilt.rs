// SPDX-License-Identifier: GPL-2.0-or-later

//! The controller's broadcast filter as nftables rules.

use crate::collect::Snapshot;
use base::net::ifname_ok;
use base::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use translate::{broadcast_source, BroadcastFilter, WLANKey};

const RULES_HEAD: &str = r"table bridge unifi_bcfilt
delete table bridge unifi_bcfilt
table bridge unifi_bcfilt {
 chain group_filter {
  udp sport 67 udp dport 68 return
  udp sport 547 udp dport 546 return
  icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } return
";

// The bridge may already have converted a multicast packet to unicast
// for a listener. Its IP destination is still the group.
const RULES_TAIL: &str = r" }
 chain check_group {
  ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 goto group_filter
  ip daddr 224.0.0.0/4 goto group_filter
  ip6 daddr ff00::/8 goto group_filter
 }
 chain forward {
  type filter hook forward priority 5; policy accept;
  jump check_group
 }
 chain output {
  type filter hook output priority 5; policy accept;
  jump check_group
 }
}
";

impl Snapshot {
    /// Follows the live interface index across renames. No SSID, controller
    /// devname or local interface name is ever written to nft. "" = no rules.
    pub fn broadcast_rules(&self, policy: &BTreeMap<WLANKey, BroadcastFilter>) -> Result<String> {
        let mut live = BTreeMap::new();
        for (i, r) in self.radios.iter().enumerate() {
            for v in &r.vaps {
                let key = WLANKey { ssid: v.ssid.clone(), radio: format!("wifi{i}") };
                let Some(b) = policy.get(&key) else { continue };
                if v.mode == "Master" && v.if_index > 0 && ifname_ok(&v.iface) && !b.sources.is_empty() {
                    live.insert(v.if_index, b);
                }
            }
        }
        if live.is_empty() {
            return Ok(String::new());
        }
        if !broadcast_source(&self.mac) {
            bail!("invalid AP address");
        }
        let mut rules = RULES_HEAD.to_string();
        for (idx, b) in live {
            let mut sources = BTreeSet::from([self.mac.to_lowercase()]);
            for src in &b.sources {
                if !broadcast_source(src) {
                    bail!("invalid broadcast source");
                }
                sources.insert(src.to_lowercase());
            }
            let sources: Vec<String> = sources.into_iter().collect();
            _ = writeln!(rules, "  oif {idx} ether saddr {{ {} }} return", sources.join(", "));
            if b.arp {
                _ = writeln!(rules, "  oif {idx} ether type {{ arp, 0x8035 }} return");
                _ = writeln!(rules, "  oif {idx} vlan type {{ arp, 0x8035 }} return");
            }
            _ = writeln!(rules, "  oif {idx} counter drop");
        }
        rules.push_str(RULES_TAIL);
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::radio_features;
    use crate::collect::Radio;

    #[test]
    fn rules() {
        const MAC: &str = "02:00:00:00:00:01";
        let vap = |mode: &str, iface: &str, if_index| Radio {
            mode: mode.into(),
            ssid: "test".into(),
            iface: iface.into(),
            if_index,
            ..Radio::default()
        };
        let vaps = vec![vap("Master", "phy0-ap0", 27), vap("Client", "phy0-sta0", 28)];
        let s = Snapshot {
            mac: MAC.into(),
            radios: vec![Radio { vaps, ..Radio::default() }],
            ..Snapshot::default()
        };
        let with = |arp, sources: &[&str]| {
            let sources = sources.iter().map(ToString::to_string).collect();
            let key = WLANKey { ssid: "test".into(), radio: "wifi0".into() };
            s.broadcast_rules(&BTreeMap::from([(key, BroadcastFilter { arp, sources })]))
        };
        let rules = with(true, &["02:00:00:00:00:02", MAC]).unwrap();
        for need in [
            "table bridge unifi_bcfilt",
            "hook forward",
            "hook output",
            "ether daddr & 01:00:00:00:00:00",
            "ip daddr 224.0.0.0/4",
            "ip6 daddr ff00::/8",
            "oif 27 ether saddr { 02:00:00:00:00:01, 02:00:00:00:00:02 } return",
            "oif 27 ether type { arp, 0x8035 }",
            "oif 27 vlan type { arp, 0x8035 }",
            "oif 27 counter drop",
            "udp sport 67 udp dport 68",
            "udp sport 547 udp dport 546",
            "nd-neighbor-advert",
        ] {
            assert!(rules.contains(need), "missing {need:?} in {rules}");
        }
        assert!(!rules.contains("unifi_guest") && !rules.contains("oif 28"), "{rules}");
        assert!(!with(false, &[MAC]).unwrap().contains("0x8035"), "ARP on isolated WLAN");
        assert!(radio_features(Some(b"bridge-filter"), None).bridge_filter);
        assert!(!radio_features(None, None).bridge_filter);
        for bad in [
            "",
            "01:00:00:00:00:01",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "02:00:00:00:00:01:02:03",
            "02:00:00:00:00:01\nflush ruleset",
            "02:00:00:00:00:01 } accept",
        ] {
            assert!(with(false, &[bad]).is_err(), "accepted source {bad:?}");
        }
    }
}
