// SPDX-License-Identifier: GPL-2.0-or-later

//! Speed limits per client with nftables, for APs that cannot shape.

use crate::actions::mac_ok;
use crate::client::Client;
use crate::shape::ClientRate;
use base::{bail, err, quote, Result};
use std::collections::BTreeMap;
use std::fmt::Write;

/// A per-client limit on an AP interface (kbps; 0 = none).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfLimit {
    pub if_index: i64,
    pub down_kbps: i64,
    pub up_kbps: i64,
    /// by MAC, instead of the limit above
    pub own: BTreeMap<String, ClientRate>,
}

/// Per-client policing with nftables meters on the bridge (each client MAC gets
/// its own token bucket): download = frames to the client (oif), upload =
/// frames from it (iif). The kernel index follows a rename.
pub(crate) fn qos_ruleset(ls: &[IfLimit]) -> Result<String> {
    let (mut sets, mut rules) = (String::new(), String::new());
    for (i, l) in ls.iter().enumerate() {
        if l.if_index <= 0 {
            bail!("bad interface index {}", l.if_index);
        }
        if let Some(m) = l.own.keys().find(|m| !mac_ok(m)) {
            bail!("bad MAC {}", quote(m));
        }
        let own: Vec<&str> = l.own.keys().map(String::as_str).collect();
        let down: fn(&ClientRate) -> i64 = |r| r.down_kbps;
        let up: fn(&ClientRate) -> i64 = |r| r.up_kbps;
        for (dir, hook, field, all, of) in
            [("dl", "oif", "daddr", l.down_kbps, down), ("ul", "iif", "saddr", l.up_kbps, up)]
        {
            for (m, r) in &l.own {
                if of(r) > 0 {
                    _ = writeln!(
                        rules,
                        "\t\t{hook} {} ether {field} {m} {} counter drop",
                        l.if_index,
                        over(of(r))
                    );
                }
            }
            if all <= 0 {
                continue;
            }
            let set = format!("{dir}_{i}");
            _ = writeln!(
                sets,
                "\tset {set} {{ type ether_addr; size 1024; flags dynamic, timeout; timeout 2m; }}"
            );
            let others = match own.is_empty() {
                true => String::new(),
                false => format!("ether {field} != {{ {} }} ", own.join(", ")),
            };
            _ = writeln!(
                rules,
                "\t\t{hook} {} {others}update @{set} {{ ether {field} {} }} counter drop",
                l.if_index,
                over(all)
            );
        }
    }
    Ok(format!(
        "table bridge unifi_qos
delete table bridge unifi_qos
table bridge unifi_qos {{
{sets}	chain forward_hook {{ type filter hook forward priority 10; policy accept;
{rules}	}}
}}
"
    ))
}

fn over(kbps: i64) -> String {
    let kbytes = (kbps / 8).max(1);
    let burst = (kbytes / 20).max(4); // 50 ms: short transfers stay close to the limit
    format!("limit rate over {kbytes} kbytes/second burst {burst} kbytes")
}

impl Client {
    /// Installs (or, with none, removes) the per-client rate limits.
    pub fn set_limits(&self, ls: &[IfLimit]) -> Result<()> {
        if ls.is_empty() {
            self.run("if nft list table bridge unifi_qos >/dev/null 2>&1; then nft delete table bridge unifi_qos; fi")?;
            return Ok(());
        }
        self.run_stdin("nft -f -", qos_ruleset(ls)?.as_bytes())
            .map_err(|f| err!("rate limits: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset() {
        let rs = qos_ruleset(&[
            IfLimit { if_index: 17, down_kbps: 5000, up_kbps: 2000, ..IfLimit::default() },
            IfLimit { if_index: 18, up_kbps: 1000, ..IfLimit::default() },
        ])
        .unwrap();
        for w in [
            "oif 17 update @dl_0 { ether daddr limit rate over 625 kbytes/second",
            "iif 17 update @ul_0 { ether saddr limit rate over 250 kbytes/second",
            "iif 18 update @ul_1",
        ] {
            assert!(rs.contains(w), "missing {w:?} in\n{rs}");
        }
        assert!(!rs.contains("@dl_1"), "no download limit expected on phy1-ap2");
    }

    #[test]
    fn own_rates() {
        let (a, b) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2");
        let own = BTreeMap::from([
            (a.to_string(), ClientRate { down_kbps: 4096, up_kbps: 2048 }),
            (b.to_string(), ClientRate::default()),
        ]);
        let rs = qos_ruleset(&[
            IfLimit { if_index: 9, down_kbps: 1000, up_kbps: 0, own: own.clone() },
            IfLimit { if_index: 10, own, ..IfLimit::default() },
        ])
        .unwrap();
        for w in [
            format!("oif 9 ether daddr {a} limit rate over 512 kbytes/second burst 25 kbytes counter drop\n"),
            format!("iif 9 ether saddr {a} limit rate over 256 kbytes/second burst 12 kbytes counter drop\n"),
            format!("oif 9 ether daddr != {{ {a}, {b} }} update @dl_0 {{ ether daddr limit rate over 125 kbytes/second"),
            format!("oif 10 ether daddr {a} limit rate over 512 kbytes/second"),
        ] {
            assert!(rs.contains(&w), "missing {w:?} in\n{rs}");
        }
        // A verdict that ends the chain would skip the limit of the other client.
        assert!(!rs.contains("accept\n") && !rs.contains("dl_1") && !rs.contains("ul_0"), "{rs}");
        let own = BTreeMap::from([("x; drop".to_string(), ClientRate { down_kbps: 1, up_kbps: 0 })]);
        assert!(qos_ruleset(&[IfLimit { if_index: 9, own, ..IfLimit::default() }]).is_err());
    }
}
