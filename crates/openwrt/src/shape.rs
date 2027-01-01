// SPDX-License-Identifier: GPL-2.0-or-later

//! Speed limits per client with tc.

use crate::actions::mac_ok;
use crate::apply::RUN_DIR_SCRIPT;
use crate::client::Client;
use base::exec::either;
use base::net::ifname_ok;
use base::{bail, err, quote, Result};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Per-client shaping on one AP interface: every station gets its own HTB class
/// at the limit (fq_codel inside), like a UniFi AP's user-group rate limit.
/// Download = the interface's egress; upload = its ingress, redirected through
/// an IFB device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfShape {
    pub ifname: String,
    pub if_index: i64,
    pub down_kbps: i64,
    pub up_kbps: i64,
    /// MACs, lower-case
    pub stations: Vec<String>,
    /// Own limits of single stations, by MAC. They replace the interface's.
    pub own: BTreeMap<String, ClientRate>,
}

/// The limit of one client (kbps; 0 = none in that direction).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientRate {
    pub down_kbps: i64,
    pub up_kbps: i64,
}

impl IfShape {
    /// The limit of the interface itself and of a station, in one direction.
    fn all(&self, up: bool) -> i64 {
        if up {
            self.up_kbps
        } else {
            self.down_kbps
        }
    }
    fn limit(&self, mac: &str, up: bool) -> i64 {
        match self.own.get(mac) {
            Some(own) if up => own.up_kbps,
            Some(own) => own.down_kbps,
            None => self.all(up),
        }
    }
    /// Whether the interface or any station has a limit in that direction.
    fn limited(&self, up: bool) -> bool {
        self.all(up) > 0 || self.stations.iter().any(|m| self.limit(m, up) > 0)
    }

    /// The classes of one direction. With a limit of the interface itself all
    /// traffic gets one. Otherwise only the stations with a limit do, and the
    /// rest passes HTB unqueued ("default 0").
    fn tree(&self, b: &mut String, dev: &str, macs: &[&String], up: bool) {
        let all = self.all(up) > 0;
        _ = writeln!(b, "tc qdisc add dev {dev} root handle 1: htb default {}", i32::from(all));
        // Only record successful adds. Another service may own a qdisc.
        if !up {
            b.push_str("echo root >> \"$file\"\n");
        }
        // One tc process per tree. A batch stops on the first error,
        // just like set -e. Keep the ownership markers outside it.
        b.push_str("tc -batch - <<'UOW_TC'\n");
        if all {
            _ = writeln!(b, "class add dev {dev} parent 1: classid 1:1 htb rate 1000mbit quantum 1514");
            _ = writeln!(b, "qdisc add dev {dev} parent 1:1 fq_codel");
        }
        let dir = if up { "src" } else { "dst" };
        for (id, m) in (16..).zip(macs) {
            let kbps = self.limit(m, up);
            if kbps <= 0 {
                continue;
            }
            _ = writeln!(b, "class add dev {dev} parent 1: classid 1:{id:x} htb rate {kbps}kbit ceil {kbps}kbit quantum 1514");
            _ = writeln!(b, "qdisc add dev {dev} parent 1:{id:x} fq_codel");
            _ = writeln!(b, "filter add dev {dev} parent 1: protocol all prio 1 u32 match ether {dir} {m} classid 1:{id:x}");
        }
        b.push_str("UOW_TC\n");
    }
}

// A reload can rename a live interface without removing its qdiscs.
// Remember the kernel index even across daemon restarts. Look up its
// current name before detaching, and keep the IFB if detachment failed.
const CLEAR_SHAPING: &str = r#"set -e
for file in /var/run/oxidair/shape-*; do
    [ -f "$file" ] || continue
    idx=${file##*-}
    case "$idx" in ''|*[!0-9]*) exit 1;; esac
    down=false up=false ifb=false
    while read -r part; do
        case "$part" in
            root) down=true;;
            ingress) up=true;;
            ifb) ifb=true;;
        esac
    done < "$file"
    links=$(ip link show)
    dev=$(printf '%s\n' "$links" | awk -v id="$idx:" '$1 == id { sub(/[:@].*/, "", $2); print $2 }')
    if [ -n "$dev" ]; then
        [ "$(cat "/sys/class/net/$dev/ifindex")" = "$idx" ]
        q=$(tc qdisc show dev "$dev")
        case "$up:$q" in true:*"qdisc ingress ffff:"*) tc qdisc del dev "$dev" ingress 2>/dev/null || :;; esac
        case "$down:$q" in true:*"qdisc htb 1: root"*) tc qdisc del dev "$dev" root 2>/dev/null || :;; esac
        q=$(tc qdisc show dev "$dev")
        case "$up:$q" in true:*"qdisc ingress "*) exit 1;; esac
        case "$down:$q" in true:*"qdisc htb 1: root"*) exit 1;; esac
        [ "$(cat "/sys/class/net/$dev/ifindex")" = "$idx" ]
    fi
    if [ "$ifb" = true ] && [ -e "/sys/class/net/uowif$idx" ]; then ip link del "uowif$idx"; fi
    rm -f "$file"
done
"#;

/// Renders the tc commands for one interface after CLEAR_SHAPING.
pub(crate) fn shape_script(s: &IfShape) -> Result<String> {
    let (dev, idx) = (s.ifname.as_str(), s.if_index);
    if !ifname_ok(dev) || idx <= 0 {
        bail!("bad interface {}", quote(dev));
    }
    let ifb = format!("uowif{idx}");
    let same_link = format!("[ \"$(cat /sys/class/net/{dev}/ifindex)\" = \"{idx}\" ]\n");
    let mut b = String::new();
    if s.limited(true) {
        _ = writeln!(b, "[ ! -e /sys/class/net/{ifb} ]");
    }
    _ = writeln!(b, "{same_link}file=/var/run/oxidair/shape-{idx}");
    let mut macs: Vec<&String> = s.stations.iter().collect();
    macs.sort();
    if let Some(m) = macs.iter().find(|m| !mac_ok(m)) {
        bail!("bad MAC {}", quote(m));
    }
    if s.limited(false) {
        s.tree(&mut b, dev, &macs, false);
    }
    if s.limited(true) {
        _ = writeln!(b, "ip link add {ifb} type ifb\necho ifb >> \"$file\"\nip link set {ifb} up");
        s.tree(&mut b, &ifb, &macs, true);
        _ = writeln!(b, "{same_link}tc qdisc add dev {dev} handle ffff: ingress\necho ingress >> \"$file\"");
        b.push_str("tc -batch - <<'UOW_TC'\n");
        // whose frames take the way through the IFB
        let from: Vec<String> = if s.up_kbps > 0 {
            vec!["u32 0 0".into()]
        } else {
            macs.iter().filter(|m| s.limit(m, true) > 0).map(|m| format!("ether src {m}")).collect()
        };
        for m in from {
            _ = writeln!(b, "filter add dev {dev} parent ffff: protocol all prio 1 u32 match {m} action mirred egress redirect dev {ifb}");
        }
        b.push_str("UOW_TC\n");
    }
    Ok(b)
}

const HAS_TC: &str = r"echo 'qdisc show' | tc -batch - >/dev/null 2>&1 || exit 1; [ -d /sys/module/ifb ] || modprobe ifb 2>/dev/null; ip link add uow-ifbtest type ifb 2>/dev/null && ip link del uow-ifbtest && echo yes";

impl Client {
    /// Whether the AP can shape (tc + IFB available).
    pub fn has_tc(&self) -> bool {
        String::from_utf8_lossy(&either(self.run(HAS_TC))).trim() == "yes"
    }

    /// Replaces the previous per-client limits, including after a rename.
    pub fn set_shaping(&self, ss: &[IfShape]) -> Result<()> {
        let (mut checks, mut b) = (String::new(), CLEAR_SHAPING.to_string());
        if !ss.is_empty() {
            b.push_str(RUN_DIR_SCRIPT);
            b.push_str(" || exit 1\n");
        }
        for s in ss {
            b.push_str(&shape_script(s)?);
            // Check all targets before tearing down the previous working set.
            _ = writeln!(
                checks,
                "[ \"$(cat /sys/class/net/{}/ifindex)\" = \"{}\" ] || exit 1",
                s.ifname, s.if_index
            );
        }
        self.run_stdin("sh -s", (checks + &b).as_bytes())
            .map_err(|f| err!("shaping: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))?;
        Ok(())
    }

    /// Checks for a change without collecting all the stats.
    pub fn same_ap_links(&self, want: &BTreeMap<String, i64>) -> bool {
        let Ok(out) = self.run("iw dev") else { return false };
        let out = String::from_utf8_lossy(&out);
        let (mut name, mut idx, mut n) = ("", 0, 0usize);
        for line in out.split('\n') {
            let mut f = line.split_whitespace();
            let (Some(k), Some(v), None) = (f.next(), f.next(), f.next()) else { continue };
            match k {
                "Interface" => (name, idx) = (v, 0),
                "ifindex" => idx = base::text::atoi(v),
                "type" if v == "AP" => {
                    if idx <= 0 || want.get(name) != Some(&idx) {
                        return false;
                    }
                    n = n.saturating_add(1);
                }
                _ => {}
            }
        }
        n == want.len()
    }
}

#[cfg(test)]
#[path = "shape_tests.rs"]
mod tests;
