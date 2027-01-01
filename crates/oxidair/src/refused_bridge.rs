// SPDX-License-Identifier: GPL-2.0-or-later

use crate::active::{read_file, text};
use crate::guest::GuestRuntime;
use crate::vlan_guard::guarded_plan;
use base::ignore;
use std::path::{Path, PathBuf};
use translate::{Cfg, Features, Op, Plan, MGMT_BRIDGE, MGMT_DEVICE, UCI};

pub(crate) fn refused_path(cfg_path: &Path) -> PathBuf {
    cfg_path.with_file_name("network-refused.txt")
}

pub(crate) fn management_key(key: &str) -> bool {
    matches!(
        key,
        "network.lan.proto"
            | "network.lan.ipaddr"
            | "network.lan.netmask"
            | "network.lan.gateway"
            | "network.lan.dns"
            | "network.lan.device"
            | "network.uowmgmt"
            | "network.uowmgmt.ports"
    )
}

/// Also reads older files, which included VLANs and other network changes.
/// Keep only the management lines, in their original sorted order.
pub(crate) fn refused_sig(old: &str) -> String {
    let management = |line: &&str| {
        let key = line.strip_prefix("uci set ").unwrap_or(line);
        let key = key.strip_prefix("list ").unwrap_or(key);
        let key = key.strip_prefix("uci delete ").unwrap_or(key);
        key.split_once(['=', ' ']).is_some_and(|(key, _)| management_key(key))
    };
    let lines: Vec<&str> = old.split('\n').filter(management).collect();
    lines.join("\n")
}

/// Names the management address changes in a plan, to recognise them later.
pub(crate) fn net_sig(ops: &[Op]) -> String {
    let mut l: Vec<String> =
        ops.iter().filter(|op| management_key(&op.key)).map(ToString::to_string).collect();
    l.sort();
    l.join("\n")
}

/// Use the same reading of the AP for both plans. Moving the LAN device,
/// setting up the bridge and attaching its WLANs are one change.
pub(crate) fn network_plan(
    guard: Option<&mut GuestRuntime>,
    cfg_path: &Path,
    cfg: &Cfg,
    cur: &UCI,
    f: &Features,
) -> Plan {
    let guarded = guard.is_some();
    let mut guard = guard;
    let mut p = guarded_plan(guard.as_deref_mut(), cfg, cur, f);
    let path = refused_path(cfg_path);
    let Ok(old) = read_file(&path) else { return p };
    if p.no_radios {
        return p;
    }
    const LAN_DEVICE: &str = "uci set network.lan.device=";
    let mut previous = refused_sig(&text(old));
    // Network Override: To a VLAN, to another one, or back. Nothing but the
    // address of the AP waits then.
    let moved = previous.contains(MGMT_BRIDGE) || previous.contains("network.uowmgmt");
    let bridge = !moved && previous.contains(LAN_DEVICE);
    // Without the port map a LAN move may be absent from this reading
    // even though the controller settings are unchanged.
    let ports_missing = f.switch_ports.is_empty() || f.switch_uplink.is_empty() && f.uplink_port.is_empty();
    if bridge && ports_missing {
        let lines: Vec<&str> = previous.split('\n').filter(|l| !l.starts_with(LAN_DEVICE)).collect();
        previous = lines.join("\n");
    }
    let sig = net_sig(&p.ops);
    if previous != sig || sig.is_empty() && !bridge {
        if guarded && !p.wired_only && !(bridge && ports_missing) {
            ignore(std::fs::remove_file(&path)); // the controller wants other management settings
        }
        return p;
    }
    if moved {
        p = guarded_plan(guard, cfg, cur, &Features { keep_management: true, ..f.clone() });
        let part = |op: &Op| op.key == "network.lan.device" || op.key.starts_with(MGMT_DEVICE);
        if p.ops.iter().any(part) {
            // The ports of br-lan change too, and the AP's own port with them
            p = translate::plan(cfg, cur, &Features { refused_bridge: true, ..f.clone() });
        }
        p.notes.push("network: in the network that UniFi chose for the AP (Network Override) the controller did not answer, and it was rolled back: the AP keeps its network until the choice in UniFi changes".into());
    } else if bridge {
        p = translate::plan(cfg, cur, &Features { refused_bridge: true, ..f.clone() });
        p.notes.push("network: keeping the current LAN bridge after rollback. New VLAN WLANs wait for a change in UniFi".into());
    } else {
        p.notes.push("network: these IP settings cut the AP off from the controller before and were rolled back: not applied again (give the AP a fixed IP in the UniFi, or put a DHCP server on its network)".into());
    }
    p.ops.retain(|op| !management_key(&op.key));
    p
}

#[cfg(test)]
#[path = "refused_bridge_tests.rs"]
mod tests;
