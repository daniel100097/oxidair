// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{diff, encryption, indices, wlan_ssid, Cfg, Features, Op, Opts, Plan, UCI};
use base::{net::parse_mac, text::hex, StrMap};

// The guard and the watcher use these fixed names. No ordinary WLAN's
// settings should end up here.
pub const MESH_DOWN_SECTION: &str = "unifi_meshdown";
pub const MESH_DOWN_IFNAME: &str = "uowmesh0";

/// Version 3 mesh downlink in a parent's beacons. The model number is
/// little endian. Fields 82 and 87 mean no named children and a wired AP.
pub fn mesh_element(mac: &str, sysid: u16) -> String {
    let Some(hw) = parse_mac(mac) else { return String::new() };
    let device = hex(&hw);
    let model = hex(&sysid.to_le_bytes());
    format!("dd1900156d000101280102{model}8106{device}820100870100")
}

pub(crate) fn owns_mesh_down(cur: &UCI) -> bool {
    let key = format!("wireless.{MESH_DOWN_SECTION}");
    let marker = cur.s(&format!("{key}.uow_mesh"));
    let legacy = marker.is_empty()
        && cur.s(&format!("{key}.mode")) == "ap"
        && cur.s(&format!("{key}.ifname")) == MESH_DOWN_IFNAME;
    cur.s(&key) == "wifi-iface" && (marker == "downlink" || legacy)
}

/// This VAP leads to the LAN and all VLANs. An incomplete setting takes
/// it away. Use only one 5 GHz radio, and only with the AP's own opt-in.
pub(crate) fn plan_mesh_down(
    cfg: &Cfg,
    cur: &UCI,
    f: &Features,
    r: &mut Plan,
    device: &dyn Fn(&str) -> (String, String),
    taken: &dyn Fn(&str, &str) -> bool,
) {
    let key = format!("wireless.{MESH_DOWN_SECTION}");
    if cur.contains_key(&key) && !owns_mesh_down(cur) {
        if !f.mesh_down.is_empty() {
            r.note(format!("mesh children: not served: {key} is already in use"));
        }
        return;
    }
    let off = |r: &mut Plan, why: &str| {
        if !f.mesh_down.is_empty() {
            r.note(format!("mesh children: not served: {why}"));
        }
        r.del(cur, key.clone());
    };
    if f.mesh_down.is_empty() {
        return off(r, "");
    }
    // mesh.* still arrives when meshing is switched off for the site.
    if cfg.s("mesh.status") != "enabled" || cfg.s("connectivity.status") == "disabled" {
        return off(r, "meshing is off in the UniFi");
    }
    let mut found = false;
    let selected = indices(cfg, "wireless").into_iter().find_map(|i| {
        if !mesh_down_vap(cfg, i)
            || cfg.s(&format!("wireless.{i}.status")) == "disabled"
            || cfg.s(&format!("aaa.{i}.status")) == "disabled"
        {
            return None;
        }
        found = true;
        let (band, sec) = device(cfg.s(&format!("wireless.{i}.parent")));
        (band == "5g" && !sec.is_empty()).then_some((i, sec))
    });
    let Some((n, sec)) = selected else {
        return off(
            r,
            if found { "no 5 GHz radio for the mesh network" } else { "the UniFi sends no mesh network" },
        );
    };
    let a = format!("aaa.{n}.");
    let ssid = wlan_ssid(cfg, n);
    let psk = cfg.s(&format!("{a}wpa.psk"));
    let enc = encryption(cfg, &a).0;
    if enc != "psk2+ccmp" || !matches!(cfg.s(&format!("{a}wpa.1.pairwise")), "" | "CCMP") {
        return off(r, "the mesh network is not WPA2 with a passphrase");
    }
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if !(1..=32).contains(&ssid.len())
        || !ssid.bytes().all(safe)
        || !(8..=63).contains(&psk.len())
        || !psk.bytes().all(|b| safe(b) || b"@+=:,/~!#%^*()[]{}".contains(&b))
    {
        return off(
            r,
            "its name or passphrase is missing or has characters this AP will not put in a config",
        );
    }
    if taken(ssid, &sec) {
        return off(r, "a WLAN has the same name");
    }
    if !cur.contains_key(&key) {
        r.ops.push(Op::add(&key, "wifi-iface"));
    }
    r.note(format!("mesh children: other APs of the site can uplink to this one on {sec} while a cable is its own uplink"));
    let want = Opts::from([
        ("uow_mesh", "downlink"),
        ("device", sec.as_str()),
        ("mode", "ap"),
        ("network", "lan"),
        ("ifname", MESH_DOWN_IFNAME),
        ("ssid", ssid),
        ("hidden", "1"),
        ("wds", "1"),
        ("encryption", enc),
        ("disabled", "0"),
        ("isolate", "0"),
        ("uapsd", "0"),
        ("ieee80211w", "0"),
        // Empty allow list until the watcher authorizes a child.
        ("macfilter", "allow"),
        ("vendor_elements", &f.mesh_down),
    ]);
    r.ops.extend(diff(&format!("{key}."), &want, cur));
    let k = format!("{key}.key");
    if cur.s(&k) != psk {
        r.ops.push(Op::set(&k, psk, cur.s(&k)).secret());
    }
}

/// Version 2 had a network of its own for each parent, which is not served.
pub(crate) fn mesh_down_vap(cfg: &Cfg, n: &str) -> bool {
    let get = |opt: &str| cfg.s(&format!("wireless.{n}.{opt}"));
    get("usage") == "downlink"
        && get("vwire") == "enabled"
        && get("vport") != "enabled"
        && !cfg.s("mesh.essid").is_empty()
        && wlan_ssid(cfg, n) == cfg.s("mesh.essid")
        && !get("devname").contains('.')
}
#[cfg(test)]
#[path = "meshdown_tests.rs"]
mod tests;
