// SPDX-License-Identifier: GPL-2.0-or-later

//! The mesh with the other APs of the site, as a child and as a parent.

use crate::active::{read_file, text};
use crate::daemon::Daemon;
use base::{log, StrMap};
use models::Model;
use openwrt::{mesh_serials, Client};
use translate::{parse_cfg, parse_uci, sort_ops, Cfg, Op, Plan, MESH_DOWN_SECTION};

/// This AP's name for the children, as the controller knows it.
pub(crate) fn mesh_parent_element(mac: &str, model: &Model) -> String {
    // the only one looked up so far
    let sysid = if model.code == "U7PG2" { 0xe537 } else { 0 };
    translate::mesh_element(mac, sysid)
}

/// What the controller's settings ask of the watcher.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MeshWant {
    Disarm,
    Leave,
    Arm { ssid: String, psk: String },
}

/// `Disarm` only for an explicit "disabled", `Arm` only for a complete
/// configuration with a 5 GHz radio, `Leave` for everything else: A half-sent
/// configuration must not change the policy. With meshing off for the site
/// the controller still sends mesh.status=enabled and the passphrase:
/// connectivity.status says it. Meshing off for this device alone is not
/// followed, see docs/internals.md.
pub(crate) fn mesh_want(cfg: &Cfg, radio: &str) -> MeshWant {
    if cfg.s("mesh.status") == "disabled" || cfg.s("connectivity.status") == "disabled" {
        return MeshWant::Disarm;
    }
    let ssid = cfg.s("mesh.essid");
    let mut psk = "";
    for (k, v) in cfg {
        if let Some(vap) = k.strip_suffix("ssid").filter(|p| p.starts_with("aaa.") && p.ends_with('.')) {
            if v == ssid && !ssid.is_empty() {
                psk = cfg.s(&format!("{vap}wpa.psk"));
            }
        }
    }
    if psk.is_empty() {
        psk = cfg.s("mesh.psk"); // sent without that VAP too
    }
    if cfg.s("mesh.status") != "enabled" || ssid.is_empty() || psk.is_empty() || radio.is_empty() {
        return MeshWant::Leave;
    }
    MeshWant::Arm { ssid: ssid.into(), psk: psk.into() }
}

impl Daemon {
    /// Follows the AP's own switch, not the controller's policy: With
    /// mesh_uplink off no watcher runs, so a saved uplink goes, whatever
    /// happens to the plan.
    pub(crate) fn remove_mesh(&self, ap: &Client) {
        if !self.core.apply || self.core.opts.mesh_uplink {
            return;
        }
        if let Err(e) = ap.remove_mesh() {
            log!("MESH FAILED: {e}");
        }
    }

    /// Gives the AP-side watcher the site's mesh SSID/PSK (system_cfg
    /// mesh.essid + the vwire VAP's aaa.N.wpa.psk or mesh.psk) and the 5 GHz
    /// radio.
    pub(crate) fn sync_mesh(&self, ap: &Client) {
        let Ok(b) = read_file(&self.core.cfg_path()) else { return };
        let cfg = parse_cfg(&text(b));
        if !self.core.opts.mesh_uplink {
            return; // removed in sync_ap, on every path
        }
        if mesh_want(&cfg, "") == MeshWant::Disarm {
            if let Err(e) = ap.sync_mesh(false, "", "", "", &[], "") {
                log!("MESH FAILED: {e}");
            }
            return;
        }
        let uci = ap.run("uci show wireless").map_or_else(|_| Cfg::new(), |out| parse_uci(&text(out)));
        let radio = uci
            .iter()
            .filter(|(_, v)| *v == "5g")
            .filter_map(|(k, _)| k.strip_prefix("wireless.").unwrap_or(k).strip_suffix(".band"))
            .filter(|sec| !sec.contains('.'))
            .min()
            .unwrap_or_default();
        let MeshWant::Arm { ssid, psk } = mesh_want(&cfg, radio) else {
            log!("MESH: incomplete configuration or missing 5 GHz radio, leaving uplink unchanged");
            return;
        };
        // Mesh Parent in the UniFi (device mesh_uplink_1/2 -> mesh.serial1/2)
        let prefer = mesh_serials(&[cfg.s("mesh.serial1"), cfg.s("mesh.serial2")]);
        let helper = &self.core.mesh_helper;
        if let Err(e) = ap.sync_mesh(true, &ssid, &psk, radio, &prefer, helper) {
            log!("MESH FAILED: {e}");
            return;
        }
        let parent = if prefer.is_empty() {
            "any parent".into()
        } else if helper.is_empty() {
            "any parent (the wanted one needs the daemon on the AP)".into()
        } else {
            format!("parent {} before any other", prefer.join(", then "))
        };
        log!("MESH: wireless uplink armed on {radio}, {parent} (joins only when no cable is the uplink)");
    }

    /// Puts the guard for mesh children in place before an apply that touches
    /// their VAP. Without the guard there is no VAP: It would bridge a child
    /// that has a cable of its own to the LAN twice.
    pub(crate) fn guard_mesh_down(ap: &Client, r: &mut Plan) {
        let sec = format!("wireless.{MESH_DOWN_SECTION}");
        let ours = |op: &Op| op.key.strip_prefix(&sec).is_some_and(|k| k.is_empty() || k.starts_with('.'));
        let created = r.ops.iter().any(|op| op.key == sec && !op.is_del());
        let wanted = r.ops.iter().any(|op| ours(op) && !(op.key == sec && op.is_del()));
        if !wanted {
            return;
        }
        let Err(e) = ap.guard_mesh_down() else { return };
        log!("MESH FAILED: {e}: no other AP can uplink to this one");
        r.ops.retain(|op| !ours(op));
        if !created {
            r.ops.push(Op::del(sec, "wifi-iface"));
            sort_ops(&mut r.ops);
        }
    }

    /// Starts the watcher for mesh children, or takes it away.
    pub(crate) fn sync_mesh_down(&self, ap: &Client) {
        if let Err(e) = ap.sync_mesh_down(!self.core.mesh_element.is_empty()) {
            log!("MESH FAILED: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_settings_ask() {
        let cfg = |pairs: &[(&str, &str)]| -> Cfg {
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        let full = cfg(&[
            ("mesh.status", "enabled"),
            ("mesh.essid", "vwire-1"),
            ("aaa.5.ssid", "vwire-1"),
            ("aaa.5.wpa.psk", "p"),
        ]);
        let with = |k: &str, v: &str| {
            let mut c = full.clone();
            c.insert(k.into(), v.into());
            c.retain(|_, v| !v.is_empty());
            c
        };
        let arm = |psk: &str| MeshWant::Arm { ssid: "vwire-1".into(), psk: psk.into() };
        let no_vap = [("mesh.status", "enabled"), ("mesh.essid", "vwire-1"), ("mesh.psk", "q")];
        let off = [&no_vap[..], &[("connectivity.status", "disabled")]].concat();
        for (name, cfg, radio, want) in [
            ("complete", full.clone(), "radio1", arm("p")),
            ("disabled", with("mesh.status", "disabled"), "radio1", MeshWant::Disarm),
            ("disabled, radios not read", with("mesh.status", "disabled"), "", MeshWant::Disarm),
            // as Network 10.6.109 sends it: The site's switch leaves mesh.* as it is
            ("off for the site", with("connectivity.status", "disabled"), "radio1", MeshWant::Disarm),
            ("off for the site, no VAP", cfg(&off), "radio1", MeshWant::Disarm),
            ("on for the site", with("connectivity.status", "enabled"), "radio1", arm("p")),
            ("no status", with("mesh.status", ""), "radio1", MeshWant::Leave),
            ("no passphrase", with("aaa.5.wpa.psk", ""), "radio1", MeshWant::Leave),
            ("no SSID", with("mesh.essid", ""), "radio1", MeshWant::Leave),
            ("no 5 GHz radio", full.clone(), "", MeshWant::Leave),
            ("nothing sent", Cfg::new(), "radio1", MeshWant::Leave),
            // no VAP for other APs to uplink to, for example on a radio that is full
            ("mesh.psk", cfg(&no_vap), "radio1", arm("q")),
        ] {
            assert_eq!(mesh_want(&cfg, radio), want, "{name}");
        }
    }

    // The controller's mesh policy is applied only after a clean plan or a
    // confirmed apply, never on another way out of the sync.
    #[test]
    fn after_the_confirmation() {
        let src = include_str!("sync.rs");
        assert_eq!(src.matches("self.sync_mesh(ap)").count(), 2, "clean plan, confirmed apply");
        let confirmed = src.split_once("confirmed ({why})").unwrap().1;
        let after: String = confirmed.lines().skip(1).take(3).map(str::trim).collect();
        assert_eq!(after, "if !wired {self.guests.waiting = kept;self.sync_mesh(ap);");
    }
}
