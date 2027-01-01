// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::{indices, under, Opts};
use crate::vlan::valid_vlan_id;
use crate::{Cfg, Features, Op, Plan, UCI};
use base::StrMap;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrivateKey {
    pub(crate) index: String,
    pub(crate) key: String,
    /// "" = the WLAN's own network.
    pub(crate) vid: String,
}

const INVALID: &str = "invalid or unsupported WPA2 private key configuration";

/// No keys mean ordinary security. An error must never fall through to wpa.psk.
pub(crate) fn private_keys(
    c: &Cfg,
    n: &str,
    enc: &str,
    network: &str,
    f: &Features,
) -> Result<Vec<PrivateKey>, String> {
    let (a, w) = (format!("aaa.{n}."), format!("wireless.{n}."));
    let p = format!("{a}wpa.psk_file.");
    let status = c.s(&format!("{p}status"));
    for (suffix, _) in under(c, &p) {
        let known = match suffix.split_once('.') {
            Some((idx, opt)) => idx.parse::<i64>().is_ok() && matches!(opt, "psk" | "vlanid"),
            None => suffix == "status",
        };
        if !known {
            return Err(INVALID.into());
        }
    }
    let ids = indices(c, p.trim_end_matches('.'));
    if ids.is_empty() && matches!(status, "" | "disabled") {
        return Ok(Vec::new());
    }
    if status != "enabled" || enc != "psk2+ccmp" || c.s(&format!("{a}dynamic_vlan")) != "1" || ids.is_empty()
    {
        return Err(INVALID.into());
    }
    if f.requires_psk_file {
        return Err("netifd requires an explicit PSK file for a keyless PPSK WLAN".into());
    }
    // Guest filters only cover the parent VAP.
    for prefix in [&a, &w] {
        if matches!(c.s(&format!("{prefix}is_guest")), "true" | "enabled" | "1") {
            return Err("guest policy is unsupported with PPSK".into());
        }
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    for i in ids {
        let index_ok = i.parse::<i64>().is_ok_and(|n| n >= 1 && n.to_string() == i);
        let key = c.s(&format!("{p}{i}.psk"));
        let vid = c.get(&format!("{p}{i}.vlanid"));
        if !index_ok
            || vid.is_some_and(|v| !valid_vlan_id(v) || v == "1")
            || !(8..=64).contains(&key.len())
            || key.trim() != key
            || key.contains(['\0', '\r', '\n', '\'', '\\'])
        {
            return Err(INVALID.into());
        }
        if vid.is_none() && !network.is_empty() {
            return Err("PPSK without vlanid on a tagged WLAN is ambiguous".into());
        }
        let mut key = key.to_string();
        if key.len() == 64 {
            if !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(INVALID.into());
            }
            key.make_ascii_lowercase();
        }
        if !seen.insert(key.clone()) {
            return Err(INVALID.into());
        }
        keys.push(PrivateKey { index: i.into(), key, vid: vid.cloned().unwrap_or_default() });
    }
    // Without a reading of the AP just now there is no reason to switch a
    // working WLAN off.
    let parent = c.s(&format!("{w}parent"));
    if has_tagged_key(&keys) && f.apvlan.as_ref().is_some_and(|a| !a.contains(parent)) {
        return Err("tagged PPSK requires AP/VLAN support, not confirmed by iw phy for this radio".into());
    }
    Ok(keys)
}

pub(crate) fn has_tagged_key(keys: &[PrivateKey]) -> bool {
    keys.iter().any(|k| !k.vid.is_empty())
}

impl Plan {
    /// Adds one wifi-station per private key and one wifi-vlan per tagged
    /// network. For RADIUS only the VLANs are known at apply time.
    pub(crate) fn plan_stations(
        &mut self,
        cur: &UCI,
        iface: &str,
        keys: &[PrivateKey],
        vids: &[String],
        keep: &mut BTreeSet<String>,
    ) {
        for opt in ["key", "wpa_psk_file", "vlan_file"] {
            let key = format!("wireless.{iface}.{opt}");
            if cur.contains_key(&key) {
                self.ops.push(Op::del(key, "").secret());
            }
        }
        for p in keys {
            let mut opts = Opts::from([("key", p.key.as_str())]);
            if !p.vid.is_empty() {
                opts.set("vid", p.vid.as_str());
            }
            self.station_section(cur, iface, &format!("s{}", p.index), "wifi-station", opts, keep);
        }
        for vid in vids.iter().chain(keys.iter().map(|k| &k.vid).filter(|v| !v.is_empty())) {
            let name = format!("v{vid}");
            let opts =
                Opts::from([("vid", vid.clone()), ("name", name.clone()), ("network", format!("uow{vid}"))]);
            self.station_section(cur, iface, &name, "wifi-vlan", opts, keep);
        }
    }

    fn station_section(
        &mut self,
        cur: &UCI,
        iface: &str,
        name: &str,
        kind: &str,
        mut opts: Opts,
        keep: &mut BTreeSet<String>,
    ) {
        let s = format!("wireless.uowppsk_{iface}_{name}");
        if !keep.insert(s.clone()) {
            return;
        }
        if cur.s(&s) != kind {
            self.ops.push(Op::add(s.as_str(), kind));
        }
        opts.set("iface", iface);
        for (opt, val) in opts.iter() {
            let key = format!("{s}.{opt}");
            let old = cur.s(&key);
            if old != val {
                self.ops.push(Op::set(key, val, old).secret_if(opt == "key"));
            }
        }
        let vid = format!("{s}.vid");
        if opts.s("vid").is_empty() && !cur.s(&vid).is_empty() {
            self.ops.push(Op::del(vid, ""));
        }
    }
}

pub(crate) fn remove_private_keys(cur: &UCI, keep: &mut BTreeSet<String>) -> Vec<Op> {
    let mut ops = Vec::new();
    for (rest, kind) in under(cur, "wireless.uowppsk_") {
        let s = format!("wireless.uowppsk_{rest}");
        if rest.contains('.') || keep.contains(&s) || !matches!(kind, "wifi-station" | "wifi-vlan") {
            continue;
        }
        let iface = cur.s(&format!("{s}.iface"));
        ops.push(Op::del(s, ""));
        let dynamic = format!("wireless.{iface}.dynamic_vlan");
        if !iface.is_empty() && !cur.s(&dynamic).is_empty() && keep.insert(format!("wireless.{iface}")) {
            ops.push(Op::del(dynamic, ""));
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{apply_ops, has_note, op, put, set, CFG, CUR, PRIVATE_CFG};
    use crate::{parse_cfg, parse_uci, plan};

    fn ap_vlan<const N: usize>(radios: [&str; N]) -> Features {
        Features { apvlan: Some(set(radios)), ..Features::default() }
    }

    fn left_off(r: &Plan) -> bool {
        op(r, "wireless.ap0.disabled").is_some_and(|op| op.value() == "1")
    }

    #[test]
    fn private_key_sections() {
        let (mut c, mut u) = (parse_cfg(PRIVATE_CFG), parse_uci(CUR));
        let f = Features { uplink_port: "eth0".into(), ..ap_vlan(["wifi0"]) };
        let apply = |c: &Cfg, u: &mut UCI| {
            let r = plan(c, u, &f);
            for op in &r.ops {
                let text = op.to_string();
                assert!(!text.contains("example-") && !text.contains("s3cret-pass"), "{text}");
                assert_ne!(op.value(), "unused-example");
            }
            apply_ops(u, &r.ops);
        };
        apply(&c, &mut u);
        for (k, v) in [
            ("wireless.ap0.key", ""),
            ("wireless.ap0.dynamic_vlan", "1"),
            ("wireless.uowppsk_ap0_s1.vid", "77"),
            ("wireless.uowppsk_ap0_s2.key", "example-native"),
            ("wireless.uowppsk_ap0_v77.network", "uow77"),
            ("network.uowvlan77.ports", "eth0.77"),
        ] {
            assert_eq!(u.s(k), v, "{k}");
        }
        let again = plan(&c, &u, &f);
        assert!(!again.ops.iter().any(|op| op.key.contains("ppsk")), "{:?}", again.ops);
        c.remove("aaa.1.wpa.psk_file.1.vlanid");
        put(&mut c, [("aaa.1.wpa.psk_file.1.psk", "example-rotate")]);
        apply(&c, &mut u);
        assert_eq!(u.s("wireless.uowppsk_ap0_s1.vid"), "");
        assert_eq!(u.s("wireless.uowppsk_ap0_s1.key"), "example-rotate");
        assert_eq!(u.s("wireless.uowppsk_ap0_v77"), "");
        apply(&parse_cfg(CFG), &mut u);
        assert_eq!((u.s("wireless.ap0.dynamic_vlan"), u.s("wireless.uowppsk_ap0_s1")), ("", ""));
        assert_eq!(u.s("wireless.ap0.key"), "s3cret-pass", "the ordinary key comes back");
    }

    #[test]
    fn invalid_ones_stay_off() {
        for (k, v) in [
            ("1.vlanid", "4095"),
            ("2.psk", "example-tagged"),
            ("1.psk", ""),
            ("status", "disabled"),
            ("2.vlanid", "0"),
        ] {
            let mut c = parse_cfg(PRIVATE_CFG);
            put(&mut c, [(format!("aaa.1.wpa.psk_file.{k}"), v)]);
            let r = plan(&c, &parse_uci(CUR), &ap_vlan(["wifi0"]));
            assert!(left_off(&r), "{k}");
            assert_eq!(op(&r, "wireless.ap0.key"), None, "{k}: used the ordinary key");
        }
    }

    #[test]
    fn unsupported_ones_stay_off() {
        let none = Features::default;
        for (name, extra, reason, f) in [
            (
                "tagged BSS with implicit key",
                "bridge.2.devname=br0.42\nbridge.2.port.1.devname=wifi0ap0",
                "ambiguous",
                none(),
            ),
            ("guest", "aaa.1.is_guest=true", "guest policy", none()),
            ("wireless guest", "wireless.1.is_guest=enabled", "guest policy", none()),
            ("wrong radio", "", "AP/VLAN", ap_vlan(["wifi1"])),
            ("legacy netifd", "", "explicit PSK file", Features { requires_psk_file: true, ..none() }),
        ] {
            let r = plan(&parse_cfg(&format!("{PRIVATE_CFG}{extra}")), &parse_uci(CUR), &f);
            assert!(has_note(&r, reason), "{name}: {:?}", r.notes);
            assert!(left_off(&r), "{name}: PPSK WLAN left enabled");
            for op in r.ops.iter().filter(|op| !op.is_del()) {
                let key = &op.key;
                assert!(
                    key != "wireless.ap0.key"
                        && !key.starts_with("wireless.uowppsk_")
                        && !key.starts_with("network.uowvlan77."),
                    "{name}: unexpected {key}"
                );
            }
        }
    }

    #[test]
    fn rate_limit_note() {
        for (name, dev, option, tagged, warn) in [
            ("download", "wifi0ap0", "dwnlink", true, true),
            ("upload", "wifi0ap0", "uplink.1", true, true),
            ("unrelated", "wifi0ap1", "dwnlink", true, false),
            ("native only", "wifi0ap0", "dwnlink", false, false),
        ] {
            let mut c = parse_cfg(&format!(
                "{PRIVATE_CFG}qos.status=enabled\nqos.vap.1.devname={dev}\nqos.vap.1.{option}.maxspeed=100"
            ));
            let mut f = ap_vlan(["wifi0"]);
            if !tagged {
                c.remove("aaa.1.wpa.psk_file.1.vlanid");
                f = ap_vlan([]);
            }
            let r = plan(&c, &parse_uci(CUR), &f);
            assert_eq!(has_note(&r, "rate limit does not cover"), warn, "{name}: {:?}", r.notes);
            assert!(!left_off(&r), "{name}");
            assert!(op(&r, "wireless.uowppsk_ap0_s1").is_some_and(|op| !op.is_del()), "{name}");
        }
    }

    // A plan made while the AP's radios could not be read (apvlan None) must not
    // switch a PPSK WLAN off. A radio that was read and lacks AP/VLAN still does.
    #[test]
    fn radios_unread() {
        for (name, f, on) in [
            ("radios not read", Features::default(), true),
            ("radio read, no AP/VLAN", ap_vlan([]), false),
            ("radio read, AP/VLAN", ap_vlan(["wifi0"]), true),
        ] {
            let r = plan(&parse_cfg(PRIVATE_CFG), &parse_uci(CUR), &f);
            let written = |key| op(&r, key).is_some_and(|op| !op.is_del());
            assert!(!written("wireless.ap0.key"), "{name}: ordinary key written");
            assert_eq!((left_off(&r), written("wireless.uowppsk_ap0_s1")), (!on, on), "{name}");
        }
    }
}
