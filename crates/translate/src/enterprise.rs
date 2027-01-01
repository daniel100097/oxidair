// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::{indices, list_eq, pmf, under, Opts};
use crate::vlan::is_uow_vlan;
use crate::{Cfg, Features, Op, Plan, UCI};
use base::StrMap;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Checks for a local EAP server or options that would override auth_server,
/// acct_server and their ports and secrets.
pub(crate) fn radius_conflict(cur: &UCI, iface: &str, opts: &Opts) -> bool {
    let get = |opt: &str| cur.get(&format!("wireless.{iface}.{opt}")).map(String::as_str);
    if !matches!(get("eap_server"), None | Some("" | "0" | "false" | "off" | "no")) {
        return true;
    }
    for kind in ["auth", "acct"] {
        for suffix in ["_server_addr", "_server_port", "_server_shared_secret"] {
            if get(&format!("{kind}{suffix}")).is_some_and(|v| !v.is_empty()) {
                return true;
            }
        }
    }
    // Never overwrite a hand-made option. Identical values can be used
    // without taking ownership of them.
    let owned = get("uow_radius").unwrap_or_default();
    RADIUS_FIELDS.iter().any(|o| {
        let want = opts.s(o);
        let Some(old) = get(o) else { return false };
        let same = old == want || o.ends_with("_server") && list_eq(old, &[want]);
        !same && !want.is_empty() && !owned.split_whitespace().any(|w| w == *o)
    })
}

/// RADIUS MAC authentication can also put radius.auth on a Personal or open
/// WLAN. Only the key management selects Enterprise.
pub(crate) fn enterprise_requested(c: &Cfg, a: &str) -> bool {
    indices(c, &format!("{a}wpa.key")).iter().any(|i| c.s(&format!("{a}wpa.key.{i}.mgmt")).contains("EAP"))
}

/// Protects the station VLANs from the cleanup pass too. A Personal or open
/// WLAN with the same SSID must not stay on air.
pub(crate) fn keep_enterprise(cur: &UCI, iface: &str, keep: &mut BTreeSet<String>) -> bool {
    let key = format!("wireless.{iface}");
    let enc = cur.s(&format!("{key}.encryption"));
    if !matches!(enc.split('+').next(), Some("wpa2" | "wpa3" | "wpa3-mixed")) {
        return false;
    }
    let mut protect = |k: &str| {
        keep.insert(k.into());
        let net = cur.s(&format!("{k}.network"));
        if let Some(id) = net.strip_prefix("uow").filter(|_| is_uow_vlan(net, "uow")) {
            for section in ["uow", "uowvlan", "uowbv"] {
                keep.insert(format!("network.{section}{id}"));
            }
        }
    };
    protect(&key);
    for (k, kind) in cur {
        if kind == "wifi-vlan" && cur.s(&format!("{k}.iface")) == iface {
            protect(k);
        }
    }
    true
}

/// The OpenWrt encryption and RADIUS options, or why the WLAN stays off.
/// UniFi sends WPA-EAP even for WPA3-only. netifd builds wpa_key_mgmt from the
/// encryption mode and PMF.
pub(crate) fn enterprise(
    c: &Cfg,
    n: &str,
    band: &str,
    network: &str,
    vids: &[String],
    f: &Features,
) -> Result<(&'static str, Opts), String> {
    let (a, w) = (format!("aaa.{n}."), format!("wireless.{n}."));
    let get = |opt: &str| c.s(&format!("{a}{opt}"));
    let radio = c.s(&format!("{w}parent"));
    let fail = |reason: &str| Err(reason.to_string());
    if !f.radius {
        return fail("[WPA-EAP] is not supported by this hostapd (needs RADIUS)");
    }
    if get("wpa") != "2"
        || get("wpa.key.1.mgmt") != "WPA-EAP"
        || indices(c, &format!("{a}wpa.key")).len() != 1
        || get("wpa.1.pairwise") != "CCMP"
        || get("wpa.psk_file.status") == "enabled"
        || get("radius.macacl.status") == "enabled"
    {
        return fail("unsupported Enterprise security settings");
    }
    for prefix in [&a, &w] {
        if matches!(c.s(&format!("{prefix}is_guest")), "true" | "enabled" | "1") {
            return fail("guest Enterprise policy is unsupported");
        }
    }
    let mut mode = "wpa2";
    let pm = pmf(get("pmf.status"), get("pmf.mode"));
    let transition = get("wpa3.transition");
    match get("wpa3.support") {
        "enabled" => {
            mode = "wpa3";
            match transition {
                "enabled" => mode = "wpa3-mixed",
                "" | "disabled" if pm != "2" => return fail("WPA3 Enterprise requires mandatory PMF"),
                "" | "disabled" => {}
                _ => return fail("unknown WPA3 transition setting"),
            }
            if pm == "0" || !f.eap_sha256 {
                return fail("WPA3 Enterprise requires PMF and EAP-SHA256 support");
            }
        }
        "" | "disabled" if !matches!(transition, "" | "disabled") => {
            return fail("inconsistent WPA3 transition setting");
        }
        "" | "disabled" => {}
        _ => return fail("unknown WPA3 mode"),
    }
    if band == "6g" && mode != "wpa3" {
        return fail("6 GHz requires WPA3 Enterprise");
    }
    let missing = |known: Option<&bool>| known == Some(&false);
    if missing(f.ccmp.get(radio))
        || pm != "0" && (missing(f.cmac.get(radio)) || !matches!(get("pmf.cipher"), "" | "AES-128-CMAC"))
    {
        return fail("Enterprise cipher support not confirmed for this radio");
    }
    let mut opts = Opts::default();
    for (kind, server, port, secret) in [
        ("auth", "auth_server", "auth_port", "auth_secret"),
        ("acct", "acct_server", "acct_port", "acct_secret"),
    ] {
        let ids = indices(c, &format!("{a}radius.{kind}"));
        if kind == "acct" && ids.is_empty() {
            continue;
        }
        let p = format!("{a}radius.{kind}.1.");
        let get = |opt: &str| c.s(&format!("{p}{opt}"));
        let Some((ip, number)) =
            radius_server(get("ip"), get("port"), get("secret")).filter(|_| ids == ["1"])
        else {
            return Err(format!("invalid or unsupported RADIUS {kind} configuration"));
        };
        // tls, tls.x and tls_x, but not tlsx
        let tls = under(c, &format!("{p}tls")).any(|(rest, v)| {
            (rest.is_empty() || rest.starts_with(['.', '_'])) && !matches!(v, "" | "disabled" | "false" | "0")
        });
        if tls {
            return fail("RADIUS over TLS is not supported");
        }
        opts.set(server, ip.to_string());
        opts.set(port, number.to_string());
        opts.set(secret, get("secret"));
    }
    match get("dynamic_vlan") {
        "" | "0" => {}
        v @ ("1" | "2") => {
            if !network.is_empty()
                || vids.is_empty()
                || !f.apvlan.as_ref().is_some_and(|a| a.contains(radio))
                || !f.dynamic_vlan
                || f.requires_psk_file
            {
                return fail("dynamic RADIUS VLAN needs a native WLAN, AP/VLAN and known tagged networks");
            }
            opts.set("dynamic_vlan", v);
        }
        _ => return fail("unknown RADIUS VLAN policy"),
    }
    Ok((mode, opts))
}

/// The address and port of a RADIUS server that hostapd can use with this
/// secret.
fn radius_server(ip: &str, port: &str, secret: &str) -> Option<(IpAddr, u16)> {
    // An address with a zone (fe80::1%eth0) does not parse.
    let ip: IpAddr = ip.parse().ok()?;
    // A port has no sign.
    let port: u16 = port.parse().ok().filter(|p| *p != 0 && !port.starts_with('+'))?;
    let usable = !ip.is_unspecified()
        && !ip.to_canonical().is_multicast()
        && !secret.is_empty()
        && secret.trim() == secret
        && !secret.contains(char::is_control)
        && !secret.contains(['\'', '\\']);
    usable.then_some((ip, port))
}

const RADIUS_FIELDS: [&str; 6] =
    ["auth_server", "auth_port", "auth_secret", "acct_server", "acct_port", "acct_secret"];

impl Plan {
    /// Replaces the server lists and removes old settings when the WLAN changes
    /// security. Deletions are marked secret too: `Op` prints the old value.
    pub(crate) fn radius_options(&mut self, cur: &UCI, k: &str, opts: &Opts) {
        // An existing wifi-iface can have any name. Remember just the names
        // of the options we wrote, in the same UCI transaction as the options.
        let marker = format!("{k}uow_radius");
        let owned = cur.s(&marker);
        let mut next = Vec::new();
        for o in RADIUS_FIELDS {
            let key = format!("{k}{o}");
            let old = cur.get(&key);
            let val = opts.s(o);
            if old.is_some() && !owned.split_whitespace().any(|w| w == o) {
                continue;
            }
            if !val.is_empty() {
                next.push(o);
            }
            let has = old.is_some();
            let old = old.map_or("", String::as_str);
            let op = if val.is_empty() {
                if !has {
                    continue;
                }
                Op::del(key, old)
            } else if o.ends_with("_server") {
                if list_eq(old, &[val]) {
                    continue;
                }
                Op::list(key, vec![val.into()], old)
            } else {
                if old == val {
                    continue;
                }
                Op::set(key, val, old)
            };
            self.ops.push(op.secret_if(o.ends_with("_secret")));
        }
        let next = next.join(" ");
        if next != owned {
            self.ops.push(if next.is_empty() {
                Op::del(marker, owned)
            } else {
                Op::set(marker, next, owned)
            });
        }
    }
}

#[cfg(test)]
#[path = "enterprise_tests.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::live_enterprise;
