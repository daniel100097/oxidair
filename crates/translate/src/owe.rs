// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, Cfg, Features, Op, Opts, Plan, UCI};
use base::StrMap;

pub(crate) fn owe_requested(cfg: &Cfg, a: &str) -> bool {
    let get = |opt: &str| cfg.s(&format!("{a}{opt}"));
    if !get("owe_devname").is_empty() || !get("owe_transition_ifname").is_empty() {
        return true;
    }
    let keys = indices(cfg, &format!("{a}wpa.key"));
    keys.iter().any(|i| get(&format!("wpa.key.{i}.mgmt")).contains("OWE"))
        || get("wpa3.support") == "enabled"
            && get("wpa").is_empty()
            && get("wpa.psk").is_empty()
            && keys.is_empty()
}

pub(crate) fn owe(cfg: &Cfg, a: &str, w: &str, f: &Features) -> (&'static str, String) {
    let get = |opt: &str| cfg.s(&format!("{a}{opt}"));
    if !f.owe {
        return ("", "[OWE] is not supported by this hostapd or OpenWrt version".into());
    }
    let phy = cfg.s(&format!("{w}parent"));
    if f.ccmp.get(phy) == Some(&false) || f.cmac.get(phy) == Some(&false) {
        return ("", "OWE needs CCMP and management frame protection".into());
    }
    if !get("owe_devname").is_empty()
        || !get("owe_transition_ifname").is_empty()
        || !matches!(get("wpa3.transition"), "" | "disabled")
    {
        return ("", "OWE transition needs a matching partner".into());
    }
    let keys = indices(cfg, &format!("{a}wpa.key"));
    let explicit = get("wpa.key.1.mgmt") == "OWE" && keys.len() == 1;
    let strict = get("wpa3.support") == "enabled" && get("wpa3.transition") == "disabled" && keys.is_empty();
    if !(explicit || strict)
        || !get("wpa.psk").is_empty()
        || get("radius.macacl.status") == "enabled"
        || !matches!(get("wpa"), "" | "2")
        || !matches!(get("security"), "" | "none" | "open")
        || !matches!(get("wpa.1.pairwise"), "" | "CCMP")
        || !matches!(get("pmf.cipher"), "" | "AES-128-CMAC")
    {
        return ("", "unsupported OWE security settings".into());
    }
    let dev = cfg.s(&format!("{w}devname"));
    if !ordinary_owe(cfg, a, w) && (get("is_guest") != "true" || dev.is_empty() || dev != get("devname")) {
        return ("", "OWE guest identity missing".into());
    }
    ("owe", String::new())
}

impl Plan {
    pub(crate) fn owe_options(&mut self, cur: &UCI, k: &str, want: &mut Opts, pair: bool) {
        want.set("ieee80211w", "2");
        if pair {
            want.set("owe_transition", "1");
        } else {
            self.del(cur, format!("{k}owe_transition"));
        }
        for opt in [
            "key",
            "owe_transition_ifname",
            "owe_transition_ssid",
            "owe_transition_bssid",
            "ieee80211w_mgmt_cipher",
        ] {
            let key = format!("{k}{opt}");
            if let Some(old) = cur.get(&key) {
                self.ops.push(Op::del(key, old).secret_if(opt == "key"));
            }
        }
    }
}

pub(crate) fn ordinary_owe(cfg: &Cfg, a: &str, w: &str) -> bool {
    [a, w].iter().all(|p| matches!(cfg.s(&format!("{p}is_guest")), "" | "false" | "disabled" | "0"))
}

#[cfg(test)]
#[path = "owe_tests.rs"]
mod tests;
