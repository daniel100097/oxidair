// SPDX-License-Identifier: GPL-2.0-or-later

use crate::translate::{bool_str, Opts};
use crate::{Cfg, Features, Plan, UCI};
use base::StrMap;

impl Plan {
    /// Remove only options previously set by the controller.
    fn wlan_option(
        &mut self,
        cur: &UCI,
        k: &str,
        want: &mut Opts,
        opt: &'static str,
        marker: &'static str,
        value: &str,
    ) {
        if !value.is_empty() {
            want.set(opt, value);
            want.set(marker, "1");
        } else if cur.s(&format!("{k}{marker}")) == "1" {
            for o in [opt, marker] {
                self.del(cur, format!("{k}{o}"));
            }
        }
    }

    pub(crate) fn wlan_options(&mut self, cfg: &Cfg, a: &str, w: &str, cur: &UCI, k: &str, want: &mut Opts) {
        let mut interval = "";
        let raw = cfg.s(&format!("{a}wpa.group_rekey"));
        if !raw.is_empty() && want.s("encryption") != "none" {
            let on = |opt: &str| cfg.s(&format!("{w}{opt}")) == "enabled";
            let valid = raw.parse::<i64>().is_ok_and(|n| n.to_string() == raw && matches!(n, 0 | 60..=86400));
            if !valid {
                self.note(format!("{a}wpa.group_rekey: invalid group rekey interval, ignored"));
            } else if on("element_adopt") || on("vport") || on("vwire") {
                interval = "0";
            } else {
                interval = raw;
            }
        }
        self.wlan_option(cur, k, want, "wpa_group_rekey", "uow_wpa_group_rekey", interval);
    }

    /// These are written after OpenWrt's defaults. Its auth_cache switch
    /// controls both PMKSA caching and opportunistic key caching across BSSes.
    pub(crate) fn extra_bss_options(
        &mut self,
        c: &Cfg,
        a: &str,
        enc: &str,
        f: &Features,
        opts: &mut Vec<String>,
    ) {
        if c.s(&format!("{a}tdls_prohibit")) == "enabled" {
            if f.tdls {
                opts.push("tdls_prohibit=1".into());
            } else {
                self.note(format!("{a}tdls_prohibit: unsupported by hostapd"));
            }
        }
        if enc == "none" {
            return;
        }
        match c.s(&format!("{a}eapol_version")) {
            v @ ("1" | "2") => opts.push(format!("eapol_version={v}")),
            "" => {}
            _ => self.note(format!("{a}eapol_version: expected 1 or 2")),
        }
        match c.s(&format!("{a}auth_cache")) {
            "enabled" | "disabled" if !f.pmksa => {
                self.note(format!("{a}auth_cache: unsupported by hostapd"));
            }
            v @ ("enabled" | "disabled") => {
                opts.push("okc=0".into());
                opts.push(format!("disable_pmksa_caching={}", bool_str(v == "disabled")));
            }
            "" => {}
            _ => self.note(format!("{a}auth_cache: expected enabled or disabled")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{put, replan, CFG, CUR};
    use crate::translate::list_eq;
    use crate::{parse_cfg, parse_uci, plan};

    #[test]
    fn group_rekey() {
        const KEY: &str = "wireless.ap0.wpa_group_rekey";
        let f = Features::default();
        let (mut c, mut u) = (parse_cfg(CFG), parse_uci(CUR));
        put(&mut u, [(KEY, "600")]);
        replan(&c, &mut u, &f);
        assert_eq!((u.s(KEY), u.s("wireless.ap0.uow_wpa_group_rekey")), ("600", ""), "a local value");
        u.remove(KEY);
        for v in ["0", "60", "3600", "86400", ""] {
            put(&mut c, [("aaa.1.wpa.group_rekey", v)]);
            replan(&c, &mut u, &f);
            assert_eq!(u.s(KEY), v);
        }
        for v in ["-1", "1", "59", "86401", "60\nfoo=1", "+0", "99999999999999999999"] {
            put(&mut c, [("aaa.1.wpa.group_rekey", v)]);
            replan(&c, &mut u, &f);
            assert_eq!(u.get(KEY), None, "accepted {v:?}");
        }
    }

    #[test]
    fn bss_options() {
        const KEY: &str = "wireless.ap0.hostapd_bss_options";
        let f = Features { tdls: true, pmksa: true, ..Features::default() };
        let (mut c, mut u) = (parse_cfg(CFG), parse_uci(CUR));
        replan(&c, &mut u, &f);
        let before = u.s(KEY).to_string();
        put(&mut c, [("aaa.1.tdls_prohibit", "disabled")]);
        assert_eq!(plan(&c, &u, &f).ops, []);
        put(&mut c, [("aaa.1.tdls_prohibit", "enabled"), ("aaa.1.eapol_version", "2")]);
        for (v, caching) in [("disabled", "disable_pmksa_caching=1"), ("enabled", "disable_pmksa_caching=0")]
        {
            put(&mut c, [("aaa.1.auth_cache", v)]);
            replan(&c, &mut u, &f);
            let want = [before.as_str(), "tdls_prohibit=1", "eapol_version=2", "okc=0", caching];
            assert!(list_eq(u.s(KEY), &want), "{}", u.s(KEY));
        }
        put(&mut c, [("aaa.1.eapol_version", "2\nextra=1")]);
        replan(&c, &mut u, &Features::default());
        assert_eq!(u.s(KEY), before);
        put(&mut c, [("aaa.1.auth_cache", "enabled\nextra=1"), ("aaa.1.tdls_prohibit", "enabled\nextra=1")]);
        replan(&c, &mut u, &f);
        assert_eq!(u.s(KEY), before);
    }
}
