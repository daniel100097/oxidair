// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, Cfg, Guest};
use base::StrMap;
use std::net::IpAddr;

/// Accept exact DNS names. Exclude numeric final labels so browsers cannot
/// interpret abbreviated or octal IPv4 addresses differently.
pub fn guest_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return false;
    }
    let mut last = "";
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|c| c == b'-' || c.is_ascii_alphanumeric())
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|c| c.is_ascii_digit()) && !last.starts_with("0x") && !last.starts_with("0X")
}

impl Guest {
    /// An unresolved name keeps the redirect and guest DNS running with
    /// no portal exception. Invalid names and IPv6 hosts are refused.
    pub fn portal_addresses(&self) -> Option<Vec<IpAddr>> {
        match self.portal_host.parse::<IpAddr>() {
            Ok(ip) => ip.is_ipv4().then(|| vec![ip]),
            Err(_) => guest_name(&self.portal_host).then(|| self.portal_ips.clone()),
        }
    }
}

/// Network 10.6 assigns DNS names to sets with dnsmasq.N.ipset.M.
/// Only the guest allow set counts. Never treat a suffix as a wildcard.
pub(crate) fn guest_domains(cfg: &Cfg) -> Vec<String> {
    let mut names = Vec::new();
    if cfg.s("dnsmasq.status") == "disabled" {
        return names;
    }
    for n in indices(cfg, "dnsmasq") {
        let p = format!("dnsmasq.{n}");
        if cfg.s(&format!("{p}.status")) == "disabled" {
            continue;
        }
        for m in indices(cfg, &format!("{p}.ipset")) {
            let set = format!("{p}.ipset.{m}");
            if cfg.s(&format!("{set}.status")) == "disabled"
                || cfg.s(&format!("{set}.name.1")) != "guest_pre_allow"
            {
                continue;
            }
            let prefix = format!("{set}.domain.");
            for (i, v) in crate::under(cfg, &prefix) {
                if !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()) && guest_name(v) {
                    names.push(v.to_ascii_lowercase());
                }
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_names() {
        for name in ["login.example.org.", "a", "a-1.example", "test.1abc"] {
            assert!(guest_name(name));
        }
        for name in [
            "",
            "a..b",
            "-a.example",
            "a-.example",
            "*.example",
            "a.123.",
            "a.0X1",
            "127.1",
            "a\n.example",
            &"a".repeat(64),
        ] {
            assert!(!guest_name(name));
        }
        let cfg = crate::parse_cfg(
            "dnsmasq.1.ipset.1.name.1=guest_pre_allow
dnsmasq.1.ipset.1.domain.2=TEST.example
dnsmasq.1.ipset.1.domain.3=*.example
dnsmasq.1.ipset.1.domain.a=bad.example
dnsmasq.1.ipset.2.name.1=guest_restricted
dnsmasq.1.ipset.2.domain.1=other.example",
        );
        assert_eq!(guest_domains(&cfg), ["test.example"]);
    }
}
