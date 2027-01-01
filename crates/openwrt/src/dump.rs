// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{collect_script, colon_mac, sections, Client};
use base::json;
use regex_lite::Regex;
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::OnceLock;

impl Client {
    pub fn dump(&self) -> base::Result<Vec<u8>> {
        Ok(scrub(&self.run(collect_script())?))
    }
}

/// Keep each address consistent across the lines of a diagnostic report.
pub fn text_scrubber() -> impl FnMut(&str) -> String {
    let mut scrubber = Scrubber::default();
    move |s| scrubber.text(s)
}

/// Replace personal data while keeping a reading that parse can replay.
pub fn scrub(out: &[u8]) -> Vec<u8> {
    let out = json::repair_text(out);
    let secs = sections(&out);
    let mut s = Scrubber::default();
    let mut result = String::with_capacity(out.len());
    for name in &secs.order {
        base::ignore(writeln!(result, "=== {}", s.text(name)));
        let kind = name.split_whitespace().next().unwrap_or_default();
        let body = secs.get(name);
        match kind {
            "board" | "info" | "iwdevices" | "iface" | "assoc" | "hostapd" | "bss" | "txpw" | "wstatus"
            | "lldp" | "switchmeta" => {
                if body.trim().is_empty() {
                    result.push_str(body);
                    continue;
                }
                let start = result.len();
                if s.json(kind, &json::repair(body.as_bytes()), &mut result).is_none() {
                    // A broken JSON section can contain arbitrary secrets.
                    result.truncate(start);
                    result.push_str("REDACTED (not JSON)\n");
                }
            }
            "fdb" | "brfdb" => s.fdb(body, &mut result),
            _ => result.push_str(&s.text(body)),
        }
    }
    result.into_bytes()
}

// Only known fields may retain string values. Numbers and booleans stay.
fn keep(kind: &str) -> &'static [&'static str] {
    match kind {
        "switchmeta" => &[".device", ".role"],
        "iwdevices" => &[".devices"],
        "bss" => &[".status"],
        "board" => &[
            ".kernel",
            ".system",
            ".model",
            ".board_name",
            ".rootfs_type",
            ".distribution",
            ".version",
            ".firmware_url",
            ".revision",
            ".target",
            ".description",
            ".builddate",
        ],
        "iface" => &[
            ".phy",
            ".mode",
            ".country",
            ".htmode",
            ".htmodes",
            ".hwmode",
            ".hwmodes",
            ".hwmodes_text",
            ".hardware.name",
            ".authentication",
            ".ciphers",
            ".wpa",
        ],
        "assoc" => &[".preamble", ".mesh plink", ".mesh local PS", ".mesh peer PS", ".mesh non-peer PS"],
        "wstatus" => &[
            ".band",
            ".channel",
            ".country",
            ".device",
            ".encryption",
            ".htmode",
            ".ifname",
            ".mode",
            ".network",
            ".path",
            ".section",
            ".type",
        ],
        "lldp" => &[
            ".interface.name",
            ".via",
            ".rid",
            ".age",
            ".id.type",
            ".port.id.value",
            ".capability.type",
            ".vlan-id",
            ".ttl.value",
            ".device-type.value",
        ],
        _ => &[],
    }
}

fn mac_re() -> Option<&'static Regex> {
    static MAC: OnceLock<Option<Regex>> = OnceLock::new();
    MAC.get_or_init(|| Regex::new(r"(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b").ok()).as_ref()
}
fn ip_re() -> Option<&'static Regex> {
    static IP: OnceLock<Option<Regex>> = OnceLock::new();
    IP.get_or_init(|| Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").ok()).as_ref()
}

#[derive(Default)]
struct Scrubber {
    mac: BTreeMap<String, String>,
    ip: BTreeMap<String, String>,
    ssid: BTreeMap<String, String>,
}

impl Scrubber {
    fn new_mac(&mut self, m: &str) -> String {
        let key = m.to_ascii_lowercase();
        if key == "00:00:00:00:00:00" || key == "ff:ff:ff:ff:ff:ff" {
            return m.into();
        }
        let upper = key != m;
        let n = self.mac.len().saturating_add(1);
        let addr = self
            .mac
            .entry(key)
            .or_insert_with(|| format!("02:00:00:00:{:02x}:{:02x}", (n >> 8) & 255, n & 255));
        if upper {
            addr.to_ascii_uppercase()
        } else {
            addr.clone()
        }
    }

    fn new_ip(&mut self, ip: &str) -> String {
        if ip.starts_with("0.") || ip.starts_with("127.") || ip.starts_with("255.") {
            return ip.into();
        }
        let n = self.ip.len();
        self.ip
            .entry(ip.into())
            .or_insert_with(|| {
                format!("192.168.{}.{}", (n / 254).saturating_add(1), (n % 254).saturating_add(1))
            })
            .clone()
    }

    fn text(&mut self, t: &str) -> String {
        let (Some(mac), Some(ip)) = (mac_re(), ip_re()) else { return "REDACTED".into() };
        let t = mac
            .replace_all(t, |m: &regex_lite::Captures<'_>| self.new_mac(m.get(0).map_or("", |s| s.as_str())));
        ip.replace_all(&t, |m: &regex_lite::Captures<'_>| self.new_ip(m.get(0).map_or("", |s| s.as_str())))
            .into_owned()
    }

    fn fdb(&mut self, t: &str, out: &mut String) {
        for line in t.lines() {
            let mut fields = line.split_whitespace();
            if let Some(hex) = fields.next().filter(|h| {
                h.len() == 12 && h.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            }) {
                out.push_str(&self.new_mac(&colon_mac(hex)).replace(':', ""));
                for field in fields {
                    out.push(' ');
                    out.push_str(field);
                }
            } else if !line.is_empty() {
                out.push_str("REDACTED");
            }
            out.push('\n');
        }
    }

    fn string(&mut self, kind: &str, path: &str, value: &str) -> String {
        if value.is_empty() || mac_re().and_then(|re| re.find(value)).is_some_and(|m| m.as_str() == value) {
            return self.text(value);
        }
        if path.strip_suffix(".ssid").is_some() {
            let n = self.ssid.len().saturating_add(1);
            return self.ssid.entry(value.into()).or_insert_with(|| format!("ssid{n}")).clone();
        }
        if kind == "board" && path == ".hostname" {
            return "OpenWrt".into();
        }
        if keep(kind).iter().any(|key| path.ends_with(key)) {
            return self.text(value);
        }
        "REDACTED".into()
    }

    // Keep number spellings (including large counters).
    // Use an explicit stack and bound indentation on untrusted input.
    fn json(&mut self, kind: &str, body: &str, out: &mut String) -> Option<()> {
        enum Next<'a> {
            Value(&'a RawValue),
            Item(Option<(String, String)>, &'a RawValue, bool),
            End(char),
        }
        let root = serde_json::Deserializer::from_str(body).into_iter::<&RawValue>().next()?.ok()?;
        let mut tasks = vec![Next::Value(root)];
        let mut path = String::new();
        let mut depth = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                Next::End(close) => {
                    depth.pop()?;
                    out.push('\n');
                    out.push_str(&"\t".repeat(depth.len()));
                    out.push(close);
                }
                Next::Item(key, v, first) => {
                    if !first {
                        out.push(',');
                    }
                    out.push('\n');
                    out.push_str(&"\t".repeat(depth.len()));
                    path.truncate(*depth.last()?);
                    if let Some((masked, original)) = key {
                        json::string(out, &masked);
                        out.push_str(": ");
                        path.push('.');
                        path.push_str(&original);
                    }
                    tasks.push(Next::Value(v));
                }
                Next::Value(raw) => {
                    if depth.len() > 128 {
                        return None;
                    }
                    let raw = raw.get();
                    match raw.as_bytes().first()? {
                        b'{' => {
                            let values: BTreeMap<String, &RawValue> = serde_json::from_str(raw).ok()?;
                            if values.is_empty() {
                                out.push_str("{}");
                                continue;
                            }
                            out.push('{');
                            depth.push(path.len());
                            tasks.push(Next::End('}'));
                            let masked: BTreeMap<_, _> =
                                values.into_iter().map(|(key, v)| (self.text(&key), (key, v))).collect();
                            for (i, (key, (original, v))) in masked.into_iter().enumerate().rev() {
                                tasks.push(Next::Item(Some((key, original)), v, i == 0));
                            }
                        }
                        b'[' => {
                            let values: Vec<&RawValue> = serde_json::from_str(raw).ok()?;
                            if values.is_empty() {
                                out.push_str("[]");
                                continue;
                            }
                            out.push('[');
                            depth.push(path.len());
                            tasks.push(Next::End(']'));
                            for (i, v) in values.into_iter().enumerate().rev() {
                                tasks.push(Next::Item(None, v, i == 0));
                            }
                        }
                        b'"' => {
                            let value: String = serde_json::from_str(raw).ok()?;
                            json::string(out, &self.string(kind, &path, &value));
                        }
                        _ => out.push_str(raw),
                    }
                }
            }
        }
        out.push('\n');
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::{golden, Time};

    #[test]
    fn golden_scrub() {
        for c in golden::cases("openwrt/scrub.jsonl") {
            let got = scrub(c.input.as_str().unwrap().as_bytes());
            golden::same(&c.name, std::str::from_utf8(&got).unwrap(), c.output.as_str().unwrap());
        }
    }

    #[test]
    fn diagnostic_lines() {
        let mut scrub = text_scrubber();
        let a = scrub("02:00:00:00:00:ab at 192.0.2.7");
        let b = scrub("192.0.2.1 and 192.0.2.7, again 02:00:00:00:00:AB");
        assert_eq!(a, "02:00:00:00:00:01 at 192.168.1.1");
        assert_eq!(b, "192.168.1.2 and 192.168.1.1, again 02:00:00:00:00:01");
    }

    #[test]
    fn scrub_and_replay() {
        let mut raw = include_str!("../testdata/onhub-collect.txt").to_owned();
        raw.push_str(r#"=== wstatus
{"radio0":{"up":true,"config":{"band":"2g","channel":"6","htmode":"HT20","note":"kitchen"},"interfaces":[{"ifname":"phy1-ap0","config":{"ssid":"HomeWiFi","key":"example-secret","encryption":"psk2","macaddr":"02:00:00:00:00:AB"}}]}}
=== fdb
0200000000ab 1 0 120 0
=== lldp
not json at all, 02:00:00:00:00:ab example-secret
=== iwdevices
{"devices":["phy1-ap0"],"note":"kitchen"}
=== bss phy1-ap0
{"ssid":"HomeWiFi","status":"DFS","note":"kitchen"}
=== hostapd phy1-ap0
{"freq":2437,"clients":{"02:00:00:00:00:06":{"auth":true,"ht":true,"vht":false,"signature":"wifi4|probe:0,1,45"}}}
"#);
        let before = crate::parse(raw.as_bytes(), Time::ZERO).unwrap();
        let bytes = scrub(raw.as_bytes());
        let out = std::str::from_utf8(&bytes).unwrap();
        assert!(out.contains(r#""status": "DFS""#));
        for secret in [
            "HomeWiFi",
            "example-secret",
            "kitchen",
            r#""hostname": "onhub""#,
            "0200000000ab",
            "not json at all",
            "wifi4|probe",
            "02:00:00:00:00:ab",
        ] {
            assert!(!out.to_lowercase().contains(&secret.to_lowercase()), "{secret}");
        }
        assert_eq!(out.matches(r#""key": "REDACTED""#).count(), 1);
        let after = crate::parse(&bytes, Time::ZERO).unwrap();
        assert_eq!(after.model, before.model);
        assert_eq!(after.release, before.release);
        assert_eq!(after.hostname, "OpenWrt");
        assert_ne!(after.mac, "");
        assert_eq!(after.radios.len(), before.radios.len());
        assert_eq!(after.ports.len(), before.ports.len());
        assert_eq!(after.arp.len(), before.arp.len());
        assert_eq!(after.fdb.len(), before.fdb.len());
        for (r, w) in after.radios.iter().zip(&before.radios) {
            assert_eq!(
                (&r.section, &r.band, r.channel, r.width, r.nss, &r.hw_name),
                (&w.section, &w.band, w.channel, w.width, w.nss, &w.hw_name)
            );
            assert_eq!(r.vaps.len(), w.vaps.len());
            assert_eq!(r.vaps[0].stations.len(), w.vaps[0].stations.len());
            for (s, old) in r.vaps[0].stations.iter().zip(&w.vaps[0].stations) {
                assert_eq!((s.ht, s.vht), (old.ht, old.vht));
            }
        }
        assert_eq!(after.radios[0].vaps[0].ssid, "ssid1");
        assert_eq!(scrub(raw.as_bytes()), bytes);
    }
}
