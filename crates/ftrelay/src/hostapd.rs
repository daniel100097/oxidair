// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{parse_mac, BSS, MAC};
use base::{text::unhex, Dur, Time};

// Retain only the settings used for the current BSS. A wildcard R0KH
// entry carries the controller's key. Other entries are per peer.
#[derive(Default)]
struct Config<'a> {
    iface: &'a str,
    bssid: &'a str,
    bridge: &'a str,
    ft_iface: &'a str,
    domain: &'a str,
    key: &'a str,
}

impl Config<'_> {
    fn finish(self) -> Option<BSS> {
        let bridge = if self.ft_iface.is_empty() { self.bridge } else { self.ft_iface };
        if self.iface.is_empty()
            || bridge.is_empty()
            || self.domain.len() != 4
            || self.key.len() != 32
            || self.bssid.len() > 17
        {
            return None;
        }
        Some(BSS {
            iface: self.iface.into(),
            bridge: bridge.into(),
            bssid: parse_mac(self.bssid).ok()?,
            wlan: unhex(self.domain)?.try_into().ok()?,
            key: unhex(self.key)?,
        })
    }
}

pub fn parse_hostapd(conf: &str) -> Vec<BSS> {
    let mut out = Vec::new();
    let mut cur = Config::default();
    for line in conf.split('\n') {
        let Some((k, v)) = line.trim().split_once('=') else { continue };
        match k {
            "interface" | "bss" => {
                out.extend(cur.finish());
                cur = Config { iface: v, ..Default::default() };
            }
            "bssid" => cur.bssid = v,
            "ft_iface" => cur.ft_iface = v,
            "bridge" => cur.bridge = v,
            "mobility_domain" => cur.domain = v,
            "r0kh" => {
                let mut f = v.split_whitespace();
                if let (Some("ff:ff:ff:ff:ff:ff"), Some("*"), Some(key), None) =
                    (f.next(), f.next(), f.next(), f.next())
                {
                    cur.key = key;
                }
            }
            _ => {}
        }
    }
    out.extend(cur.finish());
    out
}

fn client(addr: &str) -> Option<MAC> {
    if addr.len() > 17 {
        return None;
    }
    parse_mac(addr).ok().filter(|m| m.unicast())
}

/// A single datagram from an attached control socket. Log text, including
/// text which looks like a second event, must never trigger an announcement.
pub fn station_event(msg: &str) -> Option<(MAC, bool)> {
    let line = msg.strip_suffix('\n').unwrap_or(msg);
    let (prefix, event) = line.split_at_checked(3)?;
    if !matches!(prefix.as_bytes(), [b'<', b'0'..=b'9', b'>']) || line.contains(['\r', '\n', '\0']) {
        return None;
    }
    let mut fields = event.split(' ');
    let joined = match fields.next()? {
        "AP-STA-CONNECTED" => true,
        "AP-STA-DISCONNECTED" => false,
        _ => return None,
    };
    Some((client(fields.next()?)?, joined))
}

// Without a usable connected_time, err on the side of keeping a client
// when a peer announcement arrives.
pub(crate) fn parse_station(reply: &str, now: Time) -> Option<(MAC, Time, bool)> {
    let mut lines = reply.split('\n');
    let mac = client(lines.next()?)?;
    let mut since = now;
    let mut authorized = false;
    for line in lines {
        if let Some(v) = line.strip_prefix("flags=") {
            authorized = v.contains("[AUTHORIZED]");
        }
        if let Some(v) = line.strip_prefix("connected_time=") {
            if let Ok(n) = v.parse::<u32>() {
                if !v.starts_with('+') {
                    since = now - Dur::secs(n.into());
                }
            }
        }
    }
    Some((mac, since, authorized))
}

#[cfg(test)]
mod tests {
    use super::*;
    const CONF: &str = "interface=phy0-ap0
bssid=02:00:00:00:00:01
ssid2=\"test\"
bridge=br-lan
r0kh=ff:ff:ff:ff:ff:ff * 00112233445566778899aabbccddeeff
r1kh=00:00:00:00:00:00 00:00:00:00:00:00 00112233445566778899aabbccddeeff
mobility_domain=a1b2
ft_iface=br-lan\n";
    #[test]
    fn parse_config() {
        let got = parse_hostapd(&format!(
            "{CONF}
bss=phy0-ap1
bssid=02:00:00:00:00:02
bridge=br-lan
wpa_key_mgmt=WPA-PSK
interface=phy1-ap0
bssid=02:00:00:00:00:03
bridge=br-iot
r0kh=02:00:00:00:00:05 020000000005 00112233445566778899aabbccddeeff
mobility_domain=c3d4"
        ));
        assert_eq!(got.len(), 1);
        let b = &got[0];
        assert_eq!(b.iface, "phy0-ap0");
        assert_eq!(b.bridge, "br-lan");
        assert_eq!(b.bssid.to_string(), "02:00:00:00:00:01");
        assert_eq!(b.wlan, [0xa1, 0xb2]);
        assert_eq!(b.key.len(), 16);
    }
    #[test]
    fn bridge_vlan() {
        let got = parse_hostapd(&format!("{CONF}ft_iface=br-lan.1"));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].bridge, "br-lan.1");
    }
    #[test]
    fn parse_event() {
        let m = MAC([2, 0, 0, 0, 0, 1]);
        assert_eq!(station_event("<3>AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft"), Some((m, true)));
        assert_eq!(station_event("<3>AP-STA-DISCONNECTED 02:00:00:00:00:01\n"), Some((m, false)));
        for line in [
            "",
            "hostapd: phy0-ap0: STA 02:00:00:00:00:01 IEEE 802.11: authenticated",
            "x: AP-STA-CONNECTED nonsense",
            "daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 02:00:00:00:00:01",
            "<3>notice: AP-STA-CONNECTED 02:00:00:00:00:01",
            "<3>AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft\nother",
            "<3>AP-STA-CONNECTED invalid",
            "<3>AP-STA-CONNECTED ff:ff:ff:ff:ff:ff",
            "<3>AP-STA-DISCONNECTED 00:00:00:00:00:00",
            "<3>AP-STA-CONNECTED 02:00:00:00:00:01 \0",
            "💡",
        ] {
            assert!(station_event(line).is_none());
        }
    }
    #[test]
    fn station_join_time() {
        let now = Time::unix(1800000000);
        for n in ["+4", "-4", "4294967296", "abc"] {
            let (_, at, auth) =
                parse_station(&format!("02:00:00:00:00:01\nconnected_time={n}"), now).unwrap();
            assert!(at.same(now) && !auth);
        }
    }
}
