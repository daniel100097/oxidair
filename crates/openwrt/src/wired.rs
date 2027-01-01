// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::BTreeMap;
// A display label only. Reject control characters, non-canonical port
// numbers and invalid UTF-8 replaced while reading the config.
pub(crate) fn port_names(cfg: &BTreeMap<String, String>) -> BTreeMap<i64, String> {
    cfg.iter()
        .filter_map(|(k, v)| {
            let number = k.strip_prefix("switch.port.")?.strip_suffix(".name")?;
            let n = number.parse::<i64>().ok()?;
            if n <= 0
                || number != n.to_string()
                || v.len() > 128
                || v.chars().any(|c| c == '\u{fffd}' || !netcheck::is_print(c))
            {
                return None;
            }
            Some((n, v.trim().to_owned()))
        })
        .collect()
}

impl crate::Snapshot {
    pub(crate) fn add_wired_addresses(
        &self,
        rows: &mut [serde_json::Value],
        p: &crate::Port,
        info: &crate::CfgInfo,
    ) {
        for row in rows {
            let Some(obj) = row.as_object_mut() else { continue };
            let Some(mac) = obj.get("mac").and_then(|v| v.as_str()) else { continue };
            // Only a live FDB or ARL entry establishes presence. DHCP
            // and ARP merely supply a display address.
            let (mut addr, name) = info
                .wired_info
                .as_ref()
                .filter(|_| p.switch.is_empty())
                .map_or_default(|f| f(&p.name, mac, self.time));
            if addr.is_empty() {
                addr = self.arp.get(mac).cloned().unwrap_or_default();
            }
            let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() else { continue };
            if ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.octets().first() == Some(&0)
            {
                continue;
            }
            obj.insert("ip".into(), addr.into());
            if !name.is_empty() {
                obj.insert("hostname".into(), name.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{info_from_cfg, parse, CfgInfo, Snapshot, StationSink};
    use base::Time;
    use serde_json::Value;
    use std::sync::Arc;

    fn read(s: &mut Snapshot, info: &CfgInfo) -> Vec<Value> {
        let mut f = s.fields(None, info, &BTreeMap::new(), &StationSink::default());
        let Some(Value::Array(rows)) = f.remove("port_table") else { panic!("missing port_table") };
        rows
    }

    #[test]
    fn wired_panel() {
        let mut s = parse(
            br#"=== board
{"model":"test"}
=== port lan1
mac=02:00:00:00:00:01
flags=0x1003
oper=up
speed=1000
duplex=full
brport=0x1
=== port lan2
mac=02:00:00:00:00:02
flags=0x1002
oper=down
speed=-1
duplex=full
brport=0x2
=== port wan
mac=02:00:00:00:00:03
oper=up
brport=0x3
=== fdb
020000000011 1 0 310 0
020000000012 2 0 510 0
020000000013 3 0 410 0
"#,
            Time::unix(1),
        )
        .unwrap();
        s.uplink_name = "wan".into();
        s.rear_uplink = 5;
        let mut info = info_from_cfg(
            "switch.port.1.name=Office 2\nswitch.port.2.name=bad\tlabel\nswitch.port.5.name=Rear\n",
        );
        info.wired_info = Some(Arc::new(|iface, mac, _| {
            assert_eq!(iface, "lan1");
            assert_eq!(mac, "02:00:00:00:00:11");
            ("192.0.2.10".into(), "test".into())
        }));
        let rows = read(&mut s, &info);
        assert_eq!(rows[0]["name"], "Office 2");
        assert_eq!(rows[0]["ifname"], "lan1");
        assert_eq!(rows[0]["mac_table_count"], 1);
        assert_eq!(rows[1]["name"], "Port 2");
        assert_eq!(rows[1]["mac_table_count"], 0);
        assert_eq!(rows[1]["enable"], false);
        assert_eq!(rows[1]["full_duplex"], false);
        assert_eq!(rows[1]["speed"], 0);
        assert_eq!(rows[2]["name"], "Rear");
        assert_eq!(rows[2]["is_uplink"], true);
        let client = &rows[0]["mac_table"][0];
        assert_eq!(client["ip"], "192.0.2.10");
        assert_eq!(client["hostname"], "test");
        assert_eq!(client["age"], 3);
        info.wired_info = None;
        s.arp.insert("02:00:00:00:00:11".into(), "192.0.2.20".into());
        assert_eq!(read(&mut s, &info)[0]["mac_table"][0]["ip"], "192.0.2.20");
        s.arp.insert("02:00:00:00:00:11".into(), "224.0.0.1".into());
        assert!(read(&mut s, &info)[0]["mac_table"][0].get("ip").is_none());
        s.ports[0].up = false;
        assert_eq!(read(&mut s, &info)[0]["mac_table_count"], 0);
        s.ports[0].up = true;
        s.uplink_name.clear();
        for r in read(&mut s, &info) {
            assert!(r.get("mac_table").is_none());
        }
    }

    #[test]
    fn wired_name() {
        let combined = "Cafe\u{301}";
        let info = info_from_cfg(&format!("switch.port.1.name={combined}\n"));
        assert_eq!(info.port_name.get(&1).map(String::as_str), Some(combined));
        let invalid = String::from_utf8_lossy(&[0xff]);
        for bad in [&*invalid, "a\0b", "a\rb", "\u{202e}", &"x".repeat(129)] {
            let info = info_from_cfg(&format!("switch.port.1.name={bad}\nswitch.port.01.name=invalid\n"));
            assert_eq!(info.port_name, BTreeMap::new());
        }
    }
}
