// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::{
    golden,
    text::{hex, unhex},
};
use std::collections::BTreeSet;

fn example() -> Announcement {
    Announcement {
        mac: vec![2, 0, 0, 0, 0, 1],
        ip: "192.0.2.7".parse().ok(),
        hostname: "ap".into(),
        model: "U7PG2".into(),
        version: "6.8.2.15592".into(),
        uptime: 300,
        seq: 2,
        ssh_port: 2222,
    }
}

#[test]
fn packet() {
    let p = example().packet().unwrap();
    assert_eq!(
        hex(&p),
        concat!(
            "0206005c01000602000000000102000a020000000001c0000207",
            "0a00040000012c0b000261700c0005553750473212000400000002",
            "130006020000000001150005553750473216000b362e382e322e3135353932",
            "170004000000011c000208ae"
        )
    );
    assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len() - 4);
    let mut seen = BTreeSet::new();
    let mut rest = &p[4..];
    while !rest.is_empty() {
        let ([kind, hi, lo], data) = rest.split_first_chunk().unwrap();
        seen.insert(*kind);
        rest = &data[usize::from(u16::from_be_bytes([*hi, *lo]))..];
    }
    for kind in [1, 2, 0x12, 0x13, 0x15, 0x17, 0x1c] {
        assert!(seen.contains(&kind));
    }
}

#[test]
fn packet_refuses_incomplete() {
    for a in [
        Announcement { seq: 0, ..example() },
        Announcement { ssh_port: 0, ..example() },
        Announcement { ssh_port: 70000, ..example() },
        Announcement { model: String::new(), ..example() },
        Announcement { ip: "2001:db8::1".parse().ok(), ..example() },
        Announcement { mac: vec![2; 5], ..example() },
        Announcement { hostname: "x".repeat(65535), ..example() },
        Announcement { ip: None, ..example() },
    ] {
        assert!(a.packet().is_err());
    }
    let p = Announcement { hostname: String::new(), version: String::new(), ..example() }.packet().unwrap();
    assert!(!p.windows(3).any(|t| t == [0x0b, 0, 0] || t == [0x16, 0, 0]));
}

#[test]
fn allowed_hosts() {
    let own = network("192.0.2.0/25");
    for (host, from, want) in [
        ("192.0.2.10", "", true),
        ("192.0.2.129", "", false),
        ("192.0.2.10", "192.0.2.1", false),
        ("192.0.2.1", "192.0.2.1", true),
        ("192.0.2.129", "192.0.2.1, 192.0.2.128/25", true),
        ("192.0.2.10", "192.0.2.128/25", false),
        ("not an address", "", false),
        ("", "", false),
        ("192.0.2.10", "nonsense", false),
        ("::ffff:192.0.2.10", "192.0.2.0/24", true),
        ("192.0.2.10", "::ffff:192.0.2.0/120", true),
        ("192.0.2.10", "::/0", false),
        ("2001:db8::1", "2001:db8::/64", true),
        ("192.0.2.10", "192.0.2.1\n192.0.2.10", false),
    ] {
        assert_eq!(allowed(host, from, own), want, "{host} {from}");
    }
    assert!(!allowed("192.0.2.10", "", None));
    assert!(check_from("192.0.2.1 192.0.2.128/25").is_ok());
    assert!(check_from("").is_ok());
    for from in ["192.0.2.1,nonsense", "192.0.2.1/+1", "192.0.2.1/33", "::/129", "::1%lo"] {
        assert!(check_from(from).is_err());
    }
}

#[test]
fn sender_loopback() {
    let s = Sender::new(Ipv4Addr::LOCALHOST.into()).unwrap();
    assert!(s.0.broadcast().unwrap());
    assert_eq!(s.0.multicast_ttl_v4().unwrap(), 1);
    let other = Sender::new(Ipv4Addr::LOCALHOST.into()).unwrap();
    assert_ne!(s.0.local_addr().unwrap(), other.0.local_addr().unwrap());
    assert!(Sender::new("2001:db8::1".parse().unwrap()).is_err());
}

#[test]
fn golden_packet() {
    for c in golden::cases("discovery/packet.jsonl") {
        let text = |key: &str| c.input[key].as_str().unwrap();
        let a = Announcement {
            mac: unhex(text("MAC")).unwrap(),
            ip: text("IP").parse().ok(),
            hostname: text("Hostname").into(),
            model: text("Model").into(),
            version: text("Version").into(),
            uptime: u32::try_from(c.input["Uptime"].as_u64().unwrap()).unwrap(),
            seq: u32::try_from(c.input["Seq"].as_u64().unwrap()).unwrap(),
            ssh_port: c.input["SSHPort"].as_i64().unwrap(),
        };
        let (packet, error) = match a.packet() {
            Ok(p) => (hex(&p), String::new()),
            Err(e) => (String::new(), e.to_string()),
        };
        assert_eq!(packet, c.output["packet"], "{}", c.name);
        assert_eq!(error, c.output["error"], "{}", c.name);
    }
}
