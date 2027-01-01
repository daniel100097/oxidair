// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::robust::{golden, number, parts, text, Counting, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn robust_announcement() {
    let fields = ["MAC", "IP", "Hostname", "Model", "Version", "Uptime", "Seq", "SSHPort"];
    Target::new("discovery::packet", golden("discovery/packet.jsonl", &fields)).run(|p| {
        let n = |i| u32::try_from(number(p, i)).unwrap_or(u32::MAX);
        let a = Announcement {
            mac: base::text::unhex(&text(p, 0)).unwrap_or_else(|| p[0].clone()),
            ip: text(p, 1).parse().ok(),
            hostname: text(p, 2).into(),
            model: text(p, 3).into(),
            version: text(p, 4).into(),
            uptime: n(5),
            seq: n(6),
            ssh_port: number(p, 7),
        };
        if let Ok(b) = a.packet() {
            assert_eq!(usize::from(u16::from_be_bytes([b[2], b[3]])), b.len() - 4);
        }
    });
}

#[test]
fn robust_allow_list() {
    let seeds = [
        ["192.0.2.10", "192.0.2.0/24, 198.51.100.7", "192.0.2.1", "24"],
        ["::ffff:192.0.2.10", "2001:db8::/32\t::ffff:192.0.2.0/120", "::1", "64"],
    ];
    Target::new("discovery::allowed", seeds.map(parts)).run(|p| {
        let bits = u8::try_from(number(p, 3)).unwrap_or(u8::MAX);
        let own = text(p, 2).parse().ok().map(|ip| (ip, bits));
        ignore((
            allowed(&text(p, 0), &text(p, 1), own),
            allowed(&text(p, 0), "", own),
            check_from(&text(p, 1)),
        ));
    });
}
