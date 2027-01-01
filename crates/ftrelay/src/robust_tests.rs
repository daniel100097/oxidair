// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::hostapd::{parse_hostapd, parse_station, station_event};
use crate::relay::tests::{bss, mac, T};
use base::ignore;
use base::robust::{each, golden, number, parts, text, unhex, Counting, Parts, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

fn packets(file: &str, fields: &[&str]) -> Vec<Parts> {
    unhex(unhex(golden(file, fields), 0), 1)
}

#[test]
fn robust_frames() {
    let mut seeds = packets("ftrelay/from_unifi.jsonl", &[]);
    seeds.extend(packets("ftrelay/to_unifi.jsonl", &["packet"]));
    Target::new("ftrelay frames", seeds).run(|p| {
        // More than an Ethernet packet is refused
        if let Some(there) = to_unifi(&p[0], mac(1), mac(2)).filter(|t| t.len() <= 65535) {
            assert_eq!(from_unifi(&there), Some((p[0].clone(), mac(1), mac(2))));
        }
        ignore((from_unifi(&p[0]), is_upstream(&p[0])));
    });
    Target::new("ftrelay::parse_roam", packets("ftrelay/parse_roam.jsonl", &["packet", "key"])).run(|p| {
        if let Ok(r) = parse_roam(&p[0], &p[1]) {
            ignore(r.bytes(&p[1]));
        }
    });
}

/// What the relay hears on a bridge, one frame after the other.
#[test]
fn robust_relay() {
    let client = mac(1);
    let roam = |time| Roam { bssid: mac(5), wlan: [0xa1, 0xb2], client, time }.bytes(&bss().key).unwrap();
    let mut seeds = vec![
        vec![
            frame(ROAM_GROUP, mac(9), ETHER_ROAM, &roam(T)),
            frame(ROAM_GROUP, mac(9), ETHER_ROAM, &roam(T)),
        ],
        vec![frame(BROADCAST, mac(9), ETHER_RRB, &seq_req())],
    ];
    for (file, field) in [("from_unifi", None), ("to_unifi", Some("packet"))] {
        let packets = packets(&format!("ftrelay/{file}.jsonl"), field.as_slice());
        seeds.extend(packets.iter().flatten().map(|p| vec![frame(BROADCAST, mac(11), ETHER_RRB, p)]));
    }
    Target::new("ftrelay::State::handle", seeds).sequence().run(|p| {
        let mut s = relay::State::default();
        s.bss = vec![bss()].into();
        for (i, f) in p.iter().enumerate() {
            s.record(client, relay::Arrival { iface: "phy0-ap0".into(), at: T });
            s.joined("phy0-ap0", client, T);
            ignore(s.handle("br-lan", mac(30), f, i % 2 == 1, T));
            ignore(s.handle("br-lan", mac(30), f, false, T));
        }
    });
}

#[test]
fn robust_hostapd() {
    let conf = "interface=phy0-ap0\nbssid=02:00:00:00:00:01\nbridge=br-lan\nr0kh=ff:ff:ff:ff:ff:ff * 00112233445566778899aabbccddeeff\nmobility_domain=a1b2\nft_iface=br-lan\n";
    let mut seeds = golden("ftrelay/parse_hostapd.jsonl", &[]);
    seeds.extend(each([
        conf,
        "<3>AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft\n",
        "<3>AP-STA-DISCONNECTED 02:00:00:00:00:01",
    ]));
    seeds.push(parts(["02:00:00:00:00:01\nflags=[AUTH][ASSOC][AUTHORIZED]\nconnected_time=12\n"]));
    Target::new("ftrelay hostapd", seeds).run(|p| {
        let s = text(p, 0);
        ignore((
            parse_hostapd(&s),
            station_event(&s),
            parse_mac(&s),
            parse_station(&s, T + base::Dur(number(p, 0))),
        ));
    });
}
