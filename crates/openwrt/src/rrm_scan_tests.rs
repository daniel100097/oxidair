// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use crate::{neighbor_element, RoamingPeer};
use base::clock::SECOND;

#[test]
fn scan_neighbors() {
    let now = Time::unix(10000);
    let mac = |n: usize| format!("02:00:00:00:00:{n:02x}");
    let v = Radio {
        mode: "Master".into(),
        iface: "ap0".into(),
        bssid: mac(1),
        ssid: "example".into(),
        encryption: "psk".into(),
        ..Radio::default()
    };
    let other = Radio { iface: "ap1".into(), bssid: mac(2), ..v.clone() };
    let s = Snapshot {
        radios: vec![
            Radio { band: "ng".into(), vaps: vec![v.clone()], ..Radio::default() },
            Radio { band: "na".into(), channel: 36, vaps: vec![other], ..Radio::default() },
        ],
        ..Snapshot::default()
    };
    let peers = RoamingPeers(vec![
        RoamingPeer {
            ssid: v.ssid.clone(),
            bssid: mac(3),
            freq: 5745,
            akms: Some(vec!["PSK".into(), "FT/PSK".into()]),
        },
        RoamingPeer { ssid: v.ssid.clone(), bssid: mac(4), ..RoamingPeer::default() },
    ]);
    let mut obs: Vec<_> = (1..)
        .zip([-10, -10, -10, -10, -88, -36, -40, -36, -25, -30, -44])
        .map(|(i, signal)| Bss {
            ssid: v.ssid.clone(),
            bssid: mac(i),
            freq: if i <= 8 { 5180 } else { 2437 },
            channel: if i <= 8 { 36 } else { 6 },
            signal,
            ess: true,
            ccmp: true,
            security: "wpapsk".into(),
            akms: vec!["PSK".into()],
            ..Bss::default()
        })
        .collect();
    let check = |obs: &[Bss], at, band, want: &[usize]| {
        let res = BTreeMap::from([
            ("na".into(), ScanResult { time: now, bss: obs[..8].into(), ..ScanResult::default() }),
            ("ng".into(), ScanResult { time: now, bss: obs[8..].into(), ..ScanResult::default() }),
        ]);
        let nb = peers.report(&s, &v, band, &res, at);
        assert_eq!(
            nb.iter().map(|n| &*n.bssid).collect::<Vec<_>>(),
            want.iter().copied().map(mac).collect::<Vec<_>>()
        );
        assert_eq!(nb[0].channel, 149);
        assert_eq!(nb[1].local_iface, "ap1");
        if nb.len() > 2 {
            assert_eq!(neighbor_element(&nb[2]).unwrap().get(12..20), Some("02000000"));
        }
    };
    check(&obs, now, "ng", &[3, 2, 9, 10, 6, 8]);
    check(&obs, now, "na", &[3, 2, 6, 8, 7]);
    obs[5].seen = now - HOUR;
    obs[7].seen = now - HOUR + SECOND;
    obs[7].age_ms = 1000;
    check(&obs, now, "na", &[3, 2, 7, 5]);
    check(&obs, now + HOUR, "ng", &[3, 2]);
}

#[test]
fn scan_input() {
    let raw="BSS 02:00:00:00:00:09(on ap0)\n\tfreq: 5180\n\tcapability: ESS Privacy\n\tsignal: -47 dBm\n\tSSID: example\n\tRSN:\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK SAE FT/SAE\n";
    let valid = crate::parse_scan(raw).remove(0);
    let v = Radio { ssid: "example".into(), encryption: "psk+sae".into(), ..Radio::default() };
    let now = base::clock::now();
    let accept = |b: Bss| {
        let res =
            BTreeMap::from([("na".into(), ScanResult { time: now, bss: vec![b], ..ScanResult::default() })]);
        RoamingPeers::default().report(&Snapshot::default(), &v, "na", &res, now).len() == 1
    };
    assert!(accept(valid.clone()));
    let changes: [fn(&mut Bss); 14] = [
        |b| b.ssid = "example\0".into(),
        |b| b.ssid = "example'; reboot".into(),
        |b| b.bssid += "; reboot",
        |b| b.bssid = "03:00:00:00:00:02".into(),
        |b| b.bssid = "00:00:00:00:00:00".into(),
        |b| b.signal = 0,
        |b| {
            b.freq = 5185;
            b.channel = 37;
        },
        |b| {
            b.freq = 5975;
            b.channel = 5;
        },
        |b| b.channel = 40,
        |b| b.akms = vec!["PSK".into()],
        |b| b.security = "open".into(),
        |b| b.ccmp = false,
        |b| b.ess = false,
        |b| b.age_ms = 1 << 30,
    ];
    for change in changes {
        let mut b = valid.clone();
        change(&mut b);
        assert!(!accept(b.clone()), "{b:?}");
    }
    let open = Bss { security: "open".into(), ..Bss::default() };
    assert!(scan_security("open", &open));
    assert!(!scan_security("", &open));
    assert!(scan_security(
        "802.1x",
        &Bss {
            security: "wpaeap".into(),
            ccmp: true,
            akms: vec!["IEEE".into(), "802.1X".into()],
            ..Bss::default()
        }
    ));
    let wep = crate::parse_scan("BSS 02:00:00:00:00:09\n\tcapability: ESS (0x0011)\n").remove(0);
    assert!(!scan_security("open", &wep));
    crate::parse_scan("BSS invalid\n\tfreq:\n\tsignal:\n\tVHT operation:\n\t\t * channel width:\n");
}
