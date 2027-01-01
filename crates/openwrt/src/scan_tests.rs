// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

#[test]
fn parse_fixture() {
    let out =
        std::fs::read_to_string(base::golden::root().join("crates/openwrt/testdata/iw-scan.txt")).unwrap();
    let bss = parse_scan(&out);
    assert_eq!(bss.len(), 6);
    let b = &bss[0];
    assert_eq!(
        (b.ssid.as_str(), b.channel, b.security.as_str(), b.width, b.age_ms),
        ("", 6, "wpapsk", 20, 40)
    );
    assert_eq!((bss[1].ssid.as_str(), bss[1].channel), ("neighbour2", 4));
    let b = &bss[3];
    assert_eq!((b.freq, b.channel, b.width, b.center_freq), (5180, 36, 80, 5210));
    assert_ne!(b.signal, 0);
}

fn survey(freq: i64, active: i64, busy: i64, noise: i64, in_use: bool) -> ChanSurvey {
    ChanSurvey { freq, noise, in_use, active, busy }
}

#[test]
fn spectrum_blocks() {
    let before = [survey(5180, 1000, 100, 0, true)];
    let after = [
        survey(5180, 1100, 150, -101, true),
        survey(5200, 50, 10, -100, false),
        survey(5220, 50, 0, -99, false),
        survey(5240, 50, 25, -102, false),
        survey(5260, 0, 0, 0, false),
    ];
    let sp = spectrum(&survey_delta(&before, &after), "na");
    for (channel, width, center_freq, utilization, interference) in [
        (36, 20, 5180, 50, -101),
        (40, 20, 5200, 20, -100),
        (36, 40, 5190, 40, -100),
        (44, 40, 5230, 25, -99),
        (36, 80, 5210, 34, -99),
    ] {
        assert!(sp.contains(&SpectrumEntry { channel, width, center_freq, utilization, interference }));
    }
    assert!(sp.iter().all(|e| e.channel != 52));
    let ng = spectrum(&[survey(2412, 32, 21, 0, false), survey(2437, 100, 30, -98, true)], "ng");
    assert_eq!(ng.len(), 2);
    assert_eq!(ng[0].interference, -98);
}

fn bss(bssid: &str, ssid: &str, freq: i64) -> Bss {
    Bss { bssid: bssid.into(), ssid: ssid.into(), freq, channel: freq_channel(freq), ..Default::default() }
}

#[test]
fn scan_rows() {
    let now = Time::unix(1000);
    let r = ScanResult {
        band: "na".into(),
        time: now - Dur::secs(5),
        bss: vec![
            Bss {
                width: 80,
                center_freq: 5210,
                signal: -60,
                security: "wpapsk".into(),
                age_ms: 2000,
                ..bss("02:00:00:00:00:04", "home", 5180)
            },
            Bss { signal: -80, ..bss("02:00:00:00:00:a1", "home", 5180) },
            Bss { signal: -97, ..bss("02:00:00:00:00:a2", "other", 5200) },
            bss("02:00:00:00:00:02", "home", 5180),
            bss("02:00:00:01:00:60", "home", 5500),
        ],
        ..Default::default()
    };
    let own = BTreeSet::from(["02:00:00:00:00:02".into()]);
    let site = BTreeSet::from(["home".into()]);
    let neigh = BTreeMap::from([
        ("02:00:00:00:00:01".into(), "192.0.2.1".into()),
        ("02:00:00:00:00:60".into(), String::new()),
    ]);
    let rows = scan_table(&r, now, &own, &site, &neigh);
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(rows[0]["is_unifi"], true);
    assert_eq!(rows[0]["serialno"], "02:00:00:00:00:01");
    assert_eq!(rows[0]["age"], 7);
    assert_eq!(rows[0]["rssi"], 35);
    assert_eq!(rows[1]["essid"], "other");
    assert_eq!(rows[1]["is_unifi"], false);
    assert_eq!(rows[1]["rssi"], 0);
    assert_eq!(rows[2]["is_unifi"], true);
    assert_eq!(rows[2]["serialno"], "02:00:00:00:00:60");
    assert!(scan_table(&ScanResult::default(), now, &own, &site, &neigh).is_null());
    assert_eq!(spectrum_rows(&[]), json!([]));
}

#[test]
fn bssid_patterns() {
    use crate::bssid_of_device;
    // The first three device families advance byte 3 and the others byte 5.
    let devices = [
        ("02:00:00:00:00:10", ["02:00:00:01:00:10", "02:00:00:02:00:10", "06:00:00:01:00:10"]),
        ("02:00:00:00:00:30", ["06:00:00:01:00:30", "0a:00:00:01:00:30", "0a:00:00:02:00:30"]),
        ("02:00:00:00:00:50", ["06:00:00:01:00:50", "06:00:00:02:00:50", "0a:00:00:01:00:50"]),
        ("02:00:00:00:00:70", ["06:00:00:00:00:71", "06:00:00:00:00:72", "0a:00:00:00:00:71"]),
        ("02:00:00:00:00:90", ["02:00:00:00:00:91", "06:00:00:00:00:92", "0a:00:00:00:00:91"]),
    ];
    for (mac, bssids) in devices {
        for b in bssids {
            for (m, _) in devices {
                assert_eq!(bssid_of_device(b, m), mac == m);
            }
        }
    }
    assert!(bssid_of_device("06:00:00:00:00:10", "02:00:00:00:00:10"));
    assert!(bssid_of_device("02:00:00:00:00:01", "02:00:00:00:00:ff"));
    for b in [
        "02:01:00:01:00:10",
        "02:00:01:01:00:10",
        "02:00:00:01:01:10",
        "02:00:00:00:01:11",
        "02:00:00:20:00:10",
        "02:00:00:00:00:0f",
        "x",
    ] {
        assert!(!bssid_of_device(b, "02:00:00:00:00:10"));
    }
}

#[test]
fn bands() {
    let res = split_bands(
        &[bss("a", "", 2412), bss("b", "", 5745), bss("c", "", 5180)],
        &[survey(2412, 46, 23, -105, false), survey(5180, 46, 0, -100, false)],
        Time::unix(1),
    );
    assert_eq!(res["ng"].bss.len(), 1);
    assert_eq!(res["na"].bss.len(), 2);
    assert_eq!(res["ng"].spectrum.len(), 1);
    assert_eq!(res["ng"].spectrum[0].utilization, 50);
    assert_eq!(res["na"].spectrum.len(), 1);
}

#[test]
fn steps() {
    for (s, want) in [
        ("BSS 02:00:00:00:00:01(on x)\n\n@@STEPS 0 9@@\n", Some((0, 9))),
        ("\n@@STEPS 9 9@@\n", Some((9, 9))),
        ("\n@@STEPS 2 9@@\n", Some((2, 9))),
        ("no marker", None),
        ("@@STEPS 10 9@@", None),
        ("@@STEPS x y@@", None),
        ("@@STEPS 0 0@@", None),
    ] {
        assert_eq!(scan_steps(s), want);
    }
}

#[test]
fn hostile_and_truncated_scan() {
    let cl = crate::Client::func(|_, _| panic!("unsafe name reached the shell"));
    for iface in ["", "$(id)", "x;true", "ap 0", "ap0\n", "abcdefghijklmnop"] {
        assert!(cl.scan(iface, 4).is_err());
    }
    let out = r#"BSS 02:00:00:00:00:01(on ap0)
    SSID: test\x20\xc3\xa9\xff\xe2\x82\xzz\ \x
    freq: 5180
    capability: ESS (0x0010)
    RSN:
        * Pairwise ciphers: CCMP
        * Authentication suites: SAE FT/SAE
    VHT operation:
        * channel width: 1
        * center freq segment 1: 42
        * center freq segment 2: 50
BSS 02:00:00:00:00:02
    SSID: \x00\x00
    capability: ESS (0xZZZZ)
"#;
    let r = parse_scan(out);
    assert_eq!(r[0].ssid, r"test é���\xzz \x");
    assert!(r[0].ess && r[0].ccmp);
    assert_eq!(r[0].akms, ["SAE", "FT/SAE"]);
    assert_eq!((r[0].width, r[0].center_freq), (160, 5250));
    assert_eq!(r[1].security, "wep");
    assert_eq!(r[1].ssid, "");
}

#[test]
fn scan_step_failure_and_cache() {
    let cl = crate::Client::func(|cmd, _| {
        assert!(cmd.starts_with("IF=phy0-ap0\nN=4\n"));
        assert!(std::process::Command::new("sh").args(["-n", "-c", cmd]).status().unwrap().success());
        Ok(b"@@SCAN@@\nBSS a\nSSID: first\nBSS b\nBSS a\nSSID: newer\n@@STEPS 1 4@@\n@@SURVEY@@\nSurvey data from ap0\nfrequency: 5180 MHz\nchannel active time: 50 ms\nchannel busy time: 20 ms".to_vec())
    });
    let ((bss, sv), logs) = log::capture(|| cl.scan("phy0-ap0", 9).unwrap());
    assert_eq!(bss.len(), 2);
    assert_eq!(bss[0].ssid, "newer");
    assert_eq!(bss[1].bssid, "b");
    assert_eq!(sv, [survey(5180, 50, 20, 0, false)]);
    assert!(logs.contains("1 of 4 steps failed"));
    let busy = crate::Client::func(|_, _| Ok(b"@@SCAN@@\n@@STEPS 3 3@@\n@@SURVEY@@".to_vec()));
    assert_eq!(
        busy.scan("ap0", 1).unwrap_err().to_string(),
        "scan ap0: Every one of the 3 steps failed (is the radio busy?)"
    );
}

#[test]
fn spare_scan_keeps_cache_entries_and_repairs_each_bad_byte() {
    let cl = crate::Client::func(|cmd, _| {
        assert!(cmd.starts_with("iw dev uowscan0 survey dump;"));
        Ok(b"@@SCAN@@\nBSS a\nSSID: \xe2\x82\nBSS a\nSSID: second\n@@SURVEY@@\n".to_vec())
    });
    let (bss, survey) = cl.scan_spare().unwrap();
    assert_eq!(survey, Vec::<ChanSurvey>::new());
    assert_eq!(bss.len(), 2);
    assert_eq!(bss[0].ssid, "��");
    assert_eq!(bss[1].ssid, "second");
}
