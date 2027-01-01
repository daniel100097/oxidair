// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use std::process::Command;
const COMMANDS: &str = r###"
ubus() { echo '{}'; }
uci() {
  case "$1:$3" in
    show:*) echo wireless.radio0=wifi-device ;;
    *:*.channel) echo auto ;;
    *:*.band) echo 2g ;;
    *:*.htmode) echo HT20 ;;
    *:*.channels) echo 6 ;;
  esac
}
jsonfilter() { echo "$interfaces"; }
iw() {
  case "$2" in
    phy0-ap0) echo "$primary" ;;
    phy0) printf '* 2412 MHz [1]\n* 2437 MHz [6]\n' ;;
    *) return 1 ;;
  esac
}
cat() { echo phy0; }
hostapd_cli() { printf '%s\n' "$status"; }
"###;
const OUT: &str = r###"UOW-ACS radio1 5g HT40
Band 1:
	* 2412 MHz [1]
	  Maximum TX power: 30.0 dBm
	  Channel widths: 20MHz HT40+
	* 2437 MHz [6]
	  Maximum TX power: 30.0 dBm
Band 2:
	* 5180 MHz [36]
	  Maximum TX power: 27.0 dBm
	  Channel widths: 20MHz HT40+
	* 5200 MHz [40]
	  Maximum TX power: 27.0 dBm
	* 5220 MHz [44]
	* 5240 MHz [48]
	* 5260 MHz [52] (disabled)
	* 5500 MHz [100]
	  Maximum TX power: 27.0 dBm
	  Radar detection
	  Channel widths: 20MHz HT40+
	* 5745 MHz [149]
	* 5765 MHz [153]
	* 5785 MHz [157]
	* 5805 MHz [161]
	* 5825 MHz [165]
	* 5845 MHz [169]
	  No IR
UOW-ACS bad;name 5g HT20
	* 5180 MHz [36]
UOW-ACS radio0 2g
	* 2412 MHz [1]
	* 2437 MHz [6]
	* 2462 MHz [11]
	* 2484 MHz [14] (disabled)
"###;

#[test]
fn missing_bss() {
    let disabled = "state=DISABLED\nphy=phy0\nfreq=0";
    let both = "phy0-ap0 phy0-ap1";
    let dir = crate::mesh::run::TestDir::new();
    std::fs::create_dir_all(format!("{}/phy0-ap2", dir.0)).unwrap();
    for (interfaces, primary, status, want) in [
        (both, "type AP", disabled, true),
        ("phy0-ap0 phy0-ap2", "type AP", disabled, false),
        ("phy0-ap1", "", disabled, false),
        (both, "type AP", "", false),
        (both, "type AP", "state=ACS\nfreq=0", false),
        (both, "type AP", "state=DISABLED\nfreq=2437", false),
        (both, "type AP\nchannel 6", disabled, false),
        (both, "type managed", disabled, false),
    ] {
        let cmd = COMMANDS.to_string() + &ACS_PROBE.replace("/sys/class/net/", "./");
        let out = Command::new("sh")
            .args(["-c", &cmd])
            .current_dir(&dir.0)
            .env("interfaces", interfaces)
            .env("primary", primary)
            .env("status", status)
            .output()
            .unwrap();
        assert!(out.status.success());
        let got = parse_acs_probe(&String::from_utf8_lossy(&out.stdout));
        assert_eq!(got.len(), usize::from(want));
        if want {
            assert_eq!(pick_channel(&got[0], &BTreeMap::new()), 6);
        }
    }
}

fn radio(band: &str, mode: &str, ch: &[i64]) -> ACSFailure {
    ACSFailure { section: String::new(), band: band.into(), ht_mode: mode.into(), channels: ch.into() }
}

const FIVE: &[i64] = &[36, 40, 44, 48, 149, 153, 157, 161, 165];

#[test]
fn parse() {
    assert_eq!(
        parse_acs_probe(OUT),
        [
            ACSFailure { section: "radio1".into(), ..radio("5g", "HT40", FIVE) },
            ACSFailure { section: "radio0".into(), ..radio("2g", "", &[1, 6, 11]) }
        ]
    );
    assert_eq!(parse_acs_probe(""), vec![]);
}

#[test]
fn pick() {
    for (f, seen, want) in [
        (radio("5g", "HT40", FIVE), vec![], 36),
        (
            radio("5g", "HT40", FIVE),
            vec![(36, 2), (40, 1), (44, 1), (48, 3), (149, 0), (153, 2), (157, 1)],
            157,
        ),
        (radio("5g", "HT40", FIVE), vec![(36, 9), (44, 9), (149, 9), (157, 9)], 36),
        (
            radio("5g", "HT20", FIVE),
            vec![(36, 1), (40, 1), (44, 1), (48, 1), (149, 1), (153, 1), (157, 1), (161, 1)],
            165,
        ),
        (radio("5g", "VHT80", FIVE), vec![(40, 1)], 149),
        (radio("5g", "HE80", &[36, 40, 44, 149, 153, 157, 161]), vec![], 149),
        (radio("5g", "VHT160", FIVE), vec![], 0),
        (
            radio("2g", "HT20", &(1..=13).collect::<Vec<_>>()),
            vec![(1, 3), (2, 1), (6, 2), (9, 1), (11, 1), (13, 4)],
            6,
        ),
        (radio("2g", "", &[1, 6, 11]), vec![(1, 2), (6, 2), (13, 1)], 11),
        (radio("6g", "HE80", &[1, 5, 9]), vec![], 0),
        (radio("5g", "HT40", &[]), vec![], 0),
    ] {
        assert_eq!(pick_channel(&f, &seen.into_iter().collect()), want, "{f:?}");
    }
}

#[test]
fn block5() {
    for (ch, width, want) in [
        (48, 40, vec![44, 48]),
        (36, 20, vec![36]),
        (60, 80, vec![52, 56, 60, 64]),
        (161, 40, vec![157, 161]),
        (165, 40, vec![165, 169]),
        (112, 160, vec![100, 104, 108, 112, 116, 120, 124, 128]),
    ] {
        assert_eq!(translate::block5(ch, width), want);
    }
}

#[test]
fn restricted() {
    let got = parse_acs_probe(
        "UOW-ACS radio0 2g HT20 | 6 11\n * 2412.0 MHz [1]\n * 2437.0 MHz [6]\n * 2462 MHz [11]",
    );
    assert_eq!(got.len(), 1);
    assert_eq!(pick_channel(&got[0], &BTreeMap::new()), 6);
}

#[test]
fn golden_pick_channel() {
    for c in base::golden::cases("openwrt/pick_channel.jsonl") {
        let f = &c.input["f"];
        let channels: Vec<i64> = serde_json::from_value(f["Channels"].clone()).unwrap_or_default();
        let r = radio(f["Band"].as_str().unwrap(), f["HTMode"].as_str().unwrap(), &channels);
        let seen = serde_json::from_value(c.input["seen"].clone()).unwrap_or_default();
        assert_eq!(pick_channel(&r, &seen), c.output.as_i64().unwrap(), "{}", c.name);
    }
}
