// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{
    owe_pair::{owe_pairs, OweRole},
    parse_uci, plan,
    testutil::*,
};

fn owe_cfg() -> Cfg {
    map([
        ("radio.1.phyname", "wifi0"),
        ("radio.1.ieee_mode", "11nght20"),
        ("wireless.1.parent", "wifi0"),
        ("wireless.1.ssid", "home"),
        ("aaa.1.security", "open"),
        ("aaa.1.wpa.key.1.mgmt", "OWE"),
    ])
}

fn apply(c: &Cfg, u: &mut UCI, f: &Features) {
    let p = plan(c, u, f);
    apply_ops(u, &p.ops);
}

#[test]
fn pure_owe() {
    let f = Features { owe: true, ..Default::default() };
    let mut c = owe_cfg();
    let mut u = parse_uci(CUR);
    put(&mut u, [("wireless.ap0.owe_transition", "1")]);
    apply(&c, &mut u, &f);
    assert_eq!(u["wireless.ap0.encryption"], "owe");
    assert_eq!(u["wireless.ap0.ieee80211w"], "2");
    assert_eq!(u.s("wireless.ap0.key"), "");
    assert_eq!(u.s("wireless.ap0.owe_transition"), "");
    assert_ne!(u.s("wireless.ap0.disabled"), "1");
    c.remove("aaa.1.wpa.key.1.mgmt");
    put(&mut c, [("aaa.1.wpa3.support", "enabled"), ("aaa.1.wpa3.transition", "disabled")]);
    assert_eq!(plan(&c, &u, &f).ops, []);
    for bad in [
        ("aaa.1.wpa.key.2.mgmt", "OWE SAE"),
        ("aaa.1.owe_devname", "missing"),
        ("aaa.1.wpa3.transition", "enabled"),
        ("aaa.1.security", "wep64"),
        ("aaa.1.wpa.psk", "fake"),
        ("aaa.1.radius.macacl.status", "enabled"),
        ("aaa.1.is_guest", "true"),
        ("aaa.1.is_guest", "enabled"),
        ("wireless.1.is_guest", "true"),
        ("aaa.1.wpa3.transition", "invalid"),
    ] {
        let mut c = owe_cfg();
        put(&mut c, [bad]);
        let mut u = parse_uci(CUR);
        apply(&c, &mut u, &f);
        assert_eq!(u["wireless.ap0.disabled"], "1", "{bad:?}");
    }
    for unsupported in [Features::default(), Features { cmac: flags([("wifi0", false)]), ..f }] {
        let mut u = parse_uci(CUR);
        apply(&owe_cfg(), &mut u, &unsupported);
        assert_eq!(u["wireless.ap0.disabled"], "1");
    }
}

fn transition_cfg() -> Cfg {
    let mut c = owe_cfg();
    c.remove("aaa.1.wpa.key.1.mgmt");
    put(
        &mut c,
        [
            ("aaa.1.devname", "vap1"),
            ("wireless.1.devname", "vap1"),
            ("aaa.1.owe_devname", "vap2"),
            ("aaa.2.devname", "vap2"),
            ("wireless.2.devname", "vap2"),
            ("aaa.2.owe_devname", "vap1"),
            ("aaa.2.wpa.key.1.mgmt", "OWE"),
            ("wireless.2.hide_ssid", "true"),
            ("wireless.2.parent", "wifi0"),
            ("wireless.2.ssid", "home"),
        ],
    );
    c
}

#[test]
fn transition() {
    let f = Features { owe: true, owe_transition: true, ..Default::default() };
    let c = transition_cfg();
    let mut u = parse_uci(CUR);
    apply(&c, &mut u, &f);
    assert_eq!(u["wireless.ap0.encryption"], "owe");
    assert_eq!(u["wireless.ap0.owe_transition"], "1");
    assert_eq!(u["wireless.ap0.ieee80211w"], "2");
    assert_ne!(u.s("wireless.ap0.disabled"), "1");
    assert_eq!(plan(&c, &u, &f).ops, []);
    apply(&owe_cfg(), &mut u, &f);
    assert_eq!(u.s("wireless.ap0.owe_transition"), "");
    assert_eq!(u["wireless.ap0.encryption"], "owe");
    for bad in [
        ("aaa.1.owe_devname", ""),
        ("aaa.2.owe_devname", "missing"),
        ("aaa.2.wpa.key.1.mgmt", "NONE"),
        ("wireless.2.parent", "wifi1"),
        ("wireless.2.status", "disabled"),
        ("aaa.1.is_guest", "true"),
        ("wireless.2.l2_isolation", "enabled"),
        ("wireless.1.schedule_enabled", "enabled"),
        ("aaa.1.security", "wep64"),
        ("aaa.1.wpa3.transition", "disabled"),
        ("aaa.2.wpa3.transition", "invalid"),
        ("aaa.1.is_guest", "enabled"),
        ("wireless.1.ssid", "012345678901234567890123456789"),
        ("", ""),
    ] {
        let mut c = transition_cfg();
        let mut u = parse_uci(CUR);
        let mut caps = f.clone();
        if bad.0.is_empty() {
            caps.owe_transition = false;
        } else {
            put(&mut c, [bad]);
        }
        apply(&c, &mut u, &caps);
        assert!(u.s("wireless.ap0.disabled") == "1" || u.s("wireless.ap0").is_empty(), "{bad:?}");
        assert!(!u.values().any(|v| matches!(v.as_str(), "none" | "owe")), "{bad:?}");
    }
}

#[test]
fn conflict() {
    let mut c = transition_cfg();
    put(&mut c, [("wireless.3.parent", "wifi0"), ("wireless.3.ssid", "homeOWE")]);
    let roles =
        owe_pairs(&c, &Features { owe: true, owe_transition: true, ..Default::default() }, &Cfg::new());
    assert_eq!(roles["1"], OweRole::Invalid);
    assert_eq!(roles["2"], OweRole::Invalid);
}
