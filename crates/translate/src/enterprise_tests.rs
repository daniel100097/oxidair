// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::duplicate::prefer_wlan;
use crate::testutil::*;
use crate::{acls_from_uci, parse_cfg, parse_uci, plan, Schedule};

/// All of Enterprise, on wifi0.
fn enterprise_features() -> Features {
    Features {
        radius: true,
        eap_sha256: true,
        dynamic_vlan: true,
        apvlan: Some(set(["wifi0"])),
        ccmp: flags([("wifi0", true)]),
        cmac: flags([("wifi0", true)]),
        ..Features::default()
    }
}

fn known_features() -> Features {
    Features {
        radius: true,
        eap_sha256: true,
        dynamic_vlan: true,
        k: true,
        v: true,
        uplink_port: "eth0".into(),
        sections: map([("wifi0", "radio0"), ("wifi1", "radio1")]),
        apvlan: Some(set(["wifi0", "wifi1"])),
        ..Features::default()
    }
}

fn unknown_features() -> Features {
    Features { enterprise_unknown: true, ..Features::default() }
}

fn apply(c: &Cfg, u: &mut UCI, f: &Features) {
    let r = plan(c, u, f);
    assert!(!r.ops.iter().any(|op| op.to_string().contains("example-")), "secret in plan");
    apply_ops(u, &r.ops);
}

/// An AP whose ap0 runs the WLAN of ENTERPRISE_CFG.
pub(crate) fn live_enterprise() -> (Cfg, UCI) {
    let (c, mut u) = (parse_cfg(ENTERPRISE_CFG), parse_uci(CUR));
    apply(&c, &mut u, &known_features());
    (c, u)
}

fn supported(
    c: &Cfg,
    band: &str,
    network: &str,
    vids: &[&str],
    f: &Features,
) -> Result<(&'static str, Opts), String> {
    let vids: Vec<String> = vids.iter().map(ToString::to_string).collect();
    enterprise(c, "1", band, network, &vids, f)
}

fn with<const N: usize>(base: &str, changes: [(&str, &str); N]) -> Cfg {
    let mut c = parse_cfg(base);
    put(&mut c, changes);
    c
}

#[test]
fn life_of_a_wlan() {
    let mut f = Features { r: true, ft_relay: true, uplink_port: "eth0".into(), ..enterprise_features() };
    let (mut c, mut u) = (parse_cfg(ENTERPRISE_CFG), parse_uci(CUR));
    #[track_caller]
    fn check<const N: usize>(u: &UCI, want: [(&str, &str); N]) {
        for (k, v) in want {
            assert_eq!(u.s(&format!("wireless.ap0.{k}")), v, "{k}");
        }
    }
    const MAPPING: &str = "wireless.uowppsk_ap0_v77";
    apply(&c, &mut u, &f);
    check(
        &u,
        [
            ("encryption", "wpa3"),
            ("ieee80211w", "2"),
            ("auth_server", "192.0.2.1"),
            ("acct_port", "1813"),
            ("auth_secret", "example-auth"),
            ("key", ""),
        ],
    );
    assert_ne!(u.s("wireless.ap0.ieee80211r"), "1", "FT-EAP enabled");
    put(&mut c, [("aaa.1.wpa3.transition", "enabled"), ("aaa.1.pmf.mode", "1")]);
    apply(&c, &mut u, &f);
    check(&u, [("encryption", "wpa3-mixed")]);
    put(&mut c, [("aaa.1.wpa3.transition", "disabled"), ("aaa.1.wpa3.support", "disabled")]);
    apply(&c, &mut u, &f);
    check(&u, [("encryption", "wpa2")]);
    put(
        &mut c,
        [
            ("aaa.1.dynamic_vlan", "1"),
            ("wireless.2.devname", "wifi0ap1"),
            ("bridge.2.devname", "br0.77"),
            ("bridge.2.port.1.devname", "wifi0ap1"),
        ],
    );
    apply(&c, &mut u, &f);
    check(&u, [("dynamic_vlan", "1")]);
    assert_eq!(u.s(&format!("{MAPPING}.network")), "uow77");
    assert_eq!(u.s("network.uowvlan77.ports"), "eth0.77");
    for op in plan(&c, &u, &f).ops {
        assert!(!op.key.starts_with("wireless.ap0.") && !op.key.contains("uowppsk"), "unstable {op}");
    }
    // Losing the uplink invalidates the mapping even if the bridge still
    // exists in the current UCI snapshot.
    f.uplink_port = String::new();
    apply(&c, &mut u, &f);
    check(&u, [("disabled", "1"), ("auth_secret", "")]);
    assert!(!u.contains_key(MAPPING), "mapping without uplink");
    f.uplink_port = "eth0".into();
    apply(&c, &mut u, &f);
    check(&u, [("disabled", "0"), ("dynamic_vlan", "1")]);
    put(&mut c, [("aaa.1.dynamic_vlan", "0"), ("aaa.1.radius.auth.1.secret", "example-rotated")]);
    apply(&c, &mut u, &f);
    check(&u, [("auth_secret", "example-rotated"), ("dynamic_vlan", "")]);
    assert!(!u.contains_key(MAPPING), "stale VLAN mapping");
    apply(&parse_cfg(PRIVATE_CFG), &mut u, &f);
    check(&u, [("auth_secret", ""), ("acct_secret", ""), ("auth_server", ""), ("dynamic_vlan", "1")]);
}

#[test]
fn rejected_settings() {
    let mut f = Features { apvlan: None, dynamic_vlan: false, ..enterprise_features() };
    assert!(supported(&parse_cfg(ENTERPRISE_CFG), "2g", "", &["77"], &f).is_ok());
    for (k, v) in [
        ("pmf.mode", "1"),
        ("radius.auth.1.secret", ""),
        ("radius.acct.1.port", "0"),
        ("radius.auth.1.ip", "bad"),
        ("dynamic_vlan", "1"),
        ("wpa.key.2.mgmt", "SAE"),
        ("wpa.1.pairwise", "GCMP-256"),
        ("radius.auth.2.ip", "192.0.2.5"),
        ("radius.acct.1.secret", "example-invalid\nline"),
        ("radius.auth.1.port", "65536"),
        ("is_guest", "enabled"),
        ("radius.auth.1.tls", "enabled"),
        ("radius.acct.1.tls.status", "true"),
    ] {
        let c = with(ENTERPRISE_CFG, [(&format!("aaa.1.{k}"), v)]);
        assert!(supported(&c, "2g", "", &["77"], &f).is_err(), "{k}");
    }
    f.ccmp = flags([("wifi0", true), ("wifi1", false)]);
    let c = with(ENTERPRISE_CFG, [("wireless.1.parent", "wifi1")]);
    assert!(supported(&c, "5g", "", &[], &f).is_err(), "no CCMP");
    f.eap_sha256 = false;
    assert!(supported(&parse_cfg(ENTERPRISE_CFG), "5g", "", &[], &f).is_err(), "no EAP-SHA256");
}

#[test]
fn conflicts_stay_off() {
    let mut f = Features { apvlan: None, dynamic_vlan: false, ..enterprise_features() };
    let c = parse_cfg(ENTERPRISE_CFG);
    for option in ["eap_server", "auth_server_addr", "acct_server_shared_secret"] {
        let mut u = parse_uci(CUR);
        put(&mut u, [(format!("wireless.ap0.{option}"), "1")]);
        let r = plan(&c, &u, &f);
        assert!(op(&r, "wireless.ap0.disabled").is_some_and(|op| op.value() == "1"), "{option}: still on");
        assert!(op(&r, "wireless.ap0.auth_secret").is_none_or(Op::is_del), "{option}");
    }
    // also under a new name: Without the section the next plan would see no
    // conflict
    const SECTION: &str = "wireless.unifi_radio0_1";
    f.sections = map([("wifi0", "radio0")]);
    let mut u = parse_uci(&CUR.replace("wireless.ap0", SECTION));
    put(&mut u, [(format!("{SECTION}.ssid"), "old"), (format!("{SECTION}.eap_server"), "1")]);
    apply(&c, &mut u, &f);
    let opts = (u.s(&format!("{SECTION}.eap_server")), u.s(&format!("{SECTION}.disabled")));
    assert_eq!(opts, ("1", "1"), "renamed: The section with the local settings is not just switched off");
}

#[test]
fn vlan_policy() {
    let f = enterprise_features();
    let mut c = with(ENTERPRISE_CFG, [("aaa.1.dynamic_vlan", "2")]);
    c.retain(|k, _| !k.starts_with("aaa.1.radius.acct."));
    assert!(supported(&c, "5g", "", &[], &f).is_err(), "no tagged networks");
    assert!(supported(&c, "5g", "uow77", &["77"], &f).is_err(), "the WLAN itself is tagged");
    let (_, opts) = supported(&c, "5g", "", &["77"], &f).unwrap();
    // mandatory VLAN assignment without accounting
    assert_eq!((opts.s("dynamic_vlan"), opts.s("acct_secret")), ("2", ""));
    put(&mut c, [("aaa.1.dynamic_vlan", "0")]);
    let fixed = supported(&c, "5g", "uow77", &[], &f);
    assert_eq!(fixed.unwrap().0, "wpa3", "fixed tagged network");
    put(&mut c, [("aaa.1.wpa3.transition", "enabled")]);
    assert!(supported(&c, "6g", "", &[], &f).is_err(), "transition mode on 6 GHz");
}

#[test]
fn unknown_ciphers() {
    let c = parse_cfg(ENTERPRISE_CFG);
    let mut f = Features { radius: true, eap_sha256: true, ..Features::default() };
    assert_eq!(supported(&c, "5g", "", &[], &f).unwrap().0, "wpa3");
    f.cmac = flags([("wifi0", false)]);
    assert!(supported(&c, "5g", "", &[], &f).is_err(), "CMAC missing from reported list");
}

// Which addresses and ports of a RADIUS server are taken.
#[test]
fn radius_servers() {
    let server = |ip, port| radius_server(ip, port, "x").map(|(ip, port)| format!("{ip} {port}"));
    for (ip, port, want) in [
        ("192.0.2.1", "1812", Some("192.0.2.1 1812")),
        ("2001:DB8:0:0::1", "0001", Some("2001:db8::1 1")),
        ("::ffff:192.0.2.1", "1", Some("::ffff:192.0.2.1 1")),
        ("192.0.2.01", "1", None),
        ("fe80::1%eth0", "1", None),
        ("0.0.0.0", "1", None),
        ("::", "1", None),
        ("224.0.0.1", "1", None),
        ("::ffff:224.0.0.1", "1", None),
        ("ff02::1", "1", None),
        ("192.0.2.1", "+1", None),
        ("192.0.2.1", "", None),
    ] {
        assert_eq!(server(ip, port).as_deref(), want, "{ip} {port}");
    }
}

#[test]
fn mac_authentication() {
    let radio = ENTERPRISE_CFG.split("aaa.1.wpa=").next().unwrap();
    for security in ["", "aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=example-personal\n"] {
        let c = parse_cfg(&format!("{radio}{security}aaa.1.radius.macacl.status=enabled\naaa.1.radius.auth.1.ip=192.0.2.3\naaa.1.radius.auth.1.secret=example-local\n"));
        let mut u = parse_uci(CUR);
        put(&mut u, [("wireless.ap0.auth_secret", "example-local")]);
        assert!(!enterprise_requested(&c, "aaa.1."), "MAC authentication selected Enterprise");
        // The password still protects a Personal WLAN. An open one has nothing else.
        let r = plan(&c, &u, &Features::default());
        assert!(!r.ops.iter().any(|op| op.key.starts_with("wireless.ap0.auth_")), "{:?}", r.ops);
        let off = op(&r, "wireless.ap0.disabled").is_some_and(|op| op.value() == "1");
        assert_eq!(off, security.is_empty());
        assert!(has_note(&r, "RADIUS MAC authentication is not supported"), "{:?}", r.notes);
    }
}

#[test]
fn local_options_stay() {
    const K: &str = "wireless.ap0.";
    let mut u = parse_uci("wireless.ap0=wifi-iface\nwireless.ap0.acct_secret=example-local\nwireless.ap0.acct_server=192.0.2.2\nwireless.ap0.acct_port=1813");
    let local = u.clone();
    let mut opts =
        Opts::from([("auth_secret", "example-managed"), ("auth_server", "192.0.2.1"), ("auth_port", "1812")]);
    let mut r = Plan::default();
    r.radius_options(&u, K, &opts);
    for op in &r.ops {
        assert!(!op.key.contains("acct_") && !op.to_string().contains("example-"), "{op}");
    }
    apply_ops(&mut u, &r.ops);
    let mut cleanup = Plan::default();
    cleanup.radius_options(&u, K, &Opts::default());
    for op in &cleanup.ops {
        assert!(op.is_del() && !op.to_string().contains("example-"), "{op}");
    }
    apply_ops(&mut u, &cleanup.ops);
    assert_eq!(u, local);
    opts.set("acct_secret", "example-different");
    assert!(radius_conflict(&u, "ap0", &opts), "would overwrite local accounting");
}

#[test]
fn probe_failure() {
    let mut c = parse_cfg(&format!(
        "{ENTERPRISE_CFG}wireless.2.parent=wifi0
wireless.2.ssid=personal
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-PSK
aaa.2.wpa.psk=example-personal
aaa.1.dynamic_vlan=1
"
    ));
    let mut u = parse_uci(&format!(
        "{CUR}wireless.ap0.uow_radius='auth_server auth_secret'
wireless.ap0.auth_server='192.0.2.1'
wireless.ap0.auth_secret='example-auth'
wireless.ap0.dynamic_vlan='1'
wireless.uowppsk_ap0_v77=wifi-vlan
wireless.uowppsk_ap0_v77.iface='ap0'
wireless.uowppsk_ap0_v77.network='uow77'
network.uow77=interface
network.uowvlan77=device
"
    ));
    u.remove("wireless.ap0.key");
    put(&mut u, [("wireless.ap0.encryption", "wpa3")]);
    let f = unknown_features();
    let r = plan(&c, &u, &f);
    for op in &r.ops {
        let k = op.key.as_str();
        assert!(
            !k.starts_with("wireless.ap0.")
                && !k.contains("uowppsk_ap0")
                && !matches!(k, "network.uow77" | "network.uowvlan77"),
            "changed {k}"
        );
    }
    let ssid = op(&r, "wireless.unifi_radio0_2.ssid").map(Op::value);
    assert_eq!(ssid, Some("personal"), "failed probe blocked Personal WLAN");
    put(&mut c, [("wireless.1.ssid", "new")]);
    let r = plan(&c, &u, &f);
    let created = r.ops.iter().any(|op| op.key.starts_with("wireless.unifi_radio0_1"));
    assert!(!created, "created Enterprise WLAN");
    put(&mut c, [("wireless.1.ssid", "home"), ("wireless.1.status", "disabled")]);
    let r = plan(&c, &u, &f);
    let off = op(&r, "wireless.ap0.disabled").map(Op::value);
    assert_eq!(off, Some("1"), "ignored explicit disable");
}

#[test]
fn implicit_management_cipher() {
    const KEY: &str = "wireless.ap0.ieee80211w_mgmt_cipher";
    let mut u = parse_uci(CUR);
    put(&mut u, [(KEY, "BIP-GMAC-256")]);
    let f = Features { radius: true, eap_sha256: true, ..Features::default() };
    let r = plan(&parse_cfg(ENTERPRISE_CFG), &u, &f);
    assert!(op(&r, KEY).is_some_and(Op::is_del), "local management cipher overrides default CMAC");
}

#[test]
fn missing_key_management() {
    let mut c = parse_cfg(ENTERPRISE_CFG);
    c.remove("aaa.1.wpa.key.1.mgmt");
    for f in [Features { radius: true, ..Features::default() }, unknown_features()] {
        let r = plan(&c, &parse_uci(CUR), &f);
        let off = op(&r, "wireless.ap0.disabled").map(Op::value);
        assert_eq!(off, Some("1"), "kept WLAN on with stale Personal key");
        assert_eq!(op(&r, "wireless.ap0.encryption"), None);
    }
}

// Regression cases from Darkwiiyou (unifi-openwrt, PR #51).
#[test]
fn repro() {
    let f = enterprise_features();

    // personal-accounting: The Personal WLAN has its own accounting server and
    // never used EAP.
    let (c, mut u) = (parse_cfg(CFG), parse_uci(CUR));
    apply(&c, &mut u, &f);
    put(
        &mut u,
        [
            ("wireless.ap0.acct_server", "192.0.2.2"),
            ("wireless.ap0.acct_port", "1813"),
            ("wireless.ap0.acct_secret", "example-local"),
        ],
    );
    let r = plan(&c, &u, &f);
    assert!(!r.ops.iter().any(|op| op.key.starts_with("wireless.ap0.acct_")), "{:?}", r.ops);

    // remove-wlan-on-ap0
    let mut u = parse_uci(CUR);
    apply(&parse_cfg(ENTERPRISE_CFG), &mut u, &f);
    let secrets =
        |u: &UCI| ["auth_secret", "acct_secret"].map(|k| u.s(&format!("wireless.ap0.{k}")).to_string());
    assert_eq!(secrets(&u), ["example-auth", "example-acct"]);
    apply(&parse_cfg("radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\n"), &mut u, &f);
    assert_eq!(u.s("wireless.ap0.disabled"), "1", "removed WLAN still active");
    assert_eq!(secrets(&u), ["", ""], "after the WLAN was removed");

    // no-vlan-parent: Another WLAN requests VLAN 77, but there is no br-lan port
    // or explicit uplink.
    let c = parse_cfg(&format!(
        "{ENTERPRISE_CFG}aaa.1.dynamic_vlan=2
wireless.2.devname=wifi0ap1
wireless.2.parent=wifi0
wireless.2.ssid=tagged
bridge.2.devname=br0.77
bridge.2.port.1.devname=wifi0ap1
"
    ));
    let mut u = parse_uci(CUR);
    apply(&c, &mut u, &f);
    assert!(
        u.s("wireless.ap0.disabled") == "1" || u.s("network.uow77") == "interface",
        "mandatory VLAN WLAN active without network.uow77"
    );

    // management-cipher: OpenWrt 25.12.7 uses the local option ahead of its CCMP
    // default.
    let mut u = parse_uci(CUR);
    put(&mut u, [("wireless.ap0.ieee80211w_mgmt_cipher", "BIP-GMAC-256")]);
    apply(&with(ENTERPRISE_CFG, [("aaa.1.pmf.cipher", "AES-128-CMAC")]), &mut u, &f);
    assert!(
        u.s("wireless.ap0.disabled") == "1"
            || matches!(u.s("wireless.ap0.ieee80211w_mgmt_cipher"), "" | "AES-128-CMAC"),
        "local cipher still overrides AES-128-CMAC"
    );
}

const OPEN_0: &str = "wireless.0.ssid=home\nwireless.0.parent=wifi0\n";

// A complete Enterprise WLAN is one with supported security, whatever the AP
// can do: It goes before an open one with its SSID and radio.
#[test]
fn preferred_to_an_open_one() {
    for (name, more, want) in [
        ("open", "", "1"),
        ("password", "aaa.0.wpa.psk=p\n", "0"), // equal rank, lower index
        ("incomplete", "aaa.1.radius.auth.1.secret=\n", "0"),
        ("VLANs", "aaa.1.dynamic_vlan=2\n", "1"),
    ] {
        let c = parse_cfg(&format!("{ENTERPRISE_CFG}{OPEN_0}{more}"));
        assert_eq!(winner(&c, "home", "wifi0"), want, "{name}");
        assert_eq!(prefer_wlan(&c, &Cfg::new(), "1", "0"), want, "{name}");
    }
}

// Plan goes by that rank, wherever the two are in the config. An incomplete
// Enterprise WLAN never goes before another. A complete one and one with a
// password have the same rank, so the lower index counts. That a failed read
// left the capabilities unknown changes nothing: The choice would flip with it.
#[test]
fn rank_in_the_plan() {
    const PASSWORD: &str = "aaa.0.wpa.psk=password-two\n";
    const NO_SERVER: &str = "aaa.1.radius.auth.1.ip=\n";
    let (known, unknown) = (known_features(), unknown_features());
    // want: the encryption on air, "" = none. last: the same with the
    // Enterprise WLAN first.
    for (name, other, eap, f, want, last) in [
        ("open", "", "", &known, "wpa3", "wpa3"),
        ("open, unknown", "", "", &unknown, "", ""),
        ("password", PASSWORD, "", &known, "psk2+ccmp", "wpa3"), // equal rank, lower index
        ("password, unknown", PASSWORD, "", &unknown, "psk2+ccmp", ""),
        ("password, no server", PASSWORD, NO_SERVER, &known, "psk2+ccmp", "psk2+ccmp"),
        (
            "password, no secret",
            PASSWORD,
            "aaa.1.radius.auth.1.secret=\n",
            &unknown,
            "psk2+ccmp",
            "psk2+ccmp",
        ),
        ("open, no server", "", NO_SERVER, &known, "none", "none"),
    ] {
        let first = format!("{ENTERPRISE_CFG}{OPEN_0}{other}{eap}");
        // the other WLAN gets the higher index
        let second = first.replace("wireless.0.", "wireless.2.").replace("aaa.0.", "aaa.2.");
        for (text, want) in [(first, want), (second, last)] {
            let mut u = test_uci();
            replan(&parse_cfg(&text), &mut u, f);
            let on_air = u.iter().filter(|(k, v)| *v == "wifi-iface" && u.s(&format!("{k}.disabled")) != "1");
            let got: String = on_air.map(|(k, _)| u.s(&format!("{k}.encryption"))).collect();
            assert_eq!(got, want, "{name}");
        }
    }
}

// An Enterprise WLAN with two sections uses the one that is on, also when the
// capabilities could not be read, and the other one is marked.
#[test]
fn section_choice() {
    let (c, mut u) = live_enterprise();
    const LIVE: &str = "wireless.unifi_radio0_1";
    let copy: Vec<(String, String)> = u
        .iter()
        .filter_map(|(k, v)| Some((format!("{LIVE}{}", k.strip_prefix("wireless.ap0")?), v.clone())))
        .collect();
    u.extend(copy);
    put(&mut u, [("wireless.ap0.encryption", "psk2"), ("wireless.ap0.key", "password-old")]);
    for (name, f) in [("known", known_features()), ("unknown", unknown_features())] {
        let mut after = u.clone();
        let r = plan(&c, &u, &f);
        apply_ops(&mut after, &r.ops);
        assert_ne!(after.s(&format!("{LIVE}.disabled")), "1", "{name}");
        assert_eq!(after.s(&format!("{LIVE}.auth_server")), "192.0.2.1", "{name}");
        assert_eq!(after.s("wireless.ap0.disabled"), "1", "{name}");
        assert_eq!(after.s("wireless.ap0.uow_duplicate"), "1", "{name}");
        let changed = r.ops.iter().any(|op| op.key.starts_with(&format!("{LIVE}.")));
        assert!(!changed, "{name}: {}", lines(&r.ops));
        assert_eq!(plan(&c, &after, &f).ops, [], "{name}: a second plan");
    }
}

// The number of a new Enterprise WLAN is in the name of another WLAN's section:
// Local RADIUS options count in the section it gets, not in that one.
#[test]
fn new_section() {
    let c = parse_cfg(&format!(
        "{ENTERPRISE_CFG}wireless.2.ssid=other\nwireless.2.parent=wifi0\naaa.2.wpa.psk=password-two\n"
    ));
    const OTHER: &str = "wireless.unifi_radio0_1";
    let (mut u, f) = (test_uci(), known_features());
    add_iface(&mut u, OTHER, "radio0", "other");
    put(&mut u, [(format!("{OTHER}.auth_server_addr"), "192.0.2.9")]);
    replan(&c, &mut u, &f);
    let new = |opt: &str| u.s(&format!("{OTHER}x2.{opt}"));
    assert_eq!((new("ssid"), new("encryption"), new("auth_server")), ("home", "wpa3", "192.0.2.1"));
    assert_ne!(new("disabled"), "1");
    assert_eq!(u.s(&format!("{OTHER}.ssid")), "other");
    assert_eq!(u.s(&format!("{OTHER}.auth_secret")), "");
    assert_eq!(plan(&c, &u, &f).ops, [], "a second plan");
}

#[test]
fn unknown_schedule() {
    let (mut c, mut u) = live_enterprise();
    let (known, unknown) = (known_features(), unknown_features());
    put(&mut c, [("wireless.1.schedule_enabled", "enabled"), ("wireless.1.schedule_mon.0", "0800-2000")]);
    // "1": the schedule has it off now
    for disabled in ["0", "1"] {
        put(&mut u, [("wireless.ap0.disabled", disabled)]);
        let want = plan(&c, &u, &known).schedules;
        let got = plan(&c, &u, &unknown);
        assert_eq!((want.len(), &got.schedules), (1, &want), "disabled={disabled}");
        let changed = got.ops.iter().any(|op| op.key.starts_with("wireless.ap0."));
        assert!(!changed, "disabled={disabled}: {}", lines(&got.ops));
    }
    // Hand-made RADIUS options have no uow_radius. The WLAN is on all the same.
    let mut hand = u.clone();
    hand.remove("wireless.ap0.uow_radius");
    hand.remove("wireless.ap0.disabled");
    let want = plan(&c, &hand, &known).schedules;
    assert_eq!((want.len(), &plan(&c, &hand, &unknown).schedules), (1, &want), "no uow_radius");
    // A guest WLAN is unsupported and stays off. Its schedule must not turn
    // it on during a failed read.
    put(&mut c, [("aaa.1.is_guest", "true")]);
    replan(&c, &mut u, &known);
    assert_eq!(u.s("wireless.ap0.disabled"), "1");
    assert_eq!(plan(&c, &u, &unknown).schedules, [], "for a WLAN that was left off");
}

fn radio_rates(u: &UCI) -> UCI {
    let rate = |k: &str| k.starts_with("wireless.radio") && (k.ends_with("_rates") || k.ends_with("_rate"));
    u.iter().filter(|(k, _)| rate(k)).map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[test]
fn unknown_rates() {
    let (mut c, u) = live_enterprise();
    c.extend(parse_cfg(
        "wireless.2.parent=wifi0
wireless.2.ssid=personal
wireless.2.minrate_data=12000
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-PSK
aaa.2.wpa.psk=example-personal",
    ));
    let rates = |f: &Features| {
        let mut after = u.clone();
        apply_ops(&mut after, &plan(&c, &u, f).ops);
        radio_rates(&after)
    };
    let got = rates(&unknown_features());
    assert_eq!(got, rates(&known_features()));
    assert_eq!(got.s("wireless.radio0.supported_rates"), "");
}

#[test]
fn unknown_result() {
    let (mut c, mut u) = live_enterprise();
    put(&mut u, [("wireless.ap0.macfilter", "deny"), ("wireless.ap0.maclist", "02:00:00:00:00:01")]);
    let mut f = Features { probe_error: "example cause".into(), ..unknown_features() };
    let r = plan(&c, &u, &f);
    assert_eq!(r.enterprise_deferred.as_deref(), Some("example cause"));
    assert!(has_note(&r, "leaving WLAN unchanged"), "{:?}", r.notes);
    // hostapd's lists follow what stays in UCI.
    assert_eq!(r.acls, acls_from_uci(&u, &["ap0"]));
    f.probe_error = String::new();
    assert!(plan(&c, &u, &f).enterprise_deferred.is_some(), "a missing cause hides the wait");
    assert_eq!(plan(&c, &u, &known_features()).enterprise_deferred, None);
    put(&mut c, [("wireless.1.ssid", "new")]);
    let r = plan(&c, &u, &f);
    assert!(r.enterprise_deferred.is_some());
    assert!(
        has_note(&r, "off until they are known: left off") && !has_note(&r, "unchanged"),
        "{:?}",
        r.notes
    );
    assert_eq!(plan(&parse_cfg(CFG), &parse_uci(CUR), &f).enterprise_deferred, None, "no Enterprise WLAN");
}

/// Sets what may change on a WLAN that stays Enterprise or Personal.
fn vary(r: &mut Rand, c: &mut Cfg, i: usize) {
    let (w, a) = (format!("wireless.{i}."), format!("aaa.{i}."));
    let day = r.pick(&["mon", "tue", "wed", "thu", "fri", "sat", "sun"]);
    put(
        c,
        [
            (format!("{w}minrate_data"), r.pick(&["1000", "6000", "12000", "24000"])),
            (format!("{w}schedule_enabled"), r.pick(&["enabled", "disabled"])),
            (format!("{w}schedule_invert"), r.pick(&["enabled", "disabled"])),
            (format!("{w}schedule_{day}.0"), r.pick(&["0800-2000", "2200-0600"])),
            (format!("{w}hide_ssid"), r.pick(&["true", "false"])),
            (format!("{a}11k.status"), r.pick(&["enabled", "disabled"])),
        ],
    );
    if c.s(&format!("{a}wpa.key.1.mgmt")) == "WPA-EAP" {
        put(
            c,
            [
                (format!("{a}radius.auth.1.ip"), r.pick(&["192.0.2.1", "192.0.2.2"])),
                (format!("{a}radius.auth.1.secret"), r.pick(&["example-a", "example-b"])),
                (format!("{a}dynamic_vlan"), r.pick(&["0", "1", "2"])),
            ],
        );
    }
}

fn add(r: &mut Rand, c: &mut Cfg, i: usize, eap: bool) {
    let (w, a) = (format!("wireless.{i}."), format!("aaa.{i}."));
    let radio = r.pick(&["wifi0", "wifi1"]);
    put(
        c,
        [
            (format!("{w}ssid"), format!("wlan{i}").as_str()),
            (format!("{w}parent"), radio),
            (format!("{w}devname"), &format!("{radio}ap{i}")),
            (format!("{a}wpa"), "2"),
            (format!("{a}wpa.1.pairwise"), "CCMP"),
        ],
    );
    if eap {
        put(c, [(format!("{a}wpa.key.1.mgmt"), "WPA-EAP"), (format!("{a}radius.auth.1.port"), "1812")]);
    } else {
        put(c, [(format!("{a}wpa.key.1.mgmt"), "WPA-PSK"), (format!("{a}wpa.psk"), "example-personal")]);
    }
    vary(r, c, i);
}

// A failed read and then a good one must end where a good one alone does, and
// leave the schedules and radio rates of live WLANs as they should be.
#[test]
fn unknown_converges() {
    in_parts(0..3000, converges);
}

fn converges(configs: std::ops::Range<u64>) {
    let known = known_features();
    let (mut kept, mut schedules, mut limited) = (0, 0, 0);
    for n in configs {
        let mut r = Rand(n);
        let mut c = parse_cfg("radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.2.phyname=wifi1\nradio.2.ieee_mode=11naht80\n");
        let mut u = parse_uci(CUR);
        add(&mut r, &mut c, 9, false); // a tagged WLAN brings the VLAN for dynamic_vlan
        let tagged = c.s("wireless.9.devname").to_string();
        put(&mut c, [("bridge.2.devname", "br0.77"), ("bridge.2.port.1.devname", &tagged)]);
        let live = 1 + r.below(4);
        for i in 1..=live {
            let eap = !r.one_in(3);
            add(&mut r, &mut c, i, eap);
        }
        replan(&c, &mut u, &known);
        for s in plan(&c, &u, &known).schedules {
            // the AP's script
            put(&mut u, [(format!("wireless.{}.disabled", s.section), r.pick(&["0", "1"]))]);
        }
        for i in 1..=live {
            vary(&mut r, &mut c, i);
        }
        let added = r.one_in(3);
        if added {
            add(&mut r, &mut c, live + 1, true);
        }

        // The script, the snapshot or both failed.
        let mut bad = Features { uplink_port: "eth0".into(), ..unknown_features() };
        match r.below(3) {
            0 => bad.sections = known.sections.clone(),
            1 => {
                bad = Features { k: true, v: true, radius: true, eap_sha256: true, dynamic_vlan: true, ..bad }
            }
            _ => {}
        }
        let (good, failed) = (plan(&c, &u, &known), plan(&c, &u, &bad));
        let (mut direct, mut later) = (u.clone(), u.clone());
        apply_ops(&mut direct, &good.ops);
        apply_ops(&mut later, &failed.ops);

        let section =
            |i: usize| format!("unifi_{}_{i}", c.s(&format!("wireless.{i}.parent")).replace("wifi", "radio"));
        // A new Enterprise WLAN is not on air yet: Leave it out.
        let new = if added { section(live + 1) } else { String::new() };
        let want: Vec<Schedule> = good.schedules.iter().filter(|s| s.section != new).cloned().collect();
        assert_eq!(failed.schedules, want, "config {n}");
        if !added {
            assert_eq!(radio_rates(&later), radio_rates(&direct), "config {n}");
        }
        for i in (1..=live).filter(|i| c.s(&format!("aaa.{i}.wpa.key.1.mgmt")) == "WPA-EAP") {
            kept += 1;
            let sec = format!("wireless.{}.", section(i));
            let changed = failed.ops.iter().find(|op| op.key.starts_with(&sec));
            assert!(changed.is_none(), "config {n}: changed {changed:?}");
        }
        assert_eq!(lines(&plan(&c, &later, &bad).ops), "", "config {n}: a second failed read");
        schedules += want.len();
        limited += usize::from(radio_rates(&direct).len() > 1);

        replan(&c, &mut later, &known);
        for x in [&mut direct, &mut later] {
            for s in &good.schedules {
                x.remove(&format!("wireless.{}.disabled", s.section)); // up to the AP's script
            }
            // An absent option means 0, except where OpenWrt defaults to 1.
            x.retain(|k, v| v != "0" || k.rsplit('.').next() == Some("uapsd"));
        }
        assert_eq!(later, direct, "config {n}: a failed read first ends elsewhere");
    }
    assert!(kept > 0 && schedules > 0 && limited > 0, "nothing tested: {kept} {schedules} {limited}");
}
