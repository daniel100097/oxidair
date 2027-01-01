// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::enterprise::live_enterprise;
use crate::testutil::*;

fn plan_text(c: &str, u: &str, f: &Features) -> Plan {
    plan(&parse_cfg(c), &parse_uci(u), f)
}

fn none() -> Features {
    Features::default()
}

/// The value that the plan writes, "" when it does not.
fn value<'a>(r: &'a Plan, key: &str) -> &'a str {
    op(r, key).map_or("", Op::value)
}

#[test]
fn matching_config_is_quiet() {
    let r = plan_text(CFG, CUR, &none());
    for op in &r.ops {
        let (key, text) = (&op.key, op.to_string());
        let ap0 = key.starts_with("wireless.ap0.") && (key.contains("encryption") || key.contains(".key"));
        assert!(!ap0 && !key.contains("channel"), "unexpected op: {text}");
        assert!(!text.contains("s3cret") && !text.contains("elem-pass"), "secret leaked: {text}");
        assert!(!key.contains("vwire") && !key.contains("radio2"), "should be skipped: {text}");
    }
    let hidden = r.ops.iter().any(|op| op.key.ends_with(".hidden") && op.value() == "1");
    assert!(hidden, "element-adopt SSID not created hidden: {}", lines(&r.ops));
    assert_eq!(r.skipped, ["mesh"]);
}

#[test]
fn changes() {
    let c = CFG
        .replace("radio.2.channel=36", "radio.2.channel=44")
        .replace("psk=s3cret-pass", "psk=new-pass-123");
    let r = plan_text(&c, CUR, &none());
    assert_eq!(value(&r, "wireless.radio1.channel"), "44");
    let key = op(&r, "wireless.ap0.key").unwrap();
    assert!(key.secret && !key.to_string().contains("new-pass"), "{key}");
}

// UniFi kept wireless.1 on the same radio and changed only its SSID.
#[test]
fn rename() {
    const SECTION: &str = "wireless.unifi_radio0_1";
    const REMOVED: &str = "wireless.unifi_radio0_3";
    let mut u = parse_uci(&CUR.replace("wireless.ap0", SECTION));
    add_iface(&mut u, REMOVED, "radio0", "removed");
    let mut c = parse_cfg(&CFG.replace("home", "renamed"));
    let f = Features { sections: map([("wifi0", "radio0"), ("wifi1", "radio1")]), ..none() };
    for (status, want) in [("enabled", vec![]), ("disabled", vec!["1"])] {
        put(&mut c, [("wireless.1.status", status)]);
        let r = plan(&c, &u, &f);
        assert_eq!(op(&r, SECTION), None, "{status}: recreated existing section");
        assert_eq!(value(&r, &format!("{SECTION}.ssid")), "renamed", "{status}");
        assert!(op(&r, REMOVED).is_some_and(Op::is_del), "{status}");
        let disabled = r.ops.iter().filter(|op| op.key == format!("{SECTION}.disabled"));
        assert_eq!(disabled.map(Op::value).collect::<Vec<_>>(), want, "{status}");
    }
}

#[test]
fn ht_modes() {
    for (mode, cur, want) in [
        ("11nght20", "HT20", "HT20"),
        ("11naht80", "VHT80", "VHT80"),
        ("11naht40", "VHT80", "VHT40"),
        ("11naht40", "HT40", "HT40"),
        // An 802.11ax radio (OpenWrt's default HE80) must not drop to HT80,
        // which wifi-scripts reject; HT has no 80 MHz.
        ("11naht80", "HE80", "HE80"),
        ("11naht40", "HE80", "HE40"),
        ("11naht80", "EHT160", "EHT80"),
        ("11naht80", "HT40", "VHT80"),
        ("11naht80", "", "VHT80"),
    ] {
        assert_eq!(htmode(mode, cur), want, "{mode} on {cur}");
    }
}

#[test]
fn clamps_unsupported() {
    const KEY: &str = "wireless.ap0.bss_transition";
    let c = format!("{CFG}aaa.1.bss_transition=enabled\n");
    for v in [false, true] {
        let r = plan_text(&c, CUR, &Features { v, ..none() });
        assert_eq!(value(&r, KEY) == "1", v);
    }
    // without WNM a stale bss_transition (even '0') is deleted, not kept
    let r = plan_text(&c, &format!("{CUR}{KEY}='1'\n"), &none());
    assert!(op(&r, KEY).is_some_and(Op::is_del), "{}", lines(&r.ops));
}

#[test]
fn system() {
    let c = "system.timezone=EST5EDT,M3.2.0,M11.1.0\nntpclient.status=enabled\nntpclient.1.status=enabled\nntpclient.1.server=0.ubnt.pool.ntp.org\nntpclient.2.status=enabled\nntpclient.2.server=1.ubnt.pool.ntp.org\n";
    let u = "system.@system[0]=system\nsystem.@system[0].timezone='GMT0'\nsystem.@system[0].zonename='UTC'\nsystem.ntp=timeserver\nsystem.ntp.server='0.openwrt.pool.ntp.org' '1.openwrt.pool.ntp.org'\n";
    let r = plan_text(c, u, &none());
    assert_eq!(value(&r, "system.@system[0].timezone"), "EST5EDT,M3.2.0,M11.1.0");
    assert!(op(&r, "system.@system[0].zonename").is_some_and(Op::is_del));
    let servers = op(&r, "system.ntp.server").unwrap().values();
    assert_eq!(servers, ["0.ubnt.pool.ntp.org", "1.ubnt.pool.ntp.org"]);
    // already matching -> no ops
    let u = "system.@system[0]=system\nsystem.@system[0].timezone='EST5EDT,M3.2.0,M11.1.0'\nsystem.ntp=timeserver\nsystem.ntp.server='0.ubnt.pool.ntp.org' '1.ubnt.pool.ntp.org'\n";
    assert_eq!(plan_text(c, u, &none()).ops, []);
}

#[test]
fn no_radios() {
    let f = Features { phys: Some(BTreeMap::new()), no_radios: true, ..none() };
    for (c, u) in [(parse_cfg(CFG), parse_uci(CUR)), live_enterprise()] {
        let r = plan(&c, &u, &f);
        assert!(r.no_radios && r.ops.is_empty(), "{}", lines(&r.ops));
    }
}

#[test]
fn wired_only() {
    let c = parse_cfg(&format!(
        "{CFG}system.timezone=UTC0
ntpclient.status=enabled
ntpclient.1.server=192.0.2.1
syslog.status=enabled
syslog.remote.status=enabled
syslog.remote.ip=192.0.2.2
netconf.status=enabled
netconf.1.devname=br0
dhcpc.1.devname=br0
dhcpc.1.status=enabled
"
    ));
    let mut u = parse_uci(
        "system.@system[0]=system\nsystem.ntp=timeserver\nnetwork.lan=interface\nnetwork.lan.proto='static'\n",
    );
    let f = Features { phys: Some(BTreeMap::new()), no_radios: true, allow_wired_only: true, ..none() };
    let r = plan(&c, &u, &f);
    let keys: Vec<&str> = r.ops.iter().map(|op| op.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "network.lan.proto",
            "system.@system[0].log_ip",
            "system.@system[0].log_port",
            "system.@system[0].log_proto",
            "system.@system[0].timezone",
            "system.ntp.server"
        ]
    );
    assert!(r.wired_only && !r.no_radios && r.acls.is_empty() && r.schedules.is_empty(), "{r:?}");
    for kind in ["wifi-device", "wifi-iface"] {
        put(&mut u, [("wireless.saved", kind)]);
        let r = plan(&c, &u, &f);
        assert!(r.no_radios && !r.wired_only && r.ops.is_empty(), "ignored existing {kind}: {r:?}");
    }
}

#[test]
fn unknown_radio() {
    let c = format!("{CFG}radio.3.phyname=wifi2\nradio.3.ieee_mode=11naht40\nradio.3.channel=auto\nwireless.9.ssid=x\nwireless.9.parent=wifi2\n");
    let f = Features { phys: Some(map([("wifi0", "2g"), ("wifi1", "5g")])), ..none() };
    let r = plan_text(&c, CUR, &f);
    for key in ["wireless.radio1.channel", "wireless.radio1.htmode"] {
        assert_eq!(op(&r, key), None, "stale radio leaked into radio1");
    }
}

// Two 5 GHz radios: with `sections` each reported radio sets its own
// wifi-device. Without, both would land on the first 5 GHz one.
#[test]
fn radio_sections() {
    let c = format!("{CFG}radio.3.phyname=wifi2\nradio.3.ieee_mode=11naht40\nradio.3.channel=149\n");
    let f = Features {
        phys: Some(map([("wifi0", "2g"), ("wifi1", "5g"), ("wifi2", "5g")])),
        sections: map([("wifi0", "radio0"), ("wifi1", "radio1"), ("wifi2", "radio2")]),
        ..none()
    };
    let r = plan_text(&c, CUR, &f);
    assert_eq!(value(&r, "wireless.radio2.channel"), "149");
    assert_ne!(value(&r, "wireless.radio1.channel"), "149");
}

const ACL_CFG: &str = "wireless.1.devname=wifi0ap0
wireless.1.id=x
wireless.1.status=enabled
wireless.1.ssid=t
wireless.1.parent=wifi0
wireless.1.usage=user
wireless.1.security=none
radio.1.phyname=wifi0
radio.1.mode=ng
macacl.status=enabled
macacl.1.status=enabled
macacl.1.devname=wifi0ap0
macacl.1.acl.status=enabled
";
const ACL_CUR: &str = "wireless.radio0=wifi-device\nwireless.radio0.band='2g'\nwireless.ap0=wifi-iface\nwireless.ap0.device='radio0'\nwireless.ap0.mode='ap'\nwireless.ap0.ssid='t'\n";
const DENY_TWO: &str = "macacl.1.acl.policy=deny\nmacacl.1.acl.1.status=enabled\nmacacl.1.acl.1.mac=02:00:00:00:00:09\nmacacl.1.acl.2.status=enabled\nmacacl.1.acl.2.mac=02:00:00:00:00:0A\n";
const ALLOW_ONE: &str =
    "macacl.1.acl.policy=allow\nmacacl.1.acl.1.status=enabled\nmacacl.1.acl.1.mac=02:00:00:00:00:09\n";

fn acl_plan(c: &str, u: &str) -> Plan {
    let f = Features { phys: Some(map([("wifi0", "2g")])), ..none() };
    plan_text(&format!("{ACL_CFG}{c}"), &format!("{ACL_CUR}{u}"), &f)
}

#[test]
fn mac_filter() {
    const FILTER: &str = "wireless.ap0.macfilter";
    const LIST: &str = "wireless.ap0.maclist";
    let empty = "macacl.1.acl.policy=deny\n";
    // empty deny list = no filter
    assert_eq!(op(&acl_plan(empty, ""), FILTER), None);
    let r = acl_plan(empty, "wireless.ap0.macfilter='deny'\nwireless.ap0.maclist='02:00:00:00:00:09'\n");
    // OpenWrt has no 'disable'
    assert!(op(&r, FILTER).is_some_and(Op::is_del) && op(&r, LIST).is_some_and(Op::is_del));
    // deny two MACs
    let r = acl_plan(DENY_TWO, "");
    assert_eq!(value(&r, FILTER), "deny");
    assert_eq!(op(&r, LIST).unwrap().values(), ["02:00:00:00:00:09", "02:00:00:00:00:0a"]);
    // already applied (one MAC, as uci show prints it): no ops
    let r = acl_plan(ALLOW_ONE, "wireless.ap0.macfilter='allow'\nwireless.ap0.maclist='02:00:00:00:00:09'\n");
    assert_eq!(op(&r, LIST), None);
    // nobody is allowed: the old list goes
    let r = acl_plan("macacl.1.acl.policy=allow\n", "wireless.ap0.maclist='02:00:00:00:00:09'\n");
    assert_eq!(op(&r, LIST), Some(&Op::set(LIST, "", "02:00:00:00:00:09")));
}

// `Plan::acls` holds the wanted MAC filter of every planned WLAN section,
// changed or not (openwrt's live_acl decides from it).
#[test]
fn acls_of_the_plan() {
    let acl = |policy, macs: &[&str]| {
        vec![ACL { section: "ap0".into(), policy, macs: macs.iter().map(ToString::to_string).collect() }]
    };
    let applied = "wireless.ap0.macfilter='allow'\nwireless.ap0.maclist='02:00:00:00:00:09'\n";
    for (name, c, u, want) in [
        ("deny two", DENY_TWO, "", acl(Policy::Deny, &["02:00:00:00:00:09", "02:00:00:00:00:0a"])),
        (
            "empty deny is no filter",
            "macacl.1.acl.policy=deny\n",
            "wireless.ap0.macfilter='deny'\nwireless.ap0.maclist='02:00:00:00:00:09'\n",
            acl(Policy::None, &[]),
        ),
        ("allow, already applied", ALLOW_ONE, applied, acl(Policy::Allow, &["02:00:00:00:00:09"])),
        ("filter off", "macacl.status=disabled\n", "", acl(Policy::None, &[])),
        ("macfile section is left out", DENY_TWO, "wireless.ap0.macfile='/etc/macs'\n", vec![]),
    ] {
        assert_eq!(acl_plan(c, u).acls, want, "{name}");
    }
}

#[test]
fn countries() {
    for (per, global, want) in [
        ("840", "", Some("US")),
        ("", "528", Some("NL")),
        ("724", "840", Some("ES")),
        ("392", "", Some("JP")),
        ("056", "", Some("BE")),
        ("36", "", Some("AU")),
        ("4", "", Some("AF")),
        ("894", "", Some("ZM")),
        ("+4", "", None),
        ("9999", "", None),
        ("99999", "", None),
        ("", "", None),
        ("0", "", None),
    ] {
        assert_eq!(country_code(per, global).0, want, "{per:?} {global:?}");
    }
    let known = (0..1000).filter(|n| country_alpha2(&n.to_string()).is_some()).count();
    assert!(known >= 240, "country table has only {known} entries");
    // an unknown code leaves the country alone and says so
    let r = plan_text(&CFG.replace("countrycode=840", "countrycode=9999"), CUR, &none());
    assert!(!r.ops.iter().any(|op| op.key.ends_with(".country")), "{}", lines(&r.ops));
    assert!(has_note(&r, "unknown country code \"9999\""), "{:?}", r.notes);
}

// A security type that is not built (WPA-Enterprise, OWE) must never come up
// as WPA2-PSK: an existing interface is switched off, a new one is not made.
#[test]
fn unsupported_security() {
    for mgmt in ["WPA-EAP", "OWE", "WPA-EAP-SUITE-B-192"] {
        let c = CFG.replacen("aaa.1.wpa.key.1.mgmt=SAE", &format!("aaa.1.wpa.key.1.mgmt={mgmt}"), 1)
            + &format!("aaa.4.ssid=corp\naaa.4.wpa=2\naaa.4.wpa.key.1.mgmt={mgmt}\nwireless.4.ssid=corp\nwireless.4.parent=wifi1\nwireless.4.usage=user\n");
        let r = plan_text(&c, CUR, &none());
        let ap0: Vec<&Op> = r.ops.iter().filter(|op| op.key.starts_with("wireless.ap0.")).collect();
        assert_eq!(ap0, [&Op::set("wireless.ap0.disabled", "1", "")], "{mgmt}");
        let created = r.ops.iter().find(|op| op.value() == "wifi-iface" && !op.key.contains("radio0_2"));
        assert_eq!(created, None, "{mgmt}: interface created");
        let notes = r.notes.iter().filter(|n| n.contains("] is not supported")).count();
        assert_eq!(notes, 2, "{mgmt}: {:?}", r.notes);
    }
    // WEP and Enhanced Open arrive without wpa rows: never an open network
    for c in [
        map([("aaa.1.security", "wep64")]),
        map([("aaa.1.security", "aes128")]),
        map([("aaa.1.wpa3.support", "enabled"), ("aaa.1.wpa3.transition", "enabled")]),
        map([("aaa.1.wpa.key.1.mgmt", "OWE")]),
        map([("aaa.1.security", "open"), ("aaa.1.wpa.key.1.mgmt", "OWE")]),
        map([("aaa.1.owe_devname", "ath3")]),
        map([("aaa.1.owe_transition_ifname", "ath3")]),
        map([("aaa.1.wpa.key.1.mgmt", "SAE")]),
        map([("aaa.1.radius.macacl.status", "enabled")]),
    ] {
        let (enc, note) = enc(&c);
        assert!(enc.is_empty() && !note.is_empty(), "{c:?}: {enc} {note}");
    }
    for c in [
        map([]),
        map([("aaa.1.security", "none")]),
        map([("aaa.1.wpa3.support", "disabled")]),
        map([("aaa.1.wpa.key.1.mgmt", "NONE")]),
        map([("aaa.1.radius.macacl.status", "disabled")]),
    ] {
        assert_eq!(enc(&c).0, "none", "{c:?}");
    }
    // no key mgmt listed but a passphrase: still WPA2-PSK, as before
    assert_eq!(enc(&map([("aaa.1.wpa", "2"), ("aaa.1.wpa.psk", "x")])).0, "psk2+ccmp");
}

#[test]
fn tx_power_modes() {
    // radio0 (wifi0) currently has txpower 23 in CUR
    // drop the base cfg's own radio.1.txpower line
    let base = CFG.replacen("radio.1.txpower=23\n", "", 1);
    let range = Some((6, 20));
    for (name, lines, limits, want, note) in [
        ("medium", "mode=medium\nradio.1.txpower=auto", range, "13", false),
        ("low", "mode=low\nradio.1.txpower=auto", range, "6", false),
        ("odd range", "mode=medium", Some((7, 26)), "16", false),
        ("as on an AC Pro", "mode=medium", Some((0, 22)), "14", false),
        ("low uses min", "mode=low\nradio.1.txpower=auto", Some((10, 20)), "10", false),
        ("zero minimum", "mode=low\nradio.1.txpower=auto", Some((0, 22)), "6", false),
        ("weak radio", "mode=low\nradio.1.txpower=auto", Some((0, 4)), "4", false),
        ("custom", "mode=custom\nradio.1.txpower=10", range, "10", false),
        ("high", "mode=high\nradio.1.txpower=auto", range, "", false),
        ("auto", "mode=auto\nradio.1.txpower=auto", range, "", false),
        ("no mode, auto", "radio.1.txpower=auto", range, "", false),
        ("legacy numeric", "radio.1.txpower=12", range, "12", false),
        ("stale numeric ignored in medium", "mode=medium\nradio.1.txpower=23", range, "13", false),
        ("medium, unknown max: maximum + note", "mode=medium\nradio.1.txpower=auto", None, "", true),
    ] {
        let c = format!("{base}{}\n", lines.replace("mode=", "radio.1.txpower_mode="));
        let tx_power = limits.into_iter().map(|l| ("wifi0".to_string(), l)).collect();
        let r = plan_text(&c, CUR, &Features { tx_power, ..none() });
        let op = op(&r, "wireless.radio0.txpower").unwrap();
        assert_eq!((op.value(), op.is_del()), (want, want.is_empty()), "{name}");
        assert_eq!(has_note(&r, "txpower"), note, "{name}: {:?}", r.notes);
    }
}

const FT_KEY: &str = "00112233445566778899aabbccddeeff";
const FT_OPTIONS: [&str; 5] = ["mobility_domain", "pmk_r1_push", "ft_psk_generate_local", "r0kh", "r1kh"];

#[test]
fn fast_roaming() {
    let ft = format!("{CFG}aaa.1.ft.status=enabled\naaa.1.iapp_key={}\n", FT_KEY.to_uppercase());
    let domain = mobility_domain("home");
    let relay = Features { r: true, ft_relay: true, ..none() };
    let no_relay = Features { r: true, ..none() };
    let find = |r: &Plan, opt: &str| op(r, &format!("wireless.ap0.{opt}")).cloned();
    // with the relay: the UniFi's mobility domain, pulled keys, the wildcard
    // key holders with the controller's key
    let r = plan_text(&ft, CUR, &relay);
    for (opt, want) in [
        ("ieee80211r", "1"),
        ("mobility_domain", &domain),
        ("pmk_r1_push", "1"),
        ("ft_psk_generate_local", "0"),
    ] {
        assert_eq!(find(&r, opt).unwrap().value(), want, "{opt}");
    }
    let holders = [
        ("r0kh", format!("ff:ff:ff:ff:ff:ff,*,{FT_KEY}")),
        ("r1kh", format!("00:00:00:00:00:00,00:00:00:00:00:00,{FT_KEY}")),
    ];
    let mut after = format!("{CUR}wireless.ap0.ieee80211r='1'\nwireless.ap0.mobility_domain='{domain}'\nwireless.ap0.pmk_r1_push='1'\nwireless.ap0.ft_psk_generate_local='0'\n");
    for (opt, want) in holders {
        let op = find(&r, opt).unwrap();
        assert!(op.values() == [want.as_str()] && op.secret, "{opt}: {op:?}");
        assert!(!op.to_string().contains(FT_KEY), "the key shows in the plan: {op}");
        after = format!("{after}wireless.ap0.{opt}='{want}'\n");
    }
    // applied: nothing left to do
    let r = plan_text(&ft, &after, &relay);
    for opt in FT_OPTIONS {
        assert_eq!(find(&r, opt), None, "already applied");
    }
    // the relay is gone (or fast roaming switched off): back to OpenWrt's
    // defaults, with a note in the first case
    for (name, c, f, note) in [
        ("no relay", ft.clone(), &no_relay, true),
        ("fast roaming off", format!("{CFG}aaa.1.iapp_key={FT_KEY}\n"), &relay, false),
        ("no key sent", format!("{CFG}aaa.1.ft.status=enabled\n"), &relay, false),
    ] {
        let r = plan_text(&c, &after, f);
        for opt in FT_OPTIONS {
            assert!(find(&r, opt).is_some_and(|op| op.is_del()), "{name}: {opt} not deleted");
        }
        assert_eq!(has_note(&r, "kmod-veth"), note, "{name}: {:?}", r.notes);
    }
    // a fresh AP without the relay: nothing about FT keys is written
    let r = plan_text(&ft, CUR, &no_relay);
    for opt in FT_OPTIONS {
        assert_eq!(find(&r, opt), None, "no relay, fresh AP");
    }
    // SHA-1("salt" + "example" + 25 zero bytes) starts 56 a5
    assert_eq!(mobility_domain("example"), "56a5");
}

#[test]
fn fast_roaming_with_split_options() {
    let c = parse_cfg(&format!("{CFG}aaa.1.ft.status=enabled\naaa.1.iapp_key={FT_KEY}\n"));
    let (no, lack) = (BTreeSet::new, || set(["home"]));
    for (name, no_ft_psk, no_ft_sae, off) in [
        ("no peer limit", no(), no(), false),
        ("other SSID", set(["other"]), no(), false),
        ("no FT-PSK", lack(), no(), true),
        ("no FT-SAE", no(), lack(), true),
        ("neither", lack(), lack(), true),
    ] {
        let mut u = parse_uci(CUR);
        put(
            &mut u,
            [
                ("wireless.ap0.ieee80211r", "1"),
                ("wireless.ap0.mobility_domain", &mobility_domain("home")),
                ("wireless.ap0.r0kh", "old"),
                ("wireless.ap0.r1kh", "old"),
            ],
        );
        let f = Features { r: true, ft_relay: true, split_bss_options: true, no_ft_psk, no_ft_sae, ..none() };
        let r = replan(&c, &mut u, &f);
        let get = |opt: &str| u.get(&format!("wireless.ap0.{opt}")).map(String::as_str);
        assert_eq!(get("ieee80211r"), Some(bool_str(!off)), "{name}");
        assert_eq!(get("encryption"), Some("sae-mixed"), "{name}");
        assert_ne!(get("disabled"), Some("1"), "{name}");
        for opt in ["mobility_domain", "r0kh", "r1kh"] {
            assert_eq!(get(opt).is_none(), off, "{name}: {opt}");
        }
        assert_eq!(has_note(&r, "fast roaming left off"), off, "{name}: {:?}", r.notes);
    }
}

#[test]
fn fast_roaming_siblings() {
    let c = format!("{CFG}aaa.1.ft.status=enabled\naaa.1.iapp_key={FT_KEY}\n");
    let relay = || Features { r: true, ft_relay: true, ..none() };
    for (name, f, want) in [
        ("nothing known", relay(), "SAE FT-SAE WPA-PSK FT-PSK"),
        ("no FT-PSK", Features { no_ft_psk: set(["home"]), ..relay() }, "SAE FT-SAE WPA-PSK"),
        ("no FT-SAE", Features { no_ft_sae: set(["home"]), ..relay() }, "SAE WPA-PSK FT-PSK"),
        ("another SSID", Features { no_ft_psk: set(["other"]), ..relay() }, "SAE FT-SAE WPA-PSK FT-PSK"),
        (
            "no relay: own domain, all",
            Features { no_ft_psk: set(["home"]), ft_relay: false, ..relay() },
            "SAE FT-SAE WPA-PSK FT-PSK",
        ),
    ] {
        let r = plan_text(&c, CUR, &f);
        let opts = op(&r, "wireless.ap0.hostapd_bss_options").unwrap().values();
        assert_eq!(opts, [format!("wpa_key_mgmt={want}")], "{name}");
    }
}

// The controller's UI has no 802.11k switch: -force-11k turns it on for a WLAN
// the controller sends as disabled, only on a hostapd that has it.
#[test]
fn forced_11k() {
    for (name, status, k, force11k, want) in [
        ("off by default", "aaa.1.11k.status=disabled\n", true, false, ""),
        ("absent", "", true, false, ""),
        ("forced", "aaa.1.11k.status=disabled\n", true, true, "1"),
        ("forced, no hostapd", "aaa.1.11k.status=disabled\n", false, true, ""),
        ("controller enabled", "aaa.1.11k.status=enabled\n", true, false, "1"),
    ] {
        let r = plan_text(&format!("{CFG}{status}"), CUR, &Features { k, force11k, ..none() });
        assert_eq!(value(&r, "wireless.ap0.ieee80211k"), want, "{name}");
    }
}

// The shell Wi-Fi scripts cut a hostapd_bss_options entry at every space, and
// hostapd refuses a config with the leftover word as a line.
#[test]
fn split_bss_options() {
    const AP0: &str = "wireless.ap0.hostapd_bss_options";
    const PLAIN: &str = "wireless.unifi_radio0_2.hostapd_bss_options";
    const MIXED: &str = "wpa_key_mgmt=SAE WPA-PSK";
    // want: the op on the mixed WLAN, None or the entry ("" = deleted)
    for (name, split, ft, stale, want) in [
        ("whole entries, mixed", false, false, "", Some(MIXED)),
        ("whole entries, 802.11r", false, true, "", Some("wpa_key_mgmt=SAE FT-SAE WPA-PSK FT-PSK")),
        ("split, mixed", true, false, "", None),
        ("split, mixed with 802.11r", true, true, "", None),
        ("split, an entry from an older version is removed", true, false, MIXED, Some("")),
    ] {
        let mut c = parse_cfg(CFG);
        if ft {
            put(&mut c, [("aaa.1.ft.status", "enabled")]);
        }
        let mut u = parse_uci(CUR);
        if !stale.is_empty() {
            put(&mut u, [(AP0, stale)]);
        }
        let r = plan(&c, &u, &Features { r: true, split_bss_options: split, ..none() });
        let got = |key| op(&r, key).map(|op| (op.values().join("|"), op.is_del()));
        assert_eq!(got(AP0), want.map(|w| (w.to_string(), w.is_empty())), "{name}");
        assert_eq!(got(PLAIN), Some(("wpa_key_mgmt=WPA-PSK".into(), false)), "{name}");
        let note = r.notes.iter().any(|n| n.starts_with("ap0: key management left to OpenWrt"));
        assert_eq!(note, split, "{name}: {:?}", r.notes);
    }
}

// The log shows that a secret changes, never anything worked out from it.
#[test]
fn secrets_in_the_plan_text() {
    const KEY: &str = "wireless.ap0.key";
    for (op, want) in [
        (
            Op::set(KEY, "correct horse", "battery staple"),
            "uci set wireless.ap0.key=<secret>   (was <secret>)",
        ),
        (Op::set(KEY, "correct horse", ""), "uci set wireless.ap0.key=<secret>   (new)"),
        (Op::del(KEY, "battery staple"), "uci delete wireless.ap0.key   (was <secret>)"),
        (
            Op::list(KEY, vec!["correct".into(), "horse".into()], "battery staple"),
            "uci set list wireless.ap0.key=<hidden>   (2 value(s))",
        ),
    ] {
        assert_eq!(op.secret().to_string(), want);
    }
}

// hostapd_bss_options can hold any hostapd option that root put there, also a
// RADIUS secret. The log names the change and not the old value.
#[test]
fn old_bss_options_are_hidden() {
    const KEY: &str = "wireless.w.hostapd_bss_options";
    const OLD: &str = "auth_server_shared_secret=topsecret";
    let list = |key, v: &str, old| Op::list(key, vec![v.into()], old);
    for (op, want) in [
        (Op::del(KEY, OLD), "uci delete wireless.w.hostapd_bss_options   (was '<hidden>')"),
        (
            list(KEY, "wpa_key_mgmt=SAE", OLD),
            r#"uci set list wireless.w.hostapd_bss_options=["wpa_key_mgmt=SAE"]   (was "<hidden>")"#,
        ),
        (
            list(KEY, "wpa_key_mgmt=SAE", ""),
            r#"uci set list wireless.w.hostapd_bss_options=["wpa_key_mgmt=SAE"]   (was "")"#,
        ),
        (Op::set("wireless.w.ssid", "b", "a"), "uci set wireless.w.ssid='b'   (was 'a')"),
        (list("wireless.w.maclist", "b", "a"), r#"uci set list wireless.w.maclist=["b"]   (was "a")"#),
    ] {
        assert_eq!(op.to_string(), want);
        assert_ne!(op.old, "<hidden>", "the change itself lost its old value");
    }
}

#[test]
fn radio_switch() {
    let mut f = Features {
        phys: Some(map([("wifi0", "2g"), ("wifi1", "5g")])),
        sections: map([("wifi0", "radio0"), ("wifi1", "radio1")]),
        ..none()
    };
    let mut c = parse_cfg(&format!("{CFG}radio.1.status=disabled\nradio.2.status=enabled\nradio.3.phyname=x;reboot\nradio.3.status=disabled\n"));
    let mut u = parse_uci(CUR);
    let r = replan(&c, &mut u, &f);
    assert_eq!(r.enabled_radios, ["radio1"]);
    assert!(!r.ops.iter().any(|op| op.key.contains("reboot")));
    let state =
        |u: &UCI| ["uow_disabled", "disabled"].map(|o| u.s(&format!("wireless.radio0.{o}")).to_string());
    assert_eq!(state(&u), ["1", "1"], "missing switch or marker");
    put(&mut c, [("radio.1.status", "enabled")]);
    replan(&c, &mut u, &f);
    assert_eq!(state(&u), ["", "0"], "radio still disabled");
    put(&mut c, [("radio.1.status", "disabled")]);
    f.phys = Some(map([("wifi0", "5g")]));
    f.sections = map([("wifi0", "radio1")]);
    let r = plan(&c, &u, &f);
    assert!(r.no_radios && r.ops.is_empty(), "switched off the last radio on an incomplete reading");
    c.remove("radio.2.status");
    let r = plan(&c, &u, &f);
    assert!(r.no_radios && r.ops.is_empty(), "omitted status should mean enabled");
}

#[test]
fn apostrophes() {
    const LIST: &str = r"'a'\''b' 'c'";
    let u = parse_uci(&format!(
        r"ssid='Test'\''s Wi-Fi'
value=''\''x'\'''\''y'\'''
literal='\$(echo test);#'
one='
list={LIST}"
    ));
    assert_eq!((u.s("ssid"), u.s("value"), u.s("list")), ("Test's Wi-Fi", "'x''y'", LIST));
    assert_eq!((u.s("literal"), u.s("one")), (r"\$(echo test);#", "'"));
    let before = plan_text(CFG, CUR, &none());
    let settings = CFG.replace("home", "Test's Wi-Fi").replace("s3cret-pass", "test's phrase");
    let show = CUR.replace("home", r"Test'\''s Wi-Fi").replace("s3cret-pass", r"test'\''s phrase");
    let after = plan_text(&settings, &show, &none());
    assert_eq!(before.ops, after.ops, "quoted SSID or key changed a matching plan");
}

#[test]
fn required_aps() {
    let mut c = parse_cfg(
        "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.2.phyname=wifi1\nradio.2.ieee_mode=11naht80
mesh.status=enabled\nmesh.version=3\nmesh.essid=vwire-0123456789abcdef
wireless.7.ssid=vwire-0123456789abcdef\nwireless.7.parent=wifi1\nwireless.7.devname=vwireap7\nwireless.7.usage=downlink\nwireless.7.vwire=enabled\naaa.7.ssid=vwire-0123456789abcdef\naaa.7.wpa=2\naaa.7.wpa.key.1.mgmt=WPA-PSK\naaa.7.wpa.psk=mesh-passphrase
wireless.3.ssid=home\nwireless.3.parent=wifi1\nwireless.3.devname=wifi1ap3\naaa.3.wpa=2\naaa.3.wpa.key.1.mgmt=WPA-PSK\naaa.3.wpa.psk=home-passphrase
wireless.4.usage=uplink\nwireless.4.parent=wifi1\nwireless.4.devname=vwire4\nwireless.4.ssid=Uplink\nwireless.4.vwire=enabled",
    );
    let mut u = test_uci();
    let f = Features { mesh_down: "dd00".into(), ..none() };
    let r = replan(&c, &mut u, &f);
    assert_eq!(u.s("wireless.unifi_meshdown"), "wifi-iface");
    let aps: Vec<&String> = r.required_aps.keys().collect();
    assert_eq!(aps, ["unifi_radio1_3"], "only the user WLAN should be required");
    assert_eq!(r.required_aps["unifi_radio1_3"].device, "radio1");
    assert_eq!(plan(&c, &u, &f).required_aps, r.required_aps, "an unchanged WLAN counts too");
    for key in ["radio.2.status", "wireless.3.status", "aaa.3.status"] {
        put(&mut c, [(key, "disabled")]);
        assert_eq!(plan(&c, &u, &f).required_aps, BTreeMap::new(), "{key}");
        put(&mut c, [(key, "enabled")]);
    }
    // An Enhanced Open pair is one UCI section.
    let c = parse_cfg(OWE_PAIR);
    let r = plan(&c, &parse_uci(CUR), &Features { owe: true, owe_transition: true, ..none() });
    let aps: Vec<(&str, &str)> =
        r.required_aps.iter().map(|(s, ap)| (s.as_str(), ap.ssid.as_str())).collect();
    assert_eq!(aps, [("ap0", "home")]);
    let r = plan(&c, &parse_uci(CUR), &none());
    assert_eq!(r.required_aps, BTreeMap::new(), "unsupported Enhanced Open pair must stay off");
}

const OWE_PAIR: &str = "radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
aaa.1.security=open
aaa.1.devname=vap1
aaa.1.owe_devname=vap2
wireless.1.parent=wifi0
wireless.1.ssid=home
wireless.1.devname=vap1
aaa.2.devname=vap2
aaa.2.owe_devname=vap1
aaa.2.wpa.key.1.mgmt=OWE
wireless.2.devname=vap2
wireless.2.hide_ssid=true
wireless.2.parent=wifi0
wireless.2.ssid=home
";

#[test]
fn key_managements() {
    const A: &str = "aaa.1.";
    let mixed = map([("aaa.1.wpa.key.1.mgmt", "SAE"), ("aaa.1.wpa3.transition", "enabled")]);
    let all = NoFT::default();
    assert_eq!(key_mgmt(&mixed, A, "sae-mixed", false, all), "SAE WPA-PSK");
    assert_eq!(key_mgmt(&mixed, A, "sae-mixed", true, all), "SAE FT-SAE WPA-PSK FT-PSK");
    let no_ft_psk = NoFT { psk: true, sae: false };
    assert_eq!(key_mgmt(&mixed, A, "sae-mixed", true, no_ft_psk), "SAE FT-SAE WPA-PSK");
    let wpa2 = map([("aaa.1.wpa.key.1.mgmt", "WPA-PSK")]);
    assert_eq!(key_mgmt(&wpa2, A, "psk2+ccmp", false, all), "WPA-PSK");
    assert_eq!(key_mgmt(&Cfg::new(), A, "none", false, all), "");
}

// Input that no controller and no AP sends.
#[test]
fn odd_input() {
    let u = parse_uci("network.x=wifi-device\nnetwork.x.band=2g\nwireless.=wifi-device\nwireless..band=5g");
    assert_eq!(ap_radios(&u), [("5g", "")].into());
    let u = parse_uci("network.z=wifi-iface\nnetwork.z.mode=ap\nnetwork.z.ssid=a\nnetwork.z.device=r");
    assert_eq!(find_iface(&u, "r", "a", true), "network.z");
    assert_eq!(lower("0A:İΣ"), "0a:iσ");
}

// Numbers in the order of their value, and only of whole parts of the key.
#[test]
fn numbered_entries() {
    let c =
        parse_cfg("a.10.x=\na.2.x=\na.2.y=\na.02x.y=\na.b.x=\na.3=\naa.1.x=\na.1.2.x=\n# a.4.x=1\n a.5.x =1");
    assert_eq!(indices(&c, "a"), ["1", "2", "5", "10"]);
    assert_eq!(indices(&c, "a.1"), ["2"]);
}
