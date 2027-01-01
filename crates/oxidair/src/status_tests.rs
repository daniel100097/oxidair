// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::doctor::tests::{tree, Ap, TEST_KEY};
use serde_json::{json, Value};

/// One WLAN per radio name and index, with more keys for it.
fn cfg(wlans: &[(&str, &str, &str)]) -> String {
    let mut c = String::from(
        "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.1.channel=6\n\
         radio.2.phyname=wifi1\nradio.2.ieee_mode=11acvht80\nradio.2.channel=36\n",
    );
    for (i, (ssid, radio, more)) in (1..).zip(wlans) {
        for line in [
            format!("wireless.{i}.parent={radio}"),
            format!("wireless.{i}.devname={radio}ap{i}"),
            format!("wireless.{i}.ssid={ssid}"),
            format!("aaa.{i}.devname={radio}ap{i}"),
            format!("aaa.{i}.ssid={ssid}"),
        ] {
            c += &(line + "\n");
        }
        for line in more.split_whitespace() {
            c += &line.replacen("a.", &format!("aaa.{i}."), 1);
            c.push('\n');
        }
    }
    c
}

const PSK: &str = "a.wpa=2 a.wpa.key.1.mgmt=WPA-PSK a.wpa.psk=hunter2hunter2";
const VLAN: &str = "bridge.2.devname=br0.20\nbridge.2.port.1.devname=wifi0ap1\n";

fn ap(settings: &str) -> Ap {
    let mut a = Ap::new();
    a.policy = "wireless.radio0=wifi-device\nwireless.radio0.band='2g'\n\
                wireless.radio1=wifi-device\nwireless.radio1.band='5g'\n\
                network.lan=interface\nnetwork.lan.device='br-lan'\n\
                network.br=device\nnetwork.br.name='br-lan'\nnetwork.br.ports='lan1'\n"
        .into();
    a.state.system_cfg_n = i64::try_from(settings.len()).unwrap();
    a.write_state();
    fs::write(a.dir.join("system_cfg.txt"), settings).unwrap();
    a
}

fn show(a: &mut Ap, contact: Option<(i64, i64)>, quick: bool) -> Value {
    let client = Arc::new(a.client().once());
    let (printed, s) = a.with_doctor(&client, |d| status(d, &client, contact, quick));
    assert!(!quick || printed.is_empty());
    serde_json::to_value(s).unwrap()
}

fn full(a: &mut Ap) -> Value {
    show(a, Some((3, 10)), false)
}

/// The states on the radios and the first thing that is left out.
fn wlan<'a>(v: &'a Value, ssid: &str) -> &'a Value {
    let all = v["look"]["wlans"].as_array().unwrap();
    all.iter().find(|w| w["ssid"] == ssid).unwrap_or_else(|| panic!("no {ssid} in {all:?}"))
}

fn feature<'a>(v: &'a Value, name: &str) -> &'a Value {
    let all = v["look"]["features"].as_array().unwrap();
    all.iter().find(|w| w["name"] == name).unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn a_healthy_router() {
    let mut a = ap(&cfg(&[("Home", "wifi0", PSK), ("Home", "wifi1", PSK)]));
    a.save = false;
    let before = tree(&a.dir);
    let v = full(&mut a);
    assert_eq!(before, tree(&a.dir), "it only reads");
    assert_eq!(
        (&v["enabled"], &v["running"], &v["look_only"], &v["adoption"], &v["settings"]["state"]),
        (&json!(true), &json!(true), &json!(false), &json!("yes"), &json!("confirmed"))
    );
    assert_eq!(
        v["controller"],
        json!({"url": "http://192.0.2.1:8080/inform", "connected": true, "contact": 3})
    );
    assert_eq!(v["model"]["code"], "U7PG2");
    assert_eq!(v["models"].as_array().unwrap().len(), models::all().len());
    let look = &v["look"];
    assert_eq!(
        (&look["problem"], &look["no_wlans"], &look["name"]),
        (&json!(""), &json!(""), &json!("Test AP"))
    );
    assert_eq!(look["radios"].as_array().unwrap().len(), 2);
    let home = wlan(&v, "Home");
    assert_eq!(look["wlans"].as_array().unwrap().len(), 1, "one line for both bands");
    assert_eq!(home["radios"][0], json!({"band": "2.4 GHz", "state": "waiting"}));
    assert_eq!(home["left_out"], json!([]));
    assert!(look["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "controller" && c["result"] == "OK"));
    assert_eq!(feature(&v, "Guest Wi-Fi")["state"], "works");
    assert_eq!(feature(&v, "Firmware updates from UniFi")["state"], "never");
    let states = look["features"].as_array().unwrap().iter().map(|f| f["state"].as_str().unwrap());
    let mut order: Vec<_> = states.collect();
    order.dedup();
    assert_eq!(order, ["limited", "off", "works", "never"]);
}

#[test]
fn each_script_once() {
    let mut a = ap(&cfg(&[("Home", "wifi0", PSK)]));
    full(&mut a);
    let mut ran = a.ran.lock().unwrap().clone();
    let n = ran.len();
    ran.sort();
    ran.dedup();
    assert_eq!((n, ran.len()), (7, 7));
    a.ran.lock().unwrap().clear();
    a.dialled.clear();
    let v = show(&mut a, None, true);
    assert!(v.get("look").is_none());
    assert_eq!(*a.ran.lock().unwrap(), ["uci show oxidair"]);
    assert_eq!(a.dialled, []);
}

#[test]
fn no_secrets() {
    let mut a = ap(&cfg(&[("Home", "wifi0", PSK), ("Work", "wifi1", "a.wpa=2 a.wpa.key.1.mgmt=WPA-EAP a.wpa.1.pairwise=CCMP a.radius.auth.1.ip=192.0.2.9 a.radius.auth.1.port=1812 a.radius.auth.1.secret=hunter2radius")]));
    a.state.inform_url = "http://user:hunter2@192.0.2.1:8080/inform?token=hunter2#hunter2".into();
    a.state.mgmt_cfg = "authkey=hunter2".into();
    a.state.guest_token = "hunter2token".into();
    a.state.hash_id = "hunter2hash".into();
    a.policy += "wireless.w=wifi-iface\nwireless.w.device='radio0'\nwireless.w.mode='ap'\n\
                 wireless.w.ssid='Home'\nwireless.w.key='hunter2old'\n";
    for quick in [true, false] {
        let text = show(&mut a, None, quick).to_string();
        assert!(!text.contains("hunter2") && !text.contains(TEST_KEY), "{text}");
        assert!(text.contains("http://192.0.2.1:8080/inform"));
    }
}

// The name of a network is somebody else's text. It arrives as it is, and it
// cannot say what is wrong with its network.
#[test]
fn hostile_names() {
    let names = [
        r#"<img src=x onerror=alert(1)>"#,
        r#""}],"features":[],"x":"#,
        "x on radio0): fast roaming: lacks it 802.11r",
        "</script><script>alert(1)</script>",
        "$(reboot)'`\\",
    ];
    let wlans: Vec<_> = names.iter().map(|n| (*n, "wifi0", PSK)).collect();
    let mut a = ap(&cfg(&wlans));
    let v = full(&mut a);
    let text: Value = serde_json::from_str(&v.to_string()).unwrap();
    for n in names {
        assert_eq!(wlan(&text, n)["left_out"], json!([]), "{n}");
    }
    assert_eq!(v["look"]["wlans"].as_array().unwrap().len(), names.len());
}

#[test]
fn what_is_left_out() {
    let wpa3 = "a.wpa=2 a.wpa.key.1.mgmt=SAE a.wpa.psk=hunter2hunter2";
    let eap = "a.wpa=2 a.wpa.key.1.mgmt=WPA-EAP a.wpa.1.pairwise=CCMP";
    let ppsk = format!("{PSK} a.wpa.psk_file.status=enabled a.wpa.psk_file.1.psk=hunter2hunter3");
    // the settings of the WLAN, a word of the router, then what, why and help
    for (more, change, what, why, fix) in [
        ("a.security=wep64", "", "Not on the air", "WEP", "WPA2"),
        (eap, "radius\n", "Not on the air", "WPA-Enterprise", "hostapd"),
        (eap, "", "Not on the air", "the way UniFi asks", "password"),
        ("a.wpa.key.1.mgmt=OWE", "", "Not on the air", "Enhanced Open", "wpad-mbedtls"),
        ("a.radius.macacl.status=enabled", "", "Not on the air", "no password", "password"),
        (
            &format!("{wpa3} a.ft.status=enabled"),
            "11r\n",
            "Without fast roaming",
            "works all the same",
            "hostapd",
        ),
        (&format!("{wpa3} a.11k.status=enabled"), "11k\n", "neighbours", "works all the same", "hostapd"),
        (
            &format!("{wpa3} a.bss_transition=enabled"),
            "11v\n",
            "roaming hints",
            "works all the same",
            "hostapd",
        ),
        (
            &format!("{PSK} a.radius.macacl.status=enabled"),
            "",
            "check of single devices",
            "gets in",
            "password",
        ),
        (&ppsk, "", "Not on the air", "private passwords", "one password"),
        ("a.wpa=2 a.wpa.key.1.mgmt=NEW", "", "Not on the air", "never uses a weaker one", ""),
    ] {
        let mut a = ap(&cfg(&[("Test", "wifi0", more)]));
        if !change.is_empty() {
            a.features = a.features.replace(change, "");
            a.setup += "wpad wpad-basic-mbedtls\n";
        }
        let v = full(&mut a);
        let left = &wlan(&v, "Test")["left_out"];
        assert_eq!(left.as_array().unwrap().len(), 1, "{more}: {left}");
        for (key, part) in [("what", what), ("why", why), ("fix", fix)] {
            assert!(left[0][key].as_str().unwrap().contains(part), "{more}, {key}: {left}");
        }
        assert_ne!(left[0]["detail"], "");
        let off = what == "Not on the air";
        assert_eq!(wlan(&v, "Test")["radios"][0]["state"] == "left_out", off, "{more}");
    }
}

#[test]
fn packages_and_radios() {
    let settings = cfg(&[("Cafe", "wifi0", &format!("{PSK} a.is_guest=true")), ("Lab", "wifi7", PSK)]);
    let mut a = ap(&(settings + VLAN + "redirector.status=enabled\n"));
    a.setup = a.setup.replace("have veth\n", "").replace("have hostapd_cli\n", "");
    let v = full(&mut a);
    let cafe = wlan(&v, "Cafe");
    assert_eq!((&cafe["vlan"], &cafe["guest"], &cafe["portal"]), (&json!("20"), &json!(true), &json!(true)));
    let lab = wlan(&v, "Lab");
    assert_eq!(lab["radios"][0], json!({"band": "", "state": "left_out"}));
    assert!(lab["left_out"][0]["why"].as_str().unwrap().contains("does not have"));
    assert!(feature(&v, "Fast roaming (802.11r)")["fix"].as_str().unwrap().contains("kmod-veth"));
    assert_eq!(feature(&v, "Blocking a device")["state"], "limited");

    a.bridge = String::new();
    let v = full(&mut a);
    assert_eq!(feature(&v, "Guest Wi-Fi")["state"], "no");
    assert!(feature(&v, "Separate networks (VLAN)")["fix"].as_str().unwrap().contains("kmod-nft-bridge"));
}

#[test]
fn on_the_air() {
    let list = [("Home", "wifi0", PSK), ("Away", "wifi0", "a.status=disabled")];
    let mut a = ap(&cfg(&list));
    a.collect = a.collect.replacen("=== lan", "=== iwinfo\n=== lan", 1);
    let states = |v: &Value| {
        [&wlan(v, "Home")["radios"][0]["state"], &wlan(v, "Away")["radios"][0]["state"]].map(Value::clone)
    };
    assert_eq!(states(&full(&mut a)), ["waiting", "off"]);
    a.set("apply='0'");
    let v = full(&mut a);
    assert_eq!(states(&v), ["look_only", "off"]);
    assert_eq!((&v["settings"]["state"], &v["look_only"]), (&json!("look_only"), &json!(true)));
    assert!(v["look"]["changes"].as_u64().unwrap() > 0);
    assert_eq!(feature(&v, "Wi-Fi settings from UniFi")["state"], "off");
}

#[test]
fn settings_on_the_way() {
    let mut s = State { adopted: true, ..State::default() };
    assert_eq!(settings(&s, true).state, "none");
    s.system_cfg_n = 9;
    assert_eq!(settings(&s, true).state, "confirmed");
    assert_eq!(settings(&s, false).state, "look_only");
    (s.rolled_back, s.retry_on_start, s.rollback_at) = (true, true, 1770000000);
    s.rollback_reason = RollbackReason::Interrupted;
    assert_eq!(settings(&s, true), Settings { state: "progress", why: "", at: 1770000000, again: true });
    s.rollback_reason = RollbackReason::WiFi;
    s.retry_on_start = false;
    let back = settings(&s, true);
    assert_eq!((back.state, back.again), ("back", false));
    assert!(back.why.contains("did not start"));
}

#[test]
fn the_last_answer() {
    assert_eq!(parse_contact("100 10\n", 103), Some((3, 10)));
    for (text, now) in [("", 9), ("100", 103), ("x 10", 103), ("100 10", 99), ("-9223372036854775808 1", 9)] {
        assert_eq!(parse_contact(text, now), None, "{text}");
    }
    let mut a = ap(&cfg(&[]));
    let connected = |v: &Value| v["controller"]["connected"].clone();
    assert_eq!(connected(&show(&mut a, Some((55, 10)), true)), true);
    assert_eq!(connected(&show(&mut a, Some((56, 10)), true)), false);
    let v = show(&mut a, None, true);
    assert_eq!((connected(&v), &v["controller"]["contact"]), (json!(false), &json!(null)));
    // what a daemon left that is gone
    a.remove_daemon();
    let v = show(&mut a, Some((3, 10)), true);
    assert_eq!((connected(&v), &v["running"]), (json!(false), &json!(false)));
    let v = full(&mut a);
    for name in ["Guest Wi-Fi", "Wi-Fi settings from UniFi", "Devices and statistics in UniFi"] {
        assert_eq!(feature(&v, name)["state"], "off", "{name}");
    }
}

#[test]
fn what_cannot_be_read() {
    let mut a = ap(&cfg(&[("Home", "wifi0", PSK)]));
    a.fail = Some(("collect", "no"));
    let v = full(&mut a);
    assert!(v["look"]["problem"].as_str().unwrap().contains("could not be read"));
    assert_ne!(v["look"]["checks"], json!([]));

    let mut a = ap(&cfg(&[("Home", "wifi0", PSK)]));
    fs::write(a.dir.join("system_cfg.txt"), "radio.1.channel=6\n").unwrap();
    assert!(full(&mut a)["look"]["no_wlans"].as_str().unwrap().contains("bytes"));

    a.set("model='NOPE'");
    let v = full(&mut a);
    assert_eq!(v["model"], json!(null));
    assert!(v["look"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "model" && c["result"] == "FAIL"));

    // Not adopted: the settings of an earlier adoption are nobody's
    a.state.adopted = false;
    let v = full(&mut a);
    assert_eq!((&v["adoption"], &v["look"]["wlans"]), (&json!("no"), &json!([])));
}

#[test]
fn the_model() {
    let setup = Setup::default();
    let f = Features::default();
    let cfg = ApConfig::default();
    let said = |code: &str, bands: &[&str], he: bool, modes: &[&str]| {
        let radio =
            |b: &&str| openwrt::Radio { band: (*b).into(), vht: true, he, nss: 2, ..Default::default() };
        let snap = Snapshot { radios: bands.iter().map(radio).collect(), ..Snapshot::default() };
        let facts = Facts {
            cfg: &cfg,
            running: true,
            model: models::lookup(code).unwrap(),
            setup: &setup,
            snap: &snap,
            features: &f,
            bridge: true,
            tools: BTreeSet::new(),
            modes: modes.iter().map(|m| (*m).into()).collect(),
        };
        words::follows(&facts, &snap.describe()).join("\n")
    };
    let two = ["ng", "na"];
    let text = said("U7PG2", &two, true, &["11nght20", "11acvht80"]);
    assert!(text.contains("stays off") && text.contains("closer to this router"), "{text}");
    assert!(!said("U7PG2", &two, true, &["11axhe80"]).contains("stays off"));
    assert_eq!(said("U7PG2", &two, false, &[]), "The model fits this router.");
    assert!(said("U6ENT", &two, false, &[]).contains("6 GHz"));
    assert!(said("U7PG2", &["ng", "na", "6e"], true, &[]).contains("UniFi cannot set it up"));
    assert_eq!(said("U7PG2", &[], false, &[]), "");
}

#[test]
fn arguments() {
    let run = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        let (o, given) = Options::parse("oxidair", &args).unwrap();
        command(&given, &o)
    };
    for args in [
        &["-quick"][..],
        &["-status", "-doctor"],
        &["-status", "-anon"],
        &["-status", "-state", "/tmp"],
        &["-status", "x"],
        &["-status", "-ap", "192.0.2.1:22"],
    ] {
        assert_eq!(run(args), 2, "{args:?}");
    }
}

/// What the page says about Network Override follows the router.
#[test]
fn a_network_of_its_own() {
    const NAME: &str = "A separate network for managing the router";
    let says = |change: &dyn Fn(&mut Ap), state: &str, why: &str| {
        let mut a = ap(&cfg(&[("Home", "wifi0", PSK)]));
        change(&mut a);
        let v = full(&mut a);
        let f = feature(&v, NAME);
        assert!(f["state"] == state && f["why"].as_str().unwrap().contains(why), "{f}, want {state}: {why}");
    };
    says(&|_| {}, "works", "goes back by itself");
    says(&|a| a.collect += "=== mgmt\neth0.20\n", "works", "managed in VLAN 20");
    says(&|a| a.uci += "oxidair.main.mesh_uplink='1'\n", "no", "without a cable");
}
