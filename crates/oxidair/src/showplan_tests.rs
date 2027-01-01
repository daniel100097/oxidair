// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::doctor::tests::{tree, Ap, TEST_KEY};
use std::fs;

const CFG: &str = "radio.1.phyname=wifi0
radio.1.channel=6
aaa.1.status=enabled
aaa.1.devname=wifi0ap0
aaa.1.ssid=TestNet
aaa.1.wpa=2
aaa.1.wpa.psk=hunter2hunter2
aaa.1.wpa.key.1.mgmt=WPA-PSK
wireless.1.status=enabled
wireless.1.devname=wifi0ap0
wireless.1.parent=wifi0
wireless.1.ssid=TestNet
system.timezone=UTC0
";

fn plan_ap() -> Ap {
    let mut a = Ap::new();
    a.policy = "wireless.radio0=wifi-device\n\
                wireless.radio0.band='2g'\n\
                wireless.radio0.channel='1'\n\
                system.@system[0]=system\n\
                system.@system[0].timezone='GMT0'\n"
        .into();
    a.write_state();
    fs::write(a.dir.join("system_cfg.txt"), CFG).unwrap();
    a
}

fn show(a: &Ap, expected: u8) -> String {
    let mut out = Vec::new();
    let code = show_plan(&mut out, &Arc::new(a.client()), &a.dir);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(code, expected, "{out}");
    out
}

#[test]
fn daemon_plan() {
    let a = plan_ap();
    let before = tree(&a.dir);
    let out = show(&a, 0);
    for want in [
        "PLAN (not applied): ",
        "uci set system.@system[0].timezone='UTC0'   (was 'GMT0')",
        "TestNet",
        "<secret>",
        "scan hints (scan_neighbors)",
    ] {
        assert!(out.contains(want), "{want} missing in {out}");
    }
    for bad in ["hunter2", TEST_KEY, "not adopted now"] {
        assert!(!out.contains(bad));
    }
    assert_eq!(before, tree(&a.dir));
    assert_eq!(a.dialled, []);
    let ap = Arc::new(a.client());
    let mut d = planning_daemon(&ap, &a.dir).unwrap();
    let r = d.plan(&ap, false).unwrap();
    assert!(!r.ops.is_empty(), "expected a change to the timezone and Wi-Fi");
    for op in r.ops {
        assert!(out.contains(&op.to_string()), "{op} missing in {out}");
    }
}

#[test]
fn ft_relay() {
    for (veth, relay, want) in [(true, true, true), (false, true, false), (true, false, false)] {
        let mut a = plan_ap();
        if !veth {
            a.setup = a.setup.replace("have veth\n", "");
        }
        if !relay {
            a.set("ft_relay='0'");
        }
        let ap = Arc::new(a.client());
        let d = planning_daemon(&ap, &a.dir).unwrap();
        assert_eq!(d.core.ft_relay, want);
        assert!(d.ft.is_none());
        // The log of a daemon that does not apply (apply=0) says the same.
        assert_eq!(crate::ft::relay_possible(&ap, relay), want);
        show(&a, 0);
    }
}

#[test]
fn notes() {
    let mut a = plan_ap();
    a.state.adopted = false;
    a.write_state();
    assert!(show(&a, 0).contains("not adopted now"));
}

#[test]
fn doubts() {
    let mut a = plan_ap();
    a.state.system_cfg_n = i64::try_from(CFG.len()).unwrap();
    a.write_state();
    let out = show(&a, 0);
    assert!(!out.contains("earlier") && !out.contains("Not everything"));
    a.state.system_cfg_n = 0;
    a.write_state();
    assert!(show(&a, 0).contains("from an earlier adoption"));
    a.fail = Some(("features", "exit status 2"));
    assert!(show(&a, 0).contains("Not everything on the AP could be read"));
    a.fail = None;
    fs::write(a.dir.join("state.json"), "{").unwrap();
    assert!(show(&a, 0).contains("state.json cannot be read"));
}

#[test]
fn hides_bss_options() {
    let mut a = plan_ap();
    a.policy += "wireless.w=wifi-iface\n\
                 wireless.w.device='radio0'\n\
                 wireless.w.mode='ap'\n\
                 wireless.w.ssid='TestNet'\n\
                 wireless.w.hostapd_bss_options='auth_server_shared_secret=topsecret'\n";
    let out = show(&a, 0);
    assert!(out.contains("wireless.w.hostapd_bss_options") && !out.contains("topsecret"));
}

#[test]
fn no_plan() {
    fn check(change: fn(&mut Ap), want: &str) {
        let mut a = plan_ap();
        change(&mut a);
        let out = show(&a, 1);
        assert!(
            regex_lite::Regex::new("^No plan: [A-Z/]").unwrap().is_match(&out) && out.contains(want),
            "{out}"
        );
    }
    check(|a| fs::remove_file(a.dir.join("system_cfg.txt")).unwrap(), "Adopt the AP first");
    check(|a| fs::write(a.dir.join("system_cfg.txt"), []).unwrap(), "is empty");
    check(
        |a| {
            a.state.system_cfg_n = i64::try_from(CFG.len()).unwrap();
            a.write_state();
            fs::write(a.dir.join("system_cfg.txt"), &CFG.as_bytes()[..30]).unwrap();
        },
        "has 30 bytes",
    );
    check(|a| a.fail = Some(("uci", "not found")), "/etc/config/oxidair");
    check(|a| a.set("model='NOPE'"), "NOPE");
    check(|a| a.fail = Some(("setup", "no")), "The AP cannot be read");
    check(|a| a.fail = Some(("collect", "no")), "The AP cannot be read");
    check(|a| a.collect = "=== board\n{}\n=== wstatus\n{}\n".into(), "no radios");
}

#[test]
fn mesh_down() {
    let mut a = plan_ap();
    a.set("mesh_downlink='1'");
    a.policy += "wireless.radio1=wifi-device\n\
                 wireless.radio1.band='5g'\n\
                 wireless.unifi_meshdown=wifi-iface\n\
                 wireless.unifi_meshdown.mode='ap'\n\
                 wireless.unifi_meshdown.ifname='uowmesh0'\n";
    let mesh = "radio.2.phyname=wifi1
radio.2.ieee_mode=11naht40
mesh.status=enabled
mesh.essid=vwire-example
wireless.7.devname=vwireap7
wireless.7.parent=wifi1
wireless.7.usage=downlink
wireless.7.vwire=enabled
wireless.7.ssid=vwire-example
aaa.7.ssid=vwire-example
aaa.7.wpa=2
aaa.7.wpa.key.1.mgmt=WPA-PSK
aaa.7.wpa.psk=example-password
";
    fs::write(a.dir.join("system_cfg.txt"), format!("{CFG}{mesh}")).unwrap();
    let out = show(&a, 0);
    assert!(!out.contains("delete wireless.unifi_meshdown"));
    assert!(
        out.contains(&format!("vendor_elements='{}'", translate::mesh_element("02:00:00:00:00:01", 0xe537)))
    );
}

#[path = "readonly_tests.rs"]
mod readonly;

#[test]
fn golden_show_plan() {
    use std::time::{Duration, UNIX_EPOCH};
    for c in base::golden::cases("uow/show_plan.jsonl") {
        let a = Ap::golden(&c.input);
        let mtime = c.input["mtime"].as_i64().unwrap();
        if let Some(cfg) = c.input["cfg"].as_str() {
            let mut file = fs::File::create(a.dir.join("system_cfg.txt")).unwrap();
            file.write_all(cfg.as_bytes()).unwrap();
            file.set_modified(
                UNIX_EPOCH.checked_add(Duration::from_secs(mtime.try_into().unwrap())).unwrap(),
            )
            .unwrap();
        }
        let got = show(&a, serde_json::from_value(c.output["code"].clone()).unwrap())
            .replace(a.dir.to_str().unwrap(), "/etc/oxidair/state");
        // The cases were recorded in UTC. The report uses the AP's local clock.
        let fmt = "%Y-%m-%d %H:%M:%S";
        let t = Time::unix(mtime);
        let want = c.output["text"].as_str().unwrap().replace(&t.utc(fmt), &t.local(fmt));
        base::golden::same(&c.name, &got, &want);
    }
}
