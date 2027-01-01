// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::Features;
use crate::{parse_cfg, plan, testutil::*};

#[test]
fn golden_guest_policy() {
    for case in base::golden::cases("translate/guest_policy.jsonl") {
        let cfg = serde_json::from_value(case.input).unwrap();
        let expected: Guest = serde_json::from_value(case.output).unwrap();
        assert_eq!(guest_policy(&cfg), expected, "{}", case.name);
    }
}

#[test]
fn exact_portal_destinations() {
    let rule = |host: &str, port: &str| {
        format!("-t nat -A GUESTIN -p 0x800 --ip-proto 6 --ip-dport {port} --ip-dst {host} -j ACCEPT")
    };
    for host in
        ["0.0.0.0", "255.255.255.255", "224.0.0.1", "127.0.0.1", "169.254.0.1", "192.0.2.1/24", "192.0.2.1\n"]
    {
        assert_eq!(portal_destination(&rule(host, "80")), None);
    }
    for port in ["0", "+80", "65536", "80:81", "443 -i ath1", "80\n"] {
        assert_eq!(portal_destination(&rule("192.0.2.1", port)), None);
    }
}

#[test]
fn reported_radios() {
    let cfg = parse_cfg(
        "wireless.1.devname=ath0
wireless.1.parent=wifi0
wireless.1.ssid=Home
aaa.1.devname=ath0
wireless.2.devname=ath1
wireless.2.parent=wifi0
wireless.2.schedule_enabled=enabled
aaa.2.ssid=Guest
aaa.2.devname=ath1
aaa.2.is_guest=true
wireless.3.devname=ath2
wireless.3.parent=wifi1
wireless.3.ssid=Home
aaa.3.devname=ath2
aaa.3.is_guest=true",
    );
    assert_eq!(
        vaps(&cfg, &map([("wifi0", "radio0")])),
        [
            VAP { ssid: "Home".into(), device: "radio0".into(), ..Default::default() },
            VAP { ssid: "Guest".into(), device: "radio0".into(), guest: true, scheduled: true }
        ]
    );
}

#[test]
fn same_ssid_twice() {
    let entry = |n: i32, status: &str, guest: bool| {
        format!(
            "wireless.{n}.devname=ath{n}
wireless.{n}.parent=wifi0
wireless.{n}.ssid=Net
wireless.{n}.status={status}
aaa.{n}.devname=ath{n}
aaa.{n}.is_guest={guest}\n"
        )
    };
    for (g, o, want) in [
        ("enabled", "enabled", true),
        ("disabled", "enabled", false),
        ("enabled", "disabled", true),
        ("disabled", "disabled", true),
    ] {
        for text in [entry(1, g, true) + &entry(2, o, false), entry(1, o, false) + &entry(2, g, true)] {
            let got = vaps(&parse_cfg(&text), &map([("wifi0", "radio0")]));
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].guest, want);
        }
    }
}

#[test]
fn guest_vlans() {
    let mut cfg = Cfg::new();
    for n in 1..=6 {
        let d = format!("ath{}", n - 1);
        cfg.insert(format!("wireless.{n}.devname"), d.clone());
        cfg.insert(format!("aaa.{n}.devname"), d);
        if n != 3 {
            cfg.insert(format!("aaa.{n}.is_guest"), "true".into());
        }
    }
    cfg.extend(parse_cfg(
        "aaa.4.status=disabled
bridge.1.devname=br0
bridge.1.port.1.devname=ath4
bridge.2.devname=br0.77
bridge.2.port.1.devname=ath0
bridge.2.port.2.devname=ath1
bridge.2.port.3.devname=eth0.77
bridge.3.devname=br0.78
bridge.3.port.1.devname=ath2
bridge.4.devname=br0.79
bridge.4.port.1.devname=ath3
bridge.5.devname=br0.4095
bridge.5.port.1.devname=ath5
aaa.3.radius.auth.1.ip=192.0.2.9
syslog.remote.ip=192.0.2.8
netconf.1.ip=0.0.0.0
ntpclient.1.server=time.example.com
ipset.1.name=guest_restricted
ipset.1.entry.1.value=192.0.2.17",
    ));
    let g = guest_policy(&cfg);
    assert!(g.vlans.is_empty() && g.hosts.is_empty());
    assert_eq!(g.devnames.len(), 4);
    cfg.extend(parse_cfg(
        "redirector.status=enabled
redirector.url=http://192.0.2.1:8880/guest/s/default/
ebtables.1.cmd=-t nat -A GUESTIN -p 0x800 --ip-proto 6 --ip-dport 8444 --ip-dst 192.0.2.7 -j ACCEPT",
    ));
    let g = guest_policy(&cfg);
    assert_eq!(g.vlans, ["77"]);
    assert_eq!(g.hosts, ["0.0.0.0", "192.0.2.7", "192.0.2.8", "192.0.2.9"]);
    put(&mut cfg, [("bridge.2.devname", "br1")]);
    let g = guest_policy(&cfg);
    assert!(g.vlans.is_empty() && g.hosts.is_empty());
}

#[test]
fn plan_guest_names() {
    let mut u = test_uci();
    let mut c = test_cfg(&[
        TestWLAN::open("O1"),
        TestWLAN::open("G2"),
        TestWLAN::open("G3"),
        TestWLAN { radio: 1, ..TestWLAN::open("G4") },
    ]);
    put(
        &mut c,
        [
            ("aaa.2.is_guest", "true"),
            ("aaa.3.is_guest", "true"),
            ("aaa.4.is_guest", "true"),
            ("wireless.2.devname", "vap;$(false)"),
            ("aaa.2.devname", "vap;$(false)"),
        ],
    );
    let f = Features::default();
    let run = |u: &mut UCI, c: &Cfg| {
        let p = plan(c, u, &f);
        apply_ops(u, &p.ops);
    };
    run(&mut u, &c);
    assert!(!u.keys().any(|k| k.ends_with(".ifname")));
    let local = "wireless.unifi_radio0_3.ifname";
    put(&mut u, [(local, "wlan-uow0"), ("network.other.name", "wlan-uow1")]);
    put(&mut c, [("wireless.1.schedule_enabled", "enabled")]);
    run(&mut u, &c);
    assert_eq!(u[local], "wlan-uow0");
    assert_eq!(u["wireless.unifi_radio0_2.ifname"], "wlan-uow2");
    assert_eq!(u.s("wireless.unifi_radio0_1.ifname"), "");
    assert_eq!(u.s("wireless.unifi_radio1_4.ifname"), "");
    for enabled in ["enabled", "disabled"] {
        put(&mut c, [("wireless.1.schedule_enabled", enabled)]);
        assert!(!plan(&c, &u, &f).ops.iter().any(|o| o.key.ends_with(".ifname")));
    }
}

/// What random and damaged settings mean for guests: who is a guest, what
/// guests may not reach, and what they reach before a login.
#[test]
fn golden_guest_random() {
    for case in base::golden::cases("translate/guest_random.jsonl") {
        let cfg: Cfg = serde_json::from_value(case.input["cfg"].clone()).unwrap();
        let sections = serde_json::from_value(case.input["sections"].clone()).unwrap();
        let want: Guest = serde_json::from_value(case.output["guest"].clone()).unwrap();
        assert_eq!(guest_policy(&cfg), want, "{}: {cfg:?}", case.name);
        let got: Vec<_> = vaps(&cfg, &sections)
            .iter()
            .map(|v| {
                serde_json::json!({"SSID": v.ssid, "Device": v.device, "Guest": v.guest, "Scheduled": v.scheduled})
            })
            .collect();
        let want = case.output["vaps"].as_array().cloned().unwrap_or_default();
        assert_eq!(got, want, "{}: {cfg:?}", case.name);
    }
}
