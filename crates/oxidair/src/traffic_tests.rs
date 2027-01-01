// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::daemon::Daemon;
use crate::tool_tests::TempDir;
use base::err;
use base::exec::{Failed, Output};
use base::log::capture;
use base::text::cut;
use openwrt::{collect_script, Station};
use std::sync::{Arc, Mutex, MutexGuard};

const MAC: &str = "02:00:00:00:00:a1";
const GOOD_COLLECT: &str = r#"=== board
{"model":"Test AP"}
=== wstatus
{"radio0":{"up":true,"config":{"band":"2g"},"interfaces":[]},"radio1":{"up":true,"config":{"band":"5g"},"interfaces":[]}}
=== devphy
radio0 phy0
radio1 phy1
=== lan
    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan
02:00:00:00:00:01
"#;

/// The kernel's limits, as far as the commands say.
#[derive(Default)]
struct Kernel {
    tc: bool,
    fail: bool,
    script: String,
    rules: String,
    writes: usize,
    asked: usize,
}

type Shared = Arc<Mutex<Kernel>>;

fn get(k: &Shared) -> MutexGuard<'_, Kernel> {
    k.lock().unwrap()
}

fn answer(k: &Shared, cmd: &str, stdin: Option<&[u8]>) -> Output {
    let mut k = get(k);
    let text = || String::from_utf8(stdin.unwrap_or_default().to_vec()).unwrap();
    if cmd.contains("tc -batch -") {
        k.asked += 1;
        return Ok(if k.tc { b"yes\n".to_vec() } else { Vec::new() });
    }
    if cmd == "sh -s" {
        k.writes += 1;
        if k.fail {
            return Err(Failed::new(err!("changed while reading")));
        }
        k.script = text();
    } else if cmd == "nft -f -" {
        k.rules = text();
    } else if cmd.contains("delete table bridge unifi_qos") {
        k.rules.clear();
    }
    Ok(Vec::new())
}

fn kernel(tc: bool) -> (Client, Shared) {
    let k = Arc::new(Mutex::new(Kernel { tc, ..Kernel::default() }));
    let shared = k.clone();
    (Client::func(move |cmd, stdin| answer(&shared, cmd, stdin)), k)
}

fn vap(ssid: &str, iface: &str, if_index: i64) -> Radio {
    Radio { mode: "Master".into(), ssid: ssid.into(), iface: iface.into(), if_index, ..Radio::default() }
}

fn snapshot(radios: Vec<Vec<Radio>>) -> Snapshot {
    let radios = radios.into_iter().map(|vaps| Radio { vaps, ..Radio::default() }).collect();
    Snapshot { radios, ..Snapshot::default() }
}

fn limited(devname: &str, down_kbps: i64, up_kbps: i64, tc: Option<bool>) -> Traffic {
    let mut l = LimitState::default();
    if down_kbps > 0 {
        l.policy = vec![VAPLimit { devname: devname.into(), down_kbps, up_kbps }];
        l.tc = tc;
    }
    l.info.dev_name = [("a|wifi0".to_string(), devname.to_string())].into();
    Traffic { limits: Some(l), ..Traffic::default() }
}

// The limit of one client is applied, follows it to another WLAN and goes
// with it, with and without a limit on the WLAN.
#[test]
fn client_rate_follows_client() {
    // the end of the part of the script that only removes
    const CLEAR_SHAPING_END: &str = "    rm -f \"$file\"\ndone\n";
    let dir = TempDir::new();
    for (tc, wlan_kbps) in [(true, 0), (true, 1000), (false, 0), (false, 1000)] {
        let (ap, k) = kernel(tc);
        let applied = || {
            let k = get(&k);
            format!("{}{}", cut(&k.script, CLEAR_SHAPING_END).1, k.rules)
        };
        let snap = |on: &str, connected: i64| {
            let radio = |(i, name): (i64, &str)| {
                let mut v = vap("a", name, 20 + i);
                if name == on {
                    v.stations = vec![Station { mac: MAC.to_uppercase(), connected, ..Station::default() }];
                }
                vec![v]
            };
            snapshot([(0, "phy0-ap0"), (1, "phy1-ap0")].map(radio).to_vec())
        };
        let mut d = Daemon::test(&Arc::new(Client::func(|_, _| Ok(Vec::new()))), &dir);
        let asked = (wlan_kbps > 0).then(|| ap.has_tc());
        d.traffic = limited("ath0", wlan_kbps, 0, asked);
        let clock = clock::freeze(Time::unix(1_000_000));
        let read = |d: &mut Daemon, s: &Snapshot, later: i64| {
            clock.advance(Dur::secs(later));
            d.traffic.sync_client_rates(&mut d.core, s, clock::now());
            d.traffic.shape_reconcile(&ap, Some(s));
        };
        read(&mut d, &snap("phy0-ap0", 100), 0);
        let before = applied();
        assert!(!before.contains("4096") && !before.contains("512 "), "limit from nowhere {before}");
        let rate = device::ClientRate::new(4096, 2048, clock::now().as_unix());
        d.core.x.s.client_rates.insert(MAC.into(), rate);
        let own = if tc {
            "rate 4096kbit".to_string()
        } else {
            format!("ether daddr {MAC} limit rate over 512 kbytes")
        };
        read(&mut d, &snap("phy0-ap0", 110), 10);
        let (got, asked) = (applied(), get(&k).asked);
        assert!(got.contains(&own) && got.contains("20") && asked == 1, "{tc} {wlan_kbps} {asked}: {got}");
        if wlan_kbps == 0 {
            let n = get(&k).writes;
            let mut other = snap("phy0-ap0", 111);
            let unlimited = Station { mac: "02:00:00:00:00:01".into(), ..Station::default() };
            other.radios[0].vaps[0].stations.push(unlimited);
            read(&mut d, &other, 1);
            assert_eq!(get(&k).writes, n, "rebuilt a client's limits when an unlimited station joined");
        }
        // The other band, before the controller has sent it again.
        read(&mut d, &snap("phy1-ap0", 2), 10);
        let got = applied();
        assert!(got.contains(&own) && got.contains("21"), "limit did not follow {got}");
        read(&mut d, &snap("", 0), 10);
        read(&mut d, &snap("", 0), 180);
        let got = applied();
        assert!(
            !got.contains(&own) && d.core.x.s.client_rates.is_empty(),
            "limit of a client that left {got}"
        );
        assert!(wlan_kbps > 0 || got.trim().is_empty(), "{got}");
    }
}

// Installing the confirmed WLAN policy runs before the first inform on a
// restart. A client can be limited even if no WLAN has a limit.
#[test]
fn client_rate_at_traffic_install() {
    let collect = format!(
        "{GOOD_COLLECT}=== ifindex phy0-ap0\n10\n=== iface phy0-ap0 phy0\n\
        {{\"mode\":\"Master\",\"frequency\":2437,\"channel\":6,\"ssid\":\"TestNet\"}}\n=== assoc phy0-ap0\n\
        {{\"results\":[{{\"mac\":\"{MAC}\",\"connected_time\":600}}]}}\n"
    );
    let k = Shared::default();
    let shared = k.clone();
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd == collect_script() {
            return Ok(collect.clone().into_bytes());
        }
        answer(&shared, cmd, stdin)
    }));
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    let seen = clock::now().as_unix() - 240;
    d.core.x.s.client_rates.insert(MAC.into(), device::ClientRate::new(800, 0, seen));
    for step in ["restart", "reapply"] {
        d.traffic.sync_traffic(&mut d.core, &ap, Path::new(""), true, false);
        let want = format!("oif 10 ether daddr {MAC} limit rate over 100 kbytes");
        assert!(get(&k).rules.contains(&want), "{step} lost the client's limit: {}", get(&k).rules);
    }
}

#[test]
fn limits_follow_wlan() {
    for tc in [false, true] {
        let clock = clock::freeze(Time::unix(1_000_000));
        let (ap, k) = kernel(tc);
        let mut t = limited("x;reboot", 2000, 1000, Some(tc));
        let snap = |name: &str, idx| {
            let uplink = Radio { mode: "Client".into(), ..vap("a", "phy0-sta0", 34) };
            snapshot(vec![
                vec![vap("a", name, idx), vap("b", "phy0-ap2", 33), uplink],
                vec![vap("a", "phy1-ap0", 35)],
            ])
        };
        let has = |script: &str, rule: &str| {
            let k = get(&k);
            if tc {
                k.script.contains(script)
            } else {
                k.rules.contains(rule)
            }
        };
        t.shape_reconcile(&ap, Some(&snap("phy0-ap1", 27)));
        let n = get(&k).writes;
        t.shape_reconcile(&ap, Some(&snap("phy0-ap0", 27)));
        assert_eq!(get(&k).writes, n, "tore down live limits during rename");
        assert!(has("dev phy0-ap1 root", "oif 27 update") && has("redirect dev uowif27", ""), "tc={tc}");
        assert!(!get(&k).script.contains("reboot") && !get(&k).rules.contains("reboot"));
        t.shape_reconcile(&ap, Some(&snap("phy0-ap0", 27)));
        assert_eq!(get(&k).writes, n, "reapplied unchanged limits");
        get(&k).fail = true;
        t.shape_reconcile(&ap, Some(&snap("phy0-ap0", 29)));
        get(&k).fail = false;
        clock.advance(Dur::secs(30));
        t.shape_reconcile(&ap, Some(&snap("phy0-ap0", 29)));
        assert!(get(&k).writes == n + 2 && has("uowif29", "iif 29 update"), "missed replacement or retry");
        t.shape_reconcile(&ap, Some(&snap("x;reboot", 30)));
        let now = get(&k);
        assert!(
            now.rules.is_empty() && !now.script.contains("redirect dev") && !now.script.contains("reboot")
        );
        drop(now);
        t.shape_reconcile(&ap, Some(&snap("phy0-ap3", 31)));
        assert!(has("uowif31", "iif 31 update"), "missed return");
    }
}

// A scheduled WLAN can be absent while the daemon reads system_cfg.
// Its first appearance between informs must activate the saved policy.
#[test]
fn limits_wlan_starts_later() {
    let dir = TempDir::new();
    let path = dir.join("cfg");
    let cfg = "wireless.1.ssid=a\nwireless.1.parent=wifi0\nwireless.1.devname=wifi0ap0\nqos.status=enabled\n\
        qos.vap.1.devname=wifi0ap0\nqos.vap.1.dwnlink.maxspeed=2000\n";
    std::fs::write(&path, cfg).unwrap();
    let live = Arc::new(Mutex::new(false));
    let k = Shared::default();
    let (on, shared) = (live.clone(), k.clone());
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd == collect_script() {
            let mut data = "=== board\n{}\n=== wstatus\n{\"radio0\":{\"config\":{\"band\":\"2g\"},\
                \"interfaces\":[{\"ifname\":\"phy0-ap0\"}]}}\n"
                .to_string();
            if *on.lock().unwrap() {
                data += "=== ifindex phy0-ap0\n17\n=== iface phy0-ap0 phy0\n\
                    {\"mode\":\"Master\",\"ssid\":\"a\",\"frequency\":2437}\n=== assoc phy0-ap0\n{\"results\":[]}\n";
            }
            return Ok(data.into_bytes());
        }
        if cmd == "iw dev" {
            return Ok(b"Interface phy0-ap0\n ifindex 17\n type AP\n".to_vec());
        }
        answer(&shared, cmd, stdin)
    }));
    let clock = clock::freeze(Time::unix(1_000_000));
    let mut d = Daemon::test(&ap, &dir);
    d.traffic.sync_traffic(&mut d.core, &ap, &path, true, true);
    assert_eq!(get(&k).rules, "", "absent WLAN was limited");
    *live.lock().unwrap() = true;
    clock.advance(Dur::secs(4));
    d.traffic.shape_tick(&ap);
    assert!(
        get(&k).rules.contains("oif 17 update"),
        "missing limit on newly enabled WLAN: {}",
        get(&k).rules
    );
}

#[test]
fn queue_retry() {
    #[derive(Default)]
    struct Count {
        writes: u32,
        collects: u32,
        checks: u32,
    }
    let n = Arc::new(Mutex::new(Count::default()));
    let count = n.clone();
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        let mut n = count.lock().unwrap();
        let queue = b"tc qdisc add dev phy0-ap0 root";
        if cmd == collect_script() {
            n.collects += 1;
            let ap0 = "=== ifindex phy0-ap0\n10\n=== iface phy0-ap0 phy0\n\
                {\"mode\":\"Master\",\"frequency\":2437,\"channel\":6,\"ssid\":\"TestNet\"}\n\
                === assoc phy0-ap0\n{\"results\":[]}\n";
            return Ok(format!("{GOOD_COLLECT}{ap0}").into_bytes());
        } else if cmd.contains("tc -batch -") {
            return Ok(b"yes\n".to_vec());
        } else if cmd == "iw dev" {
            n.checks += 1;
            return Ok(b"Interface phy0-ap0\n ifindex 10\n type AP\n".to_vec());
        } else if cmd == "sh -s" && stdin.is_some_and(|b| b.windows(queue.len()).any(|w| w == queue)) {
            n.writes += 1;
            if n.writes < 3 {
                return Err(Failed::new(err!("File exists")));
            }
        }
        Ok(Vec::new())
    }));
    let clock = clock::freeze(Time::unix(1_000_000));
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    let policy = |down_kbps| TrafficPolicy {
        limits: Some(vec![VAPLimit { devname: "ath1".into(), down_kbps, ..VAPLimit::default() }]),
        dev_name: Some([("TestNet|wifi0".to_string(), "ath1".to_string())].into()),
        filters: None,
    };
    let ((), logged) = capture(|| {
        d.traffic.install_traffic(&mut d.core, &ap, policy(2000));
        for second in (2..=60).step_by(2) {
            clock.advance(Dur::secs(2));
            if second % 10 == 0 {
                d.traffic.shape_reconcile(&ap, Some(&ap.collect().unwrap()));
            } else if second % 10 == 4 || second % 10 == 8 {
                d.traffic.limits.as_mut().unwrap().checked = Time::ZERO;
                d.traffic.shape_tick(&ap);
            }
        }
    });
    let counts = || {
        let n = n.lock().unwrap();
        (n.writes, n.collects, n.checks)
    };
    assert_eq!((counts(), logged.matches("reboot").count()), ((2, 7, 12), 1), "{logged}");
    d.traffic.install_traffic(&mut d.core, &ap, policy(2000));
    assert_eq!(counts().0, 2, "same policy reset retry");
    d.traffic.install_traffic(&mut d.core, &ap, policy(2001));
    assert!(counts().0 == 3 && !d.traffic.limits.unwrap().last.is_empty(), "missed rate change");
}

// The field of an installation from before full snapshots.
#[test]
fn saved_policy() {
    let raw = r#"{"Limits":[{"Devname":"ath1","DownKbps":5,"UpKbps":0}],"DevName":null,"Filters":[{"Key":{"SSID":"a","Radio":"wifi0"},"Filter":{"ARP":true,"Sources":["02:00:00:00:00:02"]}}]}"#;
    let p: TrafficPolicy = serde_json::from_str(raw).unwrap();
    let f = &p.filters.unwrap()[0];
    assert!(p.dev_name.is_none() && p.limits.unwrap()[0].down_kbps == 5);
    assert_eq!((f.key.ssid.as_str(), f.key.radio.as_str(), f.filter.arp), ("a", "wifi0", true));
}
