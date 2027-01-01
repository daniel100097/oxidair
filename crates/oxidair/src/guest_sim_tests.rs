// SPDX-License-Identifier: GPL-2.0-or-later

//! The guest rules on the simulated AP (sim.rs).

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::tests::strings;
use super::*;
use crate::enterprise::RADIO_WAIT_MAX;
use crate::sim::{section, sim_on, wlan, Rnd, Sim, Wlan, DEVS, SIM_START};
use base::exec::Failed;
use base::text::cut;
use base::{err, json::json};
use openwrt::Client;
use regex_lite::Regex;
use std::sync::Mutex;

const STATION: &str = "02:00:00:00:00:0a";
const PORTAL: &str = "redirector.status=enabled\nredirector.url=http://192.0.2.1/guest/\n";

/// A name, and the WLANs that are on the air in the end.
type NeverOpen = (&'static str, fn(&mut Sim) -> Vec<&'static str>);

/// Cases that random changes seldom meet. The guest WLANs on the air have the
/// rules at any time, not only in the end.
#[test]
fn never_open() {
    let cases: [NeverOpen; 9] = [
        ("section deleted by hand", |s| {
            s.send(&[sim_on("O1", 0), sim_on("G1", 1)]);
            s.idle(60);
            s.s().uci.retain(|x| x.opt.get("ssid").is_none_or(|v| v != "G1"));
            vec!["O1", "G1"]
        }),
        ("last guest WLAN removed, rolled back", |s| {
            s.send(&[sim_on("G1", 0)]);
            s.s().sick = true;
            s.send(&[sim_on("O1", 1)]);
            vec!["G1"]
        }),
        ("guest WLAN renamed, the apply fails", |s| {
            s.send(&[sim_on("O1", 0), sim_on("G1", 1)]);
            s.s().stuck = true;
            s.send(&[sim_on("G2", 1)]);
            vec!["O1", "G1"]
        }),
        ("radio switched on by hand", |s| {
            s.s().set("radio0", "disabled", "1");
            s.send(&[sim_on("G9", 3)]); // on radio1, which is wifi0 now
            s.s().set("radio0", "disabled", "0");
            s.s().reload(true);
            s.idle(60);
            s.send(&[sim_on("O1", 0), sim_on("G1", 1)]);
            vec!["O1", "G1"]
        }),
        ("old names for 45 s", |s| {
            s.send(&[sim_on("O1", 0), sim_on("G1", 1), sim_on("O2", 2)]);
            s.idle(60);
            s.s().late = Some([45, 46, 47]);
            s.send(&[sim_on("G1", 1), sim_on("O2", 2)]);
            vec!["G1", "O2"]
        }),
        ("slow apply, an ordinary WLAN gives up its name", |s| {
            let off = Wlan { on: false, ..sim_on("G1", 0) };
            s.send(&[sim_on("G1", 0), sim_on("O1", 1)]);
            s.send(&[off, sim_on("O1", 1)]);
            s.idle(60);
            s.s().apply_time = 31;
            s.s().late = Some([3, 3, 3]);
            s.send(&[sim_on("G1", 0), sim_on("O1", 1)]);
            vec!["G1", "O1"]
        }),
        ("last guest WLAN gone, nft loads fail, rolled back", |s| {
            s.send(&[sim_on("G1", 0), sim_on("O1", 1)]);
            s.idle(60);
            s.s().broken = true;
            s.s().sick = true;
            s.send(&[Wlan { on: false, ..sim_on("G1", 0) }, sim_on("O1", 1)]);
            vec!["G1", "O1"]
        }),
        ("names move back with a rollback", |s| {
            s.send(&[sim_on("O1", 0), sim_on("G1", 1), sim_on("O2", 2)]);
            s.idle(60);
            s.s().sick = true;
            s.s().late = Some([3, 3, 3]);
            s.send(&[sim_on("G1", 1), sim_on("O2", 2)]);
            vec!["O1", "G1", "O2"]
        }),
        ("radio of the section changed by hand", |s| {
            s.send(&[sim_on("G1", 0)]);
            s.idle(60);
            s.s().set("unifi_radio0_1", "device", "radio1");
            vec!["G1"]
        }),
    ];
    for (name, run) in cases {
        let mut s = Sim::new(1);
        let want = run(&mut s);
        s.idle(1000);
        let a = s.s();
        assert_eq!(a.on_air(), want, "{name}: on the air\n{}", s.log);
        assert!(
            a.wrong().is_empty() && a.open == 0,
            "{name}: {:?}, without rules for {} s",
            a.wrong(),
            a.open
        );
        assert!(a.loaded.contains("192.168.0.0/16"), "{name}: the LAN is not restricted:\n{}", a.loaded);
    }
}

/// An ordinary WLAN with a password gets the SSID of an open guest WLAN on the
/// same radio, and the apply is rolled back. The controller's settings have both
/// then, and the AP has the guest WLAN: It keeps its rules.
#[test]
fn same_ssid_rolled_back() {
    let mut s = Sim::new(1);
    s.s().wlans = vec![sim_on("G1", 0)];
    let open = s.s().config().replace("aaa.1.wpa=0\n", "");
    s.write_cfg(&open);
    s.sync();
    s.idle(60);
    s.s().sick = true;
    s.write_cfg(&format!("{open}wireless.9.ssid=G1\nwireless.9.parent=wifi0\nwireless.9.devname=ath9\nwireless.9.status=enabled\naaa.9.devname=ath9\naaa.9.wpa=2\naaa.9.wpa.key.1.mgmt=WPA-PSK\naaa.9.wpa.psk=password-one\naaa.9.is_guest=false\n"));
    s.sync();
    s.idle(600);
    let a = s.s();
    let back = a.rolled_back != 0 && a.on_air() == ["G1"] && a.opt("unifi_radio0_1", "encryption") == "none";
    assert!(back, "no rollback to the guest WLAN: On the air {:?}, {:?}", a.on_air(), a.uci);
    assert!(
        a.wrong().is_empty() && a.open == 0 && a.ifs == ["phy0-ap0"],
        "{} s, rules on {:?}",
        a.open,
        a.ifs
    );
}

/// netifd restarts and lists no radio for 10 minutes, while the guest WLAN stays
/// on the air. Nothing happens to the rules, the bindings and the login.
#[test]
fn no_radios() {
    for by_hand in [false, true] {
        let mut s = Sim::new(1);
        s.s().wlans = vec![sim_on("G1", 0), sim_on("O1", 1)];
        let cfg = s.s().config() + PORTAL;
        s.write_cfg(&cfg);
        s.d.core.x.s.system_cfg_n = 1;
        s.sync();
        s.idle(60);
        let end = clock::now().as_unix() + 3600;
        s.d.core.x.s.guests.insert(STATION.into(), end);
        let ap = s.ap.clone();
        s.run(|s| s.d.run_action(&ap, &device::Action::GuestAuth(STATION.into())));
        let login = s.d.core.x.s.guest_bindings.get(STATION).cloned().unwrap_or_default();
        assert!(!login.is_empty() && s.s().grants.contains(STATION), "no login: {login}, {}", s.log);
        if by_hand {
            // UCI has a new section, so it promises the guest WLAN another name
            s.s().uci.insert(
                2,
                section("hand", "wifi-iface", &[("device", "radio0"), ("mode", "ap"), ("ssid", "hand")]),
            );
            s.idle(60);
        }
        s.s().kicks.clear();
        s.s().open = 0;
        let of = |s: &Sim| {
            let a = s.s();
            (a.table, a.loaded.clone(), a.ifs.clone(), a.clearings, a.reloads, a.kicks.len(), a.open)
        };
        let before = of(&s);
        let same = |s: &Sim, when: &str| {
            assert_eq!(of(s), before, "{when}, by hand {by_hand}");
            let logged_in =
                s.d.core.x.s.guest_bindings.get(STATION) == Some(&login) && s.s().grants.contains(STATION);
            assert!(
                logged_in && !s.d.guests.ifaces.is_empty(),
                "{when}, by hand {by_hand}: the login is gone"
            );
        };
        s.s().no_radios = true;
        s.sync();
        same(&s, "empty read");
        assert!(!s.d.guests.failing, "the names are not followed while the plan waits");
        for _ in 0..30 {
            s.idle(20);
            same(&s, "while waiting");
        }
        s.sync();
        same(&s, "second empty read");
        s.run(|s| s.d.guests.sync_guests(&mut s.d.core, true)); // as after a failure
        same(&s, "retry");
        s.s().no_radios = false;
        s.idle(20);
        same(&s, "the radios are back");
        s.sync();
        s.idle(300);
        let after = of(&s);
        // a plan can restart the Wi-Fi
        assert_eq!((&after.2, after.3, after.5, after.6), (&before.2, before.3, 0, 0), "next plan");
        assert!(s.d.core.x.s.guest_bindings.get(STATION) == Some(&login) && s.s().grants.contains(STATION));
    }
}

/// The daemon starts with an empty read. After an AP reboot it does not wait for
/// the next plan to load the rules. After its own restart it leaves the rules
/// that are there.
#[test]
fn no_radios_at_start() {
    for start in ["first boot", "boot", "restart"] {
        let reboot = start == "first boot";
        let mut s = Sim::new(1);
        s.send(&[sim_on("G1", 0)]);
        s.idle(60);
        if reboot {
            // nothing was saved for it
            s.s().table = false;
            s.s().ifs.clear();
        }
        if start != "restart" {
            s.s().marker.clear(); // the rules of save_guest_boot
        }
        let ifs = s.s().ifs.clone();
        s.s().no_radios = true;
        s.s().open = 0;
        s.restart();
        s.sync();
        assert_eq!(s.d.guests.next_look, clock::now() + GUEST_RETRY, "{start}: the next try");
        s.idle(100);
        {
            let mut a = s.s();
            assert!(
                a.table != reboot && a.ifs == ifs && (reboot || a.open == 0),
                "{start}: {:?}, {} s",
                a.ifs,
                a.open
            );
            a.no_radios = false;
            a.open = 0;
        }
        s.idle(120);
        assert!(!s.d.guests.inherited, "the names still count as those of an earlier run");
        let a = s.s();
        let soon = if reboot { usize::try_from(GUEST_RETRY.as_secs()).unwrap() + 2 } else { 0 };
        assert!(
            a.ifs == ["phy0-ap0"] && a.open <= soon,
            "{start}: The radios are back: {:?}, {} s",
            a.ifs,
            a.open
        );
    }
}

/// An open guest WLAN becomes an ordinary one with a password while the AP
/// reports no radios. The open one is on the air until the plan has run, so it
/// keeps the guest rules until then, not only until the radios are back.
#[test]
fn no_radios_ordinary() {
    for empty in [5, 60, 600] {
        for confirmed in [false, true] {
            let name = format!("empty for {empty} s, confirmed {confirmed}");
            let mut s = Sim::new(1);
            s.s().guest.insert("F1".into(), true);
            s.s().wlans = vec![sim_on("F1", 0), sim_on("O2", 1)];
            let open = s.s().config().replace("aaa.1.wpa=0\n", "");
            s.write_cfg(&open);
            s.sync();
            s.idle(100);
            s.s().no_radios = true;
            s.write_cfg(&open.replace("aaa.1.is_guest=true", "aaa.1.is_guest=false\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=password-one").replace("wireless.1.security=none\n", ""));
            s.s().guest.insert("F1".into(), false);
            s.sync();
            if confirmed {
                // the controller sends the settings once more
                s.run(|s| s.d.guests.sync(&mut s.d.core));
            }
            let mut exposed = 0;
            for i in 0..empty + 700 {
                s.s().no_radios = i < empty;
                s.step();
                if i % 2 == 0 {
                    s.tick();
                }
                if i % 10 == 0 {
                    s.retry();
                }
                let a = s.s();
                let bare = |b: &&crate::sim::Bss| {
                    b.ssid == "F1"
                        && a.opt(&b.sec, "encryption") == "none"
                        && !(a.table && a.ifs.contains(&b.name))
                };
                exposed += a.radios["radio0"].air.iter().filter(bare).count();
            }
            assert_eq!(exposed, 0, "{name}: the open WLAN has no rules");
            let a = s.s();
            let e = a.opt("unifi_radio0_1", "encryption");
            assert!(
                e != "none" && a.wrong().is_empty() && a.ifs.is_empty(),
                "{name}: {e}, {:?}, {:?}",
                a.wrong(),
                a.ifs
            );
        }
    }
}

/// The controller removes a guest WLAN while the AP reports no radios, and the
/// daemon restarts. The rules of the earlier run stay until the plan has taken
/// the WLAN off the air, also when another guest WLAN needs rules then, when the
/// radio is slow, and when nft does not answer for a while.
#[test]
fn no_radios_restart() {
    for empty in [0, 5, 60, 600] {
        for wlans in [vec![sim_on("O2", 1)], vec![sim_on("O2", 1), sim_on("G3", 2)]] {
            for broken in [false, true] {
                if broken && empty == 0 {
                    continue;
                }
                let name = format!("{} WLANs, empty for {empty} s, nft fails {broken}", wlans.len());
                let mut s = Sim::new(1);
                s.s().survive = true;
                s.s().late = Some([1, 3, 4]);
                s.send(&[sim_on("G1", 0), sim_on("O2", 1), sim_on("G3", 2)]);
                s.idle(100);
                let before = {
                    let mut a = s.s();
                    (a.no_radios, a.open, a.late, a.broken) = (true, 0, Some([1, 12, 16]), broken);
                    (a.loaded.clone(), a.ifs.clone())
                };
                s.send(&wlans);
                s.restart();
                s.sync();
                s.idle(empty);
                {
                    let mut a = s.s();
                    assert!(
                        a.table && (a.loaded.clone(), a.ifs.clone()) == before,
                        "{name}: not the rules of before"
                    );
                    a.no_radios = false;
                }
                if empty == 0 {
                    s.sync(); // the controller sends something at once
                }
                s.s().broken = false;
                s.idle(60);
                let air = s.s().on_air();
                let open = s.s().open;
                assert!(open == 0 && !air.contains(&"G1".into()), "{name}: {open} s, a minute later {air:?}");
                s.idle(300);
                let a = s.s();
                let fine = a.open == 0 && a.wrong().is_empty() && a.table == (wlans.len() == 2) && !a.weak;
                assert!(
                    fine && !s.d.guests.inherited,
                    "{name}: {} s, rules on {:?}, weak {}",
                    a.open,
                    a.ifs,
                    a.weak
                );
            }
        }
    }
}

/// Runs seeds on all cores, and shows what went wrong with the first ones.
fn all_seeds(seeds: std::ops::Range<u64>, run: impl Fn(u64) -> Result<(), String> + Sync) {
    // No AtomicU64: 32-bit MIPS has none
    let next = Mutex::new(seeds.start);
    let failed = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get().min(8)) {
            scope.spawn(|| loop {
                let seed = {
                    let mut next = next.lock().unwrap();
                    *next += 1;
                    *next - 1
                };
                if seed >= seeds.end {
                    return;
                }
                let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed)));
                let done = done.unwrap_or_else(|_| Err("panicked".into()));
                if let Err(e) = done {
                    failed.lock().unwrap().push(format!("seed {seed}: {e}"));
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(
        failed.is_empty(),
        "{} seeds failed:\n{}",
        failed.len(),
        failed[..failed.len().min(5)].join("\n")
    );
}

/// How many seeds to run: OXIDAIR_SEEDS or the number of the test.
fn seeds(default: u64) -> std::ops::Range<u64> {
    let range = std::env::var("OXIDAIR_SEEDS").unwrap_or_default();
    let (from, to, _) = cut(&range, "-");
    match (from.parse(), to.parse()) {
        (Ok(from), Ok(to)) => from..to,
        _ => 0..default,
    }
}

/// Random changes by the controller, rollbacks and restarts of the daemon while
/// the AP reports no radios for a time. No guest WLAN is on the air without
/// rules for longer than in the same sequence with good reads. Not in here: A
/// schedule or a change by hand, and an ordinary WLAN that becomes a guest one.
/// Its first rules need a read that shows the radios.
#[test]
fn no_radios_sequences() {
    fn run(seed: u64, empty: bool) -> (usize, bool, Vec<String>) {
        let mut s = Sim::new(seed);
        let mut rnd = Rnd::Seed(seed ^ 0x5bd1_e995);
        let mut trace = Vec::new();
        {
            let mut a = s.s();
            a.survive = rnd.one_in(2);
            let named = 1 + rnd.intn(3);
            a.late = Some([named - 1, named, named + 1 + rnd.intn(2)]);
            a.n = 10;
        }
        let both = rnd.one_in(2);
        s.send(&[sim_on("O8", 0), wlan("G1", 1, [true, both]), wlan("G9", 2, [true, true])]);
        s.idle(60);
        s.s().open = 0;
        for _ in 0..=rnd.intn(2) {
            s.s().no_radios = empty;
            for _ in 0..=rnd.intn(3) {
                match rnd.intn(5) {
                    0 => {
                        trace.push("restart".into());
                        s.restart();
                    }
                    1 => trace.push("read".into()),
                    _ => {
                        let mut a = s.s();
                        a.rnd = Rnd::Seed(rnd.intn(1 << 40).unsigned_abs());
                        let guest = a.guest.clone();
                        trace.push(a.change());
                        for (f, g) in &mut a.guest {
                            *g &= guest.get(f) == Some(&true);
                        }
                        a.sick = rnd.one_in(4);
                    }
                }
                let wlans = s.s().wlans.clone();
                s.send(&wlans);
                s.s().sick = false;
                s.idle([2, 35, 70][rnd.index(3)]);
            }
            s.s().no_radios = false;
            s.s().sick = rnd.one_in(4); // the plan that waited is rolled back
            s.idle(40);
            s.s().sick = false;
            s.idle(200);
        }
        let a = s.s();
        trace.push(format!("{:?}", a.wrong()));
        (a.open, a.weak, trace)
    }
    all_seeds(seeds(300), |seed| {
        let (bad, weak, trace) = run(seed, true);
        if weak {
            return Err(format!("rules that do not block the LAN, after {trace:?}"));
        }
        let good = if bad == 0 { 0 } else { run(seed, false).0 };
        if bad > good {
            return Err(format!(
                "guests without rules for {bad} s, with good reads {good} s, after {trace:?}"
            ));
        }
        Ok(())
    });
}

/// A wired-only apply must not touch schedules, guest policy or Wi-Fi, even
/// when the device does not answer the health check and we roll back.
#[test]
fn wired_only_apply() {
    #[derive(Default, Debug)]
    struct Seen {
        applied: bool,
        confirmed: bool,
        rolled_back: bool,
        checks: usize,
        unexpected: Vec<String>,
    }
    for fail in [false, true] {
        let mut s = Sim::new(1);
        s.d.guests.loaded = true;
        s.d.guests.waiting = true;
        s.d.guests.guests = strings(&["phy0-ap0"]);
        s.s().no_radios = true;
        let cfg = s.s().config() + "system.timezone=UTC0\n";
        s.write_cfg(&cfg);
        s.run(|s| s.d.core.wait.wait_for_radios());
        clock::sleep(RADIO_WAIT_MAX);
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (noted, sim) = (seen.clone(), s.ap.clone());
        let ap = Arc::new(Client::func(move |cmd, stdin| {
            let mut n = noted.lock().unwrap();
            let text = String::from_utf8_lossy(stdin.unwrap_or_default()).into_owned();
            if cmd.starts_with("uci show wireless") {
                let zone = if n.applied { "system.@system[0].timezone='UTC0'\n" } else { "" };
                return Ok(format!("system.@system[0]=system\n{zone}").into_bytes());
            } else if cmd.contains("uci batch") {
                let fine = text.trim() == "set system.@system[0].timezone='UTC0'"
                    && !cmd.contains("wifi reload")
                    && cmd.contains("sleep 300");
                if !fine {
                    n.unexpected.push(format!("{text:?} {cmd}"));
                }
                n.applied = true;
                return Ok(b"applied\n".to_vec());
            } else if cmd == "ubus call system board >/dev/null" {
                n.checks += 1;
                if fail {
                    return Err(Failed::new(err!("no answer")));
                }
            } else if cmd.contains("active=/etc/oxidair/restoring-") {
                n.rolled_back = true;
                if cmd.replace("wifi-iface", "").contains("wifi")
                    || !cmd.contains("/etc/init.d/network reload")
                {
                    n.unexpected.push(cmd.into());
                }
            } else if cmd.contains("rm /etc/oxidair/pending-") {
                n.confirmed = true;
            } else if [r#"echo "=== hostapd""#, "schedule.sh", "nft ", "wifi reload"]
                .iter()
                .any(|w| cmd.contains(w))
            {
                n.unexpected.push(cmd.into());
            } else {
                return match stdin {
                    Some(b) => sim.run_stdin(cmd, b),
                    None => sim.run(cmd),
                };
            }
            Ok(Vec::new())
        }));
        s.d.guests.ap = ap.clone();
        s.run(|s| {
            s.d.sync_ap(&ap);
            s.d.guests.synced(&mut s.d.core);
        });
        let n = seen.lock().unwrap();
        let fine =
            n.applied && n.confirmed != fail && n.rolled_back == fail && n.checks == if fail { 4 } else { 1 };
        assert!(fine && n.unexpected.is_empty(), "fail {fail}: {n:?}\n{}", s.log);
        assert!(s.d.guests.waiting && s.d.guests.loaded && s.d.guests.guests == ["phy0-ap0"]);
    }
}

/// A wired-only change from a static address to DHCP goes through apply. The
/// device does not answer after it, so the old address comes back, all without
/// a Wi-Fi reload.
#[test]
fn wired_only_address_rollback() {
    const STATIC: &str = "network.lan=interface\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.0.2.10'\nnetwork.lan.netmask='255.255.255.0'\n";
    #[derive(Default, Debug)]
    struct Seen {
        uci: String,
        applies: usize,
        checks: usize,
        rollbacks: usize,
        unexpected: Vec<String>,
    }
    let mut s = Sim::new(1);
    s.s().no_radios = true;
    let cfg = s.s().config()
        + "netconf.status=enabled\nnetconf.1.devname=br0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n";
    s.write_cfg(&cfg);
    s.run(|s| s.d.core.wait.wait_for_radios());
    clock::sleep(RADIO_WAIT_MAX);
    let seen = Arc::new(Mutex::new(Seen { uci: STATIC.into(), ..Seen::default() }));
    let (noted, sim) = (seen.clone(), s.ap.clone());
    let wifi = Regex::new(r"(^|[^/\w.-])wifi($|[^/\w.-])").unwrap();
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        let mut n = noted.lock().unwrap();
        if wifi.is_match(cmd) {
            n.unexpected.push(cmd.into());
        }
        if cmd.starts_with("uci show wireless") {
            return Ok(n.uci.clone().into_bytes());
        } else if cmd.contains("uci batch") {
            n.applies += 1;
            for want in [
                r#"replace_file "$stage/$p" /etc/config/$p.pre-unifi-$id"#,
                r#"packages="network""#,
                "/etc/init.d/network reload",
                "sleep 300",
            ] {
                if !cmd.contains(want) {
                    n.unexpected.push(format!("the apply lacks {want}"));
                }
            }
            let batch = String::from_utf8_lossy(stdin.unwrap_or_default()).into_owned();
            if batch.trim()
                != "delete network.lan.ipaddr\ndelete network.lan.netmask\nset network.lan.proto='dhcp'"
            {
                n.unexpected.push(batch);
            }
            n.uci = "network.lan=interface\nnetwork.lan.proto='dhcp'\n".into();
            return Ok(b"applied\n".to_vec());
        } else if cmd == "ubus call system board >/dev/null" {
            n.checks += 1;
            return Err(Failed::new(err!("no answer")));
        } else if cmd.contains("active=/etc/oxidair/restoring-") {
            n.rollbacks += 1;
            if !cmd.contains("/etc/init.d/network reload") {
                n.unexpected.push(cmd.into());
            }
            n.uci = STATIC.into();
        } else if cmd.contains("rm /etc/oxidair/pending-") {
            n.unexpected.push("confirmed a failed check".into());
        } else {
            return match stdin {
                Some(b) => sim.run_stdin(cmd, b),
                None => sim.run(cmd),
            };
        }
        Ok(Vec::new())
    }));
    s.d.guests.ap = ap.clone();
    s.run(|s| s.d.sync_ap(&ap));
    let n = seen.lock().unwrap();
    assert!((n.applies, n.checks, n.rollbacks) == (1, 4, 1) && n.uci == STATIC, "{n:?}\n{}", s.log);
    assert!(n.unexpected.is_empty(), "{:?}", n.unexpected);
}

/// The read after an apply shows no radios: The check is tried again.
#[test]
fn no_radios_after_apply() {
    let mut s = Sim::new(1);
    s.s().no_plan = true;
    s.send(&[sim_on("G1", 0)]);
    let w = &s.d.core.wait;
    assert!(s.s().reloads > 0 && w.waiting_for_radios && w.after_apply_wait);
}

/// Rules that this run has loaded follow new settings as soon as a read shows
/// the radios. The plan keeps its own pace then.
#[test]
fn no_radios_loaded() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    s.run(|s| s.d.core.wait.wait_for_radios());
    let cfg = s.s().config() + PORTAL;
    s.write_cfg(&cfg);
    s.run(|s| s.d.guests.sync(&mut s.d.core));
    assert!(s.d.guests.policy.portal && s.s().loaded.contains("authorized ip daddr"));
    assert!(!s.d.core.wait.enterprise_next.is_zero());
    // A new run after an AP reboot: Nothing is there that could be lost
    {
        let mut a = s.s();
        a.table = false;
        a.ifs.clear();
        a.marker.clear();
    }
    s.restart();
    s.run(|s| {
        s.d.core.wait.wait_for_radios();
        s.d.guests.sync(&mut s.d.core);
    });
    let a = s.s();
    assert!(a.table && a.ifs == ["phy0-ap0"], "after a reboot: rules on {:?}", a.ifs);
}

/// Radios that are all switched off are a good read.
#[test]
fn radios_off() {
    let mut s = Sim::new(1);
    for dev in DEVS {
        s.s().set(dev, "disabled", "1");
    }
    s.d.guests.read_radios().unwrap();
}

/// netifd restarts between the two reads of a sync. Without rules yet, the names
/// come from UCI.
#[test]
fn no_radios_foreseen() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    s.d.guests.loaded = false;
    s.d.guests.guests.clear();
    s.s().no_radios = true;
    let cfg = s.d.guests.config(&s.d.core).1.unwrap();
    assert_eq!(s.d.guests.names(&s.d.core, &cfg).unwrap().0, ["phy0-ap0"]);
}

/// In log-only mode nothing is tried again while the plan waits.
#[test]
fn no_radios_log_only() {
    let mut s = Sim::new(1);
    s.run(|s| {
        s.d.core.wait.wait_for_radios();
        s.d.core.apply = false;
        s.d.guests.synced(&mut s.d.core);
    });
    assert!(!s.d.guests.failing, "a retry is due");
}

/// An ordinary WLAN moves to the name a guest WLAN had. It loses the guest
/// rules 5 seconds after netifd has the new names, not only after the apply.
#[test]
fn ordinary_freed_soon() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("O1", 0), sim_on("G1", 1), sim_on("O2", 2)]);
    s.idle(60);
    s.s().covered = 0;
    s.s().late = Some([2, 3, 4]);
    s.send(&[sim_on("G1", 1), sim_on("O2", 2)]);
    let a = s.s();
    assert!(a.covered <= 10 && a.wrong().is_empty(), "guest rules for {} s, {:?}", a.covered, a.wrong());
}

/// While nft fails, a new guest WLAN stays off, also one that a schedule could
/// switch on. Everything else is applied, once. The log says why, once. When
/// nft works again the guest WLANs come on the air.
#[test]
fn kept_off() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("O1", 0)]);
    s.idle(60);
    s.s().broken = true;
    let reloads = s.s().reloads;
    s.log.clear();
    s.send(&[sim_on("O2", 0), sim_on("G1", 1), Wlan { sched: true, ..sim_on("G2", 2) }]);
    s.idle(3600);
    {
        let a = s.s();
        assert!(a.on_air() == ["O2"] && a.open == 0 && a.sched.is_empty(), "{:?}, {:?}", a.on_air(), a.sched);
        let said = |what| s.log.matches(what).count();
        assert_eq!((a.reloads - reloads, said("stay off"), said("PLAN (")), (1, 1, 1), "{}", s.log);
    }
    s.s().broken = false;
    s.idle(120);
    let a = s.s();
    assert!(
        a.on_air() == ["O2", "G1"] && a.wrong().is_empty() && a.open == 0 && a.sched.len() == 1,
        "nft works"
    );
}

/// The rules load again, but the apply that brings the guest WLAN on the air is
/// rolled back. It is tried again, not at once.
#[test]
fn kept_off_retry() {
    let mut s = Sim::new(1);
    s.s().broken = true;
    s.send(&[sim_on("O1", 0), sim_on("G1", 1)]);
    s.s().broken = false;
    s.s().sick = true;
    let reloads = s.s().reloads;
    s.idle(300);
    let air = s.s().on_air();
    let n = s.s().reloads;
    assert!(air == ["O1"] && n == reloads + 2, "rolled back: On the air {air:?}, {} reloads", n - reloads);
    s.idle(300);
    let a = s.s();
    let fine = a.on_air() == ["O1", "G1"] && a.wrong().is_empty() && a.open == 0 && !s.d.guests.waiting;
    assert!(fine, "tried again: On the air {:?}, wrong {:?}", a.on_air(), a.wrong());
}

/// Without kmod-nft-bridge the rules never load, and nothing waits for them.
#[test]
fn no_bridge_no_wait() {
    let mut s = Sim::new(1);
    s.s().broken = true;
    s.s().no_bridge = true;
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    assert!(s.s().on_air() == ["G1"] && !s.d.guests.waiting);
}

/// A guest WLAN that is an ordinary one now loses the rules soon after the sync.
/// One that the controller took away is forgotten when a rollback is no longer
/// possible: Switched on by hand after that, it is an ordinary one.
#[test]
fn forgotten() {
    let mut s = Sim::new(1);
    s.s().guest.insert("F1".into(), true);
    s.send(&[sim_on("F1", 0)]);
    s.idle(60);
    s.s().guest.insert("F1".into(), false);
    s.send(&[sim_on("F1", 0)]);
    s.idle(10);
    assert!(s.s().wrong().is_empty() && s.d.guests.known.is_empty(), "known {:?}", s.d.guests.known);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    s.send(&[sim_on("O1", 1)]);
    s.idle(300);
    assert_eq!(s.d.guests.known.len(), 1, "forgotten too soon");
    s.idle(120);
    assert!(s.d.guests.known.is_empty(), "not forgotten: {:?}", s.d.guests.known);
}

/// While netifd lags behind UCI the names are read every 2 seconds, after 5
/// minutes of it every 10.
#[test]
fn look_pace() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    assert_eq!(s.d.guests.every(), GUEST_EVERY, "settled");
    s.s().uci.push(section("hand", "wifi-iface", &[("device", "radio7"), ("ssid", "O1")]));
    s.idle(60);
    assert_eq!(s.d.guests.every(), GUEST_SOON, "lagging");
    s.idle(300);
    s.s().reads = 0;
    s.idle(60);
    let reads = s.s().reads;
    assert!((5..=7).contains(&reads), "after 5 minutes: {reads} readings in a minute");
}

#[test]
fn schedule_read_retry() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    s.s().kicks.clear();
    let reloads = s.s().reloads;
    s.s().blind = true;
    s.send(&[sim_on("G1", 0), Wlan { sched: true, ..sim_on("O2", 1) }]);
    s.idle(20);
    {
        let mut a = s.s();
        assert!(a.reloads == reloads && a.open == 0 && a.sched.is_empty(), "while waiting: {:?}", a.sched);
        a.blind = false;
    }
    s.idle(130);
    let a = s.s();
    let fine = a.open == 0 && a.wrong().is_empty() && a.kicks.is_empty() && a.on_air() == ["G1", "O2"];
    assert!(fine, "after retry: {:?}, open {}, {:?}, {:?}", a.on_air(), a.open, a.wrong(), a.kicks);
}

/// A schedule switches the first of two WLANs off and on between readings.
#[test]
fn schedule_names() {
    for (first, second) in [("G1", "O2"), ("O1", "G2")] {
        for named in [false, true] {
            let mut s = Sim::new(1);
            s.s().counts_named = named;
            s.s().late = Some([1, 2, 3]);
            s.send(&[Wlan { sched: true, ..sim_on(first, 0) }, sim_on(second, 1)]);
            s.idle(130);
            s.s().kicks.clear();
            for disabled in ["1", "0"] {
                s.s().set("unifi_radio0_1", "disabled", disabled);
                s.d.guests.next_look = clock::now() + GUEST_EVERY;
                s.s().reload(false);
                s.idle(130);
                let a = s.s();
                let fine = a.open == 0 && a.wrong().is_empty() && a.kicks.is_empty();
                assert!(
                    fine,
                    "{first} first, named {named}, disabled={disabled}: {} s, {:?}",
                    a.open,
                    a.wrong()
                );
            }
            assert_eq!(s.s().on_air(), [first, second]);
        }
    }
}

/// One sequence of random changes by the controller, by a schedule and by hand,
/// and restarts of the daemon. Err: what broke a rule.
fn sequence(s: &mut Sim, seed: u64) -> Result<(), String> {
    {
        let mut a = s.s();
        a.counts_named = seed >= 900;
        a.slow = seed % 3 == 1;
        a.survive = !a.slow && seed % 2 == 0;
        a.uci.push(section(
            "default_radio0",
            "wifi-iface",
            &[("device", "radio0"), ("mode", "ap"), ("ssid", "OpenWrt")],
        ));
        a.reload(true);
    }
    let mut trace: Vec<String> = Vec::new();
    let mut wrong = None;
    let rounds = 1 + s.s().rnd.intn(6);
    for _ in 0..rounds {
        let k = s.s().rnd.intn(10);
        if k < 6 {
            let wlans = {
                let mut a = s.s();
                trace.push(a.change());
                trace.push(a.change());
                if seed % 3 == 2 {
                    a.broken = a.rnd.one_in(4);
                    a.sick = a.rnd.one_in(4);
                    a.blind = a.rnd.one_in(4);
                    trace.push(format!("broken={} sick={} blind={}", a.broken, a.sick, a.blind));
                }
                a.wlans.clone()
            };
            s.send(&wlans);
            if seed % 3 != 2 && s.s().rolled_back != 0 {
                return Err(format!("healthy plan rolled back after {trace:?}"));
            }
            let wait = s.s().rnd.intn(20);
            s.idle(wait);
            let mut a = s.s();
            (a.broken, a.sick, a.blind) = (false, false, false);
        } else if k < 8 && !s.s().sched.is_empty() {
            let mut a = s.s();
            let of = a.sched.len();
            let sec = a.rnd.index(of);
            let sec = a.sched[sec].clone();
            trace.push(format!("schedule {sec}"));
            // None: rolled back
            if a.find(&sec).is_some() {
                let other = if a.opt(&sec, "disabled") == "1" { "0" } else { "1" };
                a.set(&sec, "disabled", other);
                a.reload(false);
            }
        } else if k < 9 {
            trace.push("wifi by hand".into());
            s.s().reload(true);
        } else {
            trace.push("daemon restart".into());
            s.restart();
            s.sync();
        }
        s.idle(130);
        let a = s.s();
        let owed = s.d.guests.rejoin.len();
        if !(a.wrong().is_empty() && a.bad.is_empty() && a.unbound.is_empty() && owed == 0) {
            wrong = Some(format!(
                "{:?}, rules on {:?}, disconnected {:?}, without a binding {:?}, owed {owed}, after {trace:?}",
                a.wrong(), a.ifs, a.bad, a.unbound
            ));
            break;
        }
    }
    if let Some(w) = wrong {
        return Err(w);
    }
    let open = s.s().open;
    if seed % 3 != 2 && open > 0 {
        return Err(format!("guests without rules for {open} s, after {trace:?}"));
    }
    Ok(())
}

/// Two minutes after each change, every guest WLAN on the air has the
/// guest rules and no ordinary one does. In every third sequence an apply can
/// meet nft failing, radios that stay down, or an AP that cannot be read. In
/// all others, including slow reloads and stations that survive them, no guest
/// WLAN is on the air without rules for a second. Guests are never disconnected during
/// an apply, nor twice for one clearing, and none is left without a binding.
#[test]
fn sequences() {
    let (kicks, renamed) = (Mutex::new(0), Mutex::new(0));
    all_seeds(seeds(1800), |seed| {
        let mut s = Sim::new(seed);
        let done = sequence(&mut s, seed);
        let a = s.s();
        *kicks.lock().unwrap() += a.kicks.len();
        if a.survive {
            *renamed.lock().unwrap() += a.kicks.len();
        }
        done
    });
    let (kicks, renamed) = (*kicks.lock().unwrap(), *renamed.lock().unwrap());
    eprintln!("{kicks} disconnects, {renamed} with stations that survive a restart");
    // Fewer seeds than all are for slow machines and cannot promise as much
    if seeds(1800) == (0..1800) {
        assert!(kicks >= 30 && renamed >= 10, "too few to say anything");
    }
}

/// The rename that was seen on hardware, second by second: The stations stay
/// associated, and the kernel has the old name for 4 seconds after netifd
/// reports the new one.
#[test]
fn rename_survived() {
    let off = Wlan { on: false, ..sim_on("O2", 1) };
    for (name, without, back) in [
        ("off", vec![sim_on("O1", 0), off, sim_on("G1", 2)], "phy0-ap2"),
        // its section comes back behind that of G1
        ("deleted", vec![sim_on("O1", 0), sim_on("G1", 2)], "phy0-ap1"),
    ] {
        let all = [sim_on("O1", 0), sim_on("O2", 1), sim_on("G1", 2)];
        let mut s = Sim::new(1);
        s.s().survive = true;
        s.send(&all);
        s.idle(60);
        let clearings = {
            let mut a = s.s();
            a.kicks.clear();
            a.late = Some([2, 3, 7]);
            a.open = 0;
            a.clearings
        };
        s.send(&without);
        s.idle(300);
        {
            let mut a = s.s();
            let fine = a.clearings == clearings + 1 && a.kicks == ["phy0-ap1 G1"] && a.bad.is_empty();
            let fine = fine && a.open == 0 && a.unbound.is_empty() && a.ifs == ["phy0-ap1"];
            assert!(
                fine,
                "{name}: {} clearings, {:?} {:?}, {} s, {:?}",
                a.clearings - clearings,
                a.kicks,
                a.bad,
                a.open,
                a.ifs
            );
            // the other direction clears nothing
            a.kicks.clear();
        }
        s.send(&all);
        s.idle(300);
        let a = s.s();
        let fine = a.clearings == clearings + 1 && a.kicks.is_empty() && a.open == 0 && a.ifs == [back];
        assert!(
            fine,
            "{name}, back: {} clearings, {:?}, {} s, {:?}",
            a.clearings - clearings,
            a.kicks,
            a.open,
            a.ifs
        );
    }
}

/// The daemon restarts between a clearing and the disconnect. The rules are
/// there, so it does not know that guests are to be disconnected.
#[test]
fn rejoin_restart() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0)]);
    s.idle(60);
    s.s().kicks.clear();
    s.s().marker = "other".into();
    s.d.guests.reloading(); // not calm
    s.run(|s| s.d.guests.sync(&mut s.d.core));
    assert!(s.d.guests.rejoin.len() == 1 && s.s().kicks.is_empty());
    s.restart();
    s.sync();
    s.idle(300);
    assert_eq!(s.s().kicks, [""; 0]);
}

/// The wait for the names starts at the end of a rollback, which restarts the
/// Wi-Fi once more.
#[test]
fn rollback_settles() {
    for stuck in [false, true] {
        let mut s = Sim::new(1);
        s.send(&[sim_on("O1", 0), sim_on("G1", 1)]);
        s.idle(60);
        {
            let mut a = s.s();
            (a.stuck, a.sick, a.rollback_time) = (stuck, !stuck, 10);
        }
        s.send(&[sim_on("G1", 1)]);
        let back = s.s().rolled_back;
        assert!(back != 0);
        assert_eq!(s.d.guests.settle_by, SIM_START + SECOND * back + GUEST_SETTLE, "stuck {stuck}");
    }
}

#[test]
fn last_interface() {
    let off = Wlan { on: false, ..sim_on("G1", 0) };
    let renamed = Wlan { ssid: "O2".into(), ..off.clone() };
    let other = wlan("G2", 1, [false, true]);
    for (name, next) in [
        ("removed", vec![]),
        ("paused", vec![off.clone()]),
        ("another radio active", vec![off, other.clone()]),
        ("renamed and paused", vec![renamed]),
    ] {
        let mut s = Sim::new(1);
        s.s().survive = true;
        let mut first = vec![sim_on("G1", 0)];
        if next.len() == 2 {
            first.push(other.clone());
        }
        s.send(&first);
        s.idle(60);
        s.s().kicks.clear();
        s.s().late = Some([1, 6, 10]);
        s.send(&next);
        s.idle(60);
        let a = s.s();
        let fine =
            a.open == 0 && a.wrong().is_empty() && a.kicks.is_empty() && !a.ifs.contains(&"phy0-ap0".into());
        assert!(fine, "{name}: open {}, rules {:?}, kicks {:?}", a.open, a.ifs, a.kicks);
    }
}

#[test]
fn held_restart_read_retry() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("O1", 0), sim_on("G2", 1)]);
    s.idle(60);
    s.s().sick = true;
    s.send(&[sim_on("O1", 0)]);
    s.idle(60);
    {
        let a = s.s();
        assert!(a.rolled_back != 0 && a.table && a.open == 0, "expected a rollback to the guest WLAN");
    }
    s.restart();
    s.sync();
    let rules = s.s().loaded.clone();
    let clears = s.s().clearings;
    s.s().blind = true;
    s.sync();
    s.s().blind = false;
    s.idle(130);
    {
        let mut a = s.s();
        let fine = a.loaded == rules && a.clearings == clears && a.unbound.is_empty() && a.wrong().is_empty();
        assert!(fine, "{} clearings, without a binding {:?}", a.clearings - clears, a.unbound);
        a.table = false;
        a.ifs.clear();
        a.blind = true;
    }
    s.sync();
    let a = s.s();
    let cut_off = a.table && a.ifs.contains(&"phy0-ap1".into()) && !a.loaded.contains("chain guest_policy_");
    assert!(cut_off, "expected the cut-off when the previous rules are gone");
}

/// The guests of several interfaces were disconnected in any order.
fn in_order(mut events: Vec<&str>) -> Vec<&str> {
    for same in events
        .chunk_by_mut(|a, b| a.contains(" kick ") && cut(a, " ").0 == cut(b, " ").0 && b.contains(" kick "))
    {
        same.sort_unstable();
    }
    events
}

/// Names the rules of each load by their first appearance, in place of their sum:
/// They are not the recorded ones in every line (testdata/changed), but they
/// change and come back when those do.
fn by_content(events: &mut [String]) {
    let mut seen = Vec::new();
    for e in events.iter_mut().filter(|e| e.contains(" load ")) {
        let Some((head, sum)) = e.rsplit_once(' ') else { continue };
        let n = seen.iter().position(|s| s == sum).unwrap_or_else(|| {
            seen.push(sum.to_string());
            seen.len() - 1
        });
        *e = format!("{head} rules {n}");
    }
}

/// Plays a recorded sequence again with the same random numbers. The changes of
/// the AP are the same, and come in the same second.
fn same_as_recorded(c: &base::golden::Case) -> Result<(), String> {
    let drawn = c.input["drawn"].as_array().unwrap().iter().map(|n| n.as_i64().unwrap()).collect();
    let mut s = Sim::with(Rnd::Drawn(drawn));
    s.s().events = Some(Vec::new());
    let done = sequence(&mut s, c.input["seed"].as_u64().unwrap());
    let mut a = s.s();
    let mut got = a.events.take().unwrap();
    let mut want: Vec<String> =
        c.output["events"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    by_content(&mut got);
    by_content(&mut want);
    let got = in_order(got.iter().map(String::as_str).collect());
    let want = in_order(want.iter().map(String::as_str).collect());
    for n in 0..got.len().max(want.len()) {
        let (got, want) = (got.get(n), want.get(n));
        if got != want {
            return Err(format!("event {n}:\n got {got:?}\nwant {want:?}\n{done:?}"));
        }
    }
    let counts = json!([done.is_err(), a.open, a.covered, a.reloads]);
    let want = json!([c.output["wrong"] != "", c.output["open"], c.output["covered"], c.output["reloads"]]);
    if counts != want {
        return Err(format!("wrong, open, covered, reloads: {counts}, want {want}: {done:?}"));
    }
    Ok(())
}

/// OXIDAIR_GOLDEN_SIM names another file than the one in the tree.
#[test]
fn golden_sequences() {
    let file = std::env::var("OXIDAIR_GOLDEN_SIM").unwrap_or_else(|_| "uow/guest_sequences.jsonl".into());
    let cases = base::golden::cases(&file);
    let all = u64::try_from(cases.len()).unwrap();
    all_seeds(0..all, |i| same_as_recorded(&cases[usize::try_from(i).unwrap()]));
}
