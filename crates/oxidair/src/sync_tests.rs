// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use base::exec::Failed;
use base::log::capture;
use openwrt::collect_script;
use std::sync::{Arc, Mutex};

#[test]
fn wait_for_the_wifi() {
    let health = |state, why: &str| Health { state, why: why.into() };
    let cac = || health(HealthState::WaitingOnDfs, "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS)]");
    let acs = "WLANs still starting: [phy0-ap0 (ACS) phy1-ap1 (waiting on DFS)]";
    let gone = "WLANs not on the air: [phy1-ap1 (no channel)]";
    let run = |after: u32, then: Health| {
        let mut calls = 0;
        let check = || {
            calls += 1;
            if calls <= after {
                cac()
            } else {
                then.clone()
            }
        };
        (wait_wifi_health(check, |_| ()), calls)
    };
    // rides out a 60 s DFS CAC and judges the siblings then
    assert_eq!(run(6, health(HealthState::Ok, "2 radios ok")), (Ok("2 radios ok".into()), 7));
    assert_eq!(run(6, health(HealthState::Broken, gone)), (Err(gone.into()), 7));
    // accepts DFS alone once the tries run out, for a CAC of 10 minutes
    assert_eq!(run(99, cac()), (Ok(cac().why), 16));
    // but not when another radio is still stuck in ACS
    assert_eq!(run(0, health(HealthState::Starting, acs)), (Err(acs.into()), 16));
    assert_eq!(run(0, health(HealthState::Broken, gone)), (Err(gone.into()), 4));
}

// A controller disable must preserve the station. A local opt-out
// removes it even on a failed plan because the watcher won't be running.
// Only the AP commands are simulated.
#[test]
fn mesh_after_apply() {
    #[derive(Clone, Copy, Default)]
    struct Case {
        name: &'static str,
        fail: &'static str,
        want: &'static str,
        held: bool,
        change: bool,
        log_only: bool,
        local_off: bool,
        empty: bool, // the AP reports no radios
    }
    let c = |name, want| Case { name, want, ..Case::default() };
    let change = |name, want| Case { change: true, ..c(name, want) };
    let off = |name, want| Case { local_off: true, ..c(name, want) };
    for tc in [
        c("no changes", "plan disarm children"),
        Case { held: true, ..c("refused", "plan") },
        Case { held: true, ..change("held with changes", "plan") },
        Case { held: true, ..off("local off while held", "plan remove") },
        Case { log_only: true, ..change("log only", "plan") },
        Case { fail: "plan", ..c("plan failed", "plan") },
        Case { fail: "apply", ..change("apply failed", "plan apply rollback") },
        Case { fail: "health", ..change("health failed", "plan apply rollback") },
        Case { fail: "confirm", ..change("confirmation failed", "plan apply confirm") },
        change("confirmed", "plan apply confirm disarm children"),
        off("local off", "plan children remove"),
        Case { fail: "plan", ..off("local off and plan failed", "plan remove") },
        Case { empty: true, ..change("no radios", "plan") },
        Case { empty: true, change: true, ..off("local off and no radios", "plan remove") },
        Case { log_only: true, ..off("local off and log only", "plan") },
    ] {
        let events = Arc::new(Mutex::new((Vec::<&str>::new(), false)));
        let seen = events.clone();
        let ap = Arc::new(Client::func(move |cmd, _| {
            let (events, applied) = &mut *seen.lock().unwrap();
            let (event, out) = if cmd == collect_script() {
                let radio = r#"{"radio0":{"up":true,"config":{"band":"2g"},"interfaces":[]}}"#;
                return Ok(if tc.empty {
                    b"=== board\n{}\n=== wstatus\n{}\n".to_vec()
                } else {
                    format!("=== board\n{{}}\n=== wstatus\n{radio}\n=== devphy\nradio0 phy0\n").into_bytes()
                });
            } else if cmd.contains("/etc/oxidair/users") {
                return Ok(b"done".to_vec());
            } else if cmd.starts_with("uci show wireless;") {
                if !events.is_empty() {
                    // plan again after confirmation
                    return Ok(b"system.@system[0].timezone='UTC0'\n".to_vec());
                }
                ("plan", "system.@system[0]=system\nsystem.@system[0].timezone='GMT0'\n")
            } else if cmd.starts_with("ubus call network.wireless status") {
                if *applied && tc.fail == "health" {
                    return Err(Failed::new(base::err!("radio unavailable")));
                }
                let status =
                    r#"{"radio0":{"up":true,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]}}"#;
                return Ok(status.into());
            } else if cmd.contains("echo applied") {
                *applied = true;
                ("apply", "applied")
            } else if cmd.contains("rm /etc/oxidair/pending-") {
                ("confirm", "")
            } else if cmd.contains("active=/etc/oxidair/restoring-") {
                ("rollback", "")
            } else if cmd.contains("uci delete wireless.unifi_mesh") {
                ("remove", "")
            } else if cmd.contains("/mesh.disabled") {
                ("disarm", "")
            } else if cmd.contains("/mesh-down.sh") {
                ("children", "")
            } else {
                return Ok(Vec::new());
            };
            events.push(event);
            if event == tc.fail {
                return Err(Failed::new(base::err!("simulated failure")));
            }
            Ok(out.into())
        }));
        let _c = clock::freeze(base::Time::unix(1_000_000));
        let dir = TempDir::new();
        let mut d = Daemon::test(&ap, &dir);
        d.core.apply = !tc.log_only;
        d.core.opts.mesh_uplink = !tc.local_off;
        d.core.x.s.rolled_back = tc.held;
        let mut cfg = format!("mesh.status={}\n", if tc.local_off { "enabled" } else { "disabled" });
        if tc.change {
            cfg += "system.timezone=UTC0\n";
        }
        std::fs::write(d.core.cfg_path(), cfg).unwrap();
        d.sync_ap(&ap);
        assert_eq!(events.lock().unwrap().0.join(" "), tc.want, "{}", tc.name);
    }
}

// After every later sync, not before it, the relay looks at hostapd's
// sockets again.
#[test]
fn resync_follows_reload() {
    let ap = Arc::new(Client::func(|_, _| Ok(Vec::new())));
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    d.core.apply = false;
    d.ft = Some(crate::ft::Ft::serving("before the reload"));
    d.scans.defer_background();
    let ((), logged) = capture(|| d.resync_ap(&ap));
    // sync_ap finds no system_cfg, sync_ft no WLAN: One line each.
    let synced = logged.find("plan: ").expect("no sync");
    let looked = logged.find("FT: no WLAN").expect("the relay did not look at hostapd again");
    assert!(synced < looked, "the relay looked before the Wi-Fi was synced:\n{logged}");
    assert!(d.scans.last_rrm().is_zero(), "the neighbour lists are not due");
}

#[test]
fn messages_of_an_apply() {
    for (how, want) in [
        ("reload", "apply 7: committed, reloading; checking (rollback in 5 min unless confirmed)"),
        ("live", "apply 7: committed, MAC lists changed in hostapd without a Wi-Fi reload; checking (rollback in 5 min unless confirmed)"),
        ("reload: no hostapd control socket for phy0-ap0", "apply 7: committed, live MAC list update not possible (no hostapd control socket for phy0-ap0): Wi-Fi reloaded; checking (rollback in 5 min unless confirmed)"),
    ] {
        assert_eq!(applied_msg("7", how), want);
    }
}

/// With the AP's address on the move the controller has to answer to the new
/// one. Another interface of the AP proves nothing.
#[test]
fn controller_on_the_new_address() {
    let to_vlan = [Op::add(MGMT_DEVICE, "device"), Op::set("network.lan.device", MGMT_BRIDGE, "br-lan")];
    let other_vlan = [Op::list(format!("{MGMT_DEVICE}.ports"), vec!["eth0.30".into()], "eth0.20")];
    let back = [Op::set("network.lan.device", "br-lan", MGMT_BRIDGE), Op::del(MGMT_DEVICE, "device")];
    let ports = [Op::set("network.lan.device", "br-lan.1", "br-lan")];
    let ap = Client::func(|cmd, _| {
        let on = |dev: &str| cmd.contains(&format!("show dev {dev};"));
        let out = if on(MGMT_BRIDGE) { "    inet 192.0.2.60/24 scope global\n" } else { "" };
        let out = if on("br-lan") { "    inet 198.51.100.2/24 scope global\n" } else { out };
        Ok(out.into())
    });
    let (new, lan, other) = ("192.0.2.60", "198.51.100.2", "203.0.113.9");
    for (name, ops, good) in [
        ("to a VLAN", &to_vlan[..], vec![new]),
        ("to another VLAN", &other_vlan, vec![new]),
        ("back", &back, vec![lan]),
        ("ports only", &ports, vec![new, lan, other]),
        ("nothing", &[], vec![new, lan, other]),
    ] {
        for from in [new, lan, other] {
            let got = from_own_address(&ap, ops, from.parse().unwrap());
            assert_eq!(got.is_ok(), good.contains(&from), "{name}, {from}: {got:?}");
        }
    }
    let gone = Client::func(|_, _| Err(Failed::new(base::err!("no such interface"))));
    assert!(from_own_address(&gone, &to_vlan, new.parse().unwrap()).is_err());
}
