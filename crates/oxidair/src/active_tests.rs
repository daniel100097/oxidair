// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::daemon::Daemon;
use crate::rollback::arm_recovery;
use crate::sim::{sim_on, Sim, Wlan};
use crate::tool_tests::TempDir;
use base::exec::Failed;
use base::{clock, err, Dur};
use device::{Outcome, Reply};
use openwrt::{Client, Radio, Snapshot, Station};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

#[test]
fn snapshots() {
    let dir = TempDir::new();
    let mut d = Daemon::test(&Arc::new(Client::func(|_, _| Ok(Vec::new()))), &dir);
    let c = &mut d.core;
    let path = c.cfg_path();
    let id = |p: &Path| {
        let m = fs::metadata(p).unwrap();
        (m.ino(), m.mode() & 0o777)
    };
    fs::write(&path, "first").unwrap();
    assert_eq!(active_path(&path), path, "missing upgrade fallback");
    c.x.s.traffic_policy = Some(r#"{"Limits":[]}"#.into());
    assert!(confirm_settings(c, false) && c.x.s.traffic_policy.is_none(), "upgrade");
    let first = id(&active_path(&path));
    assert_eq!(first.1, 0o600);
    assert!(confirm_settings(c, false), "no-op");
    assert_eq!(id(&active_path(&path)), first, "rewrote unchanged settings");
    fs::write(&path, "second").unwrap();
    save_settings(&path, TRIAL_FILE).unwrap();
    assert_eq!(id(&snapshot_path(&path, TRIAL_FILE)).1, 0o600);
    fs::write(&path, "third").unwrap();
    assert!(confirm_settings(c, true), "promotion");
    assert_eq!(read_text(&active_path(&path)), "second", "confirmed a different request");
    let r = Reply {
        kind: "setparam".into(),
        cfg_version: c.x.s.cfg_version.clone(),
        system_cfg: "third".into(),
        ..Reply::default()
    };
    let o = c.x.handle(&serde_json::to_vec(&r).unwrap(), clock::now()).unwrap();
    assert!(o.system_cfg_changed, "stored request differs from the active one");
    // Nothing is left of the temporary files
    assert!(fs::read_dir(&*dir).unwrap().all(|f| !f.unwrap().file_name().to_string_lossy().starts_with('.')));
}

#[test]
fn errors_in_words() {
    let dir = TempDir::new();
    let e = read_file(&dir.join("no")).unwrap_err();
    assert!(e.not_exist() && e.to_string().ends_with("/no: no such file or directory"), "{e}");
    assert!(read_file(&dir).unwrap_err().to_string().starts_with("read /"));
    assert!(save_settings(&dir.join("no"), TRIAL_FILE).unwrap_err().not_exist());
    assert_eq!(text(b"a\xffb".to_vec()), "a\u{fffd}b");
}

/// The controller sends settings.
fn provision(s: &mut Sim, version: &str, system_cfg: &str) -> Outcome {
    let r = Reply {
        kind: "setparam".into(),
        cfg_version: version.into(),
        system_cfg: system_cfg.into(),
        ..Reply::default()
    };
    s.d.core.x.handle(&serde_json::to_vec(&r).unwrap(), clock::now()).unwrap()
}

/// The settings for these WLANs, without sending them.
fn settings(s: &Sim, wlans: &[Wlan]) -> String {
    let mut ap = s.s();
    ap.wlans = wlans.to_vec();
    ap.config()
}

/// A sync over another client than the simulation's own.
fn sync_over(s: &mut Sim, ap: &Arc<Client>) {
    s.run(|s| s.d.sync_ap(ap));
}

#[test]
fn guest_split() {
    let mut s = Sim::new(1);
    s.s().broken = true;
    let cfg = settings(&s, &[sim_on("O1", 0), sim_on("G1", 1)]);
    provision(&mut s, "v1", &cfg);
    s.sync();
    s.s().broken = false;
    s.s().sick = true;
    s.idle(200);
    assert!(s.d.core.x.s.rolled_back && s.d.guests.waiting, "{}", s.log);
    provision(&mut s, "v2", "");
    s.sync();
    assert!(s.d.core.x.s.awaiting_replacement(), "bad split");
    s.idle(400);
    let state = &s.d.core.x.s;
    let held = state.awaiting_replacement() && state.rolled_back;
    assert!(held && !s.s().on_air().contains(&"G1".into()), "{}", s.log);
    let cfg = settings(&s, &[sim_on("O2", 0)]);
    let o = provision(&mut s, "v2", &cfg);
    assert!(o.system_cfg_saved && o.replacement, "complete replacement did not trigger a plan");
    s.sync();
    s.idle(65);
    assert_eq!(s.s().on_air(), ["O2"], "{}", s.log);
    let same = provision(&mut s, "v2", &cfg);
    assert!(!same.system_cfg_changed, "identical settings triggered a plan");
    let cfg = settings(&s, &[sim_on("O3", 0)]);
    let changed = provision(&mut s, "v2", &cfg);
    assert!(changed.system_cfg_changed, "changed settings under the same version did not trigger a plan");
}

#[test]
fn revert_pending_request() {
    let mut s = Sim::new(1);
    let initial = s.s().config();
    assert!(provision(&mut s, "v1", &initial).system_cfg_saved);
    s.sync();
    let installed = Arc::new(AtomicBool::new(false));
    let (login, air) = (installed.clone(), s.ap.clone());
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd.contains("/etc/oxidair/users") {
            login.store(stdin.is_some_and(|b| !b.is_empty()), SeqCst);
            return Ok(b"done".to_vec());
        }
        if cmd.starts_with("uci show wireless;") && login.load(SeqCst) {
            return Err(Failed::new(err!("router busy")));
        }
        pass(&air, cmd, stdin)
    }));
    let login =
        "users.status=enabled\nusers.1.status=enabled\nusers.1.name=example\nusers.1.password=$6$test-only\n";
    for request in [format!("{initial}{login}"), initial.clone()] {
        let o = provision(&mut s, "v1", &request);
        assert!(o.system_cfg_saved);
        if o.system_cfg_changed {
            sync_over(&mut s, &ap);
        }
        assert_eq!(installed.load(SeqCst), request != initial, "managed login after settings changed");
    }
    assert!(
        !provision(&mut s, "v1", &initial).system_cfg_changed,
        "identical request triggered another plan"
    );
}

/// The simulated AP's answer.
fn pass(air: &Client, cmd: &str, stdin: Option<&[u8]>) -> base::exec::Output {
    match stdin {
        Some(b) => air.run_stdin(cmd, b),
        None => air.run(cmd),
    }
}

#[test]
fn pending_guest() {
    let mut s = Sim::new(3);
    let send = |s: &mut Sim, version: &str, w: Wlan| {
        let cfg = settings(s, &[w]).replace("aaa.1.wpa=0\n", "");
        provision(s, version, &cfg)
    };
    send(&mut s, "v1", sim_on("O1", 0));
    s.sync();
    s.idle(60);
    let pending = Arc::new(AtomicBool::new(false));
    let (p, air) = (pending.clone(), s.ap.clone());
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd.contains("for state in pending restoring") && p.load(SeqCst) {
            return Ok(b"pending\n".to_vec());
        }
        if cmd.contains("rm /etc/oxidair/pending-") {
            p.store(true, SeqCst);
            return Err(Failed::new(err!("permission denied")));
        }
        pass(&air, cmd, stdin)
    }));
    let sync = |s: &mut Sim| {
        s.d.guests.ap = ap.clone();
        sync_over(s, &ap);
        s.run(|s| s.d.guests.synced(&mut s.d.core));
    };
    let protected = |s: &Sim| {
        let ap = s.s();
        ap.table && ap.ifs.contains(&"phy0-ap0".into()) && ap.open == 0
    };
    send(&mut s, "v2", sim_on("G1", 0));
    sync(&mut s);
    assert!(pending.load(SeqCst) && s.d.core.x.s.rolled_back && protected(&s), "{}", s.log);
    assert!(send(&mut s, "v3", sim_on("O2", 0)).replacement, "not replaced");
    sync(&mut s);
    assert!(s.d.core.x.waiting_rollback && !s.d.core.x.s.rolled_back, "not waiting");
    s.restart();
    s.d.core.x.waiting_rollback = false;
    arm_recovery(&mut s.d.core.x);
    sync(&mut s);
    s.idle(60);
    assert!(s.d.core.x.waiting_rollback && protected(&s), "{}", s.log);
    assert_eq!(s.s().opt("unifi_radio0_1", "encryption"), "none", "{}", s.log);
}

#[test]
fn guest_ordinary_rollback() {
    let mut s = Sim::new(3);
    let cfg = settings(&s, &[sim_on("G1", 0)]);
    s.write_cfg(&cfg.replace("aaa.1.wpa=0\n", ""));
    s.sync();
    s.idle(65);
    let protected = |s: &Sim| {
        let ap = s.s();
        ap.table && ap.ifs.contains(&"phy0-ap0".into()) && ap.open == 0
    };
    assert!(protected(&s), "baseline");
    let key = "aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=example-test-only";
    let cfg = cfg.replacen("aaa.1.wpa=0", key, 1).replacen("aaa.1.is_guest=true", "aaa.1.is_guest=false", 1);
    s.write_cfg(&cfg);
    s.s().sick = true;
    s.sync();
    s.idle(600);
    assert!(protected(&s), "{}", s.log);
    assert!(s.s().rolled_back != 0, "{}", s.log);
    assert_eq!(s.s().opt("unifi_radio0_1", "encryption"), "none", "{}", s.log);
    s.restart();
    s.sync();
    s.idle(65);
    assert!(protected(&s), "{}", s.log);
}

#[test]
fn signal_held() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("O1", 0)]);
    s.idle(65);
    let cfg = s.s().config();
    s.write_cfg(&format!("{cfg}radio.1.channel=11\nstamgr.1.radio=ng\nstamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=20\n"));
    s.s().sick = true;
    s.sync();
    assert!(s.d.core.x.s.rolled_back, "no rollback");
    let kicks = Arc::new(AtomicUsize::new(0));
    let n = kicks.clone();
    let ap = Client::func(move |cmd, _| {
        n.fetch_add(usize::from(cmd.contains("del_client")), SeqCst);
        Ok(Vec::new())
    });
    let weak = Station { mac: "02:00:00:00:00:03".into(), signal: -80, ..Station::default() };
    let vap = Radio {
        iface: "phy0-ap0".into(),
        bssid: "02:00:00:00:00:10".into(),
        mode: "Master".into(),
        stations: vec![weak],
        ..Radio::default()
    };
    let radio = Radio { band: "ng".into(), vaps: vec![vap], ..Radio::default() };
    let snap = Snapshot { radios: vec![radio], ..Snapshot::default() };
    for _ in 0..2 {
        let active = s.d.core.active_settings();
        s.d.signal.signal_rules(&ap, Some(&snap), &active, true);
        clock::sleep(Dur::secs(31));
    }
    assert_eq!(kicks.load(SeqCst), 0, "a rule that was rolled back: {}", s.log);
}

#[test]
fn portal_union() {
    let mut s = Sim::new(3);
    for (name, ssid, vid) in
        [(CONFIRMED_FILE, "G1", 20), (TRIAL_FILE, "G2", 30), ("system_cfg.txt", "G3", 40)]
    {
        let portal = "redirector.status=enabled\nredirector.url=http://192.0.2.1/guest/\n";
        let vlan = format!("bridge.1.devname=br0.{vid}\nbridge.1.port.1.devname=ath1\n");
        let cfg = settings(&s, &[sim_on(ssid, 0)]) + portal + &vlan;
        fs::write(snapshot_path(&s.d.core.cfg_path(), name), cfg).unwrap();
    }
    let vlans = |s: &mut Sim| {
        let (g, read) = s.d.guests.config(&s.d.core);
        assert!(read.is_ok() && g.portal);
        g.vlans
    };
    s.d.core.x.waiting_rollback = true;
    assert_eq!(vlans(&mut s), ["20", "30"]);
    s.d.core.x.waiting_rollback = false;
    s.d.core.x.s.rolled_back = true;
    assert_eq!(vlans(&mut s), ["20"]);
}

#[test]
fn vlan_held() {
    const NETWORK: &str = "network.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='eth0'\nnetwork.uowvlan20=device\nnetwork.uowvlan20.name='br-uow20'\nnetwork.uowvlan20.type='bridge'\nnetwork.uowvlan20.ports='eth0.20'\nnetwork.uow20=interface\nnetwork.uow20.device='br-uow20'\nnetwork.uow20.proto='none'\n";
    let mut s = Sim::new(3);
    let cfg = settings(&s, &[sim_on("O1", 0)])
        + "radio.1.channel=6\nbridge.1.devname=br0.20\nbridge.1.port.1.devname=ath1\n";
    s.write_cfg(&cfg);
    let (tries, broken) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let (n, missing, air) = (tries.clone(), broken.clone(), s.ap.clone());
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd.contains("nft list table bridge unifi_vlan") {
            n.fetch_add(1, SeqCst);
            if missing.load(SeqCst) {
                return Err(Failed::new(err!("bridge missing")));
            }
            return Ok(Vec::new());
        }
        let mut out = pass(&air, cmd, stdin)?;
        if cmd.starts_with("uci show wireless;") {
            out.extend(NETWORK.as_bytes());
        }
        Ok(out)
    }));
    s.d.guests.ap = ap.clone();
    let sync = |s: &mut Sim| {
        sync_over(s, &ap);
        s.run(|s| s.d.guests.synced(&mut s.d.core));
    };
    sync(&mut s);
    s.idle(60);
    assert_eq!(s.s().opt("unifi_radio0_1", "network"), "uow20", "no vlan");
    s.s().sick = true;
    broken.store(true, SeqCst);
    s.write_cfg(&cfg.replacen("channel=6", "channel=11", 1));
    sync(&mut s);
    assert!(s.d.guests.vlan_pending && s.d.core.x.s.rolled_back, "{}", s.log);
    broken.store(false, SeqCst);
    let old = tries.load(SeqCst);
    s.idle(1800);
    let held = !s.d.guests.vlan_pending && s.d.core.x.s.rolled_back;
    assert!(held && tries.load(SeqCst) != old && s.s().on_air().len() == 1, "{}", s.log);
}

#[test]
fn leftovers_of_the_go_version() {
    let dir = TempDir::new();
    for f in [".settings-123456", ".settings-9", "system_cfg.txt", "state.json"] {
        fs::write(dir.join(f), "x").unwrap();
    }
    remove_leftovers(&dir);
    remove_leftovers(&dir.join("no"));
    let mut left: Vec<_> = fs::read_dir(&*dir).unwrap().flatten().map(|e| e.file_name()).collect();
    left.sort();
    assert_eq!(left, ["state.json", "system_cfg.txt"]);
}
