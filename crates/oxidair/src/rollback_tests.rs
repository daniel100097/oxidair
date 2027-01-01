// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::refused_bridge::{net_sig, refused_path};
use crate::sim::{sim_on, Sim, Wlan};
use crate::traffic::Traffic;
use base::clock::{HOUR, SECOND};
use base::exec::{Failed, Output};
use base::Error;
use device::{Action, AdoptRequest, Outcome, Reply, State};
use openwrt::SNMP_CONF;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

const MAC: &str = "02:00:00:00:00:01";
const KEY: &str = "a066a066a066a066a066a066a066a066";

fn provision(version: &str, cfg: &str) -> Reply {
    Reply { kind: "setparam".into(), cfg_version: version.into(), system_cfg: cfg.into(), ..Reply::default() }
}

impl Sim {
    /// The controller answers.
    #[track_caller]
    pub(crate) fn reply(&mut self, r: &Reply) -> Outcome {
        self.d.core.x.handle(&serde_json::to_vec(r).unwrap(), clock::now()).unwrap()
    }
    /// The version in the next inform.
    #[track_caller]
    pub(crate) fn reported(&mut self) -> String {
        self.d.core.x.dev.mac = vec![2, 0, 0, 0, 0, 1];
        let body = self.d.core.x.payload(clock::now(), None).unwrap();
        let m: Value = serde_json::from_slice(&body).unwrap();
        m["cfgversion"].as_str().unwrap().into()
    }
    fn config(&self) -> String {
        self.s().config()
    }
    fn on_air(&self) -> Vec<String> {
        self.s().on_air()
    }
    #[track_caller]
    pub(crate) fn saved(&self) -> State {
        State::load(self.d.core.state_path()).unwrap().unwrap()
    }
    /// Whether the rejected settings are tried again that much later.
    fn retries(&mut self, answered: bool, later: Dur) -> bool {
        retry_rollback(&mut self.d.core.x, answered, clock::now() + later)
    }
    fn retries_recovered(&mut self) -> bool {
        let at = self.d.core.x.recover_after;
        retry_rollback(&mut self.d.core.x, true, at)
    }
    fn rolled_back(&self) -> i64 {
        self.s().rolled_back
    }
}

/// Another client for the same AP. `look` sees each command first and may
/// answer it.
fn client(s: &Sim, look: impl Fn(&str, &str) -> Option<Output> + Send + Sync + 'static) -> Arc<Client> {
    let air = s.ap.clone();
    Arc::new(Client::func(move |cmd, stdin| {
        let text = String::from_utf8_lossy(stdin.unwrap_or_default());
        look(cmd, &text).unwrap_or_else(|| air.run_stdin(cmd, text.as_bytes()))
    }))
}

/// The same with more in the AP's UCI.
pub(crate) fn with_network(
    s: &Sim,
    network: &str,
    look: impl Fn(&str, &str) -> Option<Output> + Send + Sync + 'static,
) -> Arc<Client> {
    let (air, network) = (s.ap.clone(), network.to_string());
    client(s, move |cmd, stdin| {
        look(cmd, stdin).or_else(|| {
            cmd.starts_with("uci show wireless;").then(|| {
                let mut out = air.run(cmd)?;
                out.extend_from_slice(network.as_bytes());
                Ok(out)
            })
        })
    })
}

#[test]
fn rollback_inform() {
    let mut s = Sim::new(1);
    s.s().wlans = vec![sim_on("Test", 0)];
    let cfg = s.config();
    s.reply(&provision("v1", &cfg));
    s.s().sick = true;
    s.sync();
    assert_ne!(s.rolled_back(), 0, "expected a rollback");
    assert_eq!(s.reported(), "0");
    s.restart();
    s.d.core.x.s = s.saved();
    for i in 0..5 {
        let o = s.reply(&provision("v1", &cfg));
        let again = o.changed || o.system_cfg_saved || s.retries(true, HOUR);
        assert!(!again, "repeated settings restarted the apply: {o:?}");
        s.sync();
        assert_eq!(s.reported(), if i < 2 { "0" } else { "v1" }, "answer {i}");
        let warned = o.events.iter().any(|e| e.contains("remain unapplied"));
        assert_eq!(warned, i == 2, "expected exactly one acknowledgement warning");
    }
    assert!(s.on_air().is_empty(), "failed settings were retried");
    s.s().wlans = vec![sim_on("Other", 0)];
    let cfg = s.config();
    assert!(s.reply(&provision("v1", &cfg)).replacement, "missed corrected settings under the same version");
    s.sync();
    assert_eq!(s.reported(), "v1");
}

#[test]
fn rollback_recovery() {
    for sick in [false, true] {
        let mut s = Sim::new(1);
        s.s().wlans = vec![sim_on("Test", 0)];
        let cfg = s.config();
        s.reply(&provision("v1", &cfg));
        s.d.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
        assert!(!s.retries(true, Dur::ZERO), "retried without delay");
        assert!(!s.retries(false, HOUR), "retried without the controller");
        assert!(s.retries(true, MINUTE), "no retry on recovery");
        s.s().sick = sick;
        s.sync();
        let settled = s.d.core.x.s.rolled_back == sick && !s.d.core.x.retrying && !s.retries(true, HOUR);
        assert!(settled, "sick={sick}: retry did not settle");
        let st = s.saved();
        assert_eq!((st.rolled_back, st.retry_after), (sick, 0), "persistent state");
    }
}

#[test]
fn rollback_forget() {
    let mut s = Sim::new(1);
    s.s().wlans = vec![sim_on("Test", 0)];
    let settings = provision("v1", &s.config());
    s.reply(&settings);
    s.d.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
    s.reply(&Reply { kind: "setdefault".into(), ..Reply::default() });
    (s.d.guests.waiting, s.d.guests.loaded) = (true, true);
    assert!(!s.d.guests.due(&mut s.d.core) && !s.retries(true, HOUR), "removal retried rejected settings");
    s.sync();
    s.restart();
    s.sync();
    assert!(s.on_air().is_empty(), "rejected WLAN came on air after removal");
    s.d.core.x.apply_adopt(AdoptRequest { key: KEY.into(), ..AdoptRequest::default() });
    let o = s.reply(&settings);
    let confirmed = o.guest_config_confirmed && o.replacement && !s.d.core.x.s.rolled_back;
    assert!(confirmed, "new controller could not confirm its settings: {o:?}");
}

#[test]
fn rollback_pending() {
    let mut s = Sim::new(1);
    s.s().wlans = vec![sim_on("Test", 0)];
    let settings = provision("v1", &s.config());
    s.reply(&settings);
    // What the state file says while the AP changes its settings.
    let pending = Arc::new(Mutex::new(State::default()));
    let (path, seen) = (s.d.core.state_path(), pending.clone());
    let ap = client(&s, move |cmd, _| {
        if cmd.contains("uci batch") {
            *seen.lock().unwrap() = State::load(&path).unwrap().unwrap();
        }
        None
    });
    s.d.sync_ap(&ap);
    let first = pending.lock().unwrap().clone();
    assert!(
        first.rolled_back && first.retry_on_start && first.retry_after == 0,
        "restart during the first apply would report an unconfirmed version"
    );
    let st = s.saved();
    assert!(!st.rolled_back && st.cfg_version == "v1", "confirmation did not clear the pending state");
    let restart = |s: &mut Sim| {
        s.restart();
        s.d.core.x.s = first.clone();
        arm_recovery(&mut s.d.core.x);
        s.sync();
        assert!(!s.retries(true, ROLLBACK_DELAY - SECOND), "retried before the timer");
        assert!(!s.retries(false, HOUR), "retried without an inform");
        assert!(s.retries_recovered(), "missed interrupted apply");
    };
    // Power loss can leave the new settings in UCI without a live timer.
    for sick in [true, false] {
        restart(&mut s);
        s.s().sick = sick;
        s.sync();
        let st = s.saved();
        assert_eq!((st.rolled_back, st.retry_on_start), (sick, sick), "already applied UCI");
        assert!(!s.retries(true, HOUR), "already applied UCI, sick={sick}: retried");
    }
    // The old timer restored UCI. Capture the state during the second apply.
    {
        let mut ap = s.s();
        ap.uci = ap.backup.clone();
    }
    restart(&mut s);
    *pending.lock().unwrap() = State::default();
    s.d.sync_ap(&ap);
    let second = pending.lock().unwrap().clone();
    assert!(
        !s.d.core.x.s.rolled_back && !s.on_air().is_empty(),
        "timer rollback did not get one checked apply"
    );
    assert!(second.rolled_back && !second.retry_on_start, "state during the second apply");
    s.restart();
    s.d.core.x.s = second;
    assert!(!s.retries(true, HOUR), "second interruption retried again");
}

#[test]
fn rollback_guest_restart() {
    let mut s = Sim::new(1);
    s.send(&[sim_on("G1", 0), sim_on("G2", 1)]);
    s.idle(60);
    s.s().sick = true;
    s.send(&[sim_on("G1", 0)]);
    assert_ne!(s.rolled_back(), 0, "expected rollback");
    s.restart();
    s.sync();
    s.idle(120);
    assert_eq!(s.on_air().len(), 2);
    let ap = s.s();
    assert_eq!((ap.open, ap.wrong().len()), (0, 0));
}

#[test]
fn rollback_startup() {
    let mut s = Sim::new(1);
    s.s().sick = true;
    s.send(&[sim_on("Test", 0)]);
    assert!(
        s.d.core.x.s.retry_on_start && !s.retries(true, HOUR),
        "failed health check should wait for a restart"
    );
    s.restart();
    arm_recovery(&mut s.d.core.x);
    (s.d.core.opts.mesh_uplink, s.d.core.acls_synced) = (true, false);
    s.write_cfg(&(s.config() + "mesh.status=disabled\nsnmp.status=disabled\n"));
    let commands = Arc::new(Mutex::new(String::new()));
    let log = commands.clone();
    let ap = client(&s, move |cmd, _| {
        log.lock().unwrap().extend([cmd, "\n"]);
        cmd.contains("UOW-LIVE").then(|| Ok(b"UOW-LIVE ok".to_vec()))
    });
    s.d.sync_ap(&ap);
    let commands = commands.lock().unwrap().clone();
    for want in ["unifi_qos", SNMP_CONF, "/etc/oxidair/users"] {
        assert!(commands.contains(want), "startup skipped {want}");
    }
    for unwanted in ["S=/etc/oxidair/schedule.sh", "/mesh.disabled", "/mesh-down.sh"] {
        assert!(!commands.contains(unwanted), "held settings changed policy via {unwanted}");
    }
    assert!(s.d.core.acls_synced && s.d.core.x.s.rolled_back);
    assert_eq!(commands.matches("\nuci batch\n").count(), 0);
    s.d.core.opts.mesh_uplink = false;
    assert!(!s.retries(true, Dur::ZERO) && s.retries_recovered(), "expected one delayed retry");
    s.s().sick = true;
    s.sync();
    assert!(
        s.d.core.x.s.retry_on_start && !s.retries(true, HOUR),
        "repeated failure did not wait for restart"
    );
    s.restart();
    arm_recovery(&mut s.d.core.x);
    assert!(s.retries_recovered(), "no retry after second restart");
    s.sync();
    assert!(!s.d.core.x.s.rolled_back && !s.on_air().is_empty(), "healthy restart failed to recover");
}

#[test]
fn rollback_refused_ip() {
    let mut s = Sim::new(1);
    s.d.core.x.s.cfg_version = "v1".into();
    s.s().wlans = vec![sim_on("Test", 0)];
    s.write_cfg(
        &(s.config()
            + "netconf.status=enabled\nnetconf.1.devname=br0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n"),
    );
    let network = "\nnetwork.lan=interface\nnetwork.lan.proto='static'\nnetwork.lan.ipaddr='192.0.2.10'\nnetwork.lan.netmask='255.255.255.0'\n";
    let ap = with_network(&s, network, |cmd, stdin| {
        assert!(!cmd.contains("uci batch") || !stdin.contains("network."), "retried refused IP");
        None
    });
    let sig = net_sig(&s.d.plan(&ap, false).unwrap().ops);
    assert!(!sig.is_empty(), "missing IP change");
    std::fs::write(refused_path(&s.d.core.cfg_path()), sig).unwrap();
    for _ in 0..2 {
        s.d.sync_ap(&ap);
        let st = s.saved();
        let fine = !st.rolled_back && st.cfg_version == "v1" && !s.on_air().is_empty();
        assert!(fine, "refused IP blocked WLAN or acknowledgement");
        s.restart();
        s.d.core.x.s = st;
    }
}

#[test]
fn rollback_commands_and_provision() {
    let mut s = Sim::new(1);
    s.s().wlans = vec![sim_on("Test", 0)];
    let mut settings = provision("v1", &s.config());
    s.reply(&settings);
    for state in [ApplyState::ControllerOutage, ApplyState::RetryOnStart] {
        s.d.core.save_rollback(state, RollbackReason::Controller);
        arm_recovery(&mut s.d.core.x);
        for _ in 0..4 {
            let o = s.reply(&settings);
            let kept = !o.changed && s.d.core.x.refusal_repeats == 0;
            assert!(kept, "acknowledged or rewrote pending settings");
        }
    }
    assert!(s.retries_recovered(), "lost recovery");
    s.s().sick = true;
    s.sync();
    let st = &s.d.core.x.s;
    assert!(st.rollback_reason == RollbackReason::WiFi && st.rollback_at != 0, "missing failure details");
    for _ in 0..3 {
        let o = s.reply(&settings);
        assert!(!o.changed && !o.system_cfg_saved, "retransmission writes flash");
    }
    s.d.core.x.s.blocked = vec![MAC.into()];
    for (cmd, want) in [
        ("authorize-guest", Action::GuestAuth(MAC.into())),
        ("unblock-sta", Action::Unblock(MAC.into())),
        ("locate", Action::Locate(true)),
    ] {
        assert_eq!(s.reported(), settings.cfg_version, "controller still provisioning before {cmd}");
        let o = s.reply(&Reply { kind: "cmd".into(), cmd: cmd.into(), mac: MAC.into(), ..Reply::default() });
        let kept = o.actions.contains(&want) && s.d.core.x.s.rolled_back;
        assert!(kept, "command {cmd} lost after rollback: {o:?}");
    }
    settings.cfg_version = "v2".into();
    let o = s.reply(&settings);
    let st = &s.d.core.x.s;
    let forgotten = !st.rolled_back && st.rollback_at == 0 && st.rollback_reason == RollbackReason::None;
    assert!(o.replacement && o.system_cfg_saved && forgotten, "Provision did not replace the refusal");
    s.s().sick = true;
    let before = s.rolled_back();
    s.sync();
    let checked = s.rolled_back() > before && s.d.core.x.s.rolled_back && s.d.core.x.refusal_repeats == 0;
    assert!(checked, "fresh provision skipped checks");
    let before = s.rolled_back();
    for _ in 0..4 {
        assert!(!s.reply(&settings).replacement, "repeated version started another apply");
        s.sync();
    }
    assert!(s.rolled_back() == before && s.on_air().is_empty(), "repeated version retried the failed WLAN");
}

#[test]
fn rollback_doctor() {
    let mut a = crate::doctor::tests::Ap::new();
    a.anon = true;
    a.state.rolled_back = true;
    a.state.system_cfg_n = 1;
    a.state.rollback_reason = RollbackReason::WiFi;
    a.state.rollback_at = 1_700_000_000;
    let (out, _) = a.run();
    for want in [
        "WARN",
        "The last settings were rolled back",
        "Wi-Fi did not come up",
        "2023-11-14T22:13:20Z",
        "Fix: Check logread",
    ] {
        assert!(out.contains(want), "missing {want:?} in doctor report:\n{out}");
    }
    a.state.rolled_back = false;
    let (out, _) = a.run();
    assert!(!out.contains("were rolled back"), "stale warning");
}

/// Before an apply the state notes an interruption, in case there is one. That
/// is no rollback, and the AP cannot always be read meanwhile.
#[test]
fn doctor_while_settings_are_applied() {
    let mut a = crate::doctor::tests::Ap::new();
    a.state.system_cfg_n = 1;
    (a.state.rolled_back, a.state.retry_on_start) = (true, true);
    a.state.rollback_reason = RollbackReason::Interrupted;
    a.collect = "=== board\n{".into();
    let (out, code) = a.run();
    assert!(out.contains("INFO  settings: New settings are being applied"), "{out}");
    assert!(out.contains("INFO  access point: It cannot be read while"), "{out}");
    assert!(code == 0 && !out.contains("rolled back") && !out.contains("FAIL"), "{out}");
    a.state.retry_on_start = false;
    let (out, code) = a.run();
    assert!(code == 1 && out.contains("rolled back") && out.contains("FAIL  access point"), "{out}");
}

#[test]
fn rollback_split_provision() {
    for version in ["", "v2"] {
        let mut s = Sim::new(1);
        s.s().wlans = vec![sim_on("Test", 0)];
        let cfg = s.config();
        s.reply(&provision("v1", &cfg));
        s.d.core.save_rollback(ApplyState::Refused, RollbackReason::WiFi);
        for _ in 0..3 {
            s.reply(&provision("v1", &cfg));
        }
        let o = s.reply(&provision("v2", ""));
        let held = s.d.core.x.s.rolled_back && !o.replacement && !o.system_cfg_saved;
        assert!(held && s.d.core.x.refusal_repeats == 0, "version alone released the refusal");
        s.d.core.x.s.save(s.d.core.state_path()).unwrap();
        s.restart();
        s.d.core.x.s = s.saved();
        s.d.core.x.s.retry_after = clock::now().as_unix();
        assert!(!s.retries(true, Dur::ZERO), "retried old settings under the new version");
        let o = s.reply(&provision(version, &cfg));
        let taken = o.replacement && o.system_cfg_saved && !s.d.core.x.s.rolled_back;
        assert!(taken, "full settings lost the new version after a restart");
        s.sync();
        let applied = s.d.core.x.s.cfg_version == "v2" && !s.on_air().is_empty();
        assert!(applied, "did not apply the new version");
        s.d.core.save_rollback(ApplyState::Refused, RollbackReason::WiFi);
        assert!(!s.reply(&provision("v2", &cfg)).replacement, "retried the same refusal again");
    }
}

#[test]
fn rollback_vlan() {
    for management in [false, true] {
        let mut s = Sim::new(3);
        s.s().wlans = vec![sim_on("O1", 0)];
        let mut cfg = s.config() + "bridge.2.devname=br0.20\nbridge.2.port.1.devname=ath1\n";
        if management {
            cfg += "netconf.status=enabled\nnetconf.1.devname=br0\ndhcpc.1.devname=br0\ndhcpc.1.status=enabled\n";
        }
        s.write_cfg(&cfg);
        let batch = Arc::new(Mutex::new(String::new()));
        let last = batch.clone();
        let network = "\nnetwork.br=device\nnetwork.br.name='br-lan'\nnetwork.br.type='bridge'\nnetwork.br.ports='eth0'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\nnetwork.lan.proto='static'\n";
        let ap = with_network(&s, network, move |cmd, stdin| {
            if cmd.contains("uci batch") {
                *last.lock().unwrap() = stdin.into();
            }
            None
        });
        let r = s.d.plan(&ap, false).unwrap();
        assert_eq!(!net_sig(&r.ops).is_empty(), management, "VLAN treated as a management change");
        // Earlier versions saved every network operation in the refusal.
        let network_ops = r.ops.iter().filter(|op| op.key.starts_with("network."));
        let mut old: Vec<String> = network_ops.map(ToString::to_string).collect();
        old.sort();
        std::fs::write(refused_path(&s.d.core.cfg_path()), old.join("\n")).unwrap();
        s.d.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
        assert!(s.retries(true, MINUTE), "missing recovery");
        s.d.sync_ap(&ap);
        let batch = batch.lock().unwrap().clone();
        let bridged = batch.contains("set network.uowvlan20") && batch.contains(".network='uow20'");
        assert!(
            bridged && !batch.contains("network.lan.proto") && !s.d.core.x.s.rolled_back,
            "management={management}: retry must install the bridge together with its WLAN and leave the refused IP out:\n{batch}"
        );
    }
}

#[test]
fn confirmed_traffic_after_rollback() {
    let mut s = Sim::new(7);
    s.send(&[sim_on("Example", 0)]);
    s.idle(65);
    let set = |s: &mut Sim, speed: &str, source: &str, channel: &str| {
        s.write_cfg(&format!("{}radio.1.channel={channel}\nwireless.1.bcfilt.status=enabled\nwireless.1.bcfilt.1.status=enabled\nwireless.1.bcfilt.1.mac=02:00:00:00:00:{source}\nqos.status=enabled\nqos.vap.1.devname=ath1\nqos.vap.1.dwnlink.maxspeed={speed}\n", s.config()));
        s.sync();
    };
    let check = |s: &Sim| {
        let l = s.d.traffic.limits.as_ref().expect("missing confirmed traffic");
        let rates: Vec<i64> = l.policy.iter().map(|p| p.down_kbps).collect();
        assert_eq!(rates, [1000]);
        assert_eq!(l.info.dev_name["Example|wifi0"], "ath1");
        let sources: Vec<_> = l.broadcast.policy.values().map(|b| b.sources.clone()).collect();
        assert_eq!(sources, [[MAC]], "wrong broadcast policy");
    };
    set(&mut s, "1000", "01", "6");
    check(&s);
    s.s().sick = true;
    set(&mut s, "2000", "02", "11");
    assert!(s.d.core.x.s.rolled_back, "expected rollback");
    check(&s);
    s.restart();
    s.d.traffic = Traffic::default();
    s.d.core.x.s = s.saved();
    s.sync();
    check(&s);
}

#[test]
fn rollback_missing_wlan() {
    const EMPTY: &str = r#"{"up":false,"interfaces":[]}"#;
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        /// The WLAN never comes up.
        Fails,
        Recovers,
        /// Its schedule keeps it off.
        Off,
    }
    for (name, status, scheduled, end) in [
        ("empty", EMPTY, false, End::Fails),
        (
            "sibling only",
            r#"{"up":true,"interfaces":[{"section":"other","ifname":"phy0-ap1","config":{"mode":"ap"}}]}"#,
            false,
            End::Fails,
        ),
        (
            "station only",
            r#"{"up":true,"interfaces":[{"section":"unifi_radio0_1","ifname":"phy0-sta0","config":{"mode":"sta"}}]}"#,
            false,
            End::Fails,
        ),
        ("slow", EMPTY, false, End::Recovers),
        ("scheduled on", EMPTY, true, End::Fails),
        ("scheduled off", EMPTY, true, End::Off),
    ] {
        let mut s = Sim::new(7);
        s.s().wlans = vec![Wlan { sched: scheduled, ..sim_on("O1", 0) }];
        s.write_cfg(&s.config());
        let checks = Arc::new(AtomicI32::new(0));
        let (air, state, count) = (s.ap.clone(), s.ap_state.clone(), checks.clone());
        let ap = client(&s, move |cmd, stdin| {
            if state.lock().unwrap().reloads > 0 && cmd.contains(r#"echo "=== hostapd""#) {
                let n = count.fetch_add(1, SeqCst) + 1;
                if end != End::Recovers || n <= 6 {
                    let out = format!("{{\"radio0\":{status},\"radio1\":{EMPTY}}}\n=== hostapd\nhostapd.phy0-ap1 ENABLED\n=== iw\n");
                    return Some(Ok(out.into_bytes()));
                }
            }
            if end == End::Off && cmd.contains("uci batch") {
                let out = air.run_stdin(cmd, stdin.as_bytes());
                let mut ap = state.lock().unwrap();
                ap.find("unifi_radio0_1").unwrap().opt.insert("disabled".into(), "1".into());
                return Some(out);
            }
            None
        });
        s.d.sync_ap(&ap);
        let want_checks = match end {
            End::Fails => 16, // first poll plus the existing 15 startup retries
            End::Recovers => 7,
            End::Off => 1,
        };
        assert_eq!(checks.load(SeqCst), want_checks, "{name}: health checks");
        assert_eq!(s.rolled_back() != 0, end == End::Fails, "{name}: rollback");
        let reason = s.d.core.x.s.rollback_reason;
        assert_eq!(reason == RollbackReason::WiFi, end == End::Fails, "{name}: {reason}");
    }
}

#[test]
fn rollback_pending_replacement() {
    for restart in [false, true] {
        let mut s = Sim::new(3);
        s.s().wlans = vec![sim_on("O1", 0)];
        let cfg = s.config();
        s.reply(&provision("v1", &cfg));
        #[derive(Default)]
        struct Seen {
            pending: AtomicBool,
            /// The timer cannot be stopped.
            fail: AtomicBool,
            checks: AtomicI32,
            batches: AtomicI32,
        }
        let seen = Arc::new(Seen { fail: true.into(), ..Seen::default() });
        let v = seen.clone();
        let ap = client(&s, move |cmd, _| {
            if cmd.contains("for state in pending restoring") {
                return v.pending.load(SeqCst).then(|| Ok(b"pending\n".to_vec()));
            }
            if cmd.contains("uci batch") {
                v.batches.fetch_add(1, SeqCst);
                v.pending.store(true, SeqCst);
            } else if cmd.starts_with("ubus call network.wireless status || exit 1") {
                v.checks.fetch_add(1, SeqCst);
            } else if cmd.contains("rm /etc/oxidair/pending-") {
                if v.fail.load(SeqCst) {
                    return Some(Err(Failed::new(Error::new("permission denied"))));
                }
                v.pending.store(false, SeqCst);
            }
            None
        });
        let count = |n: &AtomicI32| n.load(SeqCst);
        s.d.sync_ap(&ap);
        let outstanding = seen.pending.load(SeqCst) && s.d.core.x.s.rolled_back;
        assert!(
            outstanding && count(&seen.checks) > 0 && count(&seen.batches) == 1,
            "expected outstanding apply"
        );
        if restart {
            s.restart();
            s.d.core.x.waiting_rollback = false;
            arm_recovery(&mut s.d.core.x);
            s.d.sync_ap(&ap);
        }
        assert!(s.reply(&provision("v2", &cfg)).replacement, "expected replacement");
        seen.checks.store(0, SeqCst);
        s.d.sync_ap(&ap);
        assert_eq!(s.reported(), "0", "acknowledged before expiry");
        assert_eq!((count(&seen.checks), count(&seen.batches)), (0, 1), "applied before expiry");
        assert!(!s.d.core.replan.at.is_zero(), "no look at the end of the timer");
        seen.pending.store(false, SeqCst);
        seen.fail.store(false, SeqCst);
        {
            let mut ap = s.s();
            ap.uci = ap.backup.clone();
            ap.reload(true);
        }
        s.d.sync_ap(&ap);
        assert!(count(&seen.batches) == 2 && count(&seen.checks) > 0, "replacement missed its checked apply");
        let x = &s.d.core.x;
        assert!(!x.waiting_rollback && !x.s.rolled_back && x.s.cfg_version == "v2");
    }
}

#[test]
fn rollback_renamed_schedule() {
    const SECTION: &str = "unifi_radio0_1";
    let mut s = Sim::new(3);
    s.send(&[sim_on("O1", 0), sim_on("O3", 1)]);
    s.idle(60);
    s.s().wlans = vec![Wlan { sched: true, ..sim_on("O2", 0) }, sim_on("O3", 1)];
    s.write_cfg(&(s.config() + "wireless.1.schedule_invert=enabled\nwireless.1.schedule_mon.0=0000-0100\n"));
    s.s().sick = true;
    let scheduled = Arc::new(AtomicBool::new(false));
    let (air, state, done) = (s.ap.clone(), s.ap_state.clone(), scheduled.clone());
    let ap = client(&s, move |cmd, stdin| {
        if cmd.contains("S=/etc/oxidair/schedule.sh") {
            assert!(!cmd.contains("\n/etc/oxidair/schedule.sh\n"), "ran schedule before the backup");
            return Some(Ok(b"changed\n".to_vec()));
        }
        if !cmd.contains("uci batch") {
            return None;
        }
        let out = air.run_stdin(cmd, stdin.as_bytes());
        let mut ap = state.lock().unwrap();
        let section = ap.find(SECTION).unwrap();
        assert_eq!(section.opt["ssid"], "O2", "missing scheduled change");
        assert!(cmd.contains(r#"schedule""#) && cmd.contains("schedule.sh apply"), "missing schedule");
        section.opt.insert("disabled".into(), "1".into());
        ap.reload(false);
        done.store(true, SeqCst);
        Some(out)
    });
    s.d.sync_ap(&ap);
    s.idle(65);
    assert!(scheduled.load(SeqCst) && s.rolled_back() != 0, "no rollback");
    let opt = s.s().find(SECTION).unwrap().opt.clone();
    assert_eq!(opt["ssid"], "O1", "original WLAN did not return");
    assert_ne!(opt.get("disabled").map(String::as_str), Some("1"), "original WLAN is off");
    assert_eq!(s.on_air().len(), 2);
}

#[test]
fn rollback_archive_health() {
    for sick in [false, true] {
        let mut s = Sim::new(3);
        s.send(&[sim_on("O1", 0)]);
        s.idle(60);
        s.d.core.save_rollback(ApplyState::Refused, RollbackReason::Interrupted);
        s.s().sick = sick;
        let seen = Arc::new((AtomicBool::new(false), AtomicBool::new(false)));
        let (path, v) = (s.d.core.state_path(), seen.clone());
        let ap = client(&s, move |cmd, _| {
            if cmd.contains("for state in pending restoring") {
                return Some(Ok(b"check\n".to_vec()));
            }
            assert!(!cmd.contains("uci batch"), "expected an empty plan");
            if cmd.contains("mv check marker") {
                // The state is saved each time it changes here.
                let pending = State::load(&path).unwrap().unwrap().rolled_back;
                assert!(pending, "check was cleared without a pending state");
                v.1.store(true, SeqCst);
            } else if cmd.starts_with("ubus call network.wireless status || exit 1") {
                v.0.store(true, SeqCst);
            }
            None
        });
        s.d.sync_ap(&ap);
        let (checked, consumed) = (seen.0.load(SeqCst), seen.1.load(SeqCst));
        assert!(checked && consumed, "sick {sick} checked {checked} consumed {consumed}");
        assert_eq!((s.d.core.x.s.rolled_back, s.d.core.x.waiting_rollback), (sick, false), "sick {sick}");
    }
}
