// SPDX-License-Identifier: GPL-2.0-or-later

//! From the controller's settings to the AP: the plan, the apply, its health
//! check, and the way back. The order of the steps is the result of faults
//! found on routers.

use crate::active::{
    active_path, confirm_settings, read_file, save_settings, snapshot_path, text, TRIAL_FILE,
};
use crate::daemon::{Core, Daemon};
use crate::guest::GUEST_RETRY;
use crate::refused_bridge::{net_sig, network_plan, refused_path};
use crate::rollback::{ApplyState, Pending, ROLLBACK_DELAY};
use base::{clock, ignore, log, Dur, Error, Result};
use device::RollbackReason;
use openwrt::{live_acl, ApplyError, Client, Health, HealthState, LiveLists};
use std::net::IpAddr;
use translate::{parse_cfg, parse_uci, Features, Op, Plan, MGMT_BRIDGE, MGMT_DEVICE};

/// How a sync goes on after the plan.
#[derive(Default)]
struct Applied {
    /// Once more, with a channel that the daemon has chosen.
    again: bool,
    /// The file with the settings on trial was written.
    trial: bool,
}

/// What is wrong after an apply.
struct Sick {
    /// for the log
    why: String,
    reason: RollbackReason,
}

impl Daemon {
    /// `sync_ap` on a running daemon. A Wi-Fi reload replaces hostapd's control
    /// sockets and drops its neighbour lists. The relay subscribes again when
    /// `sync_ap` is done (it waits 20 s or more for the Wi-Fi to come up), not
    /// only at its next look.
    pub(crate) fn resync_ap(&mut self, ap: &Client) {
        self.sync_ap(ap);
        self.guests.synced(&mut self.core);
        self.sync_ft(ap);
        self.scans.rrm_soon();
    }

    /// Plans the UCI changes the controller's system_cfg implies for the AP
    /// and, with -apply, applies them with an automatic rollback that is
    /// cancelled only if the radios come back, the controller can still be
    /// reached (a daemon on the AP) and the console stays healthy.
    pub(crate) fn sync_ap(&mut self, ap: &Client) {
        let retrying = self.core.x.retrying;
        self.sync_settings(ap);
        if retrying {
            self.core.x.retrying = false;
        }
        self.guests.applied();
    }

    fn sync_settings(&mut self, ap: &Client) {
        let apply = self.core.apply;
        let cfg_path = self.core.cfg_path();
        let x = &self.core.x;
        let mut held = apply && x.s.rolled_back && !x.retrying && !self.acs.retry;
        let mut check = false;
        if apply {
            match self.core.wait_for_rollback(ap) {
                Pending::Waiting => {
                    let active = active_path(&cfg_path);
                    if active != cfg_path {
                        self.sync_steering(ap, &active);
                        self.traffic.sync_traffic(&mut self.core, ap, &active, true, true);
                    }
                    return;
                }
                Pending::Check => (check, held) = (true, false),
                Pending::Settled => {}
            }
        }
        self.sync_users(ap);
        // A new sync supersedes a postponed check
        self.core.wait.after_apply_wait = false;
        // This read can be empty even if the retry probe just saw a radio.
        // Leave the schedules, ACLs and interface-dependent services alone too.
        // The guest rules stay as they are (see GuestRuntime::synced).
        let planned = self.plan(ap, apply && !held);
        if planned.as_ref().is_ok_and(|r| r.no_radios) {
            self.core.wait.wait_for_radios();
            self.remove_mesh(ap);
            // SNMP credentials can be withdrawn while the radio list is empty.
            if apply {
                self.sync_snmp(ap);
            }
            return;
        }
        let wired_only = planned.as_ref().is_ok_and(|r| r.wired_only);
        let done = match planned {
            Ok(r) => self.sync_plan(ap, r, held, check),
            Err(e) => {
                log!("plan: {e}");
                Applied::default()
            }
        };
        if done.again {
            self.acs.retry = true;
            self.sync_ap(ap);
            self.acs.retry = false;
        }
        if done.trial && !self.core.x.waiting_rollback {
            ignore(std::fs::remove_file(snapshot_path(&cfg_path, TRIAL_FILE)));
        }
        if apply {
            self.sync_snmp(ap);
        }
        if !wired_only {
            self.remove_mesh(ap);
            let path = if apply { active_path(&cfg_path) } else { cfg_path.clone() };
            self.sync_steering(ap, &path);
            self.traffic.sync_traffic(&mut self.core, ap, &path, apply, path != cfg_path);
        }
    }

    /// Waits for d while the Wi-Fi restarts. The guest rules follow the names
    /// of the interfaces.
    fn follow(&mut self, wired_only: bool, d: Dur) {
        if wired_only {
            clock::sleep(d);
        } else {
            self.guests.follow(&self.core, d);
        }
    }

    fn replan_soon(&mut self) {
        self.core.replan.at = clock::now() + GUEST_RETRY;
    }

    /// held: These settings were rolled back. check: An earlier rollback has
    /// run and nobody has looked at the AP since.
    fn sync_plan(&mut self, ap: &Client, mut r: Plan, held: bool, check: bool) -> Applied {
        let mut done = Applied::default();
        let apply = self.core.apply;
        let wired = r.wired_only;
        if wired {
            self.core.wait.wired_planned = true;
            log!("PLAN: No wireless devices configured, planning system and IP settings only");
        } else {
            self.core.wait.note_enterprise(r.enterprise_deferred.as_deref());
        }
        log_plan(&r, held, apply);
        let mut schedule: Option<String> = None;
        let mut kept = false; // guest WLANs stay off for now
        if apply && !held && !wired {
            if !r.ops.is_empty() || !r.schedules.is_empty() {
                kept = self.guests.before(&mut self.core, &mut r);
                if r.no_radios {
                    self.core.wait.wait_for_radios();
                    return done;
                }
            }
            schedule = match ap.prepare_schedules(&r.schedules) {
                Ok(s) => s,
                Err(e) => {
                    log!("SCHEDULES FAILED: {e}");
                    self.replan_soon();
                    return done;
                }
            };
            if !r.schedules.is_empty() {
                log!("SCHEDULES: {} WLAN interface(s) on the AP's own schedule", r.schedules.len());
            }
        }
        if apply && (held || r.ops.is_empty()) && !self.core.acls_synced {
            self.sync_acls(ap, &r);
        }
        if apply && !held && !wired {
            Self::guard_mesh_down(ap, &mut r);
        }
        if held || schedule.is_none() && self.core.replan.nothing_to_apply(apply, r.ops.len()) {
            self.settle(ap, &r, held, check, kept);
            return done;
        }
        // Also what a rollback brings back
        let guest_ifs = self.guests.guests.clone();
        let mut ll = LiveLists { acls: r.acls.clone(), keep: self.core.x.s.blocked.clone() };
        // a radio that is down already would fail the 2 s health check of a
        // live apply and roll the MAC change back: reload as before
        if !wired && (check || !ap.wifi_healthy().ok()) {
            ll = LiveLists::default();
        }
        // The AP's timer can restore the old settings after this daemon dies.
        // Keep the version unconfirmed on disk until `confirm` has succeeded.
        let second = self.core.x.retrying || self.acs.retry;
        let state = if second { ApplyState::Refused } else { ApplyState::RetryOnStart };
        if !wired {
            if let Err(e) = save_settings(&self.core.cfg_path(), TRIAL_FILE) {
                log!("APPLY FAILED: saving trial settings: {e}");
                self.replan_soon();
                return done;
            }
            done.trial = true;
        }
        let previous = self.core.x.s.clone();
        if !self.core.save_rollback(state, RollbackReason::Interrupted) {
            log!("APPLY FAILED: cannot record the pending change");
            return done;
        }
        if check && !self.core.begin_recovery_check(ap) {
            return done;
        }
        let applied = ap.apply(&r.ops, &ll, schedule.as_deref(), ROLLBACK_DELAY);
        if matches!(applied, Err(ApplyError::Stale)) {
            log!("APPLY: configuration changed during staging, planning again");
            self.core.x.s = previous;
            self.core.save_rollback_state();
            self.replan_soon();
            return done;
        }
        if !wired {
            self.guests.reloading();
        }
        let (id, how) = match applied {
            Ok(a) => (a.id, a.how),
            Err(e) => {
                self.core.save_rollback(ApplyState::RetryOnStart, RollbackReason::Apply);
                log!("APPLY FAILED (rollback armed if it got that far): {e}");
                if let ApplyError::Failed { id: Some(id), .. } = e {
                    // the rules still have all names from before the apply
                    if ap.rollback_now(&id, wired).is_err() {
                        self.core.defer_rollback();
                    }
                    if !wired {
                        self.guests.reloading();
                    }
                    self.follow(wired, Dur::secs(10)); // the rollback's wifi restarts BSSes
                    self.sync_acls(ap, &r);
                }
                return done;
            }
        };
        log!("{}", applied_msg(&id, &how));
        let live = how == "live";
        // no reload to wait for
        self.follow(wired, Dur::secs(if live { 2 } else { 20 }));
        let why = match self.apply_health(ap, &r) {
            Ok(why) => why,
            Err(sick) => {
                done.again = self.roll_back(ap, &r, &id, sick, &guest_ifs);
                return done;
            }
        };
        if let Err(e) = ap.confirm(&id) {
            self.core.save_rollback(ApplyState::RetryOnStart, RollbackReason::Confirm);
            self.core.defer_rollback();
            log!("apply {id}: confirm failed: {e} (checking rollback before the next plan)");
            return done;
        }
        if wired {
            self.core.save_rollback(ApplyState::Confirmed, RollbackReason::None);
        } else if !confirm_settings(&mut self.core, true) {
            return done;
        }
        log!("apply {id}: confirmed ({why})");
        if !wired {
            self.guests.waiting = kept;
            self.sync_mesh(ap);
            self.sync_mesh_down(ap);
        }
        // A live apply changed only the sections it touched: sync the rest too
        // while an earlier sync is still owed.
        if !live || !self.core.acls_synced {
            self.sync_acls(ap, &r);
        }
        if let Ok(r2) = self.plan(ap, true) {
            if wired && !r2.wired_only {
                // A complete wireless plan is still due on the next probe.
                return done;
            }
            if r2.no_radios {
                self.core.wait.wait_for_radios();
                self.core.wait.after_apply_wait = true;
                self.core.wait.wired_planned = false;
                return done;
            }
            log!("after apply: {} change(s) left", r2.ops.len());
            self.core.replan.after(r2.ops.len());
        }
        done
    }

    /// Nothing is applied: The AP has the settings already, they are held, or
    /// this daemon only logs.
    fn settle(&mut self, ap: &Client, r: &Plan, held: bool, check: bool, kept: bool) {
        let (apply, wired) = (self.core.apply, r.wired_only);
        let act = apply && !held;
        let s = &self.core.x.s;
        if act && (check || s.rolled_back && s.retry_on_start) {
            if !self.core.save_rollback(ApplyState::Refused, RollbackReason::Interrupted) {
                if check {
                    self.core.defer_rollback();
                }
                return;
            }
            if check && !self.core.begin_recovery_check(ap) {
                return;
            }
            if let Err(Sick { why, reason }) = self.apply_health(ap, r) {
                self.core.save_rollback(ApplyState::RetryOnStart, reason);
                log!("retry: NOT healthy ({why})");
                return;
            }
        }
        if act && !wired && !confirm_settings(&mut self.core, false) {
            return;
        }
        if wired && act && self.core.x.s.rolled_back {
            self.core.save_rollback(ApplyState::Confirmed, RollbackReason::None);
        }
        // procd starts both watchers with the last confirmed settings.
        // A held plan must leave their policy in place across restarts.
        if wired || held {
            return;
        }
        self.guests.waiting = kept;
        if apply {
            self.sync_mesh(ap);
            self.sync_mesh_down(ap);
        }
    }

    /// Takes an unhealthy apply back. true: Try the same settings once more.
    fn roll_back(&mut self, ap: &Client, r: &Plan, id: &str, sick: Sick, guest_ifs: &[String]) -> bool {
        let Sick { why, reason } = sick;
        let sig = net_sig(&r.ops);
        let wired = r.wired_only;
        let mut outage = reason == RollbackReason::Controller;
        if outage && !sig.is_empty() {
            // A new plan may apply the rest only if it can omit these IP changes.
            let refused = refused_path(&self.core.cfg_path());
            outage = device::write_file_atomic(&refused, sig.as_bytes(), 0o600).is_ok();
        }
        outage = outage && !self.core.x.retrying;
        self.core.save_rollback(ApplyState::RetryOnStart, reason);
        // A radio on "auto" whose channel selection failed: the daemon takes
        // a channel for it now, before the rollback removes the evidence, and
        // the same config is tried once more with that channel.
        let mut again = !wired && !self.acs.retry && self.acs.pick(ap, &self.scans, Dur::ZERO);
        log!("apply {id}: NOT healthy ({why}): rolling back now");
        if !wired {
            self.guests.restore(&self.core, guest_ifs);
        }
        if let Err(e) = ap.rollback_now(id, wired) {
            log!("rollback {id}: {e} (the timed rollback will still fire)");
            self.core.defer_rollback();
            (again, outage) = (false, false);
        }
        if !wired {
            self.guests.reloading();
        }
        self.follow(wired, Dur::secs(10)); // the rollback's wifi restarts BSSes
        self.sync_acls(ap, r);
        if !again && outage {
            self.core.save_rollback(ApplyState::ControllerOutage, RollbackReason::Controller);
        }
        again
    }

    /// Ok: what is healthy, for the log.
    fn apply_health(&mut self, ap: &Client, r: &Plan) -> Result<String, Sick> {
        // A network reload drops the SSH session: three more looks. A WLAN that
        // is still starting (ACS, HT_SCAN, COUNTRY_UPDATE, or siblings waiting on
        // DFS CAC) gets up to 2.5 minutes more, leaving headroom before the
        // 5-minute rollback.
        let wired = r.wired_only;
        let check = || {
            if !wired {
                return ap.wifi_health(&r.required_aps, &r.enabled_radios);
            }
            // A wired device may have no network.wireless ubus object.
            // Still require the AP to answer again after a network reload.
            match ap.run("ubus call system board >/dev/null") {
                Err(e) => Health { state: HealthState::Broken, why: e.to_string() },
                Ok(_) => Health { state: HealthState::Ok, why: "wired AP reachable".into() },
            }
        };
        let why = wait_wifi_health(check, |d| self.follow(wired, d)).map_err(|why| Sick {
            why,
            reason: if wired { RollbackReason::Wired } else { RollbackReason::WiFi },
        })?;
        if ap.is_local() {
            // The radios say nothing about the wired side: a change to the
            // address (static to DHCP on a network without a DHCP server) can
            // leave the AP with healthy radios and no way to the controller.
            let mut err = self.reachable(ap, r);
            for _ in 0..3 {
                if err.is_ok() {
                    break;
                }
                self.follow(wired, Dur::secs(10)); // DHCP may still be asking
                err = self.reachable(ap, r);
            }
            err.map_err(|e| Sick {
                why: format!("the controller cannot be reached any more: {e}"),
                reason: RollbackReason::Controller,
            })?;
        }
        if let Some(console) = &self.core.console {
            let bad = match console.api.health() {
                Err(e) => Some(format!("console health: {e}")),
                Ok(h) => {
                    let lost = h.lost(&console.base).into_iter().rev().find(|l| l != "wlan");
                    lost.map(|l| format!("console subsystem not ok: {l}"))
                }
            };
            if let Some(why) = bad {
                return Err(Sick { why, reason: RollbackReason::Console });
            }
        }
        Ok(why)
    }

    /// Use the inform POST's routing and system trust roots, without posting
    /// another inform while an apply is waiting for confirmation.
    ///
    /// With the AP's own address on the move only the way over its new network
    /// counts. Another interface of the AP could lead to the controller too.
    fn reachable(&self, ap: &Client, r: &Plan) -> Result<()> {
        let from = crate::reach::reachable(&self.core.x.s.inform_url)?;
        from_own_address(ap, &r.ops, from)
    }

    /// Brings hostapd's MAC lists in line with what UCI holds for the WLAN
    /// sections of r (openwrt's `Client::sync_acls`).
    fn sync_acls(&mut self, ap: &Client, r: &Plan) {
        if r.acls.is_empty() {
            return;
        }
        self.core.acls_synced = false;
        const FAILED: &str = "MAC lists: hostapd not brought in line with the config";
        let out = match ap.run("uci show wireless") {
            Ok(out) => text(out),
            Err(e) => {
                log!("{FAILED}: reading uci: {e}");
                return;
            }
        };
        let sections: Vec<&str> = r.acls.iter().map(|a| a.section.as_str()).collect();
        let acls = translate::acls_from_uci(&parse_uci(&out), &sections);
        match ap.sync_acls(&acls, &self.core.x.s.blocked) {
            Ok(()) => self.core.acls_synced = true,
            Err(e) => log!("{FAILED}: {e}"),
        }
    }

    /// Plans the settings of the controller for the AP as it is now. guard:
    /// The plan is to be applied, so VLANs that the AP cannot protect wait.
    /// Without, it is only a look.
    pub(crate) fn plan(&mut self, ap: &Client, guard: bool) -> Result<Plan> {
        let cfg_path = self.core.cfg_path();
        let cfg = text(read_file(&cfg_path)?);
        let out = ap
            .run("uci show wireless; uci show system; uci show network")
            .map_err(|e| Error::from(e).context("reading the AP's uci"))?;
        let mut f = ap.features();
        let Core { wait, uplink, .. } = &self.core;
        // After an empty list, a failed read is no evidence of recovery.
        if wait.waiting_for_radios && f.phys.is_none() {
            return Ok(Plan { no_radios: true, ..Plan::default() });
        }
        let (no_ft_psk, no_ft_sae) = self.scans.peers.ft_limits();
        f = Features {
            allow_wired_only: wait.waiting_for_radios && !clock::now().before(wait.radio_wait_until),
            ft_relay: self.core.ft_relay,
            no_ft_psk,
            no_ft_sae,
            auto_channel: self.acs.picks.clone(),
            ap_addr: self.core.ap_host.clone(),
            uplink_port: uplink.port.clone(),
            mesh_uplink: self.core.opts.mesh_uplink,
            force11k: self.core.opts.force_11k,
            mesh_down: self.core.mesh_element.clone(),
            switch_uplink: uplink.detected.clone(),
            switch_ports: uplink.switch_ports.clone(),
            ..f
        };
        let guests = guard.then_some(&mut self.guests);
        Ok(network_plan(guests, &cfg_path, &parse_cfg(&cfg), &parse_uci(&text(out)), &f))
    }
}

/// The controller has answered to `from`.
fn from_own_address(ap: &Client, ops: &[Op], from: IpAddr) -> Result<()> {
    let Some(bridge) = own_bridge_after(ops) else { return Ok(()) };
    let out = ap.run(&format!("ip addr show dev {bridge}; ip addr show dev {bridge}.1 2>/dev/null; true"))?;
    if crate::reach::has_address(&text(out), from) {
        return Ok(());
    }
    Err(base::err!("it answers to {from}, which is not the AP's address on {bridge}"))
}

/// The bridge that the AP's own address moves to, None when it stays.
fn own_bridge_after(ops: &[Op]) -> Option<&'static str> {
    if ops.iter().any(|op| op.key == "network.lan.device" && op.old == MGMT_BRIDGE) {
        return Some("br-lan");
    }
    ops.iter().any(|op| op.key.starts_with(MGMT_DEVICE)).then_some(MGMT_BRIDGE)
}

fn log_plan(r: &Plan, held: bool, apply: bool) {
    if held {
        log!("PLAN: settings rolled back, waiting for a change in UniFi");
        return;
    }
    let mode = if apply { "applying" } else { "log-only, not applied" };
    log!("PLAN ({mode}): {} change(s)", r.ops.len());
    for op in &r.ops {
        log!("  {op}");
    }
    for n in &r.notes {
        log!("  note: {n}");
    }
    if !apply && live_acl(&r.ops, &r.acls).is_some() {
        log!("  note: MAC lists only: would be applied without a Wi-Fi reload");
    }
}

/// Polls the health of the Wi-Fi until all radios are healthy or retries run
/// out. Unstarted sibling BSSes on a DFS radio stay in wait so the loop rides
/// out a 60 s CAC and judges them once on the air; if only DFS-waiting siblings
/// remain when the tries run out (e.g. a 10-minute weather-radar CAC), accept
/// DFS alone before the 5-minute rollback timer fires.
fn wait_wifi_health(mut check: impl FnMut() -> Health, mut sleep: impl FnMut(Dur)) -> Result<String, String> {
    let mut h = check();
    for tries in 0..15 {
        if h.ok() || tries >= 3 && !h.starting() {
            break;
        }
        sleep(Dur::secs(10));
        h = check();
    }
    if h.ok() || h.starting() && h.dfs_only() {
        Ok(h.why)
    } else {
        Err(h.why)
    }
}

/// The log line once an apply is committed (how: see openwrt's `Client::apply`).
fn applied_msg(id: &str, how: &str) -> String {
    const CHECK: &str = "checking (rollback in 5 min unless confirmed)";
    if how == "live" {
        return format!(
            "apply {id}: committed, MAC lists changed in hostapd without a Wi-Fi reload; {CHECK}"
        );
    }
    if let Some(why) = how.strip_prefix("reload: ") {
        return format!(
            "apply {id}: committed, live MAC list update not possible ({why}): Wi-Fi reloaded; {CHECK}"
        );
    }
    format!("apply {id}: committed, reloading; {CHECK}")
}

#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "health_tests.rs"]
mod health_tests;
