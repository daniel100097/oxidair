// SPDX-License-Identifier: GPL-2.0-or-later

//! The main loop: an inform, what its answer asks for, and the wait for the
//! next one.

use crate::actions::check_clock;
use crate::daemon::{Console, Core, Daemon};
use crate::leaves::CLIENT_INFORM_FLOOR;
use crate::radar::RadarWatch;
use crate::rollback::retry_rollback;
use base::clock::{MILLISECOND, MINUTE, SECOND};
use base::{clock, log, text::list, Dur, Time};
use crossbeam_channel::{after, never, select, tick, Receiver};
use device::{AdoptRequest, Outcome, Session};
use openwrt::{info_from_cfg, CfgInfo, Client, ClockGuard, BAN_TIME};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use unifiapi::Health;

/// What the loop has besides the daemon.
pub(crate) struct Loop {
    pub http: http::Client,
    /// SIGINT and SIGTERM
    pub stop: Receiver<()>,
    pub adopt: Receiver<AdoptRequest>,
    /// for the work between informs: every two seconds
    pub tick: Receiver<std::time::Instant>,
    /// -wlan-ids
    pub overrides: BTreeMap<String, String>,
    /// The model's code (-model).
    pub model: String,
    pub mac: String,
    pub last_health: Time,
    pub last_listing: String,
    pub wlan_bad_checks: u32,
}

/// The time between two looks for the guests and the limits.
pub(crate) fn guest_tick() -> Receiver<std::time::Instant> {
    tick(Dur::secs(2).std())
}

impl Daemon {
    /// Informs until the daemon is told to stop, or has a reason to.
    pub(crate) fn run(&mut self, ap: Option<&Arc<Client>>, l: &mut Loop) {
        let apply = self.core.apply;
        let every = self.core.opts.inform_every;
        let mut interval = Dur::secs(10);
        let mut cut = false;
        let mut errs: u32 = 0;
        let mut last_ban = Time::ZERO;
        let mut clock_guard = ClockGuard::default();
        let mut clock_checked = Time::ZERO;
        let mut acs_checked = clock::now();
        let mut last_ft = clock::now();
        let due = |last: Time, every: Dur| last.is_zero() || clock::since(last) >= every;
        loop {
            let cfg_before = self.core.x.s.cfg_version.clone();
            self.core.publish();
            self.observe();
            let (next, ok) = self.inform_once(ap, l);
            if ok && ap.is_some_and(|ap| ap.is_local()) {
                // Now, not at the end: New settings can keep the loop busy for minutes
                crate::status::note_contact(next.interval.max(interval).min(LONGEST_INTERVAL));
            }
            let same_cfg = self.core.x.s.cfg_version == cfg_before;
            if let Some(ap) = ap {
                if ok && (next.reset || same_cfg) {
                    self.guests.after_reply(&mut self.core, &next);
                }
                if due(last_ft, Dur::secs(15)) {
                    last_ft = clock::now();
                    self.sync_ft(ap);
                }
                if apply && ok && !next.server_time.is_zero() && due(clock_checked, MINUTE) {
                    clock_checked = clock::now();
                    check_clock(ap, &mut clock_guard, next.server_time);
                }
                if apply && due(acs_checked, MINUTE) {
                    acs_checked = clock::now();
                    if self.acs.check(ap, &self.scans) {
                        self.resync_ap(ap);
                    }
                }
                if apply && !self.core.replan.at.is_zero() && clock::now().after(self.core.replan.at) {
                    self.core.replan.at = Time::ZERO;
                    self.resync_ap(ap);
                }
                if self.guests.due(&mut self.core) {
                    self.resync_ap(ap);
                }
            }
            self.led.started |= ok;
            if let Some(ap) = ap {
                for a in &next.actions {
                    self.run_action(ap, a);
                }
                let retry = apply && retry_rollback(&mut self.core.x, ok && !next.unknown, clock::now());
                if retry
                    || next.replacement
                    || next.system_cfg_changed
                    || self.core.x.s.cfg_version != cfg_before
                    || self.check_enterprise(ap)
                {
                    self.resync_ap(ap);
                    last_ban = Time::ZERO; // a wifi reload drops hostapd's bans
                } else if apply {
                    self.check_snmp(ap, next.system_cfg_saved);
                }
                self.led_update(ap);
                self.scans.background(ap, apply && self.core.x.s.cfg_version == cfg_before);
                let blocked = &self.core.x.s.blocked;
                if !blocked.is_empty() && due(last_ban, BAN_TIME / 3) {
                    match ap.enforce_blocked(blocked) {
                        Err(e) => log!("blocked clients: {e}"),
                        Ok(()) => last_ban = clock::now(),
                    }
                }
                if next.reset && apply {
                    self.traffic.reset(ap);
                }
            }
            if next.reset && self.core.opts.stop_on_reset {
                log!("STOP: device removed from the controller (setdefault); not re-listing as pending");
                return;
            }
            errs = if ok { 0 } else { errs.saturating_add(1) };
            let max = self.core.opts.max_errors;
            if !ok && max > 0 && i64::from(errs) >= max {
                log!("STOP: {errs} bad answers in a row");
                return;
            }
            if next.interval > Dur::ZERO {
                interval = asked_interval(next.interval, &mut cut);
            }
            // Optional floor of our own (-inform-every; default off). The
            // controller itself asks for 1 s informs while the device is watched,
            // because we report inform_min_interval=1 (docs/internals.md).
            if every > Dur::ZERO && interval > every {
                interval = every.max(SECOND);
            }
            if self.core.console.is_some() && due(l.last_health, self.core.opts.health_every) {
                l.last_health = clock::now();
                if !self.console_ok(l) {
                    return;
                }
            }
            let wait = inform_wait(&mut self.core.x, &next, interval, errs);
            let changes = self.clients.as_ref().and_then(|w| w.changes(&self.core.x, wait, errs).cloned());
            if self.wait_inform(ap, l, changes.unwrap_or_else(never), after(wait.std())) {
                log!("stopped by signal");
                if let Some(u) = &mut self.core.x.unhandled {
                    u.flush();
                }
                return;
            }
        }
    }

    /// Tells discovery whether the AP is adopted.
    fn observe(&self) {
        if let Some(d) = &self.discovery {
            d.observe(self.core.x.s.adopted);
        }
    }

    /// The console health check. false: The daemon has to stop.
    fn console_ok(&mut self, l: &mut Loop) -> bool {
        let Some(Console { api, base }) = &mut self.core.console else { return true };
        let h = match api.health() {
            Ok(h) => h,
            Err(e) => {
                log!("STOP: health check failed: {e}");
                return false;
            }
        };
        // wlan dips while our own AP adopts/provisions; only a lasting
        // wlan problem, or any wan/lan/www problem, stops the daemon.
        let (wlan, hard): (Vec<String>, Vec<String>) = h.lost(base).into_iter().partition(|l| l == "wlan");
        if !hard.is_empty() {
            log!("STOP: subsystem(s) no longer ok: {} ({})", list(&hard), fmt_health(&h));
            return false;
        }
        if wlan.is_empty() {
            l.wlan_bad_checks = 0;
        } else {
            l.wlan_bad_checks = l.wlan_bad_checks.saturating_add(1);
            log!("wlan not ok ({}/5 checks): {}", l.wlan_bad_checks, fmt_health(&h));
            if l.wlan_bad_checks >= 5 {
                log!("STOP: wlan not ok for 5 checks");
                return false;
            }
        }
        if h.uptime < base.uptime {
            log!("STOP: console restarted (uptime {} -> {})", base.uptime, h.uptime);
            return false;
        }
        base.uptime = h.uptime;
        let listing = listing(api, &l.mac);
        if listing != l.last_listing {
            log!("UniFi: {listing}");
            l.last_listing = listing;
        }
        true
    }

    /// A set-adopt over SSH.
    fn adopt(&mut self, r: AdoptRequest) {
        let o = self.core.x.apply_adopt(r);
        self.core.publish();
        self.observe();
        for e in &o.events {
            log!("{e}");
        }
        if o.changed {
            self.core.save();
        }
        clock::sleep(SECOND); // let the console finish its SSH job first
    }

    /// Serves the portal and the guests until the next inform is due: at the
    /// deadline, earlier for client changes or at once for radar or adoption.
    /// It returns true when the daemon is told to stop.
    pub(crate) fn wait_inform(
        &mut self,
        ap: Option<&Arc<Client>>,
        l: &Loop,
        mut changes: Receiver<()>,
        mut deadline: Receiver<std::time::Instant>,
    ) -> bool {
        let earliest = clock::now() + CLIENT_INFORM_FLOOR;
        let mut radar = self.radar.as_ref().map_or_else(never, RadarWatch::found);
        let (mut stop, mut adopt) = (l.stop.clone(), l.adopt.clone());
        let mut portal = true;
        // A channel whose sender has gone is always ready. It is left out from
        // then on, else the loop would never wait again.
        loop {
            // The portal and the watch of the rules can start and end here.
            let requests = self.guests.requests().filter(|_| portal).cloned().unwrap_or_else(never);
            let nft_wake = self.guests.nft_wake.clone();
            select! {
                recv(requests) -> req => {
                    match req {
                        Ok(req) => self.guests.authorize(&mut self.core, req),
                        Err(_) => portal = false,
                    }
                    continue;
                }
                recv(nft_wake) -> woken => {
                    if woken.is_err() {
                        self.guests.nft_wake = never();
                        continue;
                    }
                    self.guests.loaded = false;
                    self.guests.sync_guests(&mut self.core, true);
                    continue;
                }
                recv(l.tick) -> _ => {
                    self.guests.tick(&mut self.core);
                    if let Some(ap) = ap {
                        self.traffic.shape_tick(ap);
                    }
                    continue;
                }
                recv(radar) -> r => {
                    let Ok(r) = r else {
                        radar = never();
                        continue;
                    };
                    self.core.x.notify(r.payload(), clock::now()); // sent at once
                }
                recv(stop) -> told => {
                    if told.is_ok() {
                        return true;
                    }
                    stop = never();
                    continue;
                }
                recv(adopt) -> r => {
                    let Ok(r) = r else {
                        adopt = never();
                        continue;
                    };
                    self.adopt(r);
                }
                recv(changes) -> change => {
                    // Enabled only for a longer wait. Keep serving the portal and
                    // urgent events until the floor, even under constant churn.
                    changes = never();
                    if change.is_ok() {
                        deadline = after(earliest.since(clock::now()).std());
                    }
                    continue;
                }
                recv(deadline) -> _ => {}
            }
            return false;
        }
    }

    /// Sends one inform (a waiting event, else the regular one) and handles
    /// the answer. false counts toward the error limit.
    pub(crate) fn inform_once(&mut self, ap: Option<&Arc<Client>>, l: &mut Loop) -> (Outcome, bool) {
        let now = clock::now();
        let event = self.core.x.event_ready(now);
        let payload = if event {
            self.core.x.event_payload(now)
        } else {
            let extra = ap.map(|ap| self.extra(ap, l));
            self.core.x.payload(now, extra)
        };
        let done = match payload {
            Ok(js) => self.core.post_inform(&l.http, &js),
            Err(e) => {
                log!("payload: {e}");
                None
            }
        };
        let ok = done.is_some();
        let mut o = done.unwrap_or_default();
        self.core.x.inform_done(event, ok);
        o.immediate = self.core.x.keep_immediate(event, o.immediate);
        (o, ok)
    }

    /// The fields read from the real AP (radios, VAPs, clients, system).
    fn extra(&mut self, ap: &Client, l: &Loop) -> Map<String, Value> {
        let mut info = info_from_cfg(&self.core.active_settings());
        info.model.clone_from(&l.model);
        override_wlan_ids(&mut info, &l.overrides);
        self.report(ap, info)
    }
}

impl Core {
    /// None = a bad answer, or none. An outcome that has nothing in it is one
    /// that the controller has not much to say about.
    fn post_inform(&mut self, http: &http::Client, js: &[u8]) -> Option<Outcome> {
        let x = &mut self.x;
        let pkt = inform::encode(&x.dev.mac, &x.s.key, x.cipher(), js, None)
            .map_err(|e| log!("encode: {e}"))
            .ok()?;
        let headers = [("Content-Type", "application/x-binary")];
        let reply =
            http.post(&x.s.inform_url, &headers, &pkt, 4 << 20).map_err(|e| log!("POST: {e}")).ok()?;
        let body = &reply.body;
        match reply.status {
            200 => {}
            404 if !x.s.adopted => return Some(Outcome::default()), // pending: normal
            404 => {
                log!("HTTP 404 while adopted (forgotten?)");
                return None;
            }
            status => {
                log!("HTTP {status} ({} bytes)", body.len());
                return None;
            }
        }
        if body.is_empty() {
            return Some(Outcome::default()); // nothing for us this time
        }
        self.reply(body)
    }

    fn reply(&mut self, body: &[u8]) -> Option<Outcome> {
        let x = &mut self.x;
        // Only this AP's own key: The factory key is public, so a reply under
        // it proves nothing once the AP holds a key of its own. Taking such a
        // reply let any host that could answer in the controller's place give
        // the AP a new key, a new controller or a new configuration.
        let plain = match inform::decode(body, &x.s.key) {
            Ok((h, _)) if x.s.gcm && h.flags & inform::FLAG_GCM == 0 => {
                // CBC has no integrity check: Someone who has seen one such reply
                // can alter it without the key. A controller that switched GCM on
                // answers in GCM (seen on Network 10.6).
                log!("reply without AES-GCM after GCM was switched on: ignored");
                return None;
            }
            Ok((_, plain)) => plain,
            Err(e) => {
                if x.s.key != inform::DEFAULT_KEY_HEX && inform::decode(body, inform::DEFAULT_KEY_HEX).is_ok()
                {
                    log!("reply under the factory key while adopted: ignored (the controller does not know this AP's key; to adopt it again, remove the daemon's state)");
                } else {
                    log!("reply did not decode: {e}");
                }
                return None;
            }
        };
        let key = x.s.key.clone();
        let mut o = x.handle(&plain, clock::now()).map_err(|e| log!("{e}")).ok()?;
        // The controller has answered under this AP's key, with something the
        // daemon knows as an answer: From now on another key over SSH needs the
        // device login (`apply_adopt`).
        if !o.unknown && x.s.adopted && !x.s.confirmed && x.s.key == key && key != inform::DEFAULT_KEY_HEX {
            x.s.confirmed = true;
            o.changed = true;
        }
        for e in &o.events {
            if !e.starts_with("noop ") || o.immediate {
                log!("{e}");
            }
        }
        if o.changed {
            self.save();
        }
        Some(o)
    }
}

/// Nothing reaches the AP between two informs, so a long interval would cut it
/// off from its controller for good.
const LONGEST_INTERVAL: Dur = Dur::secs(10 * 60);

/// The interval that the controller asks for, within limits: 1 s is what it
/// wants while the panel watches the AP. `cut` is for one line in the log.
fn asked_interval(asked: Dur, cut: &mut bool) -> Dur {
    let long = asked > LONGEST_INTERVAL;
    if long && !*cut {
        log!("the controller asks for an inform every {asked}: informing every {LONGEST_INTERVAL}");
    }
    *cut = long;
    asked.max(SECOND).min(LONGEST_INTERVAL)
}

/// The time until the next inform.
pub(crate) fn inform_wait(x: &mut Session, last: &Outcome, interval: Dur, errs: u32) -> Dur {
    if errs > 0 {
        // like a real AP: keep informing, further and further apart
        let wait = (interval.max(Dur::secs(5)) * (1 << errs.saturating_sub(1).min(4))).min(MINUTE);
        if errs == 1 || errs.is_multiple_of(10) {
            log!("{errs} bad answer(s) in a row: next inform in {wait}");
        }
        return wait;
    }
    if last.immediate || x.event_ready(clock::now()) {
        return MILLISECOND * 500;
    }
    interval
}

/// -wlan-ids.
pub(crate) fn parse_wlan_ids(value: &str) -> base::Result<BTreeMap<String, String>> {
    let mut ids = BTreeMap::new();
    if value.is_empty() {
        return Ok(ids);
    }
    for entry in value.split(',') {
        // SSIDs can contain '='
        let Some((ssid, id)) = entry.rsplit_once('=').filter(|(ssid, _)| !ssid.is_empty()) else {
            base::bail!("-wlan-ids: expected SSID=ID");
        };
        let n = if id.starts_with('+') { 0 } else { id.parse::<u64>().unwrap_or(0) };
        if n == 0 || ids.insert(ssid.into(), n.to_string()).is_some() {
            base::bail!("-wlan-ids: expected a positive ID and a unique SSID");
        }
    }
    Ok(ids)
}

/// Sets the reported WLAN id of the SSIDs in ids on every radio, also where
/// the controller sent another id or an entry without one.
fn override_wlan_ids(info: &mut CfgInfo, ids: &BTreeMap<String, String>) {
    info.ids.extend(ids.iter().map(|(ssid, id)| (ssid.clone(), id.clone())));
    for (k, v) in &mut info.radio_ids {
        // ssid + "|" + radio name
        if let Some(id) = k.rsplit_once('|').and_then(|(ssid, _)| ids.get(ssid)) {
            v.clone_from(id);
        }
    }
}

fn listing(api: &unifiapi::Client, mac: &str) -> String {
    let devs = match api.devices() {
        Ok(devs) => devs,
        Err(e) => return format!("stat/device: {e}"),
    };
    match devs.iter().find(|d| d.mac.eq_ignore_ascii_case(mac)) {
        Some(d) => format!(
            "model={} state={} adopted={} name={} version={}",
            d.model,
            d.state,
            d.adopted,
            base::quote(&d.name),
            d.version
        ),
        None => "not in stat/device".into(),
    }
}

pub(crate) fn fmt_health(h: &Health) -> String {
    let ok = h.ok.iter().filter(|(_, ok)| **ok).map(|(name, _)| name);
    format!(
        "network {}, console uptime {}s, {} devices, ok {}, GET {}",
        h.version,
        h.uptime,
        h.devices,
        list(ok),
        h.latency.round(MILLISECOND)
    )
}

#[cfg(test)]
#[path = "run_tests.rs"]
pub(crate) mod tests;
