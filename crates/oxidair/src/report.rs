// SPDX-License-Identifier: GPL-2.0-or-later

use crate::daemon::{Core, Daemon};
use crate::guest::GuestRuntime;
use base::{clock, log, Dur, Time};
use crossbeam_channel::{never, select, tick, Receiver};
use openwrt::{CfgInfo, Client, RadioCaps, Snapshot, REPORT_GRACE};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// A verified snapshot is available from the startup MAC check. Keep its
/// time separate from the time of each POST, including after a long outage.
#[derive(Default)]
pub(crate) struct ApReports {
    pub prev: Arc<Snapshot>,
    pub fields: Option<Map<String, Value>>,
    pub warned: bool,
    /// -profile-caps: the radio capabilities of the model.
    pub caps: BTreeMap<String, RadioCaps>,
}

/// How often guests are served while the AP is read.
const SERVE_EVERY: Dur = if cfg!(test) { Dur::millis(20) } else { Dur::secs(2) };

impl GuestRuntime {
    /// A single local reading can outlast both the portal request deadline
    /// and a six-second guest grant. Keep servicing those in the inform loop.
    pub(crate) fn wait_reading(&mut self, c: &mut Core, done: &Receiver<()>) {
        let tick = tick(SERVE_EVERY.std());
        let mut portal = true;
        loop {
            let requests = self.requests().filter(|_| portal).cloned().unwrap_or_else(never);
            select! {
                recv(done) -> _ => return,
                recv(requests) -> req => match req {
                    Ok(req) => self.authorize(c, req),
                    Err(_) => portal = false, // its sender has gone
                },
                recv(tick) -> _ => self.refresh_grants(c, false),
            }
        }
    }
}

impl Daemon {
    /// Reads the AP for an inform. false: Not everything was read, some of it
    /// is from before.
    fn read(&mut self, ap: &Client) -> (Option<Snapshot>, bool) {
        let mut partial: Option<Snapshot> = None;
        let serve = self.core.apply && !self.guests.ifaces.is_empty();
        if serve {
            self.guests.refresh_grants(&mut self.core, false);
        }
        for _ in 0..2 {
            let Daemon { guests, core, .. } = self;
            let mut wait = |done: &Receiver<()>| guests.wait_reading(core, done);
            let s = if serve { ap.collect_for_inform(Some(&mut wait)) } else { ap.collect_for_inform(None) };
            if let Ok(mut s) = s {
                if !s.partial_report(Some(&self.reports.prev)) {
                    return (Some(s), true);
                }
                // Different interfaces may have answered on the two tries.
                s.keep_missing(Some(partial.as_ref().unwrap_or(&self.reports.prev)));
                partial = Some(s);
            }
            self.signal.signal_rules(ap, None, "", false);
        }
        (partial, false)
    }

    /// The fields of an inform that come from the AP.
    pub(crate) fn report(&mut self, ap: &Client, mut info: CfgInfo) -> Map<String, Value> {
        if let Some(w) = &self.clients {
            w.before_read();
        }
        let (s, fresh) = self.read(ap);
        let now = clock::now().as_unix();
        let guests = &self.core.x.s.guests;
        info.authorized = guests.iter().filter(|(_, end)| now < **end).map(|(m, _)| m.clone()).collect();
        let Some(mut s) = s else { return self.unavailable(ap, clock::now(), &info) };
        self.reports.warned = false;
        let prev = self.reports.prev.clone();
        s.uplink_name.clone_from(&prev.uplink_name);
        s.rear_uplink = prev.rear_uplink;
        self.core.uplink.follow(&s);
        self.core.follow_address(&s);
        let fields = if fresh {
            self.traffic.sync_client_rates(&mut self.core, &s, clock::now());
            self.traffic.shape_reconcile(ap, Some(&s));
            let settings = self.core.active_settings();
            self.signal.signal_rules(ap, Some(&s), &settings, self.core.apply);
            return self.ap_fields(ap, s, info);
        } else {
            // Held interfaces belong only in the inform, never in policy,
            // subscriptions, scans or an enforcement decision.
            if let Some(w) = &mut self.clients {
                w.follow_wired(&mut s);
                w.report_info(&mut info);
            }
            s.fields(Some(&prev), &info, &self.reports.caps, &ap.stations)
        };
        self.reports.prev = Arc::new(s);
        self.reports.fields = Some(fields.clone());
        fields
    }

    /// Returns the inform fields of a reading of the AP, and has the scans and
    /// the watches of radar and clients follow it.
    pub(crate) fn ap_fields(
        &mut self,
        ap: &Client,
        mut s: Snapshot,
        mut info: CfgInfo,
    ) -> Map<String, Value> {
        if let Some(w) = &mut self.clients {
            w.follow(&mut s);
            w.report_info(&mut info);
        }
        let mut f = s.fields(Some(&self.reports.prev), &info, &self.reports.caps, &ap.stations);
        let s = Arc::new(s);
        self.scans.fields(&mut f, s.clone(), &info);
        if let Some(w) = &mut self.radar {
            w.follow(&s);
        }
        if let Some(w) = &self.clients {
            crate::assoc::notify(w, &mut self.core.x, &s, &info, clock::now());
        }
        self.reports.prev = s;
        self.reports.fields = Some(f.clone());
        f
    }

    /// The last measurements, while the AP cannot be read.
    pub(crate) fn unavailable(&mut self, ap: &Client, at: Time, info: &CfgInfo) -> Map<String, Value> {
        let r = &mut self.reports;
        let mut f = r.fields.clone().unwrap_or_else(|| {
            let mut s = Snapshot::clone(&r.prev);
            let f = s.fields(None, info, &r.caps, &ap.stations);
            r.prev = Arc::new(s);
            f
        });
        if r.fields.is_none() {
            r.fields = Some(f.clone());
        }
        let age = at.since(r.prev.time).max(Dur::ZERO);
        if age >= REPORT_GRACE && !r.warned {
            log!("AP readings unavailable for at least a minute: continuing informs with the last measurements until collection recovers");
            r.warned = true;
        }
        // The controller treats missing VAPs as an empty list. Keep the last
        // measurements and advance only the boot clock, without sampling
        // counters, scores or station history again.
        let uptime = r.prev.uptime.saturating_add(age.as_secs());
        f.insert("uptime".into(), uptime.into());
        if let Some(Value::Object(stats)) = f.get_mut("system-stats") {
            stats.insert("uptime".into(), uptime.to_string().into());
        }
        f
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
