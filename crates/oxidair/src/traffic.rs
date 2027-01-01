// SPDX-License-Identifier: GPL-2.0-or-later

//! The limits of WLANs and of single clients, and the broadcast filters.

use crate::active::{read_file, text};
use crate::bcfilt::BroadcastState;
use crate::clientrate::own_rates;
use crate::daemon::Core;
use crate::vlan_guard::RetryDelay;
use base::{clock, ignore, log, Dur, Time};
use openwrt::{info_from_cfg, CfgInfo, Client, ClientRate, IfLimit, IfShape, Radio, Snapshot};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;
use translate::{broadcast_filters, parse_cfg, qos_limits, BroadcastFilter, VAPLimit, WLANKey};

/// Also the layout of the traffic_policy field on older installations.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct TrafficPolicy {
    pub limits: Option<Vec<VAPLimit>>,
    pub dev_name: Option<BTreeMap<String, String>>,
    pub filters: Option<Vec<TrafficFilter>>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct TrafficFilter {
    pub key: WLANKey,
    pub filter: BroadcastFilter,
}

pub(crate) fn traffic_from_cfg(raw: &str) -> TrafficPolicy {
    let c = parse_cfg(raw);
    let limits = qos_limits(&c);
    let dev_name = (!limits.is_empty()).then(|| info_from_cfg(raw).dev_name);
    let mut filters: Vec<TrafficFilter> =
        broadcast_filters(&c).into_iter().map(|(key, filter)| TrafficFilter { key, filter }).collect();
    filters.sort_by(|a, b| (&a.key.radio, &a.key.ssid).cmp(&(&b.key.radio, &b.key.ssid)));
    TrafficPolicy { limits: Some(limits), dev_name, filters: Some(filters) }
}

/// A replacement interface or a changed rule can be tried immediately.
#[derive(Clone, Default)]
pub(crate) struct PolicyRetry {
    delay: RetryDelay,
    key: String,
}

impl PolicyRetry {
    pub(crate) fn wait_for(&mut self, key: &str) -> bool {
        if key != self.key {
            *self = PolicyRetry { key: key.into(), ..PolicyRetry::default() };
        }
        self.waiting()
    }
    pub(crate) fn waiting(&self) -> bool {
        self.delay.waiting()
    }
    pub(crate) fn failed(&mut self) -> bool {
        self.delay.failed()
    }
}

/// What `shape_reconcile` remembers once nothing is limited.
const NO_LIMITS: &str = "[]";

#[derive(Default)]
pub(crate) struct Traffic {
    /// None = no policy was installed yet
    pub limits: Option<LimitState>,
    /// The limits of single clients in force, by MAC.
    pub client_rates: BTreeMap<String, ClientRate>,
}

/// Keep the policy by WLAN. A schedule can change all the interface names
/// on a radio without a new system_cfg.
#[derive(Default)]
pub(crate) struct LimitState {
    pub retry: PolicyRetry,
    pub broadcast: BroadcastState,
    pub policy: Vec<VAPLimit>,
    pub info: CfgInfo,
    /// The AP has tc. None = not asked yet
    pub tc: Option<bool>,
    pub last: String,
    pub applied: Time,
    pub checked: Time,
    pub links: BTreeMap<String, i64>,
}

impl Traffic {
    pub(crate) fn sync_traffic(
        &mut self,
        c: &mut Core,
        ap: &Client,
        path: &Path,
        apply: bool,
        confirmed: bool,
    ) {
        if apply && !confirmed {
            // An upgrade may still have the policy from before full snapshots.
            let saved = match c.x.s.traffic_policy.as_deref().map(serde_json::from_str) {
                None => TrafficPolicy::default(),
                Some(Ok(p)) => p,
                Some(Err(e)) => {
                    log!("limits: reading confirmed policy: {e}");
                    return;
                }
            };
            self.install_traffic(c, ap, saved);
            return;
        }
        let Ok(raw) = read_file(path) else { return };
        let p = traffic_from_cfg(&text(raw));
        if !apply {
            log!("LIMITS (log-only): {} WLAN(s)", p.limits.map_or(0, |l| l.len()));
            return;
        }
        self.install_traffic(c, ap, p);
    }

    pub(crate) fn install_traffic(&mut self, c: &mut Core, ap: &Client, p: TrafficPolicy) {
        let old = self.limits.take().unwrap_or_default();
        let policy = p.limits.unwrap_or_default();
        let filters = p.filters.unwrap_or_default().into_iter().map(|f| (f.key, f.filter)).collect();
        let mut l = LimitState {
            retry: old.retry,
            broadcast: BroadcastState { policy: filters, ..old.broadcast },
            ..LimitState::default()
        };
        if !policy.is_empty() {
            l.info.dev_name = p.dev_name.unwrap_or_default();
            l.tc = Some(ap.has_tc());
        }
        l.policy = policy;
        // This also runs before the first inform after a restart. Read the
        // stations before replacing any limits left by the previous run.
        let has_rates = !c.x.s.client_rates.is_empty();
        let read = !l.policy.is_empty() || !l.broadcast.policy.is_empty() || has_rates;
        self.limits = Some(l);
        let mut snapshot = None;
        if read {
            let s = match ap.collect() {
                Ok(s) => s,
                Err(e) => {
                    log!("limits: {e}");
                    return;
                }
            };
            if has_rates {
                self.sync_client_rates(c, &s, clock::now());
            }
            snapshot = Some(s);
        }
        self.shape_reconcile(ap, snapshot.as_ref());
    }

    /// Between informs check for new or removed AP interfaces, including a
    /// recreation under the same name. A rename alone keeps both kinds of
    /// limit on the right device thanks to the kernel index.
    pub(crate) fn shape_tick(&mut self, ap: &Client) {
        let Some(l) = &mut self.limits else { return };
        if l.policy.is_empty() && self.client_rates.is_empty() && l.broadcast.policy.is_empty()
            || clock::since(l.checked) < Dur::secs(4)
        {
            return;
        }
        l.checked = clock::now();
        if (!l.last.is_empty() || l.retry.waiting()) && ap.same_ap_links(&l.links) {
            return;
        }
        if let Ok(s) = ap.collect() {
            self.shape_reconcile(ap, Some(&s));
        }
    }

    pub(crate) fn shape_reconcile(&mut self, ap: &Client, s: Option<&Snapshot>) {
        let Traffic { limits: Some(l), client_rates: rates } = self else { return };
        l.broadcast.reconcile(ap, s);
        if l.policy.is_empty() && rates.is_empty() && l.last == NO_LIMITS && l.broadcast.policy.is_empty() {
            return;
        }
        if l.policy.is_empty() && !rates.is_empty() && l.tc.is_none() {
            l.tc = Some(ap.has_tc());
        }
        l.checked = clock::now();
        let (mut shapes, mut meters) = (Vec::new(), Vec::new());
        if let Some(s) = s {
            let names = s.ifnames_by_devname(&l.info);
            let vaps: BTreeMap<&str, &Radio> = s
                .radios
                .iter()
                .flat_map(|r| &r.vaps)
                .filter(|v| v.mode == "Master" && v.if_index > 0)
                .map(|v| (v.iface.as_str(), v))
                .collect();
            l.links = vaps.values().map(|v| (v.iface.clone(), v.if_index)).collect();
            let mut seen = BTreeSet::new();
            let mut add = |v: &Radio, down: i64, up: i64| {
                if !seen.insert(v.if_index) {
                    return;
                }
                let wlan = down > 0 || up > 0;
                let own = own_rates(rates, &v.stations, wlan);
                if !wlan && own.is_empty() {
                    return;
                }
                if l.tc != Some(true) {
                    meters.push(IfLimit { if_index: v.if_index, down_kbps: down, up_kbps: up, own });
                    return;
                }
                // Unrelated stations must not trigger a queue rebuild.
                let mut stations: Vec<String> = v.stations.iter().map(|st| st.mac.to_lowercase()).collect();
                stations.retain(|m| wlan || own.contains_key(m));
                stations.sort();
                shapes.push(IfShape {
                    ifname: v.iface.clone(),
                    if_index: v.if_index,
                    down_kbps: down,
                    up_kbps: up,
                    own,
                    stations,
                });
            };
            for p in &l.policy {
                if let Some(v) = names.get(&p.devname).and_then(|n| vaps.get(n.as_str())) {
                    add(v, p.down_kbps, p.up_kbps);
                }
            }
            // WLANs without a limit, on which a client has one.
            if !rates.is_empty() {
                for v in vaps.values() {
                    add(v, 0, 0);
                }
            }
        }
        // Both the qdisc and the IFB stay attached across a pure rename.
        // Rebuilding them then would briefly leave the WLAN unshaped.
        // Station churn does not resolve a queue conflict.
        let own = |own: &BTreeMap<String, ClientRate>| {
            let rates: Vec<String> =
                own.iter().map(|(m, r)| format!("{m}:{{{} {}}}", r.down_kbps, r.up_kbps)).collect();
            format!("map[{}]", rates.join(" "))
        };
        let limited: Vec<String> = meters
            .iter()
            .map(|m| format!("{{{} {} {} {}}}", m.if_index, m.down_kbps, m.up_kbps, own(&m.own)))
            .collect();
        let mut signature = format!("[{}]", limited.join(" "));
        for w in &shapes {
            ignore(writeln!(signature, "{}/{}/{}", w.if_index, w.down_kbps, w.up_kbps));
            if !w.own.is_empty() {
                ignore(writeln!(signature, "{}", own(&w.own)));
            }
        }
        if l.retry.wait_for(&signature) {
            return;
        }
        for w in &shapes {
            ignore(writeln!(signature, "{}", base::text::list(&w.stations)));
        }
        let key = signature;
        if key == l.last && clock::since(l.applied) < Dur::secs(5 * 60) {
            return;
        }
        l.last.clear(); // retry even if a partial failure is followed by the old policy
        if let Err(e) = ap.set_shaping(&shapes) {
            if l.retry.failed() {
                log!("SHAPING FAILED: {e}. Check for another service managing tc queues. A reboot clears queues left by older versions");
            }
            return;
        }
        if let Err(e) = ap.set_limits(&meters) {
            if l.retry.failed() {
                log!("LIMITS FAILED: {e}");
            }
            return;
        }
        l.retry = PolicyRetry::default();
        (l.last, l.applied) = (key, clock::now());
        if !l.policy.is_empty() || !rates.is_empty() {
            log!("LIMITS: {} shaped, {} policed", shapes.len(), meters.len());
        }
    }

    /// The device was removed from the controller: no limits, no filters.
    pub(crate) fn reset(&mut self, ap: &Client) {
        if let Some(l) = &mut self.limits {
            l.broadcast.policy.clear();
            l.broadcast.reconcile(ap, None);
        }
        *self = Traffic { limits: Some(LimitState::default()), client_rates: BTreeMap::new() };
        self.shape_reconcile(ap, None);
    }
}

#[cfg(test)]
#[path = "traffic_tests.rs"]
mod tests;
