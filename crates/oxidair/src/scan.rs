// SPDX-License-Identifier: GPL-2.0-or-later

//! RF scan and neighbour list. The worker only reads the AP. The main
//! loop takes results off its channel as it needs them, including partial
//! results while a long scan is still on the second radio.

use base::{clock, log, Dur, Result, Time};
use crossbeam_channel::{bounded, Receiver, Sender, TryRecvError};
use openwrt::{CfgInfo, Client, Neighbor, Radio, RoamingPeers, ScanResult, Snapshot};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{Builder, JoinHandle};

const BG_SCAN_EVERY: Dur = Dur::secs(15 * 60);

#[derive(Default)]
pub(crate) struct Scanner {
    pub(crate) peers: RoamingPeers,
    pub(crate) no_scan_neighbors: bool,
    force_11k: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    worker: Option<Worker>,
    spectrum: bool,
    results: BTreeMap<String, ScanResult>,
    last_bg: Time,
    snap: Option<Arc<Snapshot>>,
    hints: BTreeSet<String>,
    last_rrm: Time,
    rrm_err: String,
}

struct Worker {
    messages: Receiver<Message>,
    handle: Option<JoinHandle<()>>,
    stop: Option<Sender<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.stop.take());
        if self.handle.take().is_some_and(|h| h.join().is_err()) {
            log!("scan: worker failed");
        }
    }
}

enum Message {
    Spare(BTreeMap<String, ScanResult>),
    Radio(ScanResult),
    Done(Time),
}

// A full result queue must not prevent shutdown. Give a pending stop
// priority over a free slot, too, so no further work starts.
fn deliver(tx: &Sender<Message>, stop: &Receiver<()>, msg: Message) -> bool {
    crossbeam_channel::select_biased! {
        recv(stop) -> _ => false,
        send(tx, msg) -> r => r.is_ok(),
    }
}

impl Scanner {
    pub(crate) fn new(peers: RoamingPeers, no_scan_neighbors: bool, force_11k: bool) -> Self {
        Self { peers, no_scan_neighbors, force_11k, ..Self::default() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(w) = &s.worker {
            match w.messages.try_recv() {
                Ok(Message::Spare(results)) => {
                    for (band, r) in results {
                        let old = s.results.entry(band).or_default();
                        *old = openwrt::keep_seen(old, r, clock::HOUR);
                    }
                }
                Ok(Message::Radio(mut r)) => {
                    let old = s.results.entry(r.band.clone()).or_default();
                    if r.spectrum.is_empty() {
                        // This scan gave no survey, keep the last RF scan.
                        r.spectrum = std::mem::take(&mut old.spectrum);
                    }
                    *old = r;
                }
                Err(TryRecvError::Empty) => break,
                end => {
                    s.last_bg = if let Ok(Message::Done(at)) = end { at } else { clock::now() };
                    if !self.no_scan_neighbors {
                        s.last_rrm = Time::ZERO;
                    }
                    s.spectrum = false;
                    s.worker = None;
                }
            }
        }
        s
    }

    pub(crate) fn start(&self, ap: &Arc<Client>, force: bool, spectrum: bool) {
        let mut s = self.state();
        if s.worker.is_some() {
            s.spectrum |= spectrum;
            return;
        }
        let ap = Arc::clone(ap);
        let (tx, messages) = bounded(8);
        let (stop, done) = bounded(0);
        let previous: BTreeMap<_, _> =
            s.results.iter().map(|(band, r)| (band.clone(), r.spectrum.len())).collect();
        let run = move || {
            let send = |msg| deliver(&tx, &done, msg);
            scan(&ap, force, previous, &done, &send);
            send(Message::Done(clock::now()));
        };
        match Builder::new().name("scan".into()).spawn(run) {
            Ok(handle) => {
                s.worker = Some(Worker { messages, handle: Some(handle), stop: Some(stop) });
                s.spectrum = spectrum;
            }
            Err(e) => log!("scan: {e}"),
        }
    }

    /// The daemon exits explicitly, so it cannot depend on Scanner's
    /// destructor running. Cancel first, then join as soon as the worker
    /// releases the result channel. An iw command already in progress can
    /// take longer than procd's entire stop timeout. In that case leave
    /// only this one read to finish as the process exits.
    pub(crate) fn stop(&self) {
        let mut s = self.state();
        s.spectrum = false;
        let Some(mut worker) = s.worker.take() else { return };
        drop(s);
        drop(worker.stop.take());
        let grace = crossbeam_channel::after(Dur::millis(500).std());
        loop {
            crossbeam_channel::select! {
                recv(worker.messages) -> result => if result.is_err() { break },
                recv(grace) -> _ => {
                    drop(worker.handle.take());
                    break;
                }
            }
        }
    }

    pub(crate) fn background(&self, ap: &Arc<Client>, apply: bool) {
        let (due, rrm_due) = {
            let s = self.state();
            if s.worker.is_some() {
                return;
            }
            (
                clock::since(s.last_bg) >= BG_SCAN_EVERY,
                apply && s.snap.is_some() && clock::since(s.last_rrm) >= clock::MINUTE * 5,
            )
        };
        if due {
            self.start(ap, false, false);
        }
        if rrm_due {
            self.sync_rrm(|iface, nb| ap.sync_neighbors(iface, nb));
        }
    }

    // Scan results are observations, never a source of fast roaming policy.
    fn sync_rrm(&self, mut sync: impl FnMut(&str, &[Neighbor]) -> Result<bool>) {
        let mut s = self.state();
        let now = clock::now();
        s.last_rrm = now;
        let Some(snap) = &s.snap else { return };
        let empty = BTreeMap::new();
        let mut errors = Vec::new();
        for (i, r) in snap.radios.iter().enumerate() {
            for v in &r.vaps {
                if v.mode != "Master" || v.ssid.is_empty() {
                    continue;
                }
                let hints = self.force_11k || s.hints.contains(&format!("{}|wifi{i}", v.ssid));
                let observations = if hints && !self.no_scan_neighbors { &s.results } else { &empty };
                let nb = self.peers.report(snap, v, &r.band, observations, now);
                match sync(&v.iface, &nb) {
                    Err(e) => errors.push(e.to_string()),
                    Ok(true) => log!("802.11k: {} ({}) neighbour list: {} BSS", v.iface, v.ssid, nb.len()),
                    Ok(false) => {}
                }
            }
        }
        let e = errors.join("; ");
        if e != s.rrm_err && !e.is_empty() {
            log!("802.11k: {e}");
        }
        s.rrm_err = e;
    }

    pub(crate) fn fields(&self, f: &mut Map<String, Value>, snap: Arc<Snapshot>, info: &CfgInfo) {
        let mut s = self.state();
        f.insert("spectrum_scanning".into(), s.spectrum.into());
        s.hints.clone_from(&info.scan_hints);
        let snap = s.snap.insert(snap);

        let Some(rows) = f.get_mut("radio_table").and_then(Value::as_array_mut).filter(|r| !r.is_empty())
        else {
            return;
        };
        let mut own = BTreeSet::new();
        for r in &snap.radios {
            own.insert(r.bssid.clone());
            own.extend(r.vaps.iter().map(|v| v.bssid.clone()));
        }
        let site = info.ids.keys().cloned().collect();
        let neigh = snap.neighbours();
        let now = clock::now();
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            let band = row.get("radio").and_then(Value::as_str).unwrap_or_default();
            let Some(res) = s.results.get(band) else {
                continue;
            };
            row.insert("scan_table".into(), openwrt::scan_table(res, now, &own, &site, &neigh));
            if !res.spectrum.is_empty() {
                row.insert("spectrum_table".into(), openwrt::spectrum_rows(&res.spectrum));
                row.insert("spectrum_table_time".into(), now.since(res.time).as_secs().into());
            }
        }
    }

    pub(crate) fn bss_per_channel(&self) -> BTreeMap<i64, i64> {
        let mut out = BTreeMap::new();
        for r in self.state().results.values() {
            for b in &r.bss {
                let n = out.entry(b.channel).or_insert(0_i64);
                *n = n.saturating_add(1);
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn defer_background(&self) {
        let mut s = self.state();
        let now = clock::now();
        s.last_bg = now;
        s.last_rrm = now;
    }

    #[cfg(test)]
    pub(crate) fn last_rrm(&self) -> Time {
        self.state().last_rrm
    }

    /// After a reload hostapd has forgotten the list.
    pub(crate) fn rrm_soon(&self) {
        self.state().last_rrm = Time::ZERO;
    }
}

fn scan_iface(r: &Radio, force: bool) -> Option<&str> {
    // Even brief off-channel steps made clients leave. Only an explicit
    // request from the controller may interrupt clients or the mesh uplink.
    if !force && r.vaps.iter().any(|v| v.mode == "Client" || !v.stations.is_empty() || !v.children.is_empty())
    {
        return None;
    }
    r.vaps.iter().find(|v| v.mode == "Master" && !v.iface.is_empty()).map(|v| v.iface.as_str())
}

fn scan(
    ap: &Client,
    force: bool,
    mut previous: BTreeMap<String, usize>,
    stop: &Receiver<()>,
    send: &dyn Fn(Message) -> bool,
) {
    if stop.try_recv() != Err(TryRecvError::Empty) {
        return;
    }
    if ap.ensure_scan_iface() {
        if stop.try_recv() != Err(TryRecvError::Empty) {
            return;
        }
        let start = clock::now();
        match ap.scan_spare() {
            Ok((bss, sv)) if !bss.is_empty() => {
                let res = openwrt::split_bands(&bss, &sv, clock::now());
                let count = |band: &str| res.get(band).map_or(0, |r| r.spectrum.len());
                log!(
                    "scan (spare radio {}): {} networks, {} + {} spectrum rows in {}",
                    openwrt::SCAN_IFACE,
                    bss.len(),
                    count("ng"),
                    count("na"),
                    clock::since(start).round(Dur::millis(100))
                );
                send(Message::Spare(res));
                return;
            }
            other => log!(
                "scan on the spare radio failed ({}, 0 networks): using the AP radios",
                other.err().map_or_else(|| "<nil>".into(), |e| e.to_string())
            ),
        }
    }
    if stop.try_recv() != Err(TryRecvError::Empty) {
        return;
    }
    let snapshot = match ap.collect() {
        Ok(s) => s,
        Err(e) => {
            log!("scan: reading the AP: {e}");
            return;
        }
    };
    for r in &snapshot.radios {
        if stop.try_recv() != Err(TryRecvError::Empty) {
            return;
        }
        let Some(iface) = scan_iface(r, force) else { continue };
        let start = clock::now();
        let (bss, sv) = match ap.scan(iface, 4) {
            Ok(v) => v,
            Err(e) => {
                log!("scan {}: {e}", r.band);
                continue;
            }
        };
        let res = ScanResult {
            band: r.band.clone(),
            time: clock::now(),
            bss,
            spectrum: openwrt::spectrum(&sv, &r.band),
        };
        let rows = previous.entry(r.band.clone()).or_default();
        if !res.spectrum.is_empty() {
            *rows = res.spectrum.len();
        }
        if force || r.band == "na" {
            log!(
                "scan {} ({iface}): {} networks, {rows} spectrum rows in {}",
                r.band,
                res.bss.len(),
                clock::since(start).round(Dur::millis(100))
            );
        }
        if !send(Message::Radio(res)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwrt::{Bss, MeshChild, Station};

    #[test]
    fn background_leaves_busy_radios_alone() {
        let master = Radio { mode: "Master".into(), iface: "ap0".into(), ..Default::default() };
        let mut r = Radio { vaps: vec![master.clone()], ..Default::default() };
        assert_eq!(scan_iface(&r, false), Some("ap0"));
        for other in [
            Radio { mode: "Client".into(), ..Default::default() },
            Radio { stations: vec![Station::default()], ..Default::default() },
            Radio { children: vec![MeshChild::default()], ..Default::default() },
        ] {
            r.vaps = vec![master.clone(), other];
            assert_eq!(scan_iface(&r, false), None);
            assert_eq!(scan_iface(&r, true), Some("ap0"));
        }
        assert_eq!(scan_iface(&Radio::default(), true), None);
    }

    #[test]
    fn radio_updates_and_completion() {
        let sc = Scanner::default();
        let (tx, messages) = bounded(4);
        let now = clock::now();
        {
            let mut s = sc.state();
            s.worker = Some(Worker { messages, handle: None, stop: None });
            s.spectrum = true;
            s.last_rrm = now;
        }
        tx.send(Message::Radio(ScanResult {
            band: "ng".into(),
            spectrum: vec![openwrt::SpectrumEntry::default()],
            ..Default::default()
        }))
        .unwrap();
        tx.send(Message::Radio(ScanResult {
            band: "ng".into(),
            bss: vec![Bss { channel: 6, ..Default::default() }; 2],
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(sc.bss_per_channel(), BTreeMap::from([(6, 2)]));
        assert_eq!(sc.state().results["ng"].spectrum.len(), 1);
        assert!(sc.state().spectrum);
        tx.send(Message::Done(now)).unwrap();
        let s = sc.state();
        assert!(s.last_bg.same(now) && s.last_rrm.is_zero() && !s.spectrum && s.worker.is_none());
    }

    #[test]
    fn stop_interrupts_a_full_queue() {
        let (tx, messages) = bounded(1);
        let (stop, done) = bounded(0);
        let (sent, result) = bounded(1);
        tx.try_send(Message::Done(Time::ZERO)).unwrap();
        let worker = std::thread::spawn(move || {
            sent.send(deliver(&tx, &done, Message::Done(Time::ZERO))).unwrap();
        });
        drop(stop);
        assert!(!result.recv_timeout(Dur::secs(3).std()).unwrap());
        worker.join().unwrap();
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn coalesces_requests_and_joins_worker() {
        let (entered, ready) = bounded(1);
        let (resume, go) = bounded(1);
        let first = std::sync::atomic::AtomicBool::new(true);
        let ap = Arc::new(Client::func(move |_, _| {
            if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                entered.send(()).unwrap();
                go.recv_timeout(Dur::secs(3).std()).unwrap();
            }
            Err(base::err!("no radio").into())
        }));
        let sc = Scanner::default();
        sc.defer_background();
        assert_ne!(sc.last_rrm(), Time::ZERO);
        sc.start(&ap, false, false);
        ready.recv_timeout(Dur::secs(3).std()).unwrap();
        assert!(!sc.state().spectrum);
        sc.start(&ap, true, true);
        assert!(sc.state().spectrum);
        resume.send(()).unwrap();
        sc.stop();
        assert!(!sc.state().spectrum);
        assert_eq!(Arc::strong_count(&ap), 1);
    }

    #[test]
    fn slow_radio_does_not_hold_shutdown() {
        let (entered, ready) = bounded(1);
        let (resume, go) = bounded(1);
        let ap = Arc::new(Client::func(move |_, _| {
            entered.try_send(()).unwrap();
            go.recv_timeout(Dur::secs(8).std()).unwrap();
            Ok(b"ok".to_vec())
        }));
        let sc = Scanner::default();
        sc.start(&ap, false, false);
        ready.recv_timeout(Dur::secs(3).std()).unwrap();
        drop(ap);
        let start = clock::now();
        sc.stop();
        assert!(clock::since(start) < Dur::secs(3));
        resume.send(()).unwrap();
        // The worker released its AP without starting the spare-radio scan.
        assert_eq!(
            ready.recv_timeout(Dur::secs(3).std()),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn scan_hints_leave_ft_policy_alone() {
        let v = Radio {
            mode: "Master".into(),
            ssid: "example".into(),
            iface: "ap0".into(),
            encryption: "psk".into(),
            ..Default::default()
        };
        let mut sc = Scanner::default();
        sc.state().snap = Some(Arc::new(Snapshot {
            radios: vec![Radio { band: "na".into(), vaps: vec![v], ..Default::default() }],
            ..Default::default()
        }));
        sc.state().results.insert(
            "na".into(),
            ScanResult {
                time: clock::now(),
                bss: vec![Bss {
                    bssid: "02:00:00:00:00:02".into(),
                    ssid: "example".into(),
                    signal: -40,
                    freq: 5180,
                    channel: 36,
                    ess: true,
                    ccmp: true,
                    security: "wpapsk".into(),
                    akms: vec!["PSK".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let hints = |extra: &str| {
            openwrt::info_from_cfg(&format!("wireless.1.ssid=example\nwireless.1.parent=wifi0\n{extra}"))
                .scan_hints
        };
        for extra in ["", "aaa.1.11k.status=disabled\n", "aaa.1.bss_transition=enabled\n"] {
            sc.state().hints = hints(extra);
            sc.sync_rrm(|_, list| {
                assert_eq!(list, []);
                Ok(false)
            });
        }
        sc.state().hints = hints("aaa.1.11k.status=enabled\n");
        for off in [false, true] {
            sc.no_scan_neighbors = off;
            let mut called = false;
            sc.sync_rrm(|_, list| {
                called = true;
                assert_eq!(list.is_empty(), off);
                Ok(false)
            });
            assert!(called);
            let (psk, sae) = sc.peers.ft_limits();
            assert!(psk.is_empty() && sae.is_empty());
        }
    }

    #[test]
    fn roaming_policy_sources() {
        use crate::ft::load_roaming_peers;
        let dir = crate::tool_tests::TempDir::new();
        let write = |name: &str, data: &str| std::fs::write(dir.join(name), data).unwrap();
        write("ft_peers.json", r#"{"example":{"psk":"2099-01-01T00:00:00Z"}}"#);
        let mut sc = Scanner::new(load_roaming_peers(&dir), false, false);
        let vap = Radio {
            mode: "Master".into(),
            iface: "phy0-ap0".into(),
            ssid: "example".into(),
            bssid: "02:00:00:00:00:01".into(),
            ..Default::default()
        };
        sc.state().snap = Some(Arc::new(Snapshot {
            radios: vec![Radio { vaps: vec![vap], ..Default::default() }],
            ..Default::default()
        }));
        let peer = Bss {
            ssid: "example".into(),
            bssid: "02:00:00:00:00:02".into(),
            freq: 5745,
            channel: 149,
            akms: vec!["PSK".into(), "SAE".into()],
            ..Default::default()
        };
        sc.state()
            .results
            .insert("na".into(), ScanResult { band: "na".into(), bss: vec![peer], ..Default::default() });
        let channels = |sc: &Scanner| {
            let mut channels = Vec::new();
            sc.sync_rrm(|_, list| {
                channels.extend(list.iter().map(|n| n.channel));
                Ok(false)
            });
            channels
        };
        assert_eq!(channels(&sc), Vec::<i64>::new());
        let (psk, sae) = sc.peers.ft_limits();
        assert!(!psk.contains("example") && !sae.contains("example"));
        let file = "roaming_peers.json";
        write(
            file,
            r#"[{"ssid":"example","bssid":"02:00:00:00:00:02","freq":5180,"akms":["PSK","SAE","FT/SAE"]}]"#,
        );
        sc.peers = load_roaming_peers(&dir);
        assert_eq!(channels(&sc), [36]);
        let (psk, sae) = sc.peers.ft_limits();
        assert!(psk.contains("example") && !sae.contains("example"));
        write(
            file,
            r#"[{"bssid":"02:00:00:00:00:03"},{"ssid":"example","bssid":"02:00:00:00:00:02","akms":["PSK"]}]"#,
        );
        let (peers, log) = log::capture(|| load_roaming_peers(&dir));
        assert_eq!(peers.0.len(), 1);
        assert_eq!(log.matches("roaming_peers.json: Skipping entry 1: No ssid").count(), 1);
        write(file, "[");
        assert_eq!(load_roaming_peers(&dir), RoamingPeers::default());
    }
}
