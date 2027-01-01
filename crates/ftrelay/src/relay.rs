// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    events::StationMonitor,
    frame::{frame, from_unifi, is_upstream, parse_mac, to_unifi, BROADCAST, ETHER_ROAM, ETHER_RRB, MAC},
    netlink::{add_veth, del_link, master_of, set_bridge_vlan, set_link},
    roam::{parse_roam, roam_header, Roam, ROAM_GROUP, ROAM_MAX_AGE, ROAM_MAX_AHEAD},
};
use base::{clock, err, log, net::if_index, Dur, Error, Result, Time};
use crossbeam_channel::{bounded, Sender};
use netcheck::packet::{bpf, Packet, Reader, ALL};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct BSS {
    pub iface: String,
    pub bssid: MAC,
    pub bridge: String,
    pub wlan: [u8; 2],
    pub key: Vec<u8>,
}
pub fn probe() -> Result<()> {
    let (a, b) = ("uowftprobe", "uowfpprobe");
    base::ignore(del_link(a));
    if let Err(e) = add_veth(a, b) {
        if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            base::bail!("the kernel has no veth driver (package kmod-veth)")
        }
        return Err(Error::from(e).context("making a veth pair"));
    }
    Ok(del_link(a)?)
}

pub(crate) const MAX_ASSOCIATIONS: usize = 2048;
const LOG_ONCE_INTERVAL: Dur = Dur::secs(600);
const LOG_ONCE_MAX_ENTRIES: usize = 64;

pub(crate) struct Arrival {
    pub(crate) iface: String,
    pub(crate) at: Time,
}
pub(crate) type Shared = Arc<Mutex<State>>;
pub(crate) fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

type Kick = Arc<dyn Fn(&str, MAC) + Send + Sync>;

/// The main loop owns all reader handles. `sync` and `close` require exclusive
/// access, but probing a silent hostapd never holds the forwarding lock.
#[derive(Default)]
pub struct Relay {
    pub(crate) shared: Shared,
    pub(crate) hostapd_dir: String,
    pub(crate) monitors: BTreeMap<String, StationMonitor>,
    pub(crate) walk_time: Dur,
    links: BTreeMap<String, Link>,
    kick: Option<Kick>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) bss: Arc<[BSS]>,
    pub(crate) seen: BTreeMap<MAC, Arrival>,
    dropped: BTreeMap<MAC, i64>,
    outlets: BTreeMap<String, Outlet>,
    once: BTreeMap<String, Time>,
    verbose: bool,
    kicks: Option<Sender<(String, MAC)>>,
}

struct Outlet {
    tap: Arc<Packet>,
    mac: MAC,
}
pub(crate) struct Output {
    frame: Vec<u8>,
    inject: bool,
}

impl State {
    pub(crate) fn log_once(&mut self, key: String, line: std::fmt::Arguments<'_>) {
        let now = clock::now();
        if let Some(t) = self.once.get(&key) {
            if now.since(*t) < LOG_ONCE_INTERVAL {
                return;
            }
        } else if self.once.len() >= LOG_ONCE_MAX_ENTRIES {
            self.once.retain(|_, t| now.since(*t) < LOG_ONCE_INTERVAL);
            if self.once.len() >= LOG_ONCE_MAX_ENTRIES {
                return;
            }
        }
        self.once.insert(key, now);
        log!("{line}");
    }

    // A broadcast from a peer needs one injection per local BSSID. Never
    // learn Ethernet destinations from unauthenticated key-exchange frames.
    pub(crate) fn handle(
        &mut self,
        bridge: &str,
        bridge_mac: MAC,
        f: &[u8],
        outgoing: bool,
        now: Time,
    ) -> Vec<Output> {
        let Some((dst, rest)) = f.split_first_chunk::<6>() else { return vec![] };
        let Some((src, rest)) = rest.split_first_chunk::<6>() else { return vec![] };
        let Some((kind, p)) = rest.split_first_chunk() else { return vec![] };
        let (dst, src) = (MAC(*dst), MAC(*src));
        let bss = self.bss.clone();
        let local: BTreeMap<_, _> = bss.iter().filter(|b| b.bridge == bridge).map(|b| (b.bssid, b)).collect();
        match u16::from_be_bytes(*kind) {
            ETHER_RRB if outgoing => {
                if !local.contains_key(&src) || local.contains_key(&dst) {
                    return vec![];
                }
                let Some(u) = to_unifi(p, src, dst) else { return vec![] };
                if self.verbose {
                    if let Some(t) = p.get(5) {
                        log!("FT: type {t} {src} -> {dst}: to the LAN ({BROADCAST})");
                    }
                }
                vec![Output { frame: frame(BROADCAST, bridge_mac, ETHER_RRB, &u), inject: false }]
            }
            ETHER_RRB => {
                let Some((up, isrc, idst)) = from_unifi(p) else {
                    if !local.contains_key(&dst) && is_upstream(p) && src != bridge_mac {
                        self.log_once(format!("upstream {src}"),format_args!("FT: {src} sends key-exchange frames in upstream hostapd's layout (an OpenWrt AP without this relay): hostapd talks to it directly"));
                    }
                    return vec![];
                };
                if local.contains_key(&isrc) {
                    return vec![];
                }
                let outs: Vec<_> = local
                    .keys()
                    .filter(|b| idst == BROADCAST || idst == **b)
                    .map(|b| Output { frame: frame(*b, isrc, ETHER_RRB, &up), inject: true })
                    .collect();
                if self.verbose {
                    if let Some(t) = up.get(5) {
                        log!("FT: type {t} {isrc} -> {idst}: to hostapd ({} BSS)", outs.len());
                    }
                }
                outs
            }
            ETHER_ROAM if !outgoing => {
                self.roamed(&local, p, now);
                vec![]
            }
            _ => vec![],
        }
    }

    fn roamed(&mut self, local: &BTreeMap<MAC, &BSS>, p: &[u8], now: Time) {
        let Some((sender, wlan)) = roam_header(p) else { return };
        if local.contains_key(&sender) {
            return;
        }
        // Several keys may share one mobility domain. Try each only once.
        let mut tried = BTreeSet::new();
        for b in local.values() {
            if b.wlan != wlan || b.key.len() != 16 || !tried.insert(b.key.as_slice()) {
                continue;
            }
            let Ok(ro) = parse_roam(p, &b.key) else { continue };
            let age = now.since(ro.time);
            if age > ROAM_MAX_AGE || age < -ROAM_MAX_AHEAD {
                self.log_once("roamclock".into(),format_args!("ROAM: announcement from {sender} ignored: its time differs from this AP's clock by {}",age.round(clock::SECOND)));
                return;
            }
            let stamp = ro.time.as_unix();
            // A replay of a future-dated announcement cannot remove a client
            // that came back. A lower stamp can still count: AP clocks differ.
            if self.dropped.get(&ro.client) == Some(&stamp) {
                return;
            }
            let Some(a) = self.seen.get(&ro.client) else { return };
            // Only the wrapped MAC and whole-second timestamp establish order.
            // Keep local joins in the same second. The sender and WLAN are hints.
            if stamp <= a.at.as_unix()
                || !local
                    .values()
                    .any(|current| current.iface == a.iface && current.wlan == b.wlan && current.key == b.key)
            {
                return;
            }
            self.dropped.retain(|_, t| now.since(Time::unix(*t)) <= ROAM_MAX_AGE);
            // Never evict a live replay marker to admit another announcement.
            if self.dropped.len() >= MAX_ASSOCIATIONS && !self.dropped.contains_key(&ro.client) {
                return;
            }
            if let Some(tx) = &self.kicks {
                if tx.try_send((a.iface.clone(), ro.client)).is_err() {
                    return;
                }
            }
            log!("ROAM: {} moved to {sender}: dropped from {}", ro.client, a.iface);
            self.seen.remove(&ro.client);
            self.dropped.insert(ro.client, stamp);
            return;
        }
        if !tried.is_empty() {
            self.log_once(
                format!("roamkey {sender}"),
                format_args!(
                    "ROAM: an announcement from {sender} for this WLAN does not decrypt with its 802.11r key"
                ),
            );
        }
    }

    pub(crate) fn record(&mut self, client: MAC, a: Arrival) {
        if self.seen.len() >= MAX_ASSOCIATIONS && !self.seen.contains_key(&client) {
            if let Some((&oldest, _)) =
                self.seen.iter().min_by(|(_, x), (_, y)| x.at.since(y.at).cmp(&Dur::ZERO))
            {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(client, a);
    }

    pub(crate) fn joined(&mut self, iface: &str, client: MAC, now: Time) {
        let bss = self.bss.clone();
        let Some(b) = bss.iter().find(|b| b.iface == iface) else { return };
        self.record(client, Arrival { iface: iface.into(), at: now });
        let Some(l) = self.outlets.get(&b.bridge) else { return };
        if b.key.len() != 16 {
            return;
        }
        let ro = Roam { bssid: b.bssid, wlan: b.wlan, client, time: now };
        let Ok(p) = ro.bytes(&b.key) else { return };
        let f = frame(ROAM_GROUP, l.mac, ETHER_ROAM, &p);
        if let Err(e) = l.tap.send(if_index(&b.bridge).unwrap_or_default(), &f) {
            self.log_once(
                "roamsend".into(),
                format_args!("ROAM: sending the announcement: {}", Error::from(e)),
            );
        } else if self.verbose {
            log!("ROAM: {client} joined {iface}: announced");
        }
    }
}

impl Relay {
    pub fn new(verbose: bool, hostapd_dir: &str, kick: impl Fn(&str, MAC) + Send + Sync + 'static) -> Self {
        let mut relay = Self::default();
        relay.hostapd_dir = hostapd_dir.into();
        relay.kick = Some(Arc::new(kick));
        lock(&relay.shared).verbose = verbose;
        relay
    }

    // Run the ubus command outside the forwarding lock. A bounded worker
    // queue avoids creating an unbounded number of threads on busy sites.
    fn start_worker(&mut self) -> Result<()> {
        if self.worker.is_some() {
            return Ok(());
        }
        let Some(kick) = self.kick.clone() else { return Ok(()) };
        let (tx, rx) = bounded::<(String, MAC)>(MAX_ASSOCIATIONS);
        let shared = self.shared.clone();
        self.worker = Some(thread::Builder::new().spawn(move || {
            for (iface, client) in rx {
                // A slow ubus call can leave a backlog. Never drain it on
                // shutdown or kick a client we saw come back while waiting.
                let state = lock(&shared);
                if state.kicks.is_none() {
                    break;
                }
                if state.seen.get(&client).is_some_and(|a| a.iface == iface)
                    || !state.bss.iter().any(|b| b.iface == iface)
                {
                    continue;
                }
                drop(state);
                kick(&iface, client);
            }
        })?);
        lock(&self.shared).kicks = Some(tx);
        Ok(())
    }

    pub fn sync(&mut self, bss: Vec<BSS>) -> Result<()> {
        if !bss.is_empty() {
            self.start_worker()?;
        }
        let want: BTreeSet<_> = bss.iter().map(|b| b.bridge.as_str()).collect();
        self.links.retain(|name, l| want.contains(name.as_str()) && l.healthy());
        let mut result = Ok(());
        for name in want {
            if self.links.contains_key(name) {
                continue;
            }
            let port_no = (0..=self.links.len())
                .find(|n| !self.links.values().any(|l| l.number == *n))
                .unwrap_or_default();
            match Link::open(name, port_no, self.shared.clone()) {
                Ok(l) => {
                    self.links.insert(name.into(), l);
                }
                Err(e) if result.is_ok() => result = Err(e.context(format!("bridge {name}"))),
                Err(_) => {}
            }
        }
        {
            let mut state = lock(&self.shared);
            state.outlets = self
                .links
                .iter()
                .map(|(name, l)| (name.clone(), Outlet { tap: l.tap.clone(), mac: l.mac }))
                .collect();
            state.bss = bss.into_iter().filter(|b| self.links.contains_key(&b.bridge)).collect();
        }
        self.sync_monitors();
        result
    }

    pub fn serving(&self) -> Vec<BSS> {
        lock(&self.shared).bss.to_vec()
    }

    pub fn close(&mut self) {
        lock(&self.shared).kicks = None;
        self.monitors.clear();
        self.links.clear();
        {
            let mut state = lock(&self.shared);
            state.bss = Arc::default();
            state.seen.clear();
            state.outlets.clear();
        }
        if let Some(worker) = self.worker.take() {
            base::ignore(worker.join());
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.close();
    }
}

// A normal bridge keeps hostapd working after a firmware upgrade which
// drops kmod-veth. The relay injects via a private veth at run time, so no
// wireless configuration depends on the existence of the pair.
struct Link {
    number: usize,
    bridge: String,
    index: u32,
    master: String,
    port: Port,
    tap: Arc<Packet>,
    mac: MAC,
    reader: Reader,
}
struct Port(String);
impl Drop for Port {
    fn drop(&mut self) {
        base::ignore(del_link(&self.0));
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        self.reader.close();
    }
}

fn parse_bridge_vlan_iface(name: &str) -> Option<(&str, u16)> {
    let (base, vid) = name.split_once('.')?;
    let n = vid.parse::<u16>().ok()?;
    (!base.is_empty() && (1..=4094).contains(&n) && n.to_string() == vid).then_some((base, n))
}

fn resolve_bridge_master(name: &str) -> (&str, u16) {
    let bridge = |n: &str| std::path::Path::new(&format!("/sys/class/net/{n}/bridge")).exists();
    if !bridge(name) {
        if let Some((parent, vid)) = parse_bridge_vlan_iface(name).filter(|(p, _)| bridge(p)) {
            return (parent, vid);
        }
    }
    (name, 0)
}

fn index(name: &str) -> Result<u32> {
    if_index(name).ok_or_else(|| err!("route ip+net: no such network interface"))
}
fn packet_socket(index: u32, protocol: u16, filter: bool) -> Result<Packet> {
    const FILTER: &[libc::sock_filter] = &[
        bpf(0x28, 12, 0, 0),
        bpf(0x15, ETHER_RRB as u32, 1, 0),
        bpf(0x15, ETHER_ROAM as u32, 0, 1),
        bpf(0x06, 0xffff, 0, 0),
        bpf(0x06, 0, 0, 0),
    ];
    Packet::open(index, protocol, if filter { FILTER } else { &[] }).map_err(|e| Error::from(e.1))
}

impl Link {
    fn healthy(&self) -> bool {
        !self.reader.ended()
            && master_of(&self.port.0).as_deref() == Some(&self.master)
            && if_index(&self.bridge) == Some(self.index)
    }
    fn open(bridge: &str, number: usize, shared: Shared) -> Result<Self> {
        let bridge_index = index(bridge)?;
        let addr = fs::read_to_string(format!("/sys/class/net/{bridge}/address"))?;
        let mac = parse_mac(addr.trim()).map_err(|_| err!("not an Ethernet interface"))?;
        // For br-lan.1 the tap stays on the VLAN interface. The veth port
        // joins the parent bridge as an untagged VLAN 1 port.
        let (master, vid) = resolve_bridge_master(bridge);
        let master_index = index(master).map_err(|e| e.context(format!("parent bridge {master}")))?;
        let (port, peer) = (format!("uowft{number}"), format!("uowfp{number}"));
        base::ignore(del_link(&port)); // leftover after a killed daemon
        add_veth(&port, &peer).map_err(|e| Error::from(e).context("veth pair"))?;
        let port = Port(port); // remove both ends on any error from here on
        for name in [&port.0, &peer] {
            base::ignore(fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1"));
        }
        let port_index = index(&port.0)?;
        let peer_index = index(&peer)?;
        set_link(port_index, master_index)
            .map_err(|e| Error::from(e).context(format!("adding {} to {master}", port.0)))?;
        if vid != 0 {
            set_bridge_vlan(port_index, vid)
                .map_err(|e| Error::from(e).context(format!("setting VLAN {vid} on {}", port.0)))?;
        }
        set_link(peer_index, 0)?;
        for field in ["unicast_flood", "multicast_flood", "broadcast_flood"] {
            base::ignore(fs::write(format!("/sys/class/net/{}/brport/{field}", port.0), "0"));
        }
        let tap = Arc::new(packet_socket(bridge_index, ALL, true)?);
        let inj = packet_socket(peer_index, 0, false)?;
        let name = bridge.to_owned();
        let socket = tap.clone();
        let reader = Reader::spawn(move |stop| {
            let mut buf = [0; 2048];
            loop {
                let (f, outgoing) = match stop.read(&socket, &mut buf) {
                    Ok(None) => return,
                    Ok(Some(frame)) => frame,
                    Err(e) => {
                        log!("FT: reading {name}: {}", Error::from(e));
                        if !stop.pause() {
                            return;
                        }
                        continue;
                    }
                };
                let outputs = lock(&shared).handle(&name, mac, f, outgoing, clock::now());
                for out in outputs {
                    let sent = if out.inject {
                        inj.send(peer_index, &out.frame)
                    } else {
                        socket.send(if_index(&name).unwrap_or_default(), &out.frame)
                    };
                    if let Err(e) = sent {
                        lock(&shared).log_once(
                            format!("send {name}"),
                            format_args!("FT: sending on {name}: {}", Error::from(e)),
                        );
                    }
                }
            }
        })?;
        Ok(Self {
            number,
            bridge: bridge.into(),
            index: bridge_index,
            master: master.into(),
            port,
            tap,
            mac,
            reader,
        })
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "plumbing_tests.rs"]
mod plumbing_tests;
