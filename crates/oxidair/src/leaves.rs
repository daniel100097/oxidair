// SPDX-License-Identifier: GPL-2.0-or-later

use crate::bssevents::BssEvents;
use base::{clock, ignore, Dur};
#[cfg(test)]
use crossbeam_channel::Sender;
use crossbeam_channel::{bounded, Receiver};
use device::Session;
use netcheck::{Taps, Watch};
use openwrt::{CfgInfo, Snapshot, StationSink};
use std::collections::BTreeSet;
use std::sync::Arc;
use translate::MESH_DOWN_IFNAME;

/// Follows the clients between two readings of the AP, for their Wi-Fi
/// experience: Joins and leaves from hostapd's events, and with
/// -experience-checks whether their requests are answered. Dropping it ends all
/// of it.
pub(crate) struct ClientWatch {
    events: BssEvents,
    /// addresses only, separate from Wi-Fi experience
    wired: Option<Taps>,
    #[cfg(test)]
    wake: Sender<()>,
    changed: Receiver<()>,
    /// None = off
    pub(crate) taps: Option<Taps>,
}

/// What hostapd's events say about an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Change {
    Events(bool),
    Joined(String),
    Left(String),
}

impl ClientWatch {
    /// `joins` also follows how far a client gets after it joined.
    pub(crate) fn new(dir: &str, to: StationSink, joins: Option<Watch>) -> ClientWatch {
        ClientWatch::with(dir, move |iface, change| {
            let now = clock::now();
            match (&joins, &change) {
                (Some(w), Change::Joined(mac)) => w.joined(iface, mac, now),
                (Some(w), Change::Left(mac)) => w.left(iface, mac),
                _ => {}
            }
            match change {
                Change::Events(on) => to.station_events(iface, on, now),
                Change::Joined(mac) => to.station_joined(iface, &mac, now),
                Change::Left(mac) => to.station_left(iface, &mac, now),
            }
        })
    }

    fn with(dir: &str, to: impl Fn(&str, Change) + Send + Sync + 'static) -> ClientWatch {
        let (wake, changed) = bounded(1);
        let to = Arc::new(to);
        let (live, woken) = (Arc::clone(&to), wake.clone());
        let got = move |iface: &str, msg: &str| {
            let Some((client, joined)) = ftrelay::station_event(msg) else { return };
            let mac = client.to_string();
            to(iface, if joined { Change::Joined(mac) } else { Change::Left(mac) });
            ignore(woken.try_send(())); // one reading covers all changes
        };
        let problem = "EXPERIENCE: Disconnects come from the station lists, no events";
        let live = Box::new(move |iface: &str, attached: bool| live(iface, Change::Events(attached)));
        ClientWatch {
            events: BssEvents::new(dir, problem, got, Some(live)),
            wired: None,
            #[cfg(test)]
            wake,
            changed,
            taps: None,
        }
    }

    /// Listens on the AP interfaces of this reading.
    pub(crate) fn follow(&mut self, s: &mut Snapshot) {
        let vaps = s.radios.iter().flat_map(|r| &r.vaps);
        let ifaces: Vec<String> = vaps
            .filter(|v| v.mode != "Client" && v.iface != MESH_DOWN_IFNAME)
            .map(|v| v.iface.clone())
            .collect();
        self.events.subscribe(&ifaces.iter().cloned().collect::<BTreeSet<_>>());
        if let Some(taps) = &mut self.taps {
            taps.follow(&ifaces);
        }
        self.follow_wired(s);
    }

    /// Port readings remain current when a Wi-Fi interface cannot be read.
    pub(crate) fn follow_wired(&mut self, s: &mut Snapshot) {
        let ports = wired_interfaces(s);
        if !ports.is_empty() {
            s.read_port_vlans();
            self.wired.get_or_insert_with(Taps::new_address).follow(&ports);
        } else if let Some(wired) = &mut self.wired {
            wired.follow(&ports);
        }
    }

    pub(crate) fn report_info(&self, info: &mut CfgInfo) {
        if let Some(taps) = &self.taps {
            let watch = taps.watch.clone();
            info.station_info =
                Some(Arc::new(move |iface, addr, connected, now| watch.station(iface, addr, connected, now)));
        }
        if let Some(wired) = &self.wired {
            let watch = wired.watch.clone();
            info.wired_info = Some(Arc::new(move |iface, addr, now| watch.wired(iface, addr, now)));
        }
    }

    /// A full reading will already pick up every preceding change. A change
    /// during the reading can still need another inform.
    pub(crate) fn before_read(&self) {
        ignore(self.changed.try_recv());
    }

    /// When the next inform may come early: `wait` is the time until it, `errs`
    /// the bad answers in a row. None = it stays at its time.
    pub(crate) fn changes(&self, x: &Session, wait: Dur, errs: u32) -> Option<&Receiver<()>> {
        (errs == 0
            && wait > CLIENT_INFORM_FLOOR
            && x.s.adopted
            && x.has_capability("notif")
            && x.has_capability("notif-assoc-stat"))
        .then_some(&self.changed)
    }
}

/// U7PG2 limits explicit requests for an inform to more than ten seconds
/// apart. Never shorten controller backoff or preempt a faster poll.
pub(crate) const CLIENT_INFORM_FLOOR: Dur = Dur::secs(11);

/// Only in-wall models consume wired clients. Keep the upstream network
/// and shared CPU ports out of the address watch.
fn wired_interfaces(s: &Snapshot) -> Vec<String> {
    let up = s.uplink_port_name();
    if s.rear_uplink == 0 || up.is_empty() {
        return Vec::new();
    }
    let ports = s.ports.iter().filter(|p| p.name != up && p.up && p.bridge_port > 0 && p.switch.is_empty());
    ports.map(|p| p.name.clone()).collect()
}
#[cfg(test)]
#[path = "leaves_tests.rs"]
mod tests;
