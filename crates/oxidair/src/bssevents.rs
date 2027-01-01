// SPDX-License-Identifier: GPL-2.0-or-later

//! Subscriptions to the events of hostapd's BSSes, over their control sockets.

use base::log;
use ftrelay::{StationSocket, MAC};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The attempts at a subscription (one per inform) before the failure is
/// logged. The socket is gone for a moment at every Wi-Fi reload.
pub(crate) const EVENT_ATTEMPTS: u32 = 10;

type Got = dyn Fn(&str, &str) + Send + Sync;
type Live = dyn Fn(&str, bool) + Send + Sync;

struct Sub {
    id: u64,
    bssid: MAC,
    /// None while attaching
    conn: Option<(Arc<UnixDatagram>, StationSocket)>,
}

/// Dropping it ends all subscriptions.
pub(crate) struct BssEvents {
    shared: Arc<Shared>,
    /// the address of an interface on the air, zero if unknown
    pub(crate) addr: fn(&str) -> MAC,
}

struct Shared {
    dir: String,
    problem: &'static str,   // for the log
    got: Box<Got>,           // called without the lock
    live: Option<Box<Live>>, // called with the lock held
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    subs: BTreeMap<String, Sub>,   // by interface
    failed: BTreeMap<String, u32>, // attempts in a row without a subscription
    last_id: u64,
    closed: bool,
}

/// The address on the air. OpenWrt can rename an interface and leave hostapd's
/// socket with the old name, so the socket is found by it.
pub(crate) fn iface_addr(iface: &str) -> MAC {
    net_dev(iface).map_or_else(MAC::default, |(_, mac)| MAC(mac))
}

/// The index and the Ethernet address of a network interface.
pub(crate) fn net_dev(iface: &str) -> Option<(u32, [u8; 6])> {
    if iface.is_empty() || iface.starts_with('.') || iface.contains(['/', '\0']) {
        return None;
    }
    let read = |what| std::fs::read_to_string(format!("/sys/class/net/{iface}/{what}")).ok();
    let index = read("ifindex")?.trim().parse().ok()?;
    let mac = base::text::unhex(&read("address")?.trim().replace(':', ""))?;
    Some((index, mac.try_into().ok()?))
}

impl BssEvents {
    pub(crate) fn new(
        dir: &str,
        problem: &'static str,
        got: impl Fn(&str, &str) + Send + Sync + 'static,
        live: Option<Box<Live>>,
    ) -> BssEvents {
        BssEvents {
            shared: Arc::new(Shared {
                dir: dir.into(),
                problem,
                got: Box::new(got),
                live,
                state: Mutex::default(),
            }),
            addr: iface_addr,
        }
    }

    /// Subscribes to these interfaces, and ends the subscriptions of the
    /// others. It does not wait for hostapd.
    pub(crate) fn subscribe(&self, want: &BTreeSet<String>) {
        let shared = &self.shared;
        let mut s = shared.lock();
        let ended: Vec<String> = s
            .subs
            .iter()
            .filter(|(iface, sub)| match &sub.conn {
                None => false,
                Some((_, socket)) => {
                    !want.contains(*iface)
                        || sub.bssid != (self.addr)(iface)
                        || !ftrelay::subscribed(&shared.dir, socket)
                }
            })
            .map(|(iface, _)| iface.clone())
            .collect();
        for iface in ended {
            shared.end(&mut s, &iface);
        }
        for iface in want {
            if s.subs.contains_key(iface) {
                continue;
            }
            s.last_id = s.last_id.wrapping_add(1);
            let (id, bssid) = (s.last_id, (self.addr)(iface));
            let (shared, name) = (Arc::clone(shared), iface.clone());
            let thread = std::thread::Builder::new()
                .name("hostapd events".into())
                .spawn(move || shared.listen(&name, id, bssid));
            if thread.is_ok() {
                s.subs.insert(iface.clone(), Sub { id, bssid, conn: None });
            } // else the next subscribe tries again
        }
    }
}

impl Drop for BssEvents {
    fn drop(&mut self) {
        let mut s = self.shared.lock();
        s.closed = true;
        for iface in s.subs.keys().cloned().collect::<Vec<_>>() {
            self.shared.end(&mut s, &iface);
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self, s: &mut State, iface: &str) {
        // One that is still attaching finds itself gone and ends alone.
        if let Some(Sub { conn: Some((conn, _)), .. }) = s.subs.remove(iface) {
            ftrelay::unsubscribe(&conn);
            if let Some(live) = &self.live {
                live(iface, false);
            }
        }
    }

    fn listen(&self, iface: &str, id: u64, bssid: MAC) {
        let made = ftrelay::subscribe(&self.dir, iface, bssid);
        let mut s = self.lock();
        let conn = match made {
            Ok((conn, socket)) => {
                let conn = Arc::new(conn);
                match s.subs.get_mut(iface).filter(|sub| sub.id == id) {
                    Some(sub) => sub.conn = Some((Arc::clone(&conn), socket)),
                    None => return ftrelay::unsubscribe(&conn), // closed meanwhile
                }
                conn
            }
            Err(e) => {
                let n = s.failed.entry(iface.into()).or_default();
                *n = n.saturating_add(1);
                if *n == EVENT_ATTEMPTS && !s.closed {
                    log!("{} from {iface}: {e}", self.problem);
                }
                if s.subs.get(iface).is_some_and(|sub| sub.id == id) {
                    s.subs.remove(iface); // the next subscribe tries again
                }
                return;
            }
        };
        s.failed.remove(iface);
        if let Some(live) = &self.live {
            live(iface, true);
        }
        drop(s);
        let mut buf = [0; 2049];
        // 0 bytes: unsubscribe has shut the socket down.
        while let Ok(n @ 1..) = conn.recv(&mut buf) {
            if n < buf.len() {
                // else cut off
                (self.got)(iface, &String::from_utf8_lossy(buf.get(..n).unwrap_or_default()));
            }
        }
        let mut s = self.lock();
        if s.subs.get(iface).is_some_and(|sub| sub.id == id) {
            // ended by hostapd, not by subscribe
            self.end(&mut s, iface);
        }
    }
}
