// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    packet::{bpf, OpenError, Packet, Reader, ALL, OUTGOING},
    Watch,
};
use base::{clock, log, Dur, Error, Time};
use std::{
    collections::BTreeMap,
    fs,
    sync::{Arc, Mutex, PoisonError},
};

pub(crate) const PKT_TYPE: u32 = 0xffff_f004; // SKF_AD_OFF + SKF_AD_PKTTYPE
pub(crate) const SNAP_ARP: u32 = 14 + 28;
pub(crate) const SNAP_DNS: u32 = 14 + 8 + 12; // plus the IPv4 header
pub(crate) const SNAP_RA: u32 = 14 + 40 + 8; // to the router's lifetime
pub(crate) const SNAP_DHCP: u32 = 1500; // includes options
const TAP_PAUSE: Dur = Dur::secs(15);
/// Frames that an interface may bring in a second. Ordinary clients send a few
/// DNS queries a second. Above it somebody floods, and the socket goes back to the
/// address filter, as without the checks.
const BUSY: u32 = 300;
const CALM: Dur = Dur::secs(30);

// Classic BPF, with jumps relative to the next instruction. Only DNS
// headers pass the socket, so no DNS name reaches the daemon.
pub(crate) const FILTER: &[libc::sock_filter] = &[
    bpf(0x28, 12, 0, 0), // Ethernet type
    bpf(0x15, 0x806, 0, 5),
    bpf(0x28, 20, 0, 0), // ARP operation
    bpf(0x15, 2, 23, 0),
    bpf(0x15, 1, 0, 23),
    bpf(0x20, PKT_TYPE, 0, 0),
    bpf(0x15, OUTGOING, 21, 20),
    bpf(0x15, 0x800, 0, 21),
    bpf(0x28, 20, 0, 0), // no later fragments
    bpf(0x45, 0x1fff, 18, 0),
    bpf(0xb1, 14, 0, 0), // X = IP header length
    bpf(0x30, 23, 0, 0), // protocol
    bpf(0x15, 17, 3, 0),
    bpf(0x15, 1, 0, 14),
    bpf(0x50, 14, 0, 0), // ICMP type 0 or 8
    bpf(0x45, 0xf7, 12, 7),
    bpf(0x48, 14, 0, 0), // UDP source port
    bpf(0x15, 53, 5, 0),
    bpf(0x15, 67, 7, 0),
    bpf(0x48, 16, 0, 0), // destination
    bpf(0x15, 53, 2, 0),
    bpf(0x15, 67, 4, 0),
    bpf(0x05, 5, 0, 0),
    bpf(0x87, 0, 0, 0), // TXA
    bpf(0x04, SNAP_DNS, 0, 0),
    bpf(0x16, 0, 0, 0),
    bpf(0x06, SNAP_DHCP, 0, 0),
    bpf(0x06, SNAP_ARP, 0, 0),
    bpf(0x06, 0, 0, 0),
    bpf(0x15, 0x86dd, 0, 5), // IPv6: router advertisements
    bpf(0x30, 20, 0, 0),
    bpf(0x15, 58, 0, 3),
    bpf(0x30, 54, 0, 0),
    bpf(0x15, 134, 0, 1),
    bpf(0x06, SNAP_RA, 0, 0),
    bpf(0x06, 0, 0, 0),
];

// The default address watch only needs incoming ARP and DHCP. DNS and
// ICMP belong to the opt-in experience checks.
pub(crate) const ADDRESS_FILTER: &[libc::sock_filter] = &[
    bpf(0x28, 12, 0, 0),
    bpf(0x15, 0x806, 0, 3),
    bpf(0x20, PKT_TYPE, 0, 0),
    bpf(0x15, OUTGOING, 9, 0),
    bpf(0x06, SNAP_ARP, 0, 0),
    bpf(0x15, 0x800, 0, 7),
    bpf(0x30, 23, 0, 0),
    bpf(0x15, 17, 0, 5),
    bpf(0xb1, 14, 0, 0),
    bpf(0x40, 14, 0, 0),
    bpf(0x15, 0x0044_0043, 1, 0),
    bpf(0x15, 0x0043_0044, 0, 1),
    bpf(0x06, SNAP_DHCP, 0, 0),
    bpf(0x06, 0, 0, 0),
];

fn refused(errno: Option<i32>) -> bool {
    matches!(
        errno,
        Some(
            libc::EPERM
                | libc::EACCES
                | libc::ENOPROTOOPT
                | libc::EPROTONOSUPPORT
                | libc::EAFNOSUPPORT
                | libc::ESOCKTNOSUPPORT
                | libc::EOPNOTSUPP
                | libc::ENOSYS
                | libc::EINVAL
        )
    )
}

// netifd names AP/VLAN interfaces <BSS>-v<vid>.
pub(crate) fn vlan_of(name: &str, ap: &str) -> bool {
    name.strip_prefix(ap)
        .and_then(|s| s.strip_prefix("-v"))
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

struct Tap {
    index: u32,
    packet: Arc<Packet>,
    reader: Reader,
    /// When the reader gave up the checks.
    busy: Arc<Mutex<Option<Time>>>,
    said_busy: bool,
}

/// Counts frames by the second.
#[derive(Default)]
struct Meter {
    from: Time,
    frames: u32,
}
impl Meter {
    /// Whether this frame is one too many.
    fn busy(&mut self, now: Time) -> bool {
        if self.from.is_zero() || !(Dur::ZERO..clock::SECOND).contains(&now.since(self.from)) {
            *self = Self { from: now, frames: 0 };
        }
        self.frames = self.frames.saturating_add(1);
        self.frames > BUSY
    }
}

impl Tap {
    fn start(
        index: u32,
        socket: Packet,
        watch: Watch,
        iface: String,
        checks: bool,
    ) -> Result<Self, OpenError> {
        let packet = Arc::new(socket);
        let socket = packet.clone();
        let busy = Arc::new(Mutex::new(None));
        let gave_up = busy.clone();
        let reader = Reader::spawn(move |stop| {
            let mut buf = [0; SNAP_DHCP as usize];
            // If the interface goes down, Follow will open it again.
            let mut meter = Meter::default();
            while let Ok(Some((f, out))) = stop.read(&socket, &mut buf) {
                let now = clock::now();
                if checks && meter.busy(now) {
                    let mut at = gave_up.lock().unwrap_or_else(PoisonError::into_inner);
                    if at.is_none() && socket.filter(ADDRESS_FILTER).is_ok() {
                        watch.pause(&iface, true);
                        *at = Some(now);
                    }
                }
                watch.frame(&iface, f, out, now);
            }
        })
        .map_err(|e| OpenError("packet reader", e))?;
        Ok(Self { index, packet, reader, busy, said_busy: false })
    }

    /// Takes the checks up again when a flood was long enough ago.
    fn calm(&mut self, name: &str, watch: &Watch, now: Time) {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(at) = *busy else {
            return;
        };
        if !self.said_busy {
            log!("EXPERIENCE: More than {BUSY} frames a second on {name}: connection checks paused there");
            self.said_busy = true;
        }
        if now.since(at) >= CALM && self.packet.filter(FILTER).is_ok() {
            watch.pause(name, false);
            *busy = None;
        }
    }
}

#[derive(Default)]
pub struct Taps {
    pub watch: Watch,
    active: BTreeMap<String, Tap>,
    pause: BTreeMap<String, Time>,
    addresses_only: bool,
    off: bool,
    said: String,
    err: String,
}

impl Taps {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn new_address() -> Self {
        Self { addresses_only: true, ..Self::new() }
    }
    pub fn close(&mut self) {
        self.active.clear();
    }

    pub fn follow(&mut self, ifaces: &[String]) {
        if self.off {
            return;
        }
        let filter = if self.addresses_only { ADDRESS_FILTER } else { FILTER };
        let interfaces = fs::read_dir("/sys/class/net").into_iter().flatten().flatten().filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let index = base::net::if_index(&name)?;
            let flags = fs::read_to_string(entry.path().join("flags")).ok()?;
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()?;
            Some((name, index, flags & libc::IFF_UP as u32 != 0))
        });
        self.follow_with(ifaces, interfaces, &mut |i| Packet::open(i, ALL, filter));
    }

    fn follow_with(
        &mut self,
        ifaces: &[String],
        interfaces: impl IntoIterator<Item = (String, u32, bool)>,
        open: &mut dyn FnMut(u32) -> Result<Packet, OpenError>,
    ) {
        if self.off {
            return;
        }
        let now = clock::now();
        self.watch.clean(now);
        let mut index = BTreeMap::new();
        for (name, i, up) in interfaces {
            if up && ifaces.iter().any(|ap| *ap == name || vlan_of(&name, ap)) {
                index.insert(name, i);
            }
        }
        self.active.retain(|name, tap| {
            let ended = tap.reader.ended();
            if ended || index.get(name) != Some(&tap.index) {
                tap.reader.close();
                self.watch.lost(name);
                // Its successor listens with the full filter.
                self.watch.pause(name, false);
                if ended {
                    self.pause.insert(name.clone(), now + TAP_PAUSE);
                }
                return false;
            }
            if tap.packet.dropped() {
                self.watch.lost(name);
            }
            tap.calm(name, &self.watch, now);
            true
        });
        self.pause.retain(|_, until| now.before(*until));
        for (name, i) in index {
            if self.pause.contains_key(&name) || self.active.contains_key(&name) {
                continue;
            }
            match open(i)
                .and_then(|s| Tap::start(i, s, self.watch.clone(), name.clone(), !self.addresses_only))
            {
                Ok(tap) => {
                    self.err.clear();
                    self.active.insert(name, tap);
                }
                Err(OpenError(stage, e)) => {
                    let permanent = refused(e.raw_os_error());
                    let msg = Error::from(e).context(stage).to_string();
                    if permanent {
                        log!(
                            "EXPERIENCE: Connection checks off, this AP cannot listen to its clients: {msg}"
                        );
                        self.close();
                        self.off = true;
                        return;
                    }
                    self.pause.insert(name.clone(), now + TAP_PAUSE);
                    if self.err != msg {
                        log!("EXPERIENCE: Not watching {name} for now: {msg}");
                        self.err = msg;
                    }
                }
            }
        }
        let names = self.active.keys().map(String::as_str).collect::<Vec<_>>().join(", ");
        if names != self.said {
            if !names.is_empty() && !self.addresses_only {
                log!("EXPERIENCE: Watching DHCP, ARP, DNS and pings on {names}");
            }
            self.said = names;
        }
    }
}

#[cfg(test)]
#[path = "tap_tests.rs"]
mod tests;
