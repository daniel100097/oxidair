// SPDX-License-Identifier: GPL-2.0-or-later

//! An announcing AP does not know its controller yet. Any host on the
//! allowed subnet can adopt it, so open only briefly and for one set-adopt.

use base::{clock, log, Dur, Result, Time};
use crossbeam_channel::{bounded, Sender};
use device::GuestGate;
use discovery::Announcement;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};

const DISCOVERY_WINDOW: Dur = Dur::secs(15 * 60);
const DISCOVERY_EVERY: Dur = Dur::secs(10);
type Address = (Option<IpAddr>, Option<(IpAddr, u8)>);
type Lan = Box<dyn Fn() -> Address + Send + Sync>;

struct Window {
    adopted: bool,
    claimed: bool,
    opened: Time,
}

impl Window {
    fn open(&self) -> bool {
        !self.adopted && !self.claimed && clock::since(self.opened) < DISCOVERY_WINDOW
    }
}

pub(crate) struct Discoverer {
    from: String,
    lan: Lan,
    window: Mutex<Window>,
}

impl GuestGate for Discoverer {
    fn admit(&self, host: &str) -> bool {
        if !self.open() || !discovery::allowed(host, &self.from, (self.lan)().1) {
            return false;
        }
        log!("discovery: connection from {host} accepted (the AP is announcing itself)");
        true
    }

    fn claim(&self) -> bool {
        let Ok(mut w) = self.window.lock() else { return false };
        let open = w.open();
        w.claimed = true;
        open
    }
}

impl Discoverer {
    pub(crate) fn new(from: &str, lan: Lan, adopted: bool) -> Self {
        Self {
            from: from.into(),
            lan,
            window: Mutex::new(Window { adopted, claimed: false, opened: clock::now() }),
        }
    }

    fn open(&self) -> bool {
        self.window.lock().is_ok_and(|w| w.open())
    }

    pub(crate) fn observe(&self, adopted: bool) {
        let Ok(mut w) = self.window.lock() else { return };
        // Only losing an adoption (Remove in UniFi) opens a new window.
        if w.adopted && !adopted {
            w.opened = clock::now();
            w.claimed = false;
            log!("discovery: the AP is no longer adopted: announcing again for {DISCOVERY_WINDOW}");
        }
        w.adopted = adopted;
    }

    fn who(&self) -> String {
        if !self.from.is_empty() {
            return self.from.clone();
        }
        (self.lan)().1.map_or_else(|| "nobody".into(), |(ip, bits)| format!("{ip}/{bits}"))
    }

    pub(crate) fn run(self: &Arc<Self>, mut a: Announcement) -> Result<Announcements> {
        let d = Arc::clone(self);
        let (stop, done) = bounded(1);
        let worker = Builder::new().name("discovery".into()).spawn(move || {
            let mut socket: Option<(IpAddr, discovery::Sender)> = None;
            let mut announcing = false;
            let mut last_err = String::new();
            let mut announce = || -> Result<()> {
                let (ip, _) = (d.lan)();
                if !d.open() {
                    socket = None;
                    if announcing {
                        announcing = false;
                        log!(
                            "discovery: announcements stopped (adopted, or {DISCOVERY_WINDOW} are over; \
                             they start again when the service restarts)"
                        );
                    }
                    return Ok(());
                }
                if socket.as_ref().is_some_and(|(bound, _)| Some(*bound) != ip) {
                    socket = None;
                }
                let ip = ip.ok_or_else(|| base::err!("waiting for an IPv4 address on the LAN"))?;
                let sender = match &socket {
                    Some((_, s)) => s,
                    None => &socket.insert((ip, discovery::Sender::new(ip)?)).1,
                };
                a.ip = Some(ip);
                a.seq = a.seq.wrapping_add(1);
                a.uptime = uptime();
                sender.send(&a)?;
                if !announcing {
                    announcing = true;
                    log!(
                        "discovery: announcing this AP as {} on the LAN for {DISCOVERY_WINDOW}, \
                         adoption port {} open to {}",
                        a.model,
                        a.ssh_port,
                        d.who()
                    );
                }
                Ok(())
            };
            loop {
                match announce() {
                    Ok(()) if d.open() => last_err.clear(),
                    Err(e) if e.to_string() != last_err => {
                        last_err = e.to_string();
                        log!("discovery: {last_err}");
                    }
                    _ => {}
                }
                if !matches!(
                    done.recv_timeout(DISCOVERY_EVERY.std()),
                    Err(crossbeam_channel::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
        })?;
        Ok(Announcements { stop, worker: Some(worker) })
    }
}

pub(crate) struct Announcements {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Announcements {
    fn drop(&mut self) {
        base::ignore(self.stop.try_send(()));
        if self.worker.take().is_some_and(|h| h.join().is_err()) {
            log!("discovery: announcement thread failed");
        }
    }
}

fn uptime() -> u32 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.split('.').next()?.parse().ok())
        .unwrap_or_default()
}

fn address(ip: Ipv4Addr, mask: Option<Ipv4Addr>) -> Address {
    let network = mask.and_then(|m| {
        let mask = u32::from(m);
        let bits = mask.leading_ones();
        (mask.count_ones() == bits)
            .then_some((IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask)), u8::try_from(bits).ok()?))
    });
    (Some(IpAddr::V4(ip)), network)
}

pub(crate) fn lan_addr(ifname: &str, ip: &str, mask: &str) -> Lan {
    let name = ifname.to_string();
    let fallback = ip.parse().ok().map_or((None, None), |ip| address(ip, mask.parse().ok()));
    // A DHCP lease can come late or change. Look on the LAN each time.
    Box::new(move || interface(&name).unwrap_or(fallback))
}

#[expect(unsafe_code, reason = "std does not expose interface addresses and netmasks")]
fn interface(ifname: &str) -> Option<Address> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable and receives the list allocated by getifaddrs.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return None;
    }
    let mut node = head;
    let mut found = None;
    // SAFETY: each link is null or points to a live node until freeifaddrs below.
    while let Some(entry) = unsafe { node.as_ref() } {
        node = entry.ifa_next;
        if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: getifaddrs supplies a terminated name for this live entry.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
        // SAFETY: the non-null address contains at least the family field.
        let family = unsafe { (*entry.ifa_addr).sa_family };
        if i32::from(family) != libc::AF_INET || name.to_bytes() != ifname.as_bytes() {
            continue;
        }
        let v4 = |p: *const libc::sockaddr| {
            // SAFETY: both calls below pass non-null members of this AF_INET
            // entry, whose address and mask are both sockaddr_in.
            let addr = unsafe { (*p.cast::<libc::sockaddr_in>()).sin_addr.s_addr };
            Ipv4Addr::from(addr.to_ne_bytes())
        };
        let mask = (!entry.ifa_netmask.is_null()).then(|| v4(entry.ifa_netmask));
        found = Some(address(v4(entry.ifa_addr), mask));
        break;
    }
    // SAFETY: head came from a successful getifaddrs and no references escape.
    unsafe { libc::freeifaddrs(head) };
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan() -> Lan {
        lan_addr("no such interface", "192.0.2.7", "255.255.255.0")
    }

    #[test]
    fn discovery_window() {
        let c = clock::freeze(Time::unix(1_800_000_000));
        let addr = lan();
        assert_eq!(addr(), (Some("192.0.2.7".parse().unwrap()), Some(("192.0.2.0".parse().unwrap(), 24))));
        let none: Option<Discoverer> = None;
        assert!(!none.as_ref().is_some_and(|d| d.open() || d.admit("192.0.2.9")));
        if let Some(d) = none {
            d.observe(false);
        }
        let d = Discoverer::new("", addr, false);
        assert!(d.open() && d.admit("192.0.2.9") && !d.admit("198.51.100.9"));
        assert_eq!(d.who(), "192.0.2.0/24");
        assert!(d.claim());
        assert!(!d.open() && !d.admit("192.0.2.9") && !d.claim());
        d.observe(false); // adoption is still being applied
        assert!(!d.open());
        d.observe(true);
        assert!(!d.open() && !d.claim());
        c.advance(clock::HOUR);
        d.observe(false);
        assert!(d.open() && d.admit("192.0.2.9"));
        c.advance(DISCOVERY_WINDOW);
        assert!(!d.open() && !d.admit("192.0.2.9") && !d.claim());
        d.observe(false);
        assert!(!d.open());
        assert!(!Discoverer::new("", lan(), true).open());
        let f = Discoverer::new("192.0.2.1", lan(), false);
        assert!(f.admit("192.0.2.1") && !f.admit("192.0.2.9"));
        assert!(!Discoverer::new("", Box::new(|| (None, None)), false).admit("192.0.2.9"));
    }

    #[test]
    fn discovery_window_monotonic() {
        let d = Discoverer::new("", lan(), false);
        let opened = d.window.lock().unwrap().opened;
        // The wall and monotonic readings compare equal. Only discarding
        // the monotonic one changes the stored representation.
        assert_eq!(opened, opened.wall());
        assert_ne!(format!("{opened:?}"), format!("{:?}", opened.wall()));
    }

    #[test]
    fn one_claim_and_clean_shutdown() {
        let d = Arc::new(Discoverer::new("", Box::new(|| (None, None)), false));
        let worker = d.run(Announcement::default()).unwrap();
        let other = Arc::clone(&d);
        let race = std::thread::spawn(move || other.claim());
        assert_ne!(d.claim(), race.join().unwrap());
        drop(worker);
        assert_eq!(Arc::strong_count(&d), 1);
    }
}
