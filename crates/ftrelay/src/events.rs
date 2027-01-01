// SPDX-License-Identifier: GPL-2.0-or-later

//! A connected Unix datagram socket accepts events only from its peer.
//! Linux abstract return addresses also work with a jailed hostapd and
//! require no client path in a shared writable directory.

use crate::{hostapd::parse_station, parse_mac, station_event, MAC};
use base::{bail, clock, err, Dur, Error, Result, Time};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CStr,
    fs,
    net::Shutdown,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct StationSocket {
    name: String,
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
}

// OpenWrt may run hostapd under the network account. Its numeric UID is
// not fixed across releases.
#[expect(unsafe_code, reason = "query effective UID and resolve the socket owner with libc")]
fn hostapd_owner(uid: u32) -> bool {
    // SAFETY: geteuid takes no arguments.
    if uid == 0 || uid == unsafe { libc::geteuid() } {
        return true;
    }
    let mut buf = [0u8; 4096];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut out = std::ptr::null_mut();
    // SAFETY: entry and out are writable and the backing buffer remains
    // valid until after the returned name is compared.
    let rc = unsafe {
        libc::getpwuid_r(uid, entry.as_mut_ptr(), buf.as_mut_ptr().cast(), buf.len(), &raw mut out)
    };
    if rc != 0 || out.is_null() {
        return false;
    }
    // SAFETY: getpwuid_r succeeded with a record and its NUL-terminated name.
    let ptr = unsafe { (*out).pw_name };
    if ptr.is_null() {
        return false;
    }
    // SAFETY: pw_name is the non-null C string in the live lookup buffer.
    let name = unsafe { CStr::from_ptr(ptr) };
    matches!(name.to_bytes(), b"network" | b"hostapd")
}

fn station_socket(dir: &str, iface: &str) -> Result<(PathBuf, StationSocket)> {
    if matches!(iface, "" | "." | ".." | "global") || iface.contains(['/', '\0']) {
        bail!("invalid BSS interface")
    }
    let stat = |p: &Path| fs::symlink_metadata(p).map_err(|e| Error::io("lstat", p, &e));
    let d = stat(Path::new(dir))?;
    if !d.is_dir() || d.mode() & 0o022 != 0 || !hostapd_owner(d.uid()) {
        bail!("unsafe hostapd control directory")
    }
    let path = Path::new(dir).join(iface);
    let s = stat(&path)?;
    if !s.file_type().is_socket() || !hostapd_owner(s.uid()) {
        bail!("untrusted hostapd control socket")
    }
    Ok((
        path,
        StationSocket { name: iface.into(), dev: s.dev(), ino: s.ino(), mtime: (s.mtime(), s.mtime_nsec()) },
    ))
}

fn dial_station_socket(path: &Path) -> Result<UnixDatagram> {
    let name = format!("oxidair-ft-{}", base::text::hex(&base::rand::bytes::<16>()?));
    let c = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes())?)?;
    c.connect(path)?;
    Ok(c)
}

pub fn control(dir: &str, iface: &str) -> Result<UnixDatagram> {
    dial_station_socket(&station_socket(dir, iface)?.0)
}

fn remaining(deadline: Time) -> Result<std::time::Duration> {
    let d = deadline.since(clock::now());
    if d <= Dur::ZERO {
        bail!("i/o timeout")
    }
    Ok(d.std())
}
fn send(c: &UnixDatagram, cmd: &str, deadline: Time) -> Result<()> {
    c.set_write_timeout(Some(remaining(deadline)?))?;
    c.send(cmd.as_bytes())?;
    Ok(())
}
fn recv<'a>(c: &UnixDatagram, buf: &'a mut [u8], deadline: Time) -> Result<&'a [u8]> {
    c.set_read_timeout(Some(remaining(deadline)?))?;
    let n = c.recv(buf)?;
    Ok(buf.get(..n).unwrap_or_default())
}

// Use only the first line. Never log the rest of the configuration.
fn station_bssid(c: &UnixDatagram, deadline: Time) -> Option<MAC> {
    send(c, "GET_CONFIG", deadline).ok()?;
    let mut buf = [0; 32];
    let reply = recv(c, &mut buf, deadline).ok()?;
    let end = reply.iter().position(|b| *b == b'\n')?;
    let id = std::str::from_utf8(reply.get(..end)?).ok()?.strip_prefix("bssid=")?;
    parse_mac(id).ok().filter(|m| m.unicast())
}

type Probed = BTreeMap<String, (UnixDatagram, StationSocket)>;

// netifd can rename a VAP without changing its hostapd socket. Probe the
// expected names first, then all other sockets, each at most once. The
// main loop waits for this, so a silent socket gets at most 100 ms.
fn probe_sockets(dir: &str, want: &BTreeMap<String, MAC>) -> Probed {
    let deadline = clock::now() + Dur::millis(500);
    let mut found = Probed::new();
    let others = fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        if !e.file_type().ok()?.is_socket() {
            return None;
        }
        let name = e.file_name().into_string().ok()?;
        (!want.contains_key(&name)).then_some(name)
    });
    for name in want.keys().cloned().chain(others) {
        if found.len() == want.len() || clock::now().after(deadline) {
            break;
        }
        let Ok((path, socket)) = station_socket(dir, &name) else { continue };
        let Ok(conn) = dial_station_socket(&path) else { continue };
        let limit = deadline.earlier(clock::now() + Dur::millis(100));
        let Some(id) = station_bssid(&conn, limit) else { continue };
        if let Some((iface, _)) = want.iter().find(|(k, v)| **v == id && !found.contains_key(*k)) {
            found.insert(iface.clone(), (conn, socket));
        }
    }
    found
}

fn attach_stations(c: &UnixDatagram) -> Result<()> {
    let deadline = clock::now() + Dur::secs(2);
    send(c, "ATTACH", deadline)?;
    if recv(c, &mut [0; 16], deadline)? != b"OK\n" {
        bail!("hostapd rejected ATTACH")
    }
    c.set_read_timeout(None)?;
    c.set_write_timeout(None)?;
    Ok(())
}

pub fn subscribe(dir: &str, iface: &str, bssid: MAC) -> Result<(UnixDatagram, StationSocket)> {
    let (conn, socket) = probe_sockets(dir, &BTreeMap::from([(iface.into(), bssid)]))
        .remove(iface)
        .ok_or_else(|| err!("no matching hostapd control socket"))?;
    attach_stations(&conn)?;
    Ok((conn, socket))
}
impl StationSocket {
    fn matches(&self, dir: &str, check_time: bool) -> bool {
        station_socket(dir, &self.name).is_ok_and(|(_, s)| {
            s.dev == self.dev && s.ino == self.ino && (!check_time || s.mtime == self.mtime)
        })
    }
}
pub fn subscribed(dir: &str, socket: &StationSocket) -> bool {
    // A replacement may reuse an inode. Compare the time too.
    socket.matches(dir, true)
}

pub fn unsubscribe(conn: &UnixDatagram) {
    // One attempt. When the queue is full hostapd will drop this subscriber
    // itself once it cannot reach the closed socket.
    if conn.set_nonblocking(true).is_ok() {
        base::ignore(conn.send(b"DETACH"));
    }
    base::ignore(conn.shutdown(Shutdown::Both));
}

#[derive(Clone, Copy)]
struct StationEvent {
    client: MAC,
    joined: bool,
    at: Time,
}
#[derive(Default)]
struct Walk {
    list: BTreeMap<MAC, Time>,
    events: Vec<StationEvent>,
}

impl Walk {
    fn ask(&mut self, c: &UnixDatagram, cmd: &str, deadline: Time) -> Result<String> {
        send(c, cmd, deadline)?;
        let mut buf = [0; 4097];
        loop {
            let reply = recv(c, &mut buf, deadline)?;
            let line = String::from_utf8_lossy(reply);
            if !line.starts_with('<') {
                return Ok(line.into_owned());
            }
            if reply.len() == 4097 {
                continue;
            }
            if let Some((client, joined)) = station_event(&line) {
                if self.events.len() >= crate::relay::MAX_ASSOCIATIONS {
                    bail!("the station list keeps changing")
                }
                self.events.push(StationEvent { client, joined, at: clock::now() });
            }
        }
    }
    fn list_stations(&mut self, c: &UnixDatagram, limit: Dur) -> Result<()> {
        let deadline = clock::now() + limit;
        // A station leaving between requests breaks the walk (FAIL). Retry the
        // list but keep interleaved events in order.
        for _ in 0..3 {
            self.list.clear();
            let mut walked = BTreeSet::new();
            let mut cmd = String::from("STA-FIRST");
            loop {
                let reply = self.ask(c, &cmd, deadline)?;
                if reply.is_empty() {
                    return Ok(());
                }
                if reply == "FAIL\n" {
                    break;
                }
                let (client, since, authorized) = parse_station(&reply, clock::now())
                    .ok_or_else(|| err!("hostapd does not list its stations"))?;
                if walked.len() >= crate::relay::MAX_ASSOCIATIONS || !walked.insert(client) {
                    return Ok(());
                }
                if authorized {
                    self.list.insert(client, since);
                }
                cmd = format!("STA-NEXT {client}");
            }
        }
        bail!("the station list keeps changing")
    }
}

use crate::{
    relay::{lock, Arrival, Shared, State},
    Relay, BSS,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
};

pub(crate) struct StationMonitor {
    bss: BSS,
    socket: StationSocket,
    conn: Arc<UnixDatagram>,
    stopped: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    shared: Shared,
}

impl Drop for StationMonitor {
    fn drop(&mut self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            unsubscribe(&self.conn);
        }
        if let Some(thread) = self.handle.take() {
            base::ignore(thread.join());
        }
        lock(&self.shared).seen.retain(|_, a| a.iface != self.bss.iface);
    }
}

impl Relay {
    pub(crate) fn sync_monitors(&mut self) {
        if self.hostapd_dir.is_empty() {
            return;
        }
        let mut want: BTreeMap<_, _> = self.serving().into_iter().map(|b| (b.iface.clone(), b)).collect();
        self.monitors.retain(|iface, m| {
            if !m.stopped.load(Ordering::Acquire)
                && want.get(iface) == Some(&m.bss)
                && m.socket.matches(&self.hostapd_dir, false)
            {
                want.remove(iface);
                true
            } else {
                false
            }
        });
        if want.is_empty() {
            return;
        }
        let addrs = want.iter().map(|(i, b)| (i.clone(), b.bssid)).collect();
        for (iface, (conn, socket)) in probe_sockets(&self.hostapd_dir, &addrs) {
            let Some(bss) = want.remove(&iface) else { continue };
            match StationMonitor::start(bss, socket, conn, self.shared.clone(), self.walk_time) {
                Ok(m) => {
                    self.monitors.insert(iface, m);
                }
                Err(e) => lock(&self.shared)
                    .log_once(format!("station {iface}"), format_args!("ROAM: cannot monitor {iface}: {e}")),
            }
        }
        for iface in want.keys() {
            lock(&self.shared).log_once(
                format!("station {iface}"),
                format_args!("ROAM: cannot monitor {iface}: no matching hostapd control socket"),
            );
        }
    }
}

impl State {
    // A seeded association may already have moved. Never announce it.
    fn seed_stations(&mut self, iface: &str, list: BTreeMap<MAC, Time>) {
        for (client, since) in list {
            if self.seen.get(&client).is_none_or(|a| a.at.before(since)) {
                self.record(client, Arrival { iface: iface.into(), at: since });
            }
        }
    }
    fn station_event(&mut self, iface: &str, e: StationEvent) {
        if e.joined {
            self.joined(iface, e.client, e.at);
        } else if self.seen.get(&e.client).is_some_and(|a| a.iface == iface) {
            self.seen.remove(&e.client);
        }
    }
}

impl StationMonitor {
    fn start(
        bss: BSS,
        socket: StationSocket,
        conn: UnixDatagram,
        shared: Shared,
        limit: Dur,
    ) -> Result<Self> {
        let conn = Arc::new(conn);
        let stopped = Arc::new(AtomicBool::new(false));
        let (c, stop, state, iface) = (conn.clone(), stopped.clone(), shared.clone(), bss.iface.clone());
        let handle = thread::Builder::new().stack_size(128 * 1024).spawn(move || {
            if let Err(e) = read_stations(&iface, &c, &state, &stop, limit) {
                if !stop.swap(true, Ordering::AcqRel) {
                    unsubscribe(&c);
                    let mut s = lock(&state);
                    s.seen.retain(|_, a| a.iface != iface);
                    s.log_once(format!("station {iface}"), format_args!("ROAM: cannot monitor {iface}: {e}"));
                }
            }
        })?;
        Ok(Self { bss, socket, conn, stopped, handle: Some(handle), shared })
    }
}

fn read_stations(
    iface: &str,
    c: &UnixDatagram,
    shared: &Shared,
    stopped: &AtomicBool,
    limit: Dur,
) -> Result<()> {
    attach_stations(c)?;
    // Subscribe first. A client joining during the walk will be listed or
    // have an event, possibly both, but cannot slip between the two.
    let mut walk = Walk::default();
    let limit = if limit == Dur::ZERO { Dur::secs(5) } else { limit };
    let result = walk.list_stations(c, limit);
    c.set_read_timeout(None)?;
    c.set_write_timeout(None)?;
    {
        let mut s = lock(shared);
        if stopped.load(Ordering::Acquire) {
            return Ok(());
        }
        s.seed_stations(iface, walk.list);
        for event in walk.events {
            s.station_event(iface, event);
        }
        if let Err(e) = result {
            s.log_once(
                format!("stations {iface}"),
                format_args!("ROAM: Clients already on {iface} may be missed ({e})"),
            );
        }
    }
    let mut buf = [0; 2049];
    while !stopped.load(Ordering::Acquire) {
        let n = match c.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == buf.len() {
            continue;
        }
        let msg = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
        if let Some((client, joined)) = station_event(&msg) {
            let mut s = lock(shared);
            if stopped.load(Ordering::Acquire) {
                return Ok(());
            }
            s.station_event(iface, StationEvent { client, joined, at: clock::now() });
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;
