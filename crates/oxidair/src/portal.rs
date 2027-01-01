// SPDX-License-Identifier: GPL-2.0-or-later

//! The web side of the guest portal: the callback that the controller's login
//! page sends a guest to, and the redirect to that page for guests on a VLAN.
//! Anybody on a guest WLAN can talk to it.

use crate::daemon::Core;
use crate::portallimit::{sum_cookie, PortalLimit, Take};
use base::clock::{self, SECOND};
use base::text::list;
use base::{bail, err, ignore, log, Dur, Error, Result, Time};
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use device::PortalGuest;
use http::server::{escape_html, Conn, Limits, Request, Response, Server};
use netcheck::packet::bpf;
use openwrt::{Client, GuestGrant, GuestStation, GuestTable, GuestVLAN, Snapshot, WifiState};
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use translate::Guest;

const PORTAL_CONNECTIONS: usize = 16;
const PORTAL_PER_SOURCE: usize = 2;
const PORTAL_OPENS_PER_SECOND: u32 = 8;
/// A device can have many addresses. The guests behind a repeater are one device.
const PORTAL_PER_DEVICE: usize = 4;
const PORTAL_DEVICE_OPENS: u32 = 16;
const PORTAL_SOURCE_LIMIT: usize = 64;
pub(crate) const PORTAL_GUESTS: usize = 512;

/// Logins that wait for the main loop. More get "busy".
const PORTAL_QUEUE: usize = 4;
/// How long a login waits for it.
const PORTAL_WAIT: Dur = Dur(5 * SECOND.0);
const PORTAL_URI_LIMIT: usize = 8 << 10;

pub(crate) type StationSsid = dyn Fn(&str) -> String + Send + Sync;

/// Only the inform loop touches session state or runs nft. Each listener
/// gets its own queue so a request cannot survive a portal shutdown.
pub(crate) struct PortalService {
    pub(crate) addr: String,
    pub(crate) token: String,
    pub(crate) mac: String,
    /// destination for rejected callbacks on either bridge
    pub(crate) login_url: String,
    server: Option<Server>,
    /// for guests on a VLAN, see `redirect_vlan`
    redirector: Option<Server>,
    /// where it is to send them, "" = no guest VLAN with the portal
    pub(crate) portal_url: String,
    /// where the one that runs sends them
    redirects_to: String,
    /// where it listens
    pub(crate) redirect_addr: String,
    /// of a station
    pub(crate) ssid: Option<Arc<StationSsid>>,
    pub(crate) requests: Option<Receiver<PortalRequest>>,
    /// outlives the listener
    limit: Arc<PortalLimit>,
    near: Arc<dyn Near>,
    /// `listen`, but for the tests
    open: fn(&str, u32) -> Result<TcpListener>,
    next_write: Time,
    pub(crate) retry_at: Time,
}

pub(crate) struct PortalRequest {
    pub(crate) guest: PortalGuest,
    pub(crate) peer: Ipv4Addr,
    /// The MAC that the connection came from, if known.
    pub(crate) sender: Option<String>,
    /// The browser hung up, or the listener was closed.
    conn: Option<Conn>,
    /// The browser has its answer by then.
    end: Time,
    result: Sender<bool>,
}

impl PortalRequest {
    pub(crate) fn answer(self, ok: bool) {
        ignore(self.result.try_send(ok)); // there is room for the one answer
    }

    fn gone(&self) -> bool {
        !clock::now().before(self.end) || self.conn.as_ref().is_some_and(Conn::gone)
    }
}

/// What the guest rules need of the AP. Stand-ins in the tests.
pub(crate) trait GuestAp: Send + Sync {
    fn guest_lookup(&self, name: &str, limit: Dur) -> Vec<IpAddr>;
    fn collect(&self) -> Result<Snapshot>;
    fn wifi_state(&self) -> Result<WifiState>;
    fn set_guest_ifs(&self, ifs: &[String], forget: bool) -> Result<()>;
    fn guest_bridge(&self) -> bool;
    fn check_vlans(&self, planned: bool) -> Result<()>;
    fn guest_table(&self) -> Result<Option<GuestTable>>;
    fn close_guest(&self, ifs: &[String]) -> Result<()>;
    fn save_guest_boot(&self, ifs: &[String], g: &Guest) -> Result<()>;
    fn station_ssid(&self, mac: &str) -> String;
    /// Whether the DHCP bindings were cleared, also with an error.
    fn set_guest(&self, ifs: &[String], g: &Guest) -> (bool, Result<()>);
    fn kick(&self, mac: &str) -> Result<()>;
    fn kick_guests(&self, iface: &str, ssid: &str, vlan: &str) -> (usize, Result<()>);
    fn guest_gateway(&self, ifs: &[String]) -> Result<()>;
    fn guest_vlans(&self, g: &Guest, controller: &str) -> (Vec<GuestVLAN>, Result<()>);
    fn guest_stations(&self) -> Result<(BTreeMap<String, GuestStation>, Vec<String>)>;
    fn set_guest_grants(&self, grants: &BTreeMap<String, GuestGrant>) -> Result<()>;
}

impl GuestAp for Client {
    fn guest_lookup(&self, name: &str, limit: Dur) -> Vec<IpAddr> {
        Client::guest_lookup(self, name, limit)
    }
    fn collect(&self) -> Result<Snapshot> {
        Client::collect(self)
    }
    fn wifi_state(&self) -> Result<WifiState> {
        Client::wifi_state(self)
    }
    fn set_guest_ifs(&self, ifs: &[String], forget: bool) -> Result<()> {
        Client::set_guest_ifs(self, ifs, forget)
    }
    fn guest_bridge(&self) -> bool {
        Client::guest_bridge(self)
    }
    fn check_vlans(&self, planned: bool) -> Result<()> {
        Client::check_vlans(self, planned)
    }
    fn guest_table(&self) -> Result<Option<GuestTable>> {
        Client::guest_table(self)
    }
    fn close_guest(&self, ifs: &[String]) -> Result<()> {
        Client::close_guest(self, ifs)
    }
    fn save_guest_boot(&self, ifs: &[String], g: &Guest) -> Result<()> {
        Client::save_guest_boot(self, ifs, g)
    }
    fn station_ssid(&self, mac: &str) -> String {
        Client::station_ssid(self, mac)
    }
    fn set_guest(&self, ifs: &[String], g: &Guest) -> (bool, Result<()>) {
        Client::set_guest(self, ifs, g)
    }
    fn kick(&self, mac: &str) -> Result<()> {
        Client::kick(self, mac)
    }
    fn kick_guests(&self, iface: &str, ssid: &str, vlan: &str) -> (usize, Result<()>) {
        Client::kick_guests(self, iface, ssid, vlan)
    }
    fn guest_gateway(&self, ifs: &[String]) -> Result<()> {
        Client::guest_gateway(self, ifs)
    }
    fn guest_vlans(&self, g: &Guest, controller: &str) -> (Vec<GuestVLAN>, Result<()>) {
        Client::guest_vlans(self, g, controller)
    }
    fn guest_stations(&self) -> Result<(BTreeMap<String, GuestStation>, Vec<String>)> {
        Client::guest_stations(self)
    }
    fn set_guest_grants(&self, grants: &BTreeMap<String, GuestGrant>) -> Result<()> {
        Client::set_guest_grants(self, grants)
    }
}

impl PortalService {
    pub(crate) fn new(addr: &str, token: &str, mac: &str) -> PortalService {
        PortalService {
            addr: addr.into(),
            token: token.into(),
            mac: mac.into(),
            login_url: String::new(),
            server: None,
            redirector: None,
            portal_url: String::new(),
            redirects_to: String::new(),
            redirect_addr: format!(":{}", openwrt::PORTAL_VLAN_PORT),
            ssid: None,
            requests: None,
            limit: Arc::new(PortalLimit::new()),
            near: Arc::new(Kernel),
            open: listen,
            next_write: Time::ZERO,
            retry_at: Time::ZERO,
        }
    }

    pub(crate) fn running(&self) -> bool {
        self.server.is_some()
    }

    /// Ends the listeners. Logins that wait get no access any more.
    pub(crate) fn stop(&mut self) {
        self.retry_at = Time::ZERO;
        self.requests = None;
        self.server = None;
        self.redirector = None;
    }

    pub(crate) fn configure(&mut self, enabled: bool) {
        if !enabled {
            return self.stop();
        }
        if self.redirects_to != self.portal_url {
            self.redirector = None;
        }
        if self.server.is_some() && (self.portal_url.is_empty() || self.redirector.is_some()) {
            return;
        }
        self.retry_at = Time::ZERO;
        if let Err(e) = self.start() {
            log!("PORTAL: {e}");
            self.retry_at = clock::now() + Dur::secs(30);
        }
    }

    fn start(&mut self) -> Result<()> {
        if self.server.is_none() {
            let (queue, requests) = bounded(PORTAL_QUEUE);
            let callback = self.callback(queue);
            let server = self.serve(&self.addr, openwrt::PORTAL_MARK, move |r| callback.answer(r))?;
            log!("PORTAL: redirect endpoint on {}", server.addr());
            self.server = Some(server);
            self.requests = Some(requests);
        }
        self.redirect()
    }

    /// Starts the redirector if there is a guest VLAN with the portal.
    pub(crate) fn redirect(&mut self) -> Result<()> {
        if !self.portal_url.is_empty() && self.redirector.is_none() {
            // Its own connection slots: Requests of apps before a login must not
            // keep a callback out
            let (url, ap, ssid) = (self.portal_url.clone(), self.mac.clone(), self.ssid.clone());
            self.redirects_to.clone_from(&url);
            let answer = move |r: &Request| {
                redirect_vlan(r, &url, &ap, r.sender.as_deref(), |mac| {
                    ssid.as_ref().map_or_else(String::new, |s| s(mac))
                })
            };
            self.redirector = Some(self.serve(&self.redirect_addr, openwrt::REDIRECT_MARK, answer)?);
        }
        Ok(())
    }

    /// Starts a server for packets with this mark.
    fn serve(
        &self,
        addr: &str,
        mark: u32,
        answer: impl Fn(&Request) -> Response + Send + Sync + 'static,
    ) -> Result<Server> {
        let ln = (self.open)(addr, mark).map_err(|e| e.context(format!("listen tcp4 {addr}")))?;
        let limits =
            Limits { read_header: SECOND * 3, read: SECOND * 5, write: SECOND * 8, max_header: 8 << 10 };
        let door = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
        let near = Arc::clone(&self.near);
        let admit = move |c: &TcpStream, peer: SocketAddr| {
            let sender = near.sender_mac(c);
            Some((door.admit(peer.ip(), sender.clone())?, sender))
        };
        http::server::serve(ln, limits, admit, answer)
    }

    /// Keeps the counts of refused cookies over a restart of the listener.
    fn callback(&self, queue: Sender<PortalRequest>) -> Callback {
        Callback {
            token: self.token.clone(),
            mac: self.mac.clone(),
            login_url: self.login_url.clone(),
            queue,
            limit: Arc::clone(&self.limit),
            near: Arc::clone(&self.near),
        }
    }

    /// `allow` lets the guest in on the AP.
    pub(crate) fn authorize(
        &mut self,
        c: &mut Core,
        req: PortalRequest,
        allow: impl FnOnce(&mut Core, &PortalRequest) -> Result<()>,
    ) {
        let ok = self.admit(c, &req, allow);
        req.answer(ok);
    }

    fn admit(
        &mut self,
        c: &mut Core,
        req: &PortalRequest,
        allow: impl FnOnce(&mut Core, &PortalRequest) -> Result<()>,
    ) -> bool {
        let (now, g) = (clock::now(), &req.guest);
        let unix = now.as_unix();
        if req.gone() || !c.x.s.adopted || g.expire <= unix {
            return false;
        }
        let guests = &c.x.s.guests;
        let stored = guests.get(&g.mac).copied().unwrap_or_default();
        if stored >= g.expire {
            return true;
        }
        if now.before(self.next_write) {
            return false;
        }
        self.next_write = now + Dur::millis(200);
        if stored <= unix && guests.values().filter(|end| **end > unix).count() >= PORTAL_GUESTS {
            return false;
        }
        if let Err(e) = allow(c, req) {
            log!("PORTAL: authorization failed: {e}");
            return false;
        }
        // bind needs the old bindings to identify stations whose login ended.
        let s = &mut c.x.s;
        let over: Vec<String> = s
            .guests
            .iter()
            .filter(|(mac, end)| **mac != g.mac && **end <= unix)
            .map(|(mac, _)| mac.clone())
            .collect();
        for mac in over {
            s.guests.remove(&mac);
            s.guest_bindings.remove(&mac);
        }
        s.guests.insert(g.mac.clone(), g.expire);
        // The firewall grant is already live. Keep it in memory even when
        // persistence fails so a retry cannot repeat the firewall operation.
        if let Err(e) = c.x.s.save(c.state_path()) {
            log!("PORTAL: guest grant active but not persisted: {e}");
        }
        true
    }
}

/// The filter is there before the port: Losing the nft rules must block guests
/// rather than expose all of the connection slots to the LAN.
#[expect(unsafe_code, reason = "the standard library has no socket before it listens")]
fn listen(addr: &str, mark: u32) -> Result<TcpListener> {
    let at: SocketAddrV4 = match addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{port}").parse(),
        None => addr.parse(),
    }
    .map_err(|_| err!("bad address"))?;
    let check = |call: &'static str, n: libc::c_int| {
        if n < 0 {
            return Err(Error::from(std::io::Error::last_os_error()).context(call));
        }
        Ok(n)
    };
    // SAFETY: socket() takes no pointers.
    let fd =
        check("socket", unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: The kernel just gave us this descriptor, nobody else has it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let on: libc::c_int = 1;
    set_option(fd.as_fd(), libc::SO_REUSEADDR, &on)?;
    portal_filter(mark, fd.as_fd())?;
    ignore(openwrt::save_syn(fd.as_fd())); // see Near::sender_mac
    let to = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or_default(),
        sin_port: at.port().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(at.ip().octets()) },
        sin_zero: [0; 8],
    };
    // SAFETY: The address is valid for the length given with it.
    check("bind", unsafe {
        libc::bind(fd.as_raw_fd(), (&raw const to).cast(), size::<libc::sockaddr_in>())
    })?;
    // SAFETY: listen() takes no pointers.
    check("listen", unsafe { libc::listen(fd.as_raw_fd(), libc::SOMAXCONN) })?;
    Ok(TcpListener::from(fd))
}

fn size<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(size_of::<T>()).unwrap_or_default()
}

#[expect(unsafe_code, reason = "the standard library does not set these options")]
fn set_option<T>(fd: BorrowedFd<'_>, option: libc::c_int, value: &T) -> Result<()> {
    let value = std::ptr::from_ref(value).cast();
    // SAFETY: value is valid for reads of its size, and the kernel keeps no pointer to it.
    let n = unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, option, value, size::<T>()) };
    if n < 0 {
        return Err(Error::from(std::io::Error::last_os_error()).context("setsockopt"));
    }
    Ok(())
}

/// Only traffic intercepted by the guest bridge may reach accept. A
/// socket filter follows the listener through rule reloads and does not
/// change access to other services on the AP.
fn portal_filter(mark: u32, fd: BorrowedFd<'_>) -> Result<()> {
    // Linux UAPI linux/filter.h: SKF_AD_OFF (-4096) + SKF_AD_MARK (20).
    const SKB_MARK: u32 = 4076u32.wrapping_neg();
    let mut filter = [
        bpf(0x20, SKB_MARK, 0, 0), // load the 32-bit word at this offset
        bpf(0x15, mark, 0, 1),     // if it is not the mark, skip the next one
        bpf(0x06, u32::MAX, 0, 0), // return: take all of the packet
        bpf(0x06, 0, 0, 0),        // return: take nothing
    ];
    let program = libc::sock_fprog { len: 4, filter: filter.as_mut_ptr() };
    set_option(fd, libc::SO_ATTACH_FILTER, &program)
}

/// Drops excess connections before the server starts a thread for them.
struct PortalListener {
    limit: usize,
    state: Mutex<Slots>,
}

#[derive(Default)]
struct Slots {
    active: usize,
    sources: HashMap<IpAddr, PortalSource>,
    /// By MAC. All whose MAC is not known are one.
    devices: HashMap<Option<String>, PortalSource>,
}

struct PortalSource {
    active: usize,
    opens: u32,
    window: Time,
}

/// The slot of a connection. Dropping it frees the slot.
struct Slot {
    door: Arc<PortalListener>,
    ip: IpAddr,
    mac: Option<String>,
}

impl PortalListener {
    fn new(limit: usize) -> PortalListener {
        PortalListener { limit, state: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charges the TCP peer and the device before reading any headers, regardless
    /// of the remote port or whether an IPv4 address arrived on a dual-stack
    /// socket.
    fn admit(self: &Arc<Self>, ip: IpAddr, mac: Option<String>) -> Option<Slot> {
        let ip = ip.to_canonical();
        let mut guard = self.lock();
        let l = &mut *guard;
        if l.active >= self.limit {
            return None;
        }
        let (most, opens) = match mac {
            Some(_) => (PORTAL_PER_DEVICE, PORTAL_DEVICE_OPENS),
            // One of them can be all of them, so the others keep half of the slots
            None => (self.limit.div_ceil(2), u32::MAX),
        };
        let now = clock::now();
        let device = source(&mut l.devices, &mac, now, most, opens)?;
        let src = source(&mut l.sources, &ip, now, PORTAL_PER_SOURCE, PORTAL_OPENS_PER_SECOND)?;
        for s in [device, src] {
            s.active = s.active.saturating_add(1);
            s.opens = s.opens.saturating_add(1);
        }
        l.active = l.active.saturating_add(1);
        Some(Slot { door: Arc::clone(self), ip, mac })
    }
}

/// The record of `key`, None when it has `most` connections or had `opens` in
/// this second.
fn source<'a, K: Clone + Eq + Hash>(
    all: &'a mut HashMap<K, PortalSource>,
    key: &K,
    now: Time,
    most: usize,
    opens: u32,
) -> Option<&'a mut PortalSource> {
    if !all.contains_key(key) && all.len() >= PORTAL_SOURCE_LIMIT {
        // There are more records than connection slots. Reuse the
        // oldest idle record so churn cannot lock out a new client.
        let idle = all.iter().filter(|(_, s)| s.active == 0);
        let oldest =
            idle.reduce(|a, b| if b.1.window.before(a.1.window) { b } else { a }).map(|(k, _)| k.clone());
        all.remove(&oldest?);
    }
    let src = all.entry(key.clone()).or_insert(PortalSource { active: 0, opens: 0, window: now });
    if now.since(src.window) >= SECOND {
        src.window = now;
        src.opens = 0;
    }
    (src.active < most && src.opens < opens).then_some(src)
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut guard = self.door.lock();
        let l = &mut *guard;
        l.active = l.active.saturating_sub(1);
        for src in [l.sources.get_mut(&self.ip), l.devices.get_mut(&self.mac)].into_iter().flatten() {
            src.active = src.active.saturating_sub(1);
        }
    }
}

/// Sends a guest on a VLAN to the controller's login page, as the redirect
/// CGI does on br-lan (openwrt::PORTAL_VLAN_PORT). The controller lets in
/// the MAC that is named here, so without the sender of the connection there is
/// no redirect.
fn redirect_vlan(
    r: &Request,
    portal_url: &str,
    ap: &str,
    sender: Option<&str>,
    ssid: impl Fn(&str) -> String,
) -> Response {
    let Some(mac) = sender else { return Response::error(503, "unknown client") };
    let to = format!(
        "{}id={mac}&ap={ap}&t={}&url={}&ssid={}",
        openwrt::portal_query(portal_url),
        clock::now().as_unix(),
        encode(&format!("http://{}{}", r.host, r.uri)),
        encode(&ssid(mac))
    );
    let page = format!("<a href=\"{}\">Login</a>\n", escape_html(&to));
    Response::new(302)
        .header("Location", to)
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "text/html")
        .body(page)
}

/// Escapes what ends a query value or the header, and leaves the rest readable.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            ' ' => out.push_str("%20"),
            '&' => out.push_str("%26"),
            '?' => out.push_str("%3F"),
            '=' => out.push_str("%3D"),
            '#' => out.push_str("%23"),
            '+' => out.push_str("%2B"),
            '"' => out.push_str("%22"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            _ => out.push(c),
        }
    }
    out
}

/// Who is at the other end of a connection. The callback's mark is set on this
/// host, so its table knows the guest. On a guest VLAN any host can forge that,
/// and only the connection itself counts.
trait Near: Send + Sync {
    fn neighbor_macs(&self, ip: Ipv4Addr, local: IpAddr) -> Vec<String>;
    fn on_guest_vlan(&self, local: IpAddr) -> bool;
    /// The MAC that the connection came from. The kernel tells it once.
    fn sender_mac(&self, c: &TcpStream) -> Option<String>;
}

struct Kernel;

impl Near for Kernel {
    fn neighbor_macs(&self, ip: Ipv4Addr, local: IpAddr) -> Vec<String> {
        openwrt::neighbor_macs(IpAddr::V4(ip), local)
    }
    fn on_guest_vlan(&self, local: IpAddr) -> bool {
        openwrt::on_guest_vlan(local)
    }
    fn sender_mac(&self, c: &TcpStream) -> Option<String> {
        openwrt::sender_mac(c.as_fd())
    }
}

/// Opens a cookie and checks it. `neighbors` are the MACs that the AP has for
/// the sender's address. `bind` grants access to the guest at that address
/// only. Here a cookie of another client gets the answer of a wrong one, and
/// counts as one. The redirector takes the cookie's MAC from the same table, so
/// guests behind a repeater pass.
fn portal_check(token: &str, ec: &str, mac: &str, neighbors: &[String]) -> Result<PortalGuest> {
    let m = device::decrypt_ec(token, ec)?;
    let g = device::parse_portal_guest(&m, mac, clock::now().as_unix())?;
    if !neighbors.is_empty() && !neighbors.contains(&g.mac) {
        bail!("cookie is for {}, the client is {}", g.mac, list(neighbors));
    }
    Ok(g)
}

/// The handler of the callback. Every refused cookie gets the same answer. The
/// reason goes to the log only.
struct Callback {
    token: String,
    mac: String,
    login_url: String,
    queue: Sender<PortalRequest>,
    limit: Arc<PortalLimit>,
    near: Arc<dyn Near>,
}

impl Callback {
    fn answer(&self, r: &Request) -> Response {
        if r.path != "/redirect" {
            return Response::not_found();
        }
        if r.method != "GET" || r.has_body {
            return Response::error(400, "expected GET without a body");
        }
        if r.uri.len() > PORTAL_URI_LIMIT {
            return Response::error(414, "request too long");
        }
        let IpAddr::V4(peer) = r.peer.ip().to_canonical() else {
            return Response::error(403, "invalid guest address");
        };
        // A guest can get another address, so its MAC is what counts
        let local = r.local.ip().to_canonical();
        let mut neighbors = Vec::new();
        if !self.near.on_guest_vlan(local) {
            neighbors = self.near.neighbor_macs(peer, local);
        }
        let sender = r.sender.clone().filter(|mac| neighbors.is_empty() || neighbors.contains(mac));
        if let Some(mac) = &sender {
            neighbors = vec![mac.clone()];
        }
        let src = neighbors.first().cloned().unwrap_or_else(|| peer.to_string());

        let ec = r.query("ec");
        let sum = sum_cookie(ec.as_bytes());
        let tried = self.limit.take(&src, sum, clock::now());
        let checked = if tried == Take::Refused {
            Err(err!("too many refused requests"))
        } else {
            portal_check(&self.token, &ec, &self.mac, &neighbors)
                .inspect_err(|_| self.limit.refused(&src, sum))
        };
        let guest = match checked {
            Ok(g) => g,
            Err(e) => {
                self.limit.log_refused(peer.into(), e, clock::now());
                return self.refuse(r, neighbors.first());
            }
        };
        if tried == Take::Counted {
            self.limit.give_back(&src);
        }
        let url = guest.url.clone();
        if !self.wait(r, guest, peer, sender) {
            return Response::error(503, "portal busy").header("Retry-After", "5");
        }
        if url.starts_with("http://") || url.starts_with("https://") {
            return Response::redirect(r, &url);
        }
        Response::new(200)
            .header("Content-Type", "text/html; charset=utf-8")
            .body("<!doctype html><title>Connected</title><p>You are connected.</p>")
    }

    fn refuse(&self, r: &Request, client: Option<&String>) -> Response {
        if self.login_url.is_empty() {
            return Response::error(403, "invalid or expired authorization");
        }
        // Only the configured URL and the peer are known here. Never send
        // the callback URL (including the cookie) back to the portal.
        let to = match client {
            Some(mac) => format!(
                "{}id={mac}&ap={}&t={}",
                openwrt::portal_query(&self.login_url),
                self.mac,
                clock::now().as_unix()
            ),
            None => self.login_url.clone(),
        };
        Response::redirect(r, &to)
            .header("Referrer-Policy", "no-referrer")
            .header("Cache-Control", "no-store")
    }

    /// Hands the login to the main loop. False: It is busy, or said no.
    fn wait(&self, r: &Request, guest: PortalGuest, peer: Ipv4Addr, sender: Option<String>) -> bool {
        let (result, answer) = bounded(1);
        let end = clock::now() + PORTAL_WAIT;
        let req = PortalRequest { guest, peer, sender, conn: Some(r.conn.clone()), end, result };
        if self.queue.try_send(req).is_err() {
            return false;
        }
        loop {
            let left = end.since(clock::now());
            if left <= Dur::ZERO || r.conn.gone() {
                return false;
            }
            match answer.recv_timeout(left.min(Dur::millis(200)).std()) {
                Ok(ok) => return ok,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false, // the listener was closed
            }
        }
    }
}

#[cfg(test)]
#[path = "portal_tests.rs"]
pub(crate) mod tests;
