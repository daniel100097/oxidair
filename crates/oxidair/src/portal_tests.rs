// SPDX-License-Identifier: GPL-2.0-or-later

//! The handlers are asked over real connections on 127/8: Every address there
//! can be the one of a guest.

#![expect(clippy::arithmetic_side_effects, clippy::string_slice, reason = "tests")]

use super::*;
use crate::guest::tests::{new_guest_runtime, Rig, GUEST_CONFIG, GUEST_MAC, TEST_DEVICE_KEY};
use crate::portallimit::{PORTAL_TRIES, PORTAL_WINDOW};
use base::json::json;
use base::log::capture;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const AP: &str = "02:00:00:00:00:01";
const GUEST: &str = "02:00:00:00:00:a1";
const LOCAL: &str = "127.0.0.1:0";

/// A callback as the handler queues it, and its answer.
pub(crate) fn request(
    mac: &str,
    expire: i64,
    peer: Ipv4Addr,
    sender: Option<&str>,
) -> (PortalRequest, Receiver<bool>) {
    let (result, answer) = bounded(1);
    let guest = PortalGuest { mac: mac.into(), expire, url: String::new() };
    let sender = sender.map(Into::into);
    (PortalRequest { guest, peer, sender, conn: None, end: clock::now() + PORTAL_WAIT, result }, answer)
}

/// The last number of an address.
fn small<T: TryInto<u8>>(n: T) -> u8 {
    n.try_into().ok().expect("below 256")
}

/// Without the filter, which lets in marked packets only.
fn listen_open(addr: &str, _mark: u32) -> Result<TcpListener> {
    Ok(TcpListener::bind(addr)?)
}

impl PortalService {
    /// With sockets that a test can reach.
    pub(crate) fn test(token: &str, mac: &str) -> PortalService {
        PortalService {
            redirect_addr: LOCAL.into(),
            open: listen_open,
            ..PortalService::new(LOCAL, token, mac)
        }
    }
    pub(crate) fn test_addr(&self) -> Option<SocketAddr> {
        self.server.as_ref().map(Server::addr)
    }
}

/// What the AP knows about the guests: by their last number.
#[derive(Default)]
struct Known {
    arp: HashMap<u8, Vec<String>>,
    sender: Option<String>,
    /// those with another one than `sender`
    senders: HashMap<u8, String>,
    vlan: bool,
}

struct FakeNear(Mutex<Known>);

impl Near for FakeNear {
    fn neighbor_macs(&self, ip: Ipv4Addr, _local: IpAddr) -> Vec<String> {
        let k = self.0.lock().unwrap();
        assert!(!k.vlan, "the neighbour table was asked");
        k.arp.get(&ip.octets()[3]).cloned().unwrap_or_default()
    }
    fn on_guest_vlan(&self, _local: IpAddr) -> bool {
        self.0.lock().unwrap().vlan
    }
    fn sender_mac(&self, c: &TcpStream) -> Option<String> {
        let IpAddr::V4(ip) = c.peer_addr().ok()?.ip() else { return None };
        let k = self.0.lock().unwrap();
        k.senders.get(&ip.octets()[3]).or(k.sender.as_ref()).cloned()
    }
}

fn near(k: Known) -> Arc<FakeNear> {
    Arc::new(FakeNear(Mutex::new(k)))
}

struct Reply {
    status: u16,
    text: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        let mut lines = self.text.lines().take_while(|l| !l.is_empty()).filter_map(|l| l.split_once(": "));
        lines.find(|(n, _)| *n == name).map(|(_, v)| v)
    }
    fn body(&self) -> &str {
        self.text.split_once("\r\n\r\n").map_or("", |(_, b)| b)
    }
    /// All of it but for the time.
    fn same(&self) -> String {
        self.text.lines().filter(|l| !l.starts_with("Date: ")).collect::<Vec<_>>().join("\n")
    }
}

/// A socket, and the address in the form of the system.
#[expect(unsafe_code, reason = "the standard library has no socket before it is connected")]
fn socket() -> OwnedFd {
    // SAFETY: socket() takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0);
    // SAFETY: The kernel just gave us this descriptor, nobody else has it.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn sockaddr(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap(),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
        sin_zero: [0; 8],
    }
}

#[expect(unsafe_code, reason = "the standard library cannot choose the address or the mark of a client")]
#[expect(clippy::panic_in_result_fn, reason = "the error is that of connect alone")]
fn connect_socket(fd: &OwnedFd, from: Ipv4Addr, to: SocketAddr) -> std::io::Result<()> {
    let IpAddr::V4(ip) = to.ip() else { panic!("no IPv4") };
    let (from, to) = (sockaddr(from, 0), sockaddr(ip, to.port()));
    // SAFETY: The address is valid for the length given with it.
    let bound = unsafe { libc::bind(fd.as_raw_fd(), (&raw const from).cast(), size::<libc::sockaddr_in>()) };
    assert_eq!(bound, 0);
    // SAFETY: The address is valid for the length given with it.
    match unsafe { libc::connect(fd.as_raw_fd(), (&raw const to).cast(), size::<libc::sockaddr_in>()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// A connection from 127.0.0.`from`.
fn connect(to: SocketAddr, from: u8) -> TcpStream {
    let fd = socket();
    connect_socket(&fd, Ipv4Addr::new(127, 0, 0, from), to).unwrap();
    let sock = TcpStream::from(fd);
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    sock
}

fn read_reply(mut c: TcpStream) -> Reply {
    let mut b = Vec::new();
    c.read_to_end(&mut b).unwrap();
    let text = String::from_utf8(b).unwrap();
    let status = text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    Reply { status, text }
}

fn send(to: SocketAddr, from: u8, head: &str) -> TcpStream {
    let mut c = connect(to, from);
    c.write_all(head.as_bytes()).unwrap();
    c
}

fn get(to: SocketAddr, from: u8, uri: &str) -> Reply {
    read_reply(send(to, from, &format!("GET {uri} HTTP/1.1\r\nHost: portal.test\r\n\r\n")))
}

fn cookie_with(token: &str, change: &Value) -> String {
    let unix = Time::now_wall().as_unix();
    let mut m = json!({"mac": GUEST, "ap": AP, "url": "http://example.com/", "expire": unix + 3600});
    for (k, v) in change.as_object().unwrap() {
        m[k] = v.clone();
    }
    device::encrypt_ec(token, m.as_object().unwrap()).unwrap()
}

fn cookie(change: &Value) -> String {
    cookie_with(TEST_DEVICE_KEY, change)
}

trait NowWall {
    fn now_wall() -> Time;
}
impl NowWall for Time {
    fn now_wall() -> Time {
        clock::now().wall()
    }
}

/// A handler behind a server without the limits of `PortalListener`. Every
/// queued request is granted, or none when it is busy.
struct Asked {
    server: Server,
    near: Arc<FakeNear>,
    limit: Arc<PortalLimit>,
    /// who the connections of the queued requests came from
    seen: Receiver<Option<String>>,
}

fn portal_ask(k: Known, busy: bool, login_url: &str) -> Asked {
    let (queue, requests) = bounded(usize::from(!busy));
    let (tx, seen) = crossbeam_channel::unbounded();
    if !busy {
        std::thread::spawn(move || {
            for req in requests {
                let req: PortalRequest = req;
                ignore(tx.send(req.sender.clone()));
                req.answer(true);
            }
        });
    }
    let (near, limit) = (near(k), Arc::new(PortalLimit::new()));
    let callback = Callback {
        token: TEST_DEVICE_KEY.into(),
        mac: AP.into(),
        login_url: login_url.into(),
        queue,
        limit: limit.clone(),
        near: near.clone(),
    };
    Asked { server: open_server(near.clone(), move |r| callback.answer(r)), near, limit, seen }
}

fn open_server(near: Arc<FakeNear>, answer: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Server {
    let admit = move |c: &TcpStream, _| Some(((), near.sender_mac(c)));
    let limits = Limits { read_header: SECOND * 3, read: SECOND * 5, write: SECOND * 8, max_header: 8 << 10 };
    http::server::serve(TcpListener::bind(LOCAL).unwrap(), limits, admit, answer).unwrap()
}

impl Asked {
    fn ask(&self, from: u8, ec: &str) -> Reply {
        get(self.server.addr(), from, &format!("/redirect?ec={ec}"))
    }
    fn code(&self, from: u8, ec: &str) -> u16 {
        self.ask(from, ec).status
    }
    fn arp(&self, from: u8, macs: &[&str]) {
        self.near.0.lock().unwrap().arp.insert(from, macs.iter().map(ToString::to_string).collect());
    }
}

/// Every refusal looks the same from outside. The reasons are for the log.
#[test]
fn same_answer() {
    let good = cookie(&json!({}));
    let a = portal_ask(Known::default(), false, "");
    a.arp(99, &["02:00:00:00:00:99"]);
    let short = &good[..good.len() - 4];
    let mut want = String::new();
    for (i, (name, from, ec, reason)) in [
        ("no cookie", 0, String::new(), "length"),
        ("base64", 0, "%21%21".into(), "base64"),
        ("length", 0, short.into(), "whole AES blocks"),
        ("wrong token", 0, cookie_with(&format!("ff{}", &TEST_DEVICE_KEY[2..]), &json!({})), "ec: "),
        ("wrong client", 99, good.clone(), "the client is"),
        ("wrong AP", 0, cookie(&json!({"ap": "02:00:00:00:00:02"})), "cookie is for AP"),
        ("expired", 0, cookie(&json!({"expire": 1000})), "expired"),
        ("no MAC", 0, cookie(&json!({"mac": 5})), "cookie mac"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = a.ask(if from == 0 { 10 + small(i) } else { from }, &ec);
        if want.is_empty() {
            want = r.same();
        }
        assert_eq!((r.status, r.same()), (403, want.clone()), "{name}");
        let neighbors = if from == 99 { vec!["02:00:00:00:00:99".to_string()] } else { vec![] };
        let ec = if name == "base64" { "!!" } else { &ec };
        let why = portal_check(TEST_DEVICE_KEY, ec, AP, &neighbors).unwrap_err().to_string();
        assert!(why.contains(reason), "{name}: {why}");
    }
    for i in 0..PORTAL_TRIES {
        // the last one is refused by the lockout
        assert_eq!(a.ask(10, &format!("wrong{i}")).same(), want, "locked out");
    }
}

/// A cookie of another client is refused. An address without an entry says
/// nothing about the client, so bind decides.
#[test]
fn client() {
    let good = cookie(&json!({}));
    for (name, macs, code) in [
        ("same", &[GUEST][..], 302),
        ("one of two interfaces", &["02:00:00:00:00:99", GUEST], 302),
        ("no entry", &[], 302),
        ("other client", &["02:00:00:00:00:99"], 403),
    ] {
        let a = portal_ask(Known::default(), false, "");
        a.arp(10, macs);
        assert_eq!(a.code(10, &good), code, "{name}");
    }
}

#[test]
fn lockout() {
    let good = cookie(&json!({}));
    let a = portal_ask(Known::default(), false, "");
    for i in 100..120 {
        a.arp(i, &[GUEST]); // one guest that takes a new address each time
    }
    for i in 0..PORTAL_TRIES {
        a.ask(100 + small(i), &format!("wrong{i}"));
    }
    assert_eq!(a.code(119, &good), 403, "a locked out guest on a new address");
    for i in 0..PORTAL_TRIES {
        a.ask(66, &format!("wrong{i}"));
    }
    assert_eq!(a.code(66, &good), 403, "a locked out address without a MAC");
    let stale = cookie(&json!({"expire": 1000}));
    for _ in 0..3 * PORTAL_TRIES {
        assert_eq!(a.code(67, &stale), 403, "a stale cookie"); // the same wrong cookie counts once
    }
    assert_eq!(a.code(67, &good), 302, "a valid cookie after a stale one loaded again");
    // Refused at first, valid later: Loading it again buys no tries
    a.arp(68, &["02:00:00:00:00:99"]);
    a.ask(68, "wrong");
    a.ask(68, &good);
    a.arp(68, &["02:00:00:00:00:99", GUEST]);
    for _ in 0..PORTAL_TRIES {
        assert_eq!(a.code(68, &good), 302, "a cookie that is valid now");
    }
    for i in 0..PORTAL_TRIES - 2 {
        a.ask(68, &format!("wrong{i}"));
    }
    assert_eq!(a.code(68, &good), 403, "a cookie that became valid gave tries back");
    for _ in 0..3 * PORTAL_TRIES {
        assert_eq!(a.code(10, &good), 302, "another guest"); // a valid cookie never counts
    }
    let a = portal_ask(Known::default(), true, "");
    for _ in 0..3 * PORTAL_TRIES {
        // nor does one that has to come again
        let r = a.ask(10, &good);
        assert_eq!((r.status, r.header("Retry-After")), (503, Some("5")), "a guest of a busy portal");
    }
}

/// A restart of the listener gives no new tries.
#[test]
fn limit_restart() {
    let good = cookie(&json!({}));
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    let mut ask = |ec: &str| {
        p.stop();
        p.configure(true);
        p.requests = None; // no main loop
        get(p.test_addr().unwrap(), 10, &format!("/redirect?ec={ec}")).status
    };
    assert_eq!(ask(&good), 503, "a valid cookie");
    for i in 0..PORTAL_TRIES {
        ask(&format!("wrong{i}"));
    }
    assert_eq!(ask(&good), 403, "after restarts of the listener a locked out guest");
}

#[test]
fn return_to_login() {
    const LOGIN: &str = "https://login.example.org/guest/?site=demo";
    let a = portal_ask(Known::default(), false, LOGIN);
    a.arp(10, &[GUEST]);
    let wrong = ["bad", "bad2", "bad3", "bad4"].map(String::from);
    for ec in [cookie(&json!({"expire": 1}))].into_iter().chain(wrong).chain([cookie(&json!({}))]) {
        let r = a.ask(10, &format!("{ec}&url=https://other.example.org/"));
        let to = r.header("Location").unwrap();
        assert_eq!(r.status, 302);
        assert!(to.starts_with(&format!("{LOGIN}&id={GUEST}&ap={AP}&t=")), "{to}");
        assert!(!to.contains("ec=") && !to.contains("other."), "{to}");
        assert_eq!(r.header("Referrer-Policy"), Some("no-referrer"));
    }
    assert!(a.seen.is_empty(), "a refused cookie was queued");
    let r = a.ask(11, "bad");
    assert_eq!(r.header("Location"), Some(LOGIN), "a client that nobody knows");
}

/// What is no callback, and what a guest sees at the end of one.
#[test]
fn limits() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    p.configure(false);
    assert!(!p.running() && p.requests.is_none(), "idle portal active");
    p.configure(true);
    let at = p.test_addr().unwrap();
    let mut from = 1;
    let mut check = |head: &str, status: u16| {
        from += 1;
        assert_eq!(read_reply(send(at, from, head)).status, status, "{head:.60}");
    };
    let ec = |s: &str| format!("GET /redirect?ec={s} HTTP/1.1\r\nHost: x\r\n\r\n");
    check(&ec(&"a".repeat(8193)), 414);
    check(&ec(&"a".repeat(4097)), 403);
    check(&ec("invalid"), 403);
    check("GET / HTTP/1.1\r\nHost: x\r\n\r\n", 404);
    check("POST /redirect HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", 400);
    check("GET /redirect HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", 400);
    check("GET /redirect HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400);
    assert!(p.requests.as_ref().unwrap().is_empty(), "invalid cookie queued");

    let mut x = new_guest_runtime(true);
    let good = cookie(&json!({"mac": "02:00:00:00:00:02", "url": ""}));
    let mut writes = 0;
    for _ in 0..2 {
        let c = send(at, 1, &ec(&good));
        let req = p.requests.as_ref().unwrap().recv_timeout(Duration::from_secs(2)).expect("not queued");
        p.authorize(&mut x.d.core, req, |_, _| {
            writes += 1;
            Ok(())
        });
        let r = read_reply(c);
        assert_eq!(
            (r.status, r.body().contains("You are connected.")),
            (200, true),
            "valid redirect rejected"
        );
    }
    assert_eq!(writes, 1, "duplicate grant");
    let expire = clock::now().as_unix() + 600;
    let new = || request(GUEST_MAC, expire, Ipv4Addr::new(192, 0, 2, 3), None);
    p.next_write = clock::now() + SECOND * 60;
    let (req, answer) = new();
    p.authorize(&mut x.d.core, req, |_, _| panic!("write limit skipped"));
    assert!(!answer.recv().unwrap());
    // As many as fit wait for the main loop
    let waiting: Vec<TcpStream> = (0..PORTAL_QUEUE).map(|i| send(at, 20 + small(i), &ec(&good))).collect();
    let end = Instant::now() + Duration::from_secs(5);
    while p.requests.as_ref().unwrap().len() < PORTAL_QUEUE {
        assert!(Instant::now() < end, "not queued");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(read_reply(send(at, 30, &ec(&good))).status, 503);
    p.configure(false);
    assert!(!p.running() && p.requests.is_none(), "listener survived shutdown");
    for mut c in waiting {
        ignore(c.read_to_end(&mut Vec::new())); // ends at once
    }
}

/// Some machines refuse every socket filter, for example those that build this.
/// With OXIDAIR_NO_SKIP=1 that fails the tests instead of skipping them.
fn filters_allowed() -> bool {
    let sock = TcpListener::bind(LOCAL).unwrap();
    match portal_filter(1, sock.as_fd()) {
        Err(e) if std::env::var_os("OXIDAIR_NO_SKIP").is_none() => {
            eprintln!("SKIPPED: no socket filter on this machine: {e}");
            false
        }
        r => r.is_ok(),
    }
}

/// Only marked packets reach the listener. The cases with a mark need the
/// permission to set it.
#[test]
fn filter() {
    if !filters_allowed() {
        return;
    }
    let mut p = PortalService::new(LOCAL, TEST_DEVICE_KEY, AP);
    p.configure(true);
    let at = p.test_addr().expect("portal filter did not attach");
    for (mark, allowed) in [(0, false), (openwrt::REDIRECT_MARK, false), (openwrt::PORTAL_MARK, true)] {
        let fd = socket();
        if mark != 0 && set_option(fd.as_fd(), libc::SO_MARK, &mark).is_err() {
            continue;
        }
        set_option(fd.as_fd(), libc::SO_SNDTIMEO, &libc::timeval { tv_sec: 0, tv_usec: 300_000 }).unwrap();
        let done = connect_socket(&fd, Ipv4Addr::LOCALHOST, at);
        assert_eq!(done.is_ok(), allowed, "mark {mark:x}: {done:?}");
        if allowed {
            let mut c = TcpStream::from(fd);
            c.write_all(b"GET /redirect HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            assert_eq!(read_reply(c).status, 403, "marked request should reach cookie validation");
        }
    }
}

#[test]
fn source_limit() {
    for (first, same) in [("192.0.2.1", "::ffff:192.0.2.1"), ("2001:db8::1", "2001:db8::1")] {
        let (first, same): (IpAddr, IpAddr) = (first.parse().unwrap(), same.parse().unwrap());
        let l = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
        let mut held: Vec<Slot> =
            (0..PORTAL_PER_SOURCE).map(|_| l.admit(first, None).expect("source lost a slot")).collect();
        assert!(l.admit(same, None).is_none(), "source limit exceeded");
        held.pop();
        let next = l.admit(same, None);
        assert!(next.is_some(), "source slot not released");
        assert!(l.admit(first, None).is_none());
        drop((next, held));
        assert!(l.lock().active == 0 && l.lock().sources.len() == 1, "incorrect source accounting");
    }
}

#[test]
fn admission_rate() {
    let _clock = clock::freeze(clock::now());
    let l = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
    let open = |i: u8| l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)), None);
    for _ in 0..PORTAL_OPENS_PER_SECOND {
        assert!(open(1).is_some(), "rate limit too early");
    }
    assert!(open(1).is_none(), "rate limit exceeded");
    clock::sleep(SECOND);
    let held = open(1);
    assert!(held.is_some(), "expired rate limit still active");
    for i in 0..2 * PORTAL_SOURCE_LIMIT {
        assert!(open(small(i) + 2).is_some() && l.lock().sources.len() <= PORTAL_SOURCE_LIMIT);
    }
    let second = open(1);
    assert!(second.is_some() && open(1).is_none(), "active source accounting lost during churn");
}

#[test]
fn connection_cap() {
    let l = Arc::new(PortalListener::new(1));
    let first = l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), None);
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    assert!(first.is_some() && l.admit(other, None).is_none(), "extra connection not dropped");
    drop(first);
    assert!(l.admit(other, None).is_some(), "connection slot not returned");
}

/// A device has a limit of its own, whatever addresses it uses, and what it is
/// refused costs the address nothing.
#[test]
fn device_limit() {
    let _clock = clock::freeze(clock::now());
    let l = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
    let open = |ip: u8, mac: u8| {
        l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, ip)), Some(format!("02:00:00:00:00:{mac:02x}")))
    };
    let mut held: Vec<Slot> = (0..8).filter_map(|i| open(i, 1)).collect();
    assert_eq!(held.len(), PORTAL_PER_DEVICE);
    assert!(!l.lock().sources.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))));
    assert!(open(7, 2).is_some(), "another device pays for it");
    held.pop();
    assert!(open(7, 1).is_some(), "device slot not released");
    held.clear();
    // 4 and 1 were already opened in this second
    for i in 5..PORTAL_DEVICE_OPENS {
        assert!(open(small(i) + 10, 1).is_some(), "rate limit too early: {i}");
    }
    assert!(open(99, 1).is_none(), "rate limit exceeded");
    assert!(open(99, 2).is_some(), "another device pays for it");
    clock::sleep(SECOND);
    let held = open(99, 1).expect("expired rate limit still active");
    for i in 0..2 * PORTAL_SOURCE_LIMIT {
        assert!(open(small(i), small(i) + 2).is_some() && l.lock().devices.len() <= PORTAL_SOURCE_LIMIT);
    }
    assert_eq!(l.lock().active, 1);
    assert_eq!(l.lock().devices[&held.mac].active, 1, "active device lost during churn");
}

/// Connections without a known MAC have the limit by address alone, and leave
/// half of the slots to the others.
#[test]
fn unknown_devices() {
    let l = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
    let ip = |i: usize| IpAddr::V4(Ipv4Addr::new(192, 0, 2, small(i)));
    let held: Vec<Slot> = (0..40).filter_map(|i| l.admit(ip(i / 2), None)).collect();
    assert_eq!(held.len(), PORTAL_CONNECTIONS / 2);
    let known: Vec<Slot> = (0..40).filter_map(|i| l.admit(ip(100 + i), Some(i.to_string()))).collect();
    assert_eq!(known.len(), PORTAL_CONNECTIONS / 2);
    drop((held, known));
    let _clock = clock::freeze(clock::now() + SECOND);
    let quick = (0..40).filter(|i| l.admit(ip(*i), None).is_some()).count();
    assert_eq!((quick, l.lock().active), (40, 0), "no rate for all of them together");
}

/// A phone with eight addresses, and as many clients that nobody knows, keep no
/// other guest from the login page or from the callback.
#[test]
fn many_addresses() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    let phone = (20..28).map(|i| (i, GUEST_MAC.to_string()));
    let other = [(10, "02:00:00:00:00:04".to_string())];
    p.near = near(Known { senders: phone.chain(other).collect(), vlan: true, ..Known::default() });
    p.portal_url = "http://192.0.2.1:8880/guest/".into();
    p.configure(true);
    for (at, uri, status) in
        [(p.redirector.as_ref().unwrap().addr(), "/", 302), (p.test_addr().unwrap(), "/redirect?ec=x", 403)]
    {
        let held: Vec<TcpStream> = (20..36).flat_map(|i| [connect(at, i), connect(at, i)]).collect();
        for _ in 0..6 {
            assert_eq!(get(at, 10, uri).status, status);
        }
        drop(held);
    }
}

/// One address that holds its connections open does not keep others out, and
/// loses them at the end of the time for the headers.
#[test]
fn fair_callback() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    p.configure(true);
    let at = p.test_addr().unwrap();
    let start = Instant::now();
    let mut held: Vec<TcpStream> = (0..PORTAL_PER_SOURCE).map(|_| connect(at, 1)).collect();
    let mut excess = connect(at, 1);
    // Closed without an answer. The system may have reset it already.
    assert!(!matches!(excess.read(&mut [0; 1]), Ok(1..)), "excess connection retained");
    let good = cookie(&json!({"mac": "02:00:00:00:00:02"}));
    let c = send(at, 2, &format!("GET /redirect?ec={good} HTTP/1.1\r\nHost: portal.test\r\n\r\n"));
    let req = p.requests.as_ref().unwrap().recv_timeout(Duration::from_secs(2));
    req.expect("other guest could not reach authorization").answer(true);
    assert_eq!(read_reply(c).status, 302);
    for c in &mut held {
        assert!(!matches!(c.read(&mut [0; 1]), Ok(1..)));
    }
    let waited = start.elapsed().as_millis();
    assert!((2500..5000).contains(&waited), "the headers had {waited} ms");
    let mut again = connect(at, 1);
    again.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let e = again.read(&mut [0; 1]).expect_err("new connection refused after timeout");
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
    p.stop();
    assert!(!matches!(again.read(&mut [0; 1]), Ok(1..)), "server shutdown retained the connection");
}

/// The daemon sends guests on a VLAN to the login page. The controller lets in the
/// MAC that it names, so that is the sender of the connection or nobody.
#[test]
fn redirect_to_login() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    p.near = near(Known { sender: Some(GUEST_MAC.into()), vlan: true, ..Known::default() });
    p.portal_url = "http://192.0.2.1:8880/guest/s/default/".into();
    p.ssid = Some(Arc::new(|mac: &str| format!("Caf\u{e9} & \"Bar\"<{}", &mac[15..])));
    p.configure(true);
    let at = p.redirector.as_ref().unwrap().addr();
    let ask = |head: &str| read_reply(send(at, 10, head));
    let r = ask("GET /a%20b?x=1&y=%22#z HTTP/1.1\r\nHost: news.example.com\r\n\r\n");
    let to = r.header("Location").unwrap();
    let start = format!("http://192.0.2.1:8880/guest/s/default/?id={GUEST_MAC}&ap={AP}&t=");
    let end =
        "&url=http://news.example.com/a%2520b%3Fx%3D1%26y%3D%2522%23z&ssid=Caf\u{e9}%20%26%20%22Bar%22%3C03";
    assert!(r.status == 302 && to.starts_with(&start) && to.ends_with(end), "{to}");
    let escaped = to.replace('&', "&amp;");
    assert_eq!(r.body(), format!("<a href=\"{escaped}\">Login</a>\n"));
    let r = ask("GET /\"><script>alert(1)</script> HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(
        !r.body().contains("<script") && !r.body().contains("\"\">"),
        "the page has what the client sent: {}",
        r.body()
    );
    // Without a known sender
    p.near = near(Known { vlan: true, ..Known::default() });
    p.redirector = None;
    p.configure(true);
    let r = get(p.redirector.as_ref().unwrap().addr(), 10, "/");
    assert_eq!((r.status, r.header("Location")), (503, None), "a client that nobody knows");
}

/// The redirector runs only with a guest VLAN behind the portal, and follows the
/// portal's address.
#[test]
fn redirector_runs() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    let addr = |s: &Option<Server>| s.as_ref().map(Server::addr);
    p.configure(true);
    let server = addr(&p.server);
    assert!(server.is_some() && p.redirector.is_none(), "it runs without a guest VLAN");
    p.portal_url = "http://192.0.2.1:8880/guest/".into();
    p.configure(true);
    let first = addr(&p.redirector);
    assert!(first.is_some() && addr(&p.server) == server, "it does not run");
    p.configure(true);
    assert_eq!(addr(&p.redirector), first, "it was started again for nothing");
    p.portal_url = "http://192.0.2.2:8880/guest/".into();
    p.configure(true);
    let to = |p: &PortalService| (p.redirects_to.clone(), p.redirector.is_some(), addr(&p.server) == server);
    assert_eq!(to(&p), (p.portal_url.clone(), true, true), "it does not follow the portal's address");
    p.portal_url.clear();
    p.configure(true);
    assert!(p.redirector.is_none() && addr(&p.server) == server, "it runs without a guest VLAN");
    p.portal_url = "http://192.0.2.1:8880/guest/".into();
    p.configure(true);
    p.configure(false);
    assert!(p.redirector.is_none() && p.server.is_none(), "it runs without a portal");
}

/// On a guest VLAN refused tries count for the MAC that the connection came from.
/// The neighbour table is not asked, as any host there can forge it.
#[test]
fn sender_on_vlan() {
    let a = portal_ask(Known { sender: Some(GUEST_MAC.into()), vlan: true, ..Known::default() }, false, "");
    let ask = |mac: &str, from: u8| {
        (a.code(from, &cookie(&json!({"mac": mac, "url": ""}))), a.seen.try_recv().ok())
    };
    assert_eq!(ask(GUEST_MAC, 3), (200, Some(Some(GUEST_MAC.into()))), "the guest's own cookie");
    // Another guest's cookies, from ever new addresses: They count for one MAC
    for i in 0..6 {
        assert_eq!(ask(&format!("02:00:00:00:01:{i:02x}"), 10 + i).0, 403, "the cookie of another guest");
    }
    assert_eq!(ask(GUEST_MAC, 3).0, 403, "after five refused tries");
    a.near.0.lock().unwrap().sender = Some("02:00:00:00:00:04".into());
    assert_eq!(ask("02:00:00:00:00:04", 3).0, 200, "another guest pays for it");
    a.near.0.lock().unwrap().vlan = false;
    a.arp(3, &["02:00:00:00:00:66"]);
    let (code, sender) = ask("02:00:00:00:00:66", 3);
    assert_eq!((code, sender), (200, Some(None)), "on br-lan the neighbour table counts");
}

/// The lockout is over when its window is, for the handler too.
#[test]
fn lockout_ends() {
    let a = portal_ask(Known::default(), false, "");
    let old = clock::now() - PORTAL_WINDOW;
    for i in 0..PORTAL_TRIES {
        a.limit.take("127.0.0.10", sum_cookie(&[small(i)]), old);
    }
    assert_eq!(a.code(10, &cookie(&json!({}))), 302);
}

/// A browser that hangs up gets no access any more, and does not hold a thread.
#[test]
fn browser_hangs_up() {
    let mut p = PortalService::test(TEST_DEVICE_KEY, AP);
    p.configure(true);
    let good = cookie(&json!({"mac": GUEST_MAC}));
    let c = send(p.test_addr().unwrap(), 2, &format!("GET /redirect?ec={good} HTTP/1.1\r\nHost: x\r\n\r\n"));
    let req = p.requests.as_ref().unwrap().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!req.gone());
    drop(c);
    let end = Instant::now() + Duration::from_secs(3);
    while !req.gone() {
        assert!(Instant::now() < end, "nobody noticed");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut x = new_guest_runtime(true);
    p.authorize(&mut x.d.core, req, |_, _| panic!("access for nobody"));
}

fn portal(x: &mut Rig) -> &mut PortalService {
    x.portal.as_mut().unwrap()
}

#[test]
fn readoption() {
    let mut x = new_guest_runtime(true);
    let config = |x: &mut Rig| x.versioned(GUEST_CONFIG, "one");
    let rules = |x: &Rig| x.ap.f().rules;
    config(&mut x);
    assert!(portal(&mut x).running() && rules(&x) == 1, "initial portal missing");
    let old_queue = portal(&mut x).requests.clone().unwrap();
    let old_token = portal(&mut x).token.clone();
    let end = clock::now().as_unix() + 600;
    x.d.core.x.s.guests.insert(GUEST_MAC.into(), end);
    x.reply(&json!({"_type": "setdefault"}));
    assert!(!portal(&mut x).running(), "portal remained open after reset");
    // The packaged service restarts on removal. Reload the on-disk state.
    let st = device::State::load(x.d.core.state_path()).unwrap().unwrap();
    assert!(st.guests.is_empty() && st.guest_token != old_token && !st.guest_token.is_empty());
    let token = st.guest_token.clone();
    x.d.core.x.s = st;
    let fields = |x: &mut Rig| -> (Value, bool) {
        let js = x.d.core.x.payload(clock::now(), Some(serde_json::Map::new())).unwrap();
        let v: Value = base::json::from_slice(&js).unwrap();
        (v["guest_token"].clone(), v.get("guest_kicks").is_some())
    };
    assert_eq!(fields(&mut x), (Value::Null, false));
    x.d.core.x.s.adopted = true;
    x.d.core.x.s.key = TEST_DEVICE_KEY.into();
    assert_eq!(fields(&mut x), (json!(token), true));
    x.reply(&json!({"_type": "setparam", "mgmt_cfg": "cfgversion=one"}));
    assert!(!portal(&mut x).running(), "management-only reply enabled cached policy");
    let before = rules(&x);
    assert!(config(&mut x).guest_config_confirmed, "full policy was not confirmed");
    let p = portal(&mut x);
    assert!(p.running() && p.token == token && !p.requests.as_ref().unwrap().same_channel(&old_queue));
    assert!(
        rules(&x) == before + 1 && x.ap.f().grants == 0,
        "unchanged policy did not restore portal after adoption"
    );
    config(&mut x);
    assert_eq!(rules(&x), before + 1, "repeated policy rebuilt the firewall");
}

#[test]
fn reboot_log_only() {
    let mut x = new_guest_runtime(false);
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    x.d.core.x.s.guests.insert(GUEST_MAC.into(), end);
    x.after_reboot();
    assert!(!portal(&mut x).running());
    let f = x.ap.f();
    assert_eq!((f.rules, f.grants), (0, 0));
}

#[test]
fn policy_transitions() {
    let mut x = new_guest_runtime(true);
    x.versioned(GUEST_CONFIG, "one");
    let end = clock::now().as_unix() + 600;
    let s = &mut x.d.core.x.s;
    s.guests.insert(GUEST_MAC.into(), end);
    s.guest_bindings.insert(GUEST_MAC.into(), crate::guest::tests::guest_station().id());
    let counts = |x: &Rig| {
        let f = x.ap.f();
        (f.rules, f.grants)
    };
    portal(&mut x).stop();
    x.after_reboot();
    assert!(portal(&mut x).running() && counts(&x) == (2, 1), "active grant not restored after reboot");
    x.versioned(&GUEST_CONFIG.replacen("status=enabled", "status=disabled", 1), "two");
    assert!(!portal(&mut x).running() && counts(&x).1 == 1, "disabled portal accepted guests");
    x.versioned(GUEST_CONFIG, "one");
    assert!(portal(&mut x).running(), "portal did not resume");
    let before = counts(&x).0;
    x.d.core.apply = false;
    x.sync();
    assert!(
        !portal(&mut x).running() && counts(&x).0 == before,
        "log-only mode retained portal or changed rules"
    );
}

#[test]
fn bind_retry() {
    let mut x = new_guest_runtime(true);
    let held = TcpListener::bind(LOCAL).unwrap();
    portal(&mut x).addr = held.local_addr().unwrap().to_string();
    let (_, log) = capture(|| x.config(GUEST_CONFIG));
    let want = format!("PORTAL: listen tcp4 {}: address already in use\n", portal(&mut x).addr);
    assert!(log.contains(&want), "{log}");
    drop(held);
    assert!(!portal(&mut x).running() && !portal(&mut x).retry_at.is_zero(), "missing bind retry");
    let again = |x: &mut Rig| x.d.guests.after_reply(&mut x.d.core, &device::Outcome::default());
    again(&mut x);
    assert!(!portal(&mut x).running(), "immediate retry");
    x.clock.advance(Dur::secs(31));
    again(&mut x);
    assert!(portal(&mut x).running() && portal(&mut x).retry_at.is_zero() && x.ap.f().rules == 1);
}

/// The words of the real listener for a port that is taken.
#[test]
fn listen_error() {
    let held = TcpListener::bind(LOCAL).unwrap();
    let addr = held.local_addr().unwrap().to_string();
    assert!(listen("nonsense", 1).is_err());
    if filters_allowed() {
        assert_eq!(listen(&addr, 1).unwrap_err().to_string(), "bind: address already in use");
    }
}

#[test]
fn grant_boundary() {
    let mut x = new_guest_runtime(true);
    let end = clock::now().as_unix() + 600;
    for i in 0..PORTAL_GUESTS {
        x.d.core.x.s.guests.insert(format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256), end);
    }
    let mut p = x.portal.take().unwrap();
    let new = || request("02:00:00:01:00:01", end, Ipv4Addr::new(192, 0, 2, 3), None);
    let (req, answer) = new();
    p.authorize(&mut x.d.core, req, |_, _| panic!("grant beyond capacity"));
    assert!(!answer.recv().unwrap());
    x.d.core.x.s.guests.insert("02:00:00:00:00:01".into(), end - 1200);
    x.clock.advance(SECOND);
    let (req, answer) = new();
    p.authorize(&mut x.d.core, req, |_, _| Ok(()));
    assert!(
        answer.recv().unwrap() && x.d.core.x.s.guests.len() == PORTAL_GUESTS,
        "expired slot not reclaimed"
    );
}

#[test]
fn grant_failures() {
    let mut x = new_guest_runtime(true);
    x.d.core.state_dir.push("missing");
    let end = clock::now().as_unix() + 600;
    let mut p = x.portal.take().unwrap();
    let new = || request(GUEST_MAC, end, Ipv4Addr::new(192, 0, 2, 3), None);
    let (req, answer) = new();
    p.authorize(&mut x.d.core, req, |_, _| bail!("firewall unavailable"));
    assert!(!answer.recv().unwrap() && x.d.core.x.s.guests.is_empty(), "cached failed grant");
    x.clock.advance(SECOND);
    let mut grants = 0;
    for _ in 0..2 {
        let (req, answer) = new();
        p.authorize(&mut x.d.core, req, |_, _| {
            grants += 1;
            Ok(())
        });
        assert!(answer.recv().unwrap(), "failed to acknowledge active grant");
    }
    assert_eq!((grants, x.d.core.x.s.guests.get(GUEST_MAC)), (1, Some(&end)), "failure to persist");
}

/// The inform loop is busy past the time of a request, then drains the queue,
/// just as it would after a long Wi-Fi health check.
#[test]
fn busy_during_apply() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let good = cookie(&json!({"mac": GUEST_MAC}));
    let at = portal(&mut x).test_addr().unwrap();
    let c = send(at, 2, &format!("GET /redirect?ec={good} HTTP/1.1\r\nHost: x\r\n\r\n"));
    let r = read_reply(c);
    assert_eq!((r.status, r.header("Retry-After")), (503, Some("5")), "missing busy response");
    let mut p = x.portal.take().unwrap();
    let req = p.requests.as_ref().unwrap().try_recv().expect("no queued request");
    p.authorize(&mut x.d.core, req, |_, _| panic!("expired request applied later"));
}

#[test]
fn restore_failure() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    let s = &mut x.d.core.x.s;
    s.guests.insert(GUEST_MAC.into(), end);
    s.guest_bindings.insert(GUEST_MAC.into(), crate::guest::tests::guest_station().id());
    x.ap.f().grant_err = Some(err!("grant unavailable"));
    x.after_reboot();
    assert!(x.ap.f().grants == 1 && x.d.core.x.s.guests.len() == 1, "failed restore dropped the login");
    x.ap.f().grant_err = None;
    x.tick();
    assert!(x.ap.f().grants == 2 && x.ap.f().installed.len() == 1, "grant not restored by the next refresh");
}

#[test]
fn legacy_pending_state() {
    let mut x = new_guest_runtime(true);
    let s = &mut x.d.core.x.s;
    s.system_cfg_n = i64::try_from(GUEST_CONFIG.len()).unwrap();
    s.adopted = false;
    s.key = inform::DEFAULT_KEY_HEX.into();
    s.guests.insert(GUEST_MAC.into(), clock::now().as_unix() + 600);
    let path = x.d.core.state_path();
    x.d.core.x.s.save(&path).unwrap();
    let st = device::State::load(path).unwrap().unwrap();
    assert!(st.system_cfg_n == 0 && st.guest_token.is_empty() && st.guests.is_empty(), "legacy portal state");
}

#[test]
fn revocation() {
    let mut x = new_guest_runtime(true);
    x.versioned(GUEST_CONFIG, "one");
    const CLIENT: &str = "02:00:00:00:00:04";
    const OTHER: &str = "02:00:00:00:00:05";
    let end = clock::now().as_unix() + 600;
    let mut grants = 0;
    fn fresh(x: &mut Rig, end: i64) -> String {
        let token = portal(x).token.clone();
        cookie_with(&token, &json!({"mac": CLIENT, "expire": end}))
    }
    let mut from = 1;
    let mut login = |x: &mut Rig, ec: &str| {
        from += 1; // the tries count for each address
        let mut p = x.portal.take().unwrap();
        let c =
            send(p.test_addr().unwrap(), from, &format!("GET /redirect?ec={ec} HTTP/1.1\r\nHost: x\r\n\r\n"));
        // A refused cookie is not queued
        if let Ok(req) = p.requests.as_ref().unwrap().recv_timeout(Duration::from_millis(500)) {
            p.authorize(&mut x.d.core, req, |_, _| {
                grants += 1;
                Ok(())
            });
        }
        x.portal = Some(p);
        let r = read_reply(c);
        let accepted = r.header("Location") == Some("http://example.com/");
        (r.status, accepted, grants)
    };
    let old = fresh(&mut x, end);
    assert_eq!(login(&mut x, &old), (302, true, 1), "initial grant failed");
    x.d.core.x.s.guests.insert(OTHER.into(), end);
    x.clock.advance(SECOND);
    let queue = portal(&mut x).requests.clone().unwrap();
    let o = x.reply(&json!({"_type": "cmd", "cmd": "unauthorize-guest", "mac": CLIENT}));
    assert_eq!(o.actions, [device::Action::GuestUnauth(CLIENT.into())], "missing firewall removal");
    let s = device::State::load(x.d.core.state_path()).unwrap().unwrap();
    let p = portal(&mut x);
    assert!(s.guest_token == p.token && !p.token.is_empty(), "failed to persist revocation");
    assert!(!s.guests.contains_key(CLIENT) && s.guests.get(OTHER) == Some(&end));
    assert!(p.running() && !p.requests.as_ref().unwrap().same_channel(&queue));
    assert_eq!(login(&mut x, &old), (302, false, 1), "previous redirect survived revocation");
    x.d.core.x.s = s;
    portal(&mut x).stop();
    portal(&mut x).configure(true);
    assert_eq!(login(&mut x, &old), (302, false, 1), "after a restart");
    let new = fresh(&mut x, end);
    assert_eq!(login(&mut x, &new), (302, true, 2), "restart must accept only fresh logins");
}

#[path = "portal_robust_tests.rs"]
mod robust;

/// Hostile guests at the door of the portal: They take its slots and no more,
/// and nothing stays behind when their time is over, also when they never
/// close their ends.
#[test]
fn flood() {
    let door = Arc::new(PortalListener::new(PORTAL_CONNECTIONS));
    let most = Arc::new(Mutex::new(0));
    let (admits, seen) = (Arc::clone(&door), Arc::clone(&most));
    let admit = move |_: &TcpStream, peer: SocketAddr| {
        let slot = admits.admit(peer.ip(), Some(peer.ip().to_string()))?;
        let mut seen = seen.lock().unwrap();
        *seen = admits.lock().active.max(*seen);
        Some((slot, None))
    };
    let short = Dur::millis(700);
    let limits = Limits { read_header: short, read: short, write: short, max_header: 8 << 10 };
    let ln = TcpListener::bind(LOCAL).unwrap();
    let server = http::server::serve(ln, limits, admit, |_| Response::error(403, "no")).unwrap();
    let mut held = Vec::new();
    for from in 2..120u8 {
        for head in ["GET /redi", "GET /redirect?ec=x HTTP/1.1\r\nHost: a\r\nX: ", ""] {
            let fd = socket();
            if connect_socket(&fd, Ipv4Addr::new(127, 0, 0, from), server.addr()).is_ok() {
                let mut c = TcpStream::from(fd);
                ignore(c.write_all(head.as_bytes())); // it can be refused already
                held.push(c);
            }
        }
    }
    assert!(held.len() > 300, "{} connections", held.len());
    assert_eq!(*most.lock().unwrap(), PORTAL_CONNECTIONS);
    let start = Instant::now();
    while door.lock().active > 0 && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(door.lock().active, 0, "slots that are never free again");
    assert_eq!(get(server.addr(), 200, "/redirect?ec=x").status, 403);
}
