// SPDX-License-Identifier: GPL-2.0-or-later

//! SSH adoption endpoint. UniFi Network 10.6 adopts a pending device by
//! SSHing to it (user ubnt) and running
//!   /usr/bin/syswrapper.sh set-adopt <inform url> <authkey>
//! (open-unifi docs/PROTOCOL-mgmt.md §7; seen live on Network 10.6: "Invalid user
//! ubnt from <console>" in the daemon host's own sshd log). The device reports the port
//! in its inform payload (`sshd_port`).
//!
//! This is not a shell: it only parses set-adopt (and set-inform), answers
//! every other command with empty output and exit 0, and runs nothing.

use crate::{valid_inform_url, write_file_atomic, Outcome, Session};
use base::{clock, err, ignore, log, quote, Error, Result, Time};
use crossbeam_channel::{Sender, TrySendError};
use regex_lite::Regex;
use russh::keys::signature::rand_core;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg};
use russh::{cipher, compression, kex, mac, Channel, ChannelId, MethodKind, MethodSet, Preferred, SshId};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// What set-adopt delivered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdoptRequest {
    pub url: String,
    pub key: String,
    /// the SSH client's IP (the controller)
    pub peer: String,
    /// the client logged in with the site's device login (`SshAdopt::verify`)
    pub verified: bool,
}

type AllowFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type VerifyFn = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

pub struct SshAdopt {
    /// e.g. 192.168.1.50:2222
    pub listen: String,
    /// source IPs allowed to connect (the console)
    pub allow_from: Vec<String>,
    /// Admits further sources, checked after `allow_from` (e.g. the
    /// controller's current inform host, which can change at runtime).
    pub allow_func: Option<AllowFn>,
    /// path to the PEM host key (created mode 600)
    pub host_key: PathBuf,
    pub requests: Sender<AdoptRequest>,
    /// Admits sources that are not allowed otherwise, while the AP
    /// announces itself (discovery). None = no guests.
    pub guests: Option<Arc<dyn GuestGate>>,
    /// Reports whether user and password are the site's device login,
    /// as the controller sent it in its configuration. None = no login is.
    /// Every login is let in (the factory login adopts a new AP); what a
    /// client may do without the device login is decided per request.
    pub verify: Option<VerifyFn>,
}

/// Lets hosts that the AP does not know as its controller adopt it
/// for a short time. A guest connection is checked when it is accepted and
/// again for each command, because it can be held open: Only the first
/// set-adopt of a window is taken, and it closes the window for every guest.
pub trait GuestGate: Send + Sync {
    /// host may connect now.
    fn admit(&self, host: &str) -> bool;
    /// Called for every set-adopt, from a guest or not. It closes
    /// the window and reports whether it was still open.
    fn claim(&self) -> bool;
}

/// guest connections at a time
const MAX_GUESTS: usize = 4;
const GUEST_DEADLINE: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(120);
/// What a shell may send before it is taken as complete.
const SHELL_LIMIT: usize = 64 << 10;
/// Sessions at a time in one connection. The controller needs one.
const MAX_CHANNELS: usize = 8;

#[expect(clippy::expect_used, reason = "the patterns are constants, and a test uses each of them")]
fn pattern(s: &str) -> Regex {
    Regex::new(s).expect("a valid pattern")
}
static SET_ADOPT: LazyLock<Regex> = LazyLock::new(|| pattern(r"set-adopt\s+(\S+)\s+([0-9a-fA-F]{32})"));
static SET_INFORM: LazyLock<Regex> = LazyLock::new(|| pattern(r"set-inform\s+(\S+)"));

/// A running endpoint. It ends when it is dropped.
pub struct SshServer {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl SshServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for SshServer {
    fn drop(&mut self) {
        self.stop = None;
        if let Some(t) = self.thread.take() {
            if t.join().is_err() {
                log!("ssh-adopt: ended by a fault");
            }
        }
    }
}

/// What all connections share.
struct Shared {
    s: SshAdopt,
    /// open guest connections
    guests: AtomicUsize,
}

impl SshAdopt {
    pub fn start(self) -> Result<SshServer> {
        let signer = load_or_create_host_key(&self.host_key)?;
        // The console only accepts RSA host keys (rsa-sha2-512/256, ssh-rsa;
        // seen live on Network 10.6), like the dropbear on a real UAP.
        let rsa_signer = load_or_create_rsa_host_key(&rsa_path(&self.host_key))?;
        let config = Arc::new(config(vec![rsa_signer, signer]));
        let ln = listen(&self.listen).map_err(|e| e.context(format!("listen tcp {}", self.listen)))?;
        let addr = ln.local_addr()?;
        ln.set_nonblocking(true)?;
        // A thread of its own with everything asynchronous in it. Lookups and
        // password checks run beside it, see `aside`.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let ln = {
            let _in = rt.enter();
            TcpListener::from_std(ln)?
        };
        let (stop, stopped) = oneshot::channel();
        let shared = Arc::new(Shared { s: self, guests: AtomicUsize::new(0) });
        let thread = std::thread::Builder::new().name("ssh-adopt".into()).spawn(move || {
            rt.block_on(async {
                tokio::select! {
                    _ = stopped => {}
                    () = accept(ln, config, shared) => {}
                }
            });
        })?;
        Ok(SshServer { addr, stop: Some(stop), thread: Some(thread) })
    }

    fn allowed(&self, host: &str) -> bool {
        self.allow_from.iter().any(|a| a == host) || self.allow_func.as_ref().is_some_and(|f| f(host))
    }

    /// What a command asks for, None = nothing that is taken.
    pub(crate) fn command(&self, cmd: &str, peer: &str, guest: bool, verified: bool) -> Option<AdoptRequest> {
        let group =
            |m: &regex_lite::Captures<'_>, i| m.get(i).map_or(String::new(), |g| g.as_str().to_string());
        if let Some(m) = SET_ADOPT.captures(cmd) {
            // Every set-adopt ends the guests' window. A guest's own set-adopt
            // counts only when the window was still open: A connection held
            // open from before must not replace the adoption.
            let open = self.guests.as_ref().is_some_and(|g| g.claim());
            if guest && !open {
                log!("ssh-adopt: set-adopt from {peer} refused (the AP no longer takes adoptions from the LAN)");
                return None;
            }
            let url = group(&m, 1);
            log!("ssh-adopt: set-adopt url={url} key=<masked> from {peer}");
            return Some(AdoptRequest {
                url,
                key: group(&m, 2).to_ascii_lowercase(),
                peer: peer.into(),
                verified,
            });
        }
        if let Some(m) = SET_INFORM.captures(cmd) {
            if guest {
                // set-inform would make the guest the inform host for good
                log!("ssh-adopt: set-inform from {peer} refused (only set-adopt is taken from the LAN)");
                return None;
            }
            let url = group(&m, 1);
            log!("ssh-adopt: set-inform url={url}");
            return Some(AdoptRequest { url, peer: peer.into(), ..AdoptRequest::default() });
        }
        log!("ssh-adopt: command ignored: {}", quote(crate::mask_hex(cmd)));
        None
    }
}

fn listen(addr: &str) -> Result<std::net::TcpListener> {
    // ":2222" is for all addresses of both kinds
    let full = match addr.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => addr.to_string(),
    };
    let addrs: Vec<SocketAddr> = full.to_socket_addrs().map_err(Error::from)?.collect();
    let bind = |e| Error::from(e).context("bind");
    std::net::TcpListener::bind(addrs.as_slice())
        .or_else(|e| match addr.strip_prefix(':') {
            Some(port) => std::net::TcpListener::bind(format!("0.0.0.0:{port}")), // without IPv6
            None => Err(e),
        })
        .map_err(bind)
}

/// The algorithms, with the older ones that the controller's library falls
/// back to.
fn config(keys: Vec<PrivateKey>) -> server::Config {
    let preferred = Preferred {
        kex: Cow::Borrowed(&[
            kex::MLKEM768X25519_SHA256,
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_G14_SHA256,
            kex::DH_G14_SHA1,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        key: Cow::Borrowed(&[
            Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
            Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
            Algorithm::Rsa { hash: None },
            Algorithm::Ed25519,
        ]),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Borrowed(&[
            cipher::AES_128_GCM,
            cipher::AES_256_GCM,
            cipher::CHACHA20_POLY1305,
            cipher::AES_128_CTR,
            cipher::AES_192_CTR,
            cipher::AES_256_CTR,
        ]),
        mac: Cow::Borrowed(&[
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256,
            mac::HMAC_SHA512,
            mac::HMAC_SHA1,
        ]),
        compression: Cow::Borrowed(&[compression::NONE]),
    };
    let mut c = server::Config::default();
    c.server_id = SshId::Standard("SSH-2.0-dropbear_2019.78".into());
    c.methods = MethodSet::from([MethodKind::Password].as_slice());
    c.auth_rejection_time = Duration::ZERO; // every password is taken
    c.auth_rejection_time_initial = Some(Duration::ZERO);
    c.keys = keys;
    c.window_size = 64 << 10;
    c.channel_buffer_size = 4;
    c.max_channels = MAX_CHANNELS;
    c.preferred = preferred;
    c.max_auth_attempts = 6;
    c.inactivity_timeout = None; // Deadline ends every connection
    c.nodelay = true;
    c
}

/// Runs something that blocks in a thread of its own. None: The system has no
/// thread left (tokio's own helper would end the program then).
async fn aside<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    let run = move || ignore(tx.send(f()));
    let thread = std::thread::Builder::new().name("ssh-check".into()).stack_size(256 << 10);
    if let Err(e) = thread.spawn(run) {
        log!("ssh-adopt: no thread: {}", Error::from(e));
        return None;
    }
    rx.await.ok()
}

#[expect(clippy::infinite_loop, reason = "the end of the runtime ends it")]
async fn accept(ln: TcpListener, config: Arc<server::Config>, shared: Arc<Shared>) {
    let mut refusals = RefusalLog::default();
    loop {
        let (sock, peer) = match ln.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of memory or files for now. Ending here would close the
                // way back to the controller for good.
                log!("ssh-adopt: accept: {}", Error::from(e));
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let host = peer_host(peer);
        // The check can look up the controller's name, which takes seconds
        let (s, h) = (shared.clone(), host.clone());
        let judged = aside(move || {
            if s.s.allowed(&h) {
                return Ok(false);
            }
            match &s.s.guests {
                Some(g) if g.admit(&h) => Ok(true),
                _ => Err("not the console"),
            }
        });
        let slot = match judged.await.unwrap_or(Err("it could not be checked")) {
            Ok(false) => Ok(None),
            Ok(true) => GuestSlot::take(&shared).map(Some).ok_or("too many at once"),
            Err(why) => Err(why),
        };
        match slot {
            Ok(slot) => drop(tokio::spawn(serve(sock, peer, host, slot, config.clone(), shared.clone()))),
            Err(why) => refusals.record(clock::now(), &host, why),
        }
    }
}

/// An IPv4 client of a socket for both kinds, with its IPv4 address.
fn plain(a: SocketAddr) -> SocketAddr {
    match a.ip().to_canonical() {
        ip if ip == a.ip() => a,
        ip => SocketAddr::new(ip, a.port()),
    }
}

/// The address as text, with the interface of a link-local one, as the
/// controller's address is written.
fn peer_host(peer: SocketAddr) -> String {
    let ip = peer.ip().to_canonical().to_string();
    match peer {
        SocketAddr::V6(a) if a.scope_id() != 0 => {
            let id = a.scope_id().to_string();
            let name = std::fs::read_dir("/sys/class/net").ok().and_then(|d| {
                let is_it = |e: &std::fs::DirEntry| {
                    std::fs::read_to_string(e.path().join("ifindex")).is_ok_and(|i| i.trim() == id)
                };
                d.flatten().find(is_it).map(|e| e.file_name().to_string_lossy().into_owned())
            });
            format!("{ip}%{}", name.unwrap_or(id))
        }
        _ => ip,
    }
}

/// One of the guest connections, free again when it is dropped.
struct GuestSlot(Arc<Shared>);

impl GuestSlot {
    fn take(shared: &Arc<Shared>) -> Option<GuestSlot> {
        let next = |n: usize| n.checked_add(1).filter(|n| *n <= MAX_GUESTS);
        shared.guests.try_update(Ordering::SeqCst, Ordering::SeqCst, next).ok()?;
        Some(GuestSlot(shared.clone()))
    }
}

impl Drop for GuestSlot {
    fn drop(&mut self) {
        self.0.guests.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Only the accept loop calls record.
#[derive(Debug, Default)]
struct RefusalLog {
    next: Time,
    skipped: u64,
}

impl RefusalLog {
    fn record(&mut self, now: Time, host: &str, reason: &str) {
        if now.before(self.next) {
            self.skipped = self.skipped.saturating_add(1);
            return;
        }
        let skipped = self.skipped;
        log!("ssh-adopt: refused connection from {host} ({reason}, {skipped} earlier refusals omitted)");
        *self = RefusalLog { next: now + clock::MINUTE, skipped: 0 };
    }
}

async fn serve(
    sock: TcpStream,
    from: SocketAddr,
    peer: String,
    slot: Option<GuestSlot>,
    config: Arc<server::Config>,
    shared: Arc<Shared>,
) {
    if let Err(e) = sock.set_nodelay(true) {
        log!("ssh-adopt: {}", Error::from(e));
    }
    let limit = if slot.is_some() { GUEST_DEADLINE } else { DEADLINE };
    let sock = Deadline { sock, end: Box::pin(tokio::time::sleep(limit)) };
    let in_use = Arc::new(AtomicBool::new(false));
    let conn = Conn {
        shared,
        from,
        peer,
        slot,
        verified: false,
        logged_in: in_use.clone(),
        sessions: BTreeMap::new(),
    };
    let ended = match server::run_stream(config, sock, conn).await {
        Ok(session) => session.await,
        Err(e) => Err(e),
    };
    if !in_use.load(Ordering::SeqCst) {
        log!("ssh-adopt: handshake: {}", ended.err().map_or("EOF".to_string(), |e| e.to_string()));
    }
}

/// A connection whose reads and writes fail after `end`, whatever the client
/// does.
struct Deadline {
    sock: TcpStream,
    end: Pin<Box<tokio::time::Sleep>>,
}

impl Deadline {
    fn over(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        match self.end.as_mut().poll(cx) {
            Poll::Ready(()) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "i/o timeout")),
            Poll::Pending => Ok(()),
        }
    }
}

impl AsyncRead for Deadline {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.over(cx)?;
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl AsyncWrite for Deadline {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.over(cx)?;
        Pin::new(&mut self.sock).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.over(cx)?;
        Pin::new(&mut self.sock).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.over(cx)?;
        Pin::new(&mut self.sock).poll_shutdown(cx)
    }
}

/// A session that has run nothing yet, or what its shell has read so far.
enum Run {
    Open,
    Shell(Vec<u8>),
}

struct Conn {
    shared: Arc<Shared>,
    from: SocketAddr,
    peer: String,
    /// Some: a guest
    slot: Option<GuestSlot>,
    verified: bool,
    logged_in: Arc<AtomicBool>,
    sessions: BTreeMap<u32, Run>,
}

impl Conn {
    fn command(&self, cmd: &str) -> Option<AdoptRequest> {
        self.shared.s.command(cmd, &self.peer, self.slot.is_some(), self.verified)
    }

    fn shell(&self, text: &[u8]) -> Vec<AdoptRequest> {
        let text = String::from_utf8_lossy(text);
        text.split('\n').filter(|l| !l.trim().is_empty()).filter_map(|l| self.command(l)).collect()
    }

    /// Hands a request to the main loop. It waits while the loop has not taken
    /// the earlier ones.
    async fn deliver(&self, mut r: AdoptRequest) {
        while let Err(TrySendError::Full(back)) = self.shared.s.requests.try_send(r) {
            r = back;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The input of a shell is complete.
    async fn end_shell(&mut self, ch: ChannelId, session: &mut server::Session) -> Result<(), russh::Error> {
        let Some(Run::Shell(text)) = self.sessions.remove(&u32::from(ch)) else { return Ok(()) };
        for r in self.shell(&text) {
            self.deliver(r).await;
        }
        finish(ch, session)
    }

    fn is_open(&self, ch: ChannelId) -> bool {
        matches!(self.sessions.get(&u32::from(ch)), Some(Run::Open))
    }
}

/// A shell that loses its connection has sent all it will send. Its commands
/// count too.
impl Drop for Conn {
    fn drop(&mut self) {
        for run in std::mem::take(&mut self.sessions).into_values() {
            if let Run::Shell(text) = run {
                for r in self.shell(&text) {
                    if self.shared.s.requests.try_send(r).is_err() {
                        log!("ssh-adopt: a request from {} is lost, too many at once", self.peer);
                    }
                }
            }
        }
    }
}

fn finish(ch: ChannelId, session: &mut server::Session) -> Result<(), russh::Error> {
    session.exit_status_request(ch, 0)?;
    session.close(ch)
}

#[expect(clippy::unused_async_trait_impl, reason = "the trait is asynchronous")]
impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        // Any password: the console uses the factory login (ubnt) or the
        // site's device password. The source IP is already restricted.
        // Only the device login may replace the key of an adopted AP
        // (apply_adopt).
        if let Some(verify) = self.shared.s.verify.clone() {
            // The controller's hash decides how long this takes
            let (u, p) = (user.to_string(), password.to_string());
            self.verified = aside(move || verify(&u, &p)).await.unwrap_or(false);
        }
        log!(
            "ssh-adopt: login user={} from {} (device login: {})",
            quote(user),
            plain(self.from),
            self.verified
        );
        self.logged_in.store(true, Ordering::SeqCst);
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        ch: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        // config.max_channels limits them. Every other kind is refused by russh.
        self.sessions.insert(u32::from(ch.id()), Run::Open);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        ch: ChannelId,
        cmd: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if !self.is_open(ch) {
            return session.channel_failure(ch);
        }
        self.sessions.remove(&u32::from(ch));
        session.channel_success(ch)?;
        if let Some(r) = self.command(&String::from_utf8_lossy(cmd)) {
            self.deliver(r).await;
        }
        finish(ch, session)
    }

    async fn shell_request(
        &mut self,
        ch: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if !self.is_open(ch) {
            return session.channel_failure(ch);
        }
        // Read commands line by line until EOF.
        self.sessions.insert(u32::from(ch), Run::Shell(Vec::new()));
        session.channel_success(ch)
    }

    async fn data(
        &mut self,
        ch: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let Some(Run::Shell(text)) = self.sessions.get_mut(&u32::from(ch)) else { return Ok(()) };
        let room = SHELL_LIMIT.saturating_sub(text.len());
        text.extend_from_slice(data.get(..room).unwrap_or(data));
        match text.len() >= SHELL_LIMIT {
            true => self.end_shell(ch, session).await,
            false => Ok(()),
        }
    }

    async fn channel_eof(&mut self, ch: ChannelId, session: &mut server::Session) -> Result<(), Self::Error> {
        self.end_shell(ch, session).await
    }

    async fn channel_close(
        &mut self,
        ch: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.end_shell(ch, session).await?;
        self.sessions.remove(&u32::from(ch));
        Ok(())
    }

    async fn pty_request(
        &mut self,
        ch: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(ch)
    }

    async fn env_request(
        &mut self,
        ch: ChannelId,
        _: &str,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(ch)
    }

    async fn subsystem_request(
        &mut self,
        ch: ChannelId,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(ch)
    }

    async fn x11_request(
        &mut self,
        ch: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(ch)
    }
}

fn rsa_path(path: &Path) -> PathBuf {
    let p = path.to_string_lossy();
    PathBuf::from(format!("{}_rsa.pem", p.strip_suffix(".pem").unwrap_or(&p)))
}

/// What is in the file of a host key. Routers that ran unifi-openwrt have
/// "OPENSSH PRIVATE KEY" for Ed25519 and "RSA PRIVATE KEY" (PKCS #1).
enum KeyFile {
    Key(Box<PrivateKey>),
    /// No file, or what a power cut left of one: unifi-openwrt did not write
    /// them whole or not at all. A new key may take its place.
    None,
    /// Nothing that this program can use, but it may be good for somebody.
    Other(Error),
}

fn load_host_key(path: &Path) -> KeyFile {
    let pem = match std::fs::read(path).map_err(|e| Error::io("open", path, &e)) {
        Err(e) if e.not_exist() => return KeyFile::None,
        Err(e) => return KeyFile::Other(e),
        Ok(pem) => String::from_utf8_lossy(&pem).into_owned(),
    };
    match russh::keys::decode_secret_key(&pem, None) {
        Ok(key) => KeyFile::Key(Box::new(key)),
        Err(_) if cut_off(&pem) => {
            log!("ssh-adopt: {} is cut off ({} bytes): making a new host key", path.display(), pem.len());
            KeyFile::None
        }
        Err(e) => KeyFile::Other(err!("{}: {e}", path.display())),
    }
}

/// Empty, or the start of a PEM file without its last line.
fn cut_off(pem: &str) -> bool {
    const BEGIN: &str = "-----BEGIN ";
    // Zeros are what some file systems leave in place of lost data
    let pem = pem.trim_matches(['\0', ' ', '\t', '\r', '\n']);
    let whole = pem.lines().last().is_some_and(|l| l.starts_with("-----END ") && l.ends_with(" KEY-----"));
    (pem.starts_with(BEGIN) || BEGIN.starts_with(pem)) && !whole
}

/// The host key in a file, or a new one. Trouble with the file does not keep
/// the controller from adopting the AP: The key is then good until the next
/// start of the daemon, and a file that is no cut off key stays as it is.
fn host_key(path: &Path, make: impl FnOnce() -> Result<KeypairData>) -> Result<PrivateKey> {
    let bad = |e: russh::keys::ssh_key::Error| Error::new(format!("ssh: {e}"));
    let file = load_host_key(path);
    if let KeyFile::Key(key) = file {
        return Ok(*key);
    }
    let key = PrivateKey::new(make()?, "oxidair fake device").map_err(bad)?;
    let kept = match file {
        KeyFile::Other(e) => Err(e),
        _ => write_file_atomic(path, key.to_openssh(LineEnding::LF).map_err(bad)?.as_bytes(), 0o600),
    };
    if let Err(e) = kept {
        log!("ssh-adopt: {e}: a new host key for this run of the daemon only");
    }
    Ok(key)
}

fn load_or_create_host_key(path: &Path) -> Result<PrivateKey> {
    host_key(path, || Ok(Ed25519Keypair::from_seed(&base::rand::bytes::<32>()?).into()))
        .map_err(|e| e.context("host key"))
}

/// The random bytes of the kernel for the RSA key.
struct KernelRandom;

impl rand_core::TryRng for KernelRandom {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b).map(|()| u32::from_ne_bytes(b))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b).map(|()| u64::from_ne_bytes(b))
    }
    fn try_fill_bytes(&mut self, to: &mut [u8]) -> std::result::Result<(), Infallible> {
        // There is no weaker source to fall back to, so it waits for this one
        while let Err(e) = base::rand::fill(to) {
            log!("ssh-adopt: {e}");
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(())
    }
}
impl rand_core::TryCryptoRng for KernelRandom {}

fn load_or_create_rsa_host_key(path: &Path) -> Result<PrivateKey> {
    let make =
        || RsaKeypair::random(&mut KernelRandom, 2048).map(Into::into).map_err(|e| Error::new(e.to_string()));
    host_key(path, make).map_err(|e| e.context("rsa host key"))
}

impl Session {
    /// Stores a set-adopt/set-inform request in the session.
    ///
    /// Once the controller has answered with this AP's key, another key is taken
    /// only from a client that logged in with the site's device login: The source
    /// address alone can be borrowed by a host of the same network, and a new key
    /// hands the AP to whoever sent it. Until that first answer a repeated
    /// adoption may still replace the key, as the controller does when its first
    /// try did not complete.
    pub fn apply_adopt(&mut self, r: AdoptRequest) -> Outcome {
        let refused = |why: String| Outcome { events: vec![why], ..Outcome::default() };
        if !r.key.is_empty() && r.key != self.s.key && self.s.confirmed && !r.verified {
            return refused(format!(
                "SSH set-adopt from {} refused: this AP is adopted and the login was not the site's device login. To adopt it elsewhere, remove it in its controller or delete the daemon's state",
                r.peer
            ));
        }
        if !r.url.is_empty() && !valid_inform_url(&r.url) {
            return refused(format!(
                "SSH request from {} refused: {} is not an inform URL",
                r.peer,
                quote(&r.url)
            ));
        }
        if !r.url.is_empty() {
            self.set_inform_url(&r.url, &r.peer);
        }
        let event = if r.key.is_empty() {
            format!("set-inform: inform_url={}", self.s.inform_url)
        } else {
            if r.key != self.s.key {
                self.new_key();
            }
            self.s.key = r.key;
            self.s.adopted = true;
            format!("ADOPTED via SSH set-adopt: new authkey stored, inform_url={}", self.s.inform_url)
        };
        Outcome { changed: true, immediate: true, events: vec![event], ..Outcome::default() }
    }
}

#[cfg(test)]
#[path = "sshadopt_tests.rs"]
mod tests;
