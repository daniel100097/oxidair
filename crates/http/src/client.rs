// SPDX-License-Identifier: GPL-2.0-or-later

//! The client for the inform and the UniFi API: one request at a time, one
//! connection that is kept for the next one, and one time-out for the whole
//! exchange.

use crate::head::{self, Header};
use crate::io::{until, waiting, Timed, Waiting};
use crate::tls::{self, Roots};
use crate::url;
use base::error::Kind;
use base::{bail, clock, err, quote, Dur, Error, Result, Url};
use rustls::ClientConnection;
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Instant;

/// Connects to a host and port within a time (`inform::dial_context`, or
/// `dial`).
pub type Dial = Box<dyn Fn(&str, u16, Dur) -> Result<TcpStream> + Send + Sync>;

/// How long an idle connection is kept.
const IDLE: Dur = Dur::secs(90);
const MAX_REDIRECTS: usize = 10;
const MAX_HEADER: usize = 64 << 10;

#[derive(Debug, Default)]
pub struct Reply {
    pub status: u16,
    /// Not more than the limit of the request, the rest is dropped.
    pub body: Vec<u8>,
    /// Why the body ended too early. `body` has what came before.
    pub body_err: Option<Error>,
    /// Until the headers were there.
    pub latency: Dur,
    location: Option<String>,
}

pub struct Client {
    pub redirects: bool,
    timeout: Dur,
    dial: Dial,
    roots: Roots,
    idle: std::sync::Mutex<Option<Conn>>,
}

struct Ask<'a> {
    method: &'a str,
    url: &'a Url,
    headers: &'a [(&'a str, &'a str)],
    referer: Option<String>,
    body: Option<&'a [u8]>,
    limit: usize,
}

impl Client {
    pub fn new(timeout: Dur, dial: Dial, roots: Roots) -> Client {
        Client { redirects: true, timeout, dial, roots, idle: std::sync::Mutex::default() }
    }

    pub fn get(&self, url: &str, headers: &[(&str, &str)], limit: usize) -> Result<Reply> {
        self.request("GET", url, headers, None, limit)
    }

    pub fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], limit: usize) -> Result<Reply> {
        self.request("POST", url, headers, Some(body), limit)
    }

    fn request(
        &self,
        first: &str,
        raw: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<Reply> {
        let (start, end) = (Instant::now(), until(self.timeout));
        let mut url = Url::parse(raw)?;
        let (mut method, mut body, mut referer) = (first, body, None);
        let mut headers = headers.to_vec();
        let origin = url.host.clone();
        for n in 1.. {
            let op = if first == "GET" { "Get" } else { "Post" };
            let named = |e: Error, u: &Url| e.context(format!("{op} {}", quote(shown(u))));
            let ask = Ask { method, url: &url, headers: &headers, referer: referer.take(), body, limit };
            let mut r = self.exchange(&ask, start, end).map_err(|e| named(e, &url))?;
            let Some(to) = r.location.take().filter(|l| self.redirects && !l.is_empty()) else {
                return Ok(r);
            };
            match r.status {
                301..=303 => {
                    method = "GET";
                    body = None;
                    headers.retain(|(n, _)| !n.eq_ignore_ascii_case("Content-Type"));
                }
                307 | 308 => {}
                _ => return Ok(r),
            }
            let next = url::join(&url, &to)
                .map_err(|e| named(err!("failed to parse Location header {}: {e}", quote(&to)), &url))?;
            if n == MAX_REDIRECTS {
                return Err(err!("{op} {}: stopped after 10 redirects", quote(&to)));
            }
            if next.host != origin {
                // No password or key for another host
                headers.retain(|(n, _)| {
                    !n.eq_ignore_ascii_case("Authorization") && !n.eq_ignore_ascii_case("Cookie")
                });
            }
            if !(url.scheme == "https" && next.scheme == "http") {
                referer = Some(Url { user: None, fragment: None, ..url.clone() }.to_string());
            }
            url = next;
            // Many servers close after a redirect, and a POST is not sent twice
            *self.slot() = None;
        }
        Err(Error::new("no request"))
    }

    fn exchange(&self, ask: &Ask<'_>, start: Instant, end: Instant) -> Result<Reply> {
        let tls = match ask.url.scheme.as_str() {
            "http" => false,
            "https" => true,
            s => bail!("unsupported protocol scheme {}", quote(s)),
        };
        let host = ask.url.hostname();
        if host.is_empty() {
            bail!("http: no Host in request URL");
        }
        let port = match ask.url.port() {
            "" if tls => 443,
            "" => 80,
            p => p.parse::<u16>().map_err(|_| err!("dial tcp: address {p}: invalid port"))?,
        };
        let head = ask.head()?;
        let key = (tls, host.to_string(), port);
        let kept = self.kept(&key);
        let again = kept.is_some() && ask.method == "GET";
        let mut conn = match kept {
            Some(c) => c,
            None => self.connect(key.clone(), end).map_err(late)?,
        };
        let mut r = match conn.exchange(&head, ask, start, end) {
            // The server closed the old connection just now. Only what changes
            // nothing there is sent twice.
            Err(e) if again && conn.buf.is_empty() && e.kind != Kind::Timeout => {
                conn = self.connect(key, end).map_err(late)?;
                conn.exchange(&head, ask, start, end)
            }
            r => r,
        }
        .map_err(late)?;
        if conn.keep && r.body_err.is_none() {
            conn.since = Instant::now();
            *self.slot() = Some(conn);
        }
        if let Some(e) = r.body_err.take() {
            r.body_err = Some(match e.kind {
                Kind::Timeout => Error::new(
                    "context deadline exceeded (Client.Timeout or context cancellation while reading body)",
                )
                .with_kind(Kind::Timeout),
                _ => e,
            });
        }
        Ok(r)
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Conn>> {
        self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The connection of the last request, when it goes to the same place and
    /// the other side has not closed it.
    fn kept(&self, key: &Key) -> Option<Conn> {
        let mut c = self.slot().take()?;
        (c.key == *key && Dur::from(c.since.elapsed()) < IDLE && c.quiet()).then_some(c)
    }

    fn connect(&self, key: Key, end: Instant) -> Result<Conn> {
        let left = Dur::from(end.saturating_duration_since(Instant::now()));
        let sock = (self.dial)(&key.1, key.2, left)?;
        base::ignore(sock.set_nodelay(true));
        let tls = match key.0 {
            true => Some(Box::new(tls::connect(&sock, &key.1, &self.roots, end)?)),
            false => None,
        };
        let addr = |a: std::io::Result<SocketAddr>| a.map_or_else(|_| String::new(), |a| a.to_string());
        let ends = format!("{}->{}", addr(sock.local_addr()), addr(sock.peer_addr()));
        Ok(Conn { key, ends, sock, tls, keep: false, since: Instant::now(), buf: Vec::new(), at: 0 })
    }
}

/// The error for a time-out of the whole request.
fn late(e: Error) -> Error {
    if e.kind != Kind::Timeout {
        return e;
    }
    let text = e.to_string();
    let why = if text.starts_with("dial ") { text.as_str() } else { "context deadline exceeded" };
    err!("{why} (Client.Timeout exceeded while awaiting headers)").with_kind(Kind::Timeout)
}

/// The URL for an error: The password is not for the log.
fn shown(u: &Url) -> String {
    match u.user.as_ref().and_then(|u| u.split_once(':')) {
        Some((name, _)) => Url { user: Some(format!("{name}:***")), ..u.clone() }.to_string(),
        None => u.to_string(),
    }
}

impl Ask<'_> {
    fn head(&self) -> Result<Vec<u8>> {
        // The interface of a link-local address is for this host only
        let host = match (self.url.host.split_once('%'), self.url.host.rsplit_once(']')) {
            (Some((addr, _)), Some((_, port))) => format!("{addr}]{port}"),
            _ => self.url.host.clone(),
        };
        let uri = self.url.request_uri();
        if !host.is_ascii() || format!("{host}{uri}").bytes().any(|b| b <= b' ' || b == 0x7f) {
            bail!("http: invalid Host header");
        }
        let mut s =
            format!("{} {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n", self.method);
        if let Some(b) = self.body {
            base::ignore(write!(s, "Content-Length: {}\r\n", b.len()));
        }
        if let Some(user) = &self.url.user {
            let (name, password, _) = base::text::cut(user, ":");
            let plain = |s| url::decode(s, false).unwrap_or_default();
            let login = format!("{}:{}", plain(name), plain(password));
            base::ignore(write!(s, "Authorization: Basic {}\r\n", base::text::base64(login.as_bytes())));
        }
        for (name, value) in self.headers {
            if value.bytes().any(|b| b < b' ' && b != b'\t' || b == 0x7f) {
                bail!("net/http: invalid header field value for {}", quote(name));
            }
            base::ignore(write!(s, "{name}: {value}\r\n"));
        }
        if let Some(r) = &self.referer {
            base::ignore(write!(s, "Referer: {r}\r\n"));
        }
        s.push_str("\r\n");
        Ok(s.into_bytes())
    }
}

/// https, host, port
type Key = (bool, String, u16);

struct Conn {
    key: Key,
    /// Both addresses, for errors.
    ends: String,
    sock: TcpStream,
    tls: Option<Box<ClientConnection>>,
    /// The last answer ended where it said, so there can be another one.
    keep: bool,
    since: Instant,
    buf: Vec<u8>,
    at: usize,
}

impl Conn {
    /// Nothing came since the last answer. With TLS there may be a new session
    /// ticket, which is no data.
    fn quiet(&mut self) -> bool {
        // A server that always has one more ticket gets a new connection
        let until = until(clock::SECOND);
        for _ in 0..16 {
            match (waiting(&self.sock), &mut self.tls) {
                (Waiting::Nothing, _) => return true,
                (Waiting::Data, Some(tls)) => {
                    let mut sock = Timed { sock: &self.sock, until };
                    let read = tls.read_tls(&mut sock).is_ok_and(|n| n > 0);
                    match read.then(|| tls.process_new_packets()) {
                        Some(Ok(s)) if s.plaintext_bytes_to_read() == 0 && !s.peer_has_closed() => {}
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        false
    }

    fn fail(&self, op: &str, e: std::io::Error) -> Error {
        if e.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>) {
            return tls::error(e, &self.key.1);
        }
        match e.kind() {
            ErrorKind::UnexpectedEof => Error::new("EOF"),
            ErrorKind::TimedOut => Error::from(e),
            _ => Error::from(e).context(format!("{op} tcp {}: {op}", self.ends)),
        }
    }

    fn write(&mut self, data: &[u8], end: Instant) -> Result<()> {
        let mut sock = Timed { sock: &self.sock, until: end };
        let r = match &mut self.tls {
            None => sock.write_all(data),
            Some(tls) => {
                let mut s = rustls::Stream::new(tls.as_mut(), &mut sock);
                s.write_all(data).and_then(|()| s.flush())
            }
        };
        r.map_err(|e| self.fail("write", e))
    }

    fn read(&mut self, into: &mut [u8], end: Instant) -> Result<usize> {
        let mut sock = Timed { sock: &self.sock, until: end };
        let r = match &mut self.tls {
            None => sock.read(into),
            Some(tls) => rustls::Stream::new(tls.as_mut(), &mut sock).read(into),
        };
        r.map_err(|e| self.fail("read", e))
    }

    /// Reads more into the buffer. false: There is nothing more.
    fn fill(&mut self, end: Instant) -> Result<bool> {
        if self.at > 0 {
            self.buf.drain(..self.at.min(self.buf.len()));
            self.at = 0;
        }
        let mut chunk = [0; 4096];
        let n = self.read(&mut chunk, end)?;
        self.buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        Ok(n > 0)
    }

    fn rest(&self) -> &[u8] {
        self.buf.get(self.at..).unwrap_or_default()
    }

    fn exchange(&mut self, head: &[u8], ask: &Ask<'_>, start: Instant, end: Instant) -> Result<Reply> {
        self.keep = false;
        // One write for a small request, so that it goes out as one packet
        let sent = match ask.body {
            Some(b) if b.len() < 16 << 10 => self.write(&[head, b].concat(), end),
            Some(b) => self.write(head, end).and_then(|()| self.write(b, end)),
            None => self.write(head, end),
        };
        // A server may refuse a request before it has read all of it
        let whole = sent.is_ok();
        let (status, headers, close) = match (self.headers(end), sent) {
            (Ok(h), _) => h,
            (Err(_), Err(e)) | (Err(e), Ok(())) => return Err(e),
        };
        let latency = Dur::from(start.elapsed());
        let first =
            |name: &str| head::all(&headers, name).first().map(|v| String::from_utf8_lossy(v).into_owned());
        let mut r = Reply { status, latency, location: first("location"), ..Reply::default() };
        let encoding = first("transfer-encoding");
        let declared = head::content_length(&headers).map_err(broken)?;
        let length = match (encoding, declared) {
            _ if matches!(status, 204 | 304) => Length::Bytes(0),
            (Some(te), _) if te.eq_ignore_ascii_case("chunked") => Length::Chunked,
            (Some(te), _) => return Err(broken(format!("unsupported transfer encoding: {}", quote(te)))),
            (None, Some(n)) => Length::Bytes(n),
            (None, None) => Length::Close,
        };
        match self.body(&length, ask.limit, &mut r.body, end) {
            Ok(done) => self.keep = done && whole && !close && self.rest().is_empty(),
            Err(e) => r.body_err = Some(e),
        }
        Ok(r)
    }

    fn headers(&mut self, end: Instant) -> Result<Head> {
        // 100 Continue and other answers before the real one
        for _ in 0..5 {
            let len = loop {
                if let Some(n) = head::len(self.rest()) {
                    break n;
                }
                if self.rest().len() > MAX_HEADER {
                    bail!("net/http: server response headers exceeded {MAX_HEADER} bytes; aborted");
                }
                if !self.fill(end)? {
                    return Err(match self.rest() {
                        [] => Error::new("EOF"),
                        cut => broken(head::split(cut).1.err().unwrap_or("unexpected EOF".into())),
                    });
                }
            };
            let text = self.rest().get(..len).unwrap_or_default().to_vec();
            self.at = self.at.saturating_add(len);
            let (line, headers) = head::split(&text);
            let line = String::from_utf8_lossy(line);
            let malformed = |what: &str, s: &str| broken(format!("malformed HTTP {what} {}", quote(s)));
            let Some((proto, rest)) = line.split_once(' ') else { return Err(malformed("response", &line)) };
            let code = rest.trim_start().split(' ').next().unwrap_or_default();
            let status = match code.parse::<u16>() {
                Ok(n) if code.len() == 3 && !code.starts_with('+') => n,
                _ => return Err(malformed("status code", code)),
            };
            let old = match proto {
                "HTTP/1.1" => false,
                "HTTP/1.0" => true,
                _ => return Err(malformed("version", proto)),
            };
            let headers = headers.map_err(broken)?;
            if matches!(status, 100..=199) && status != 101 {
                continue;
            }
            let connection = |word: &str| {
                let values = head::all(&headers, "connection").join(&b',');
                values.split(|b| *b == b',').any(|t| t.trim_ascii().eq_ignore_ascii_case(word.as_bytes()))
            };
            let close = connection("close") || old && !connection("keep-alive");
            return Ok((status, headers, close));
        }
        bail!("net/http: too many 1xx informational responses")
    }

    /// Reads a body, at most `limit` bytes of it. true: It is complete.
    fn body(&mut self, length: &Length, limit: usize, out: &mut Vec<u8>, end: Instant) -> Result<bool> {
        match length {
            Length::Close => {
                while out.len() < limit && (!self.rest().is_empty() || self.fill(end)?) {
                    self.take(limit.saturating_sub(out.len()), out);
                }
                Ok(false)
            }
            Length::Bytes(n) => self.bytes(*n, limit, out, end),
            Length::Chunked => loop {
                let line = self.line(end)?;
                let digits = line.split(';').next().unwrap_or_default().trim();
                let n = match digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    true => {
                        u64::from_str_radix(digits, 16).map_err(|_| err!("invalid byte in chunk length"))?
                    }
                    false => bail!("invalid byte in chunk length"),
                };
                if n == 0 {
                    while !self.line(end)?.is_empty() {}
                    return Ok(true);
                }
                if !self.bytes(n, limit, out, end)? {
                    return Ok(false);
                }
                if !self.line(end)?.is_empty() {
                    bail!("malformed chunked encoding");
                }
            },
        }
    }

    fn take(&mut self, max: usize, out: &mut Vec<u8>) -> usize {
        let part = self.rest();
        let part = part.get(..max).unwrap_or(part);
        let n = part.len();
        out.extend_from_slice(part);
        self.at = self.at.saturating_add(n);
        n
    }

    fn bytes(&mut self, mut n: u64, limit: usize, out: &mut Vec<u8>, end: Instant) -> Result<bool> {
        while n > 0 {
            let room = limit.saturating_sub(out.len());
            if room == 0 {
                return Ok(false);
            }
            if self.rest().is_empty() && !self.fill(end)? {
                bail!("unexpected EOF");
            }
            n = n.saturating_sub(self.take(room.min(usize::try_from(n).unwrap_or(usize::MAX)), out) as u64);
        }
        Ok(true)
    }

    /// A line of the chunked encoding.
    fn line(&mut self, end: Instant) -> Result<String> {
        loop {
            if let Some(i) = self.rest().iter().position(|b| *b == b'\n') {
                let line = String::from_utf8_lossy(self.rest().get(..i).unwrap_or_default().trim_ascii_end())
                    .into_owned();
                self.at = self.at.saturating_add(i).saturating_add(1);
                return Ok(line);
            }
            if self.rest().len() > 4096 {
                bail!("header line too long");
            }
            if !self.fill(end)? {
                bail!("unexpected EOF");
            }
        }
    }
}

/// Status, headers in small letters, and whether the connection ends.
type Head = (u16, Vec<Header>, bool);

#[expect(clippy::needless_pass_by_value, reason = "it stands in map_err")]
fn broken(why: String) -> Error {
    err!("net/http: HTTP/1.x transport connection broken: {why}")
}

enum Length {
    Bytes(u64),
    Chunked,
    Close,
}

/// Looks a name up and tries its addresses in turn.
pub fn dial(host: &str, port: u16, limit: Dur) -> Result<TcpStream> {
    let end = until(limit);
    let left = || end.saturating_duration_since(Instant::now());
    let late = |to: &str| err!("dial tcp {to}: i/o timeout").with_kind(Kind::Timeout);
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        // The system's lookup has no end of its own
        let (tx, rx) = mpsc::sync_channel(1);
        let name = host.to_string();
        std::thread::Builder::new().name("lookup".into()).spawn(move || {
            base::ignore(tx.send((name.as_str(), port).to_socket_addrs().map(Vec::from_iter)));
        })?;
        match rx.recv_timeout(left()) {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => bail!("dial tcp: lookup {host}: no such host"),
            Err(_) => return Err(late(&format!("lookup {host}"))),
        }
    };
    let mut first = None;
    for (a, waiting) in addrs.iter().zip((1..=addrs.len()).rev()) {
        // Each address gets its share of the time, 2 s at least
        let share = left().checked_div(u32::try_from(waiting).unwrap_or(u32::MAX)).unwrap_or_default();
        let time = share.max(std::time::Duration::from_secs(2)).min(left());
        let failed = match TcpStream::connect_timeout(a, time.max(std::time::Duration::from_micros(1))) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == ErrorKind::TimedOut => late(&a.to_string()),
            Err(e) => Error::from(e).context(format!("dial tcp {a}: connect")),
        };
        first.get_or_insert(failed);
    }
    Err(first.unwrap_or_else(|| err!("dial tcp: lookup {host}: no such host")))
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
