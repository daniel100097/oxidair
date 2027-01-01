// SPDX-License-Identifier: GPL-2.0-or-later

//! The server of the guest portal: one request per connection, a body is never
//! read. Each connection has a thread, and `admit` decides how many there are.

use crate::head::{self, token};
use crate::io::{until, waiting, Timed, Waiting};
use crate::url;
use base::{clock, log, Dur, Url};
use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub read_header: Dur,
    pub read: Dur,
    pub write: Dur,
    pub max_header: usize,
}

/// What a request may have above the limit of its headers.
const SLOP: usize = 4096;
/// The handler opens a cookie and formats some text.
const STACK: usize = 256 << 10;
/// How long and how much the server reads on after its answer to a client that
/// still sends: Closing at once would make the answer get lost.
const LINGER: Dur = Dur::millis(500);
const LINGER_BYTES: usize = 256 << 10;

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// As sent.
    pub uri: String,
    /// Decoded.
    pub path: String,
    /// As sent.
    pub query: String,
    pub host: String,
    /// Content-Length is not 0, or there is a Transfer-Encoding.
    pub has_body: bool,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    /// The MAC of the client, if `admit` found it.
    pub sender: Option<String>,
    pub conn: Conn,
    url: Url,
    http11: bool,
}

impl Request {
    /// The first value of `name` in the query, "" without one.
    pub fn query(&self, name: &str) -> String {
        url::query_get(&self.query, name)
    }
}

/// The connection of a request.
#[derive(Clone, Debug)]
pub struct Conn {
    sock: Arc<TcpStream>,
    closed: Arc<AtomicBool>,
}

impl Conn {
    pub fn stream(&self) -> &TcpStream {
        &self.sock
    }
    /// The client hung up or the server was closed: Nobody waits for the
    /// answer any more.
    pub fn gone(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || waiting(&self.sock) == Waiting::Closed
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16) -> Response {
        Response { status, ..Response::default() }
    }
    /// Sets a header, also one that is there already.
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.retain(|(n, _)| *n != name);
        self.headers.push((name, value.into()));
        self
    }
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Response {
        self.body = body.into();
        self
    }
    /// An error as plain text.
    pub fn error(status: u16, text: &str) -> Response {
        Response::new(status)
            .header("Content-Type", "text/plain; charset=utf-8")
            .header("X-Content-Type-Options", "nosniff")
            .body(format!("{text}\n"))
    }
    pub fn not_found() -> Response {
        Response::error(404, "404 page not found")
    }
    /// A redirect with status 302.
    pub fn redirect(req: &Request, to: &str) -> Response {
        let mut to = to.to_string();
        if Url::parse(&to).is_ok_and(|u| u.scheme.is_empty() && u.host.is_empty()) {
            to = absolute(&req.url, &to);
        }
        let mut location = String::with_capacity(to.len());
        for c in to.chars() {
            let mut b = [0; 4];
            match c.is_ascii() {
                true => location.push(c),
                false => {
                    for b in c.encode_utf8(&mut b).bytes() {
                        base::ignore(write!(location, "%{b:02x}"));
                    }
                }
            }
        }
        let r = Response::new(302).header("Location", location);
        match req.method.as_str() {
            "GET" => r
                .header("Content-Type", "text/html; charset=utf-8")
                .body(format!("<a href=\"{}\">Found</a>.\n\n", escape_html(&to))),
            "HEAD" => r.header("Content-Type", "text/html; charset=utf-8"),
            _ => r,
        }
    }
}

/// A link without a host, seen from the page of the request.
fn absolute(page: &Url, to: &str) -> String {
    let old = match page.path.as_str() {
        "" => "/",
        p => p,
    };
    let full = match to.starts_with('/') {
        true => to.to_string(),
        false => format!("{}{to}", old.rfind('/').and_then(|i| old.get(..=i)).unwrap_or_default()),
    };
    let (path, query) = full.split_at_checked(full.find('?').unwrap_or(full.len())).unwrap_or((&full, ""));
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => _ = parts.pop(),
            p => parts.push(p),
        }
    }
    let slash = if path.ends_with('/') && !parts.is_empty() { "/" } else { "" };
    format!("/{}{slash}{query}", parts.join("/"))
}

/// Text for a page, also inside of an attribute in quotes.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;
type Conns = Mutex<Vec<(u64, Arc<TcpStream>)>>;

/// A running server. It ends with `close` or when it is dropped.
pub struct Server {
    addr: SocketAddr,
    closed: Arc<AtomicBool>,
    conns: Arc<Conns>,
    listener: Option<TcpStream>,
    accepts: Option<JoinHandle<()>>,
}

/// Who is at the other end: its address, and its MAC if known.
struct Client {
    peer: SocketAddr,
    sender: Option<String>,
}

/// Serves `ln`. `admit` is asked before anything is read or a thread is
/// started. Its first value is dropped when the connection ends, its second one
/// is `Request::sender`.
pub fn serve<G: Send + 'static>(
    ln: TcpListener,
    limits: Limits,
    mut admit: impl FnMut(&TcpStream, SocketAddr) -> Option<(G, Option<String>)> + Send + 'static,
    handler: impl Fn(&Request) -> Response + Send + Sync + 'static,
) -> base::Result<Server> {
    let boxed = move |c: &TcpStream, a: SocketAddr| {
        let (guard, sender) = admit(c, a)?;
        let guard: Box<dyn Send> = Box::new(guard);
        Some((guard, sender))
    };
    start(ln, limits, Box::new(boxed), Arc::new(handler))
}

type Admit = Box<dyn FnMut(&TcpStream, SocketAddr) -> Option<(Box<dyn Send>, Option<String>)> + Send>;

fn start(ln: TcpListener, limits: Limits, admit: Admit, handler: Arc<Handler>) -> base::Result<Server> {
    let addr = ln.local_addr()?;
    // The standard library shuts down streams only, the system any socket.
    let listener = TcpStream::from(OwnedFd::from(ln.try_clone()?));
    let closed = Arc::new(AtomicBool::new(false));
    let conns = Arc::new(Conns::default());
    let accept = Accept { ln, limits, admit, handler, closed: closed.clone(), conns: conns.clone() };
    let accepts =
        std::thread::Builder::new().name("portal".into()).stack_size(STACK).spawn(move || accept.run())?;
    Ok(Server { addr, closed, conns, listener: Some(listener), accepts: Some(accepts) })
}

impl Server {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    /// Frees the port and ends all connections. Handlers that still run see
    /// `Conn::gone`.
    pub fn close(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Some(l) = self.listener.take() {
            base::ignore(l.shutdown(Shutdown::Both)); // wakes accept
        }
        if let Some(t) = self.accepts.take() {
            base::ignore(t.join());
        }
        for (_, c) in lock(&self.conns).drain(..) {
            base::ignore(c.shutdown(Shutdown::Both));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.close();
    }
}

fn lock(c: &Conns) -> std::sync::MutexGuard<'_, Vec<(u64, Arc<TcpStream>)>> {
    c.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Accept {
    ln: TcpListener,
    limits: Limits,
    admit: Admit,
    handler: Arc<Handler>,
    closed: Arc<AtomicBool>,
    conns: Arc<Conns>,
}

impl Accept {
    fn run(mut self) {
        let mut wait = Dur::ZERO;
        for id in 0.. {
            let got = self.ln.accept();
            if self.closed.load(Ordering::SeqCst) {
                return;
            }
            match got {
                Ok((sock, peer)) => {
                    wait = Dur::ZERO;
                    if let Some((guard, sender)) = (self.admit)(&sock, peer) {
                        self.connection(id, sock, Client { peer, sender }, guard);
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => {}
                Err(e) => {
                    // No file descriptors or memory for now
                    wait = (wait * 2).max(Dur::millis(5)).min(clock::SECOND);
                    log!("PORTAL: accept: {}; retrying in {wait}", base::Error::from(e));
                    std::thread::sleep(wait.std());
                }
            }
        }
    }

    fn connection(&self, id: u64, sock: TcpStream, from: Client, guard: Box<dyn Send>) {
        let sock = Arc::new(sock);
        lock(&self.conns).push((id, sock.clone()));
        let conn = Conn { sock, closed: self.closed.clone() };
        let (limits, handler, conns) = (self.limits, self.handler.clone(), self.conns.clone());
        let done = Done { id, conns, guard: Some(guard) };
        // Without a thread both are dropped, which closes the connection.
        base::ignore(std::thread::Builder::new().name("portal".into()).stack_size(STACK).spawn(move || {
            let _done = done;
            serve_conn(conn, from, limits, &*handler);
        }));
    }
}

/// Frees the slot of a connection and ends it, in this order: A client that
/// comes back at once finds the slot free. The socket is shut here, as somebody can
/// still hold a `Conn` of it.
struct Done {
    id: u64,
    conns: Arc<Conns>,
    guard: Option<Box<dyn Send>>,
}

impl Drop for Done {
    fn drop(&mut self) {
        drop(self.guard.take());
        let mut conns = lock(&self.conns);
        if let Some(i) = conns.iter().position(|(id, _)| *id == self.id) {
            base::ignore(conns.swap_remove(i).1.shutdown(Shutdown::Both));
        }
    }
}

fn serve_conn(conn: Conn, from: Client, limits: Limits, handler: &Handler) {
    let Ok(local) = conn.sock.local_addr() else { return };
    let sock = conn.sock.clone();
    base::ignore(sock.set_nodelay(true));
    let header_end = until(limits.read_header.min(limits.read));
    let (head, more) = match read_head(&sock, header_end, limits.max_header.saturating_add(SLOP)) {
        Ok(h) => h,
        Err(refused) => {
            if let Some(r) = refused {
                refuse(&sock, until(limits.write), &r);
            }
            return;
        }
    };
    let end = until(limits.write);
    let mut req = match parse(&head, from, local, conn) {
        Ok(r) => r,
        Err(r) => return refuse(&sock, end, &r),
    };
    drop(head);
    let resp = match std::mem::take(&mut req.expect) {
        true => Response::new(417),
        false => handler(&req.req),
    };
    // The answer of a handler that saw the end of the server goes nowhere
    if req.req.conn.closed.load(Ordering::SeqCst) {
        return;
    }
    if write_response(&sock, end, &req.req, resp).is_ok()
        && (more || req.req.has_body || waiting(&sock) == Waiting::Data)
    {
        linger(&sock);
    }
}

fn linger(sock: &TcpStream) {
    if sock.shutdown(Shutdown::Write).is_err() {
        return;
    }
    let mut from = Timed { sock, until: until(LINGER) };
    let mut buf = [0; 4096];
    let mut left = LINGER_BYTES;
    while let Ok(n @ 1..) = from.read(&mut buf) {
        left = left.saturating_sub(n);
        if left == 0 {
            return;
        }
    }
}

/// An answer to what is no request: the status line and the text.
struct Refused {
    line: &'static str,
    text: &'static str,
}

const BAD: Refused = Refused { line: "400 Bad Request", text: "400 Bad Request" };
const TOO_LARGE: Refused =
    Refused { line: "431 Request Header Fields Too Large", text: "431 Request Header Fields Too Large" };
const NO_HOST: Refused = Refused {
    line: "400 Bad Request: missing required Host header",
    text: "400 Bad Request: missing required Host header",
};
const BAD_HOST: Refused = Refused {
    line: "400 Bad Request: malformed Host header",
    text: "400 Bad Request: malformed Host header",
};
const BAD_NAME: Refused =
    Refused { line: "400 Bad Request: invalid header name", text: "400 Bad Request: invalid header name" };
const BAD_VERSION: Refused = Refused {
    line: "505 HTTP Version Not Supported: unsupported protocol version",
    text: "505 HTTP Version Not Supported: unsupported protocol version",
};
const BAD_ENCODING: Refused = Refused { line: "501 Not Implemented", text: "Unsupported transfer encoding" };

fn refuse(sock: &TcpStream, end: Instant, r: &Refused) {
    let msg = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n{}",
        r.line, r.text
    );
    if (Timed { sock, until: end }).write_all(msg.as_bytes()).is_ok() {
        linger(sock);
    }
}

/// Reads until the empty line after the headers. The second value: The client
/// sent more than that. `Err(None)`: It sent no request at all.
fn read_head(sock: &TcpStream, end: Instant, max: usize) -> Result<(Vec<u8>, bool), Option<Refused>> {
    let mut from = Timed { sock, until: end };
    let mut head: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0; 1024];
    let mut lines = 0; // where the last line that is not complete starts
    let mut first = true;
    loop {
        let n = match from.read(&mut chunk) {
            Ok(n @ 1..) => n,
            // A line that never ends is no request, silence is no error
            _ if first && !head.is_empty() => return Err(Some(BAD)),
            _ => return Err(None),
        };
        head.extend_from_slice(chunk.get(..n).unwrap_or_default());
        while let Some(line) = head.get(lines..).and_then(|r| r.split_inclusive(|b| *b == b'\n').next()) {
            let Some(text) = line.strip_suffix(b"\n") else { break };
            let after = lines.saturating_add(line.len());
            if after > max {
                break;
            }
            if first {
                // Something else than HTTP gets its answer without a wait
                request_line(text).map_err(Some)?;
                first = false;
            } else if text.is_empty() || text == b"\r" {
                let more = head.len() > after;
                head.truncate(after);
                return Ok((head, more));
            }
            lines = after;
        }
        if head.len() >= max {
            return Err(Some(TOO_LARGE));
        }
    }
}

struct Line {
    method: String,
    uri: String,
    http11: bool,
    /// The start of HTTP/2, which counts as a request.
    http2: bool,
    url: Url,
}

fn request_line(line: &[u8]) -> Result<Line, Refused> {
    let line = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line));
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(uri), Some(proto)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(BAD);
    };
    if method.is_empty() || !method.bytes().all(token) {
        return Err(BAD);
    }
    let [b'H', b'T', b'T', b'P', b'/', major @ b'0'..=b'9', b'.', minor @ b'0'..=b'9'] = proto.as_bytes()
    else {
        return Err(BAD);
    };
    let authority = method == "CONNECT" && !uri.starts_with('/');
    let url = match authority {
        true => url::parse_target(&format!("http://{uri}")),
        false => url::parse_target(uri),
    };
    let Ok(url) = url else { return Err(BAD) };
    let http2 = method == "PRI" && uri == "*" && proto == "HTTP/2.0";
    if *major != b'1' && !http2 {
        return Err(BAD_VERSION);
    }
    Ok(Line { method: method.into(), uri: uri.into(), http11: http2 || *minor > b'0', http2, url })
}

struct Parsed {
    req: Request,
    /// The client waits for something else than 100-continue.
    expect: bool,
}

fn parse(head: &[u8], from: Client, local: SocketAddr, conn: Conn) -> Result<Parsed, Refused> {
    let (first, headers) = head::split(head);
    let line = request_line(first)?;
    let headers = headers.map_err(|_| BAD)?;
    let all = |name: &str| head::all(&headers, name);

    let http11 = line.http11;
    let hosts = all("host");
    if hosts.len() > 1 {
        return Err(BAD);
    }
    let mut has_body = false;
    match all("transfer-encoding").as_slice() {
        [] => {}
        _ if !http11 => {}
        [one] if one.eq_ignore_ascii_case(b"chunked") => has_body = true,
        _ => return Err(BAD_ENCODING),
    }
    has_body |= head::content_length(&headers).map_err(|_| BAD)?.is_some_and(|n| n > 0);
    if http11 && hosts.is_empty() && line.method != "CONNECT" && !line.http2 {
        return Err(NO_HOST);
    }
    let host = hosts.first().copied().unwrap_or_default();
    if !host.iter().all(|b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~@".contains(b)) {
        return Err(BAD_HOST);
    }
    if headers.iter().any(|(n, _)| n.contains(' ')) {
        return Err(BAD_NAME);
    }
    // A target with a host of its own counts more than the header
    let host = match line.url.host.as_str() {
        "" => String::from_utf8_lossy(host).into_owned(),
        h => h.to_string(),
    };
    let expect = all("expect").first().is_some_and(|e| !e.is_empty() && !has_token(e, "100-continue"));
    let url = line.url;
    let req = Request {
        method: line.method,
        uri: line.uri,
        path: url::decode(&url.path, false).unwrap_or_default(),
        query: url.query.clone().unwrap_or_default(),
        host,
        has_body,
        peer: from.peer,
        local,
        sender: from.sender,
        conn,
        url,
        http11,
    };
    Ok(Parsed { req, expect })
}

fn has_token(value: &[u8], token: &str) -> bool {
    value.split(|b| matches!(b, b' ' | b',' | b'\t')).any(|t| t.eq_ignore_ascii_case(token.as_bytes()))
}

fn write_response(sock: &TcpStream, end: Instant, req: &Request, resp: Response) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.{} {} {}\r\n", u8::from(req.http11), resp.status, status_text(resp.status));
    let mut headers = resp.headers;
    headers.sort_by_key(|(n, _)| *n);
    for (name, value) in &headers {
        // A value must not start a header of its own
        let value = value.replace(['\r', '\n'], " ");
        base::ignore(write!(out, "{name}: {}\r\n", value.trim_matches([' ', '\t'])));
    }
    out.push_str(&clock::now().utc("Date: %a, %d %b %Y %H:%M:%S GMT\r\n"));
    let head = req.method == "HEAD";
    if !head || !resp.body.is_empty() {
        base::ignore(write!(out, "Content-Length: {}\r\n", resp.body.len()));
    }
    if req.http11 {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    if !head {
        out.extend(resp.body);
    }
    Timed { sock, until: end }.write_all(&out)
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        414 => "Request URI Too Long",
        417 => "Expectation Failed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "robust_tests.rs"]
mod robust_tests;
