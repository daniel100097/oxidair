// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::golden;
use base::text::unhex;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

const FAST: Limits = Limits {
    read_header: Dur::millis(300),
    read: Dur::millis(600),
    write: Dur::secs(8),
    max_header: 8 << 10,
};

/// The handler with which the results were recorded.
fn handler(r: &Request) -> Response {
    match r.path.as_str() {
        "/info" if r.uri.len() > 1000 => {
            Response::new(200).header("Content-Type", "text/plain").body(r.uri.len().to_string())
        }
        "/info" => {
            let ec = r.query("ec");
            Response::new(200).header("Content-Type", "text/plain").body(format!(
                "{}|{}|{}|{}|{}|{}|{}",
                r.method, r.uri, r.path, r.query, r.host, ec, r.has_body
            ))
        }
        "/busy" => Response::error(503, "portal busy").header("Retry-After", "5"),
        "/go" => Response::redirect(r, &r.query("to"))
            .header("Referrer-Policy", "no-referrer")
            .header("Cache-Control", "no-store"),
        "/login" => Response::new(302)
            .header("Location", r.query("to"))
            .header("Cache-Control", "no-cache")
            .header("Content-Type", "text/html")
            .body("<a>Login</a>\n"),
        _ => Response::not_found(),
    }
}

fn started(limits: Limits) -> Server {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    serve(ln, limits, |_, _| Some(((), None)), handler).unwrap()
}

fn connect(s: &Server) -> TcpStream {
    let c = TcpStream::connect(s.addr()).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c
}

/// Everything until the server closes, the date left out.
fn answer(c: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let r = c.read_to_end(&mut out);
    assert!(!r.is_err_and(|e| e.kind() == ErrorKind::WouldBlock), "the server did not close");
    let text = String::from_utf8_lossy(&out).into_owned();
    match text.split_once("Date: ").and_then(|(a, b)| Some((a, b.split_once("\r\n")?.1))) {
        Some((a, b)) => format!("{a}Date: X\r\n{b}"),
        None => text,
    }
}

fn ask(s: &Server, raw: &[u8]) -> String {
    let mut c = connect(s);
    base::ignore(c.write_all(raw));
    answer(&mut c)
}

#[test]
fn golden_like_net_http() {
    let s = started(FAST);
    // All at once: Some of them wait for a time-out
    std::thread::scope(|scope| {
        let runs: Vec<_> = golden::cases("http/server.jsonl")
            .into_iter()
            .map(|c| {
                let s = &s;
                scope.spawn(move || {
                    let got = ask(s, &unhex(c.input.as_str().unwrap()).unwrap());
                    (got != c.output.as_str().unwrap())
                        .then(|| format!("{}:\n got {got:?}\nwant {}", c.name, c.output))
                })
            })
            .collect();
        let wrong: Vec<String> = runs.into_iter().filter_map(|r| r.join().unwrap()).collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    });
}

/// A request cut or changed at every byte, all in one go and byte for byte.
#[test]
fn hostile_requests() {
    let good = b"POST /info?ec=%41&x HTTP/1.1\r\nHost: portal.test\r\nExpect: 100-continue\r\nContent-Length: 1\r\nA: b\r\n c\r\n\r\nx";
    let s = started(FAST);
    let mut raws: Vec<Vec<u8>> = (0..=good.len()).map(|i| good[..i].to_vec()).collect();
    for i in 0..good.len() {
        for b in [0u8, b'\r', b'\n', b' ', b':', b'%', b'/', 0x7f, 0xff] {
            let mut r = good.to_vec();
            r[i] = b;
            raws.push(r.clone());
            r.insert(i, b);
            raws.push(r);
        }
    }
    // First the parser alone, with all of them
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = Arc::new(TcpStream::connect(ln.local_addr().unwrap()).unwrap());
    let conn = Conn { sock, closed: Arc::default() };
    let a = s.addr();
    for r in &raws {
        if let Ok(p) = parse(r, Client { peer: a, sender: None }, a, conn.clone()) {
            let resp = handler(&p.req);
            assert!(!resp.headers.iter().any(|(n, _)| n.is_empty()));
        }
    }
    // Then some over a connection
    let some: Vec<&Vec<u8>> = raws.iter().step_by(17).collect();
    std::thread::scope(|scope| {
        for part in some.chunks(some.len().div_ceil(32)) {
            let s = &s;
            scope.spawn(move || {
                for r in part {
                    let got = ask(s, r);
                    assert!(got.is_empty() || got.starts_with("HTTP/1."), "{got:?}");
                }
            });
        }
    });
    assert!(ask(&s, b"GET /info HTTP/1.1\r\nHost: a\r\n\r\n").ends_with("|a||false"));
}

#[test]
fn slow_clients_lose_their_slot() {
    let s = started(FAST);
    let start = Instant::now();
    let mut c = connect(&s);
    // One byte at a time does not buy more time
    let sender = c.try_clone().unwrap();
    let t = std::thread::spawn(move || {
        for b in b"GET /info HTTP/1.1\r\nHost: portal.test\r\n".iter().cycle() {
            if (&sender).write_all(&[*b]).is_err() || start.elapsed() > Duration::from_secs(5) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    base::ignore(answer(&mut c));
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    drop(c);
    t.join().unwrap();
    // A client that does not read its answer
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let limits = Limits { write: Dur::millis(300), ..FAST };
    let s = serve(
        ln,
        limits,
        move |_, _| Some((Slot(tx.clone()), None)),
        |_| Response::new(200).body(vec![b'x'; 64 << 20]),
    )
    .unwrap();
    let mut c = connect(&s);
    c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    rx.recv_timeout(Duration::from_secs(5)).expect("the slot is free again");
}

struct Slot(std::sync::mpsc::Sender<()>);
impl Drop for Slot {
    fn drop(&mut self) {
        base::ignore(self.0.send(()));
    }
}

#[test]
fn refused_connections_are_closed_unread() {
    let asked = Arc::new(AtomicUsize::new(0));
    let n = asked.clone();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let admit = move |c: &TcpStream, peer: SocketAddr| {
        assert!(peer.ip().is_loopback() && c.peer_addr().unwrap() == peer);
        (n.fetch_add(1, Ordering::SeqCst) != 0).then_some(((), None))
    };
    let s = serve(ln, FAST, admit, handler).unwrap();
    assert_eq!(answer(&mut connect(&s)), "");
    assert!(ask(&s, b"GET /busy HTTP/1.1\r\nHost: a\r\n\r\n").starts_with("HTTP/1.1 503 "));
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// Who sees the end of a connection finds its slot free.
#[test]
fn slot_is_free_before_the_end() {
    struct Slow(Arc<AtomicBool>);
    impl Drop for Slow {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(100));
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let free = Arc::new(AtomicBool::new(false));
    let slot = free.clone();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = serve(ln, FAST, move |_, _| Some((Slow(slot.clone()), None)), handler).unwrap();
    assert_eq!(answer(&mut connect(&s)), "", "a silent client");
    assert!(free.load(Ordering::SeqCst));
}

/// The handler knows the client that `admit` found.
#[test]
fn sender_reaches_the_handler() {
    for mac in [None, Some("02:00:00:00:00:03".to_string())] {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let (found, want) = (mac.clone(), format!("\r\n\r\n{mac:?}"));
        let admit = move |_: &TcpStream, _| Some(((), found.clone()));
        let s = serve(ln, FAST, admit, |r| Response::new(200).body(format!("{:?}", r.sender))).unwrap();
        let got = ask(&s, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(got.ends_with(&want), "{got}");
    }
}

/// A login that waits for the main loop may hold the connection. The client
/// gets the end of its answer all the same.
#[test]
fn a_held_connection_ends() {
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    let keep = move |r: &Request| {
        tx.lock().unwrap().send(r.conn.clone()).unwrap();
        Response::error(503, "portal busy")
    };
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let s = serve(ln, FAST, |_, _| Some(((), None)), keep).unwrap();
    for raw in
        ["GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx"]
    {
        let start = Instant::now();
        assert!(ask(&s, raw.as_bytes()).ends_with("portal busy\n"));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(rx.recv().unwrap().gone());
    }
}

#[test]
fn close_frees_the_port_and_ends_connections() {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    // Says whether the client is gone, at the start and at the end
    let wait = move |r: &Request| {
        base::ignore(tx.lock().unwrap().send(r.conn.gone()));
        let start = Instant::now();
        while !r.conn.gone() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        base::ignore(tx.lock().unwrap().send(r.conn.gone()));
        Response::new(200)
    };
    let gone = || rx.recv_timeout(Duration::from_secs(10));
    let mut s = serve(ln, FAST, |_, _| Some(((), None)), wait).unwrap();
    let addr = s.addr();
    // The client hangs up while the handler works
    let mut c = connect(&s);
    c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert_eq!(gone(), Ok(false));
    drop(c);
    assert_eq!(gone(), Ok(true));
    // The server is closed while one works and one is silent
    let mut busy = connect(&s);
    busy.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut idle = connect(&s);
    assert_eq!(gone(), Ok(false));
    std::thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    s.close();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(gone(), Ok(true));
    assert_eq!((answer(&mut busy), answer(&mut idle)), (String::new(), String::new()));
    s.close();
    let again = serve(TcpListener::bind(addr).unwrap(), FAST, |_, _| Some(((), None)), handler).unwrap();
    assert!(ask(&again, b"GET /info HTTP/1.0\r\n\r\n").starts_with("HTTP/1.0 200 OK"));
}
