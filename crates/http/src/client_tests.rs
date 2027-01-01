// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::clock::SECOND;
use base::golden;
use base::json::json;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn client(limit: Dur) -> Client {
    Client::new(limit, Box::new(dial), Roots::system())
}

/// One request with its body.
fn read_request(c: &mut TcpStream) -> Option<(String, Vec<Header>, String)> {
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut b = Vec::new();
    loop {
        if let Some(n) = head::len(&b) {
            let (line, headers) = head::split(&b[..n]);
            let headers = headers.unwrap();
            let body = head::content_length(&headers).unwrap().unwrap_or(0);
            let want = n.saturating_add(usize::try_from(body).unwrap());
            if b.len() >= want {
                return Some((
                    String::from_utf8_lossy(line).into(),
                    headers,
                    String::from_utf8_lossy(&b[n..want]).into(),
                ));
            }
        }
        let mut chunk = [0; 1024];
        match c.read(&mut chunk) {
            Ok(n @ 1..) => b.extend(&chunk[..n]),
            _ => return None,
        }
    }
}

fn header(h: &[Header], name: &str) -> String {
    head::all(h, name).first().map_or_else(String::new, |v| String::from_utf8_lossy(v).into())
}

#[test]
fn golden_like_net_http() {
    for c in golden::cases("http/client.jsonl") {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap().to_string();
        let replies: Vec<String> =
            c.input.as_array().unwrap().iter().map(|r| r.as_str().unwrap().into()).collect();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (seen, at) = (requests.clone(), addr.clone());
        std::thread::spawn(move || {
            for reply in replies {
                let Ok((mut s, _)) = ln.accept() else { return };
                if let Some((line, h, body)) = read_request(&mut s) {
                    let line = line.trim_end_matches(" HTTP/1.1");
                    let referer = header(&h, "referer").replace(&at, "ADDR");
                    let (kind, auth) = (header(&h, "content-type"), header(&h, "authorization"));
                    seen.lock().unwrap().push(format!("{line}|{kind}|{auth}|{referer}|{body}"));
                }
                base::ignore(s.write_all(reply.as_bytes()));
            }
        });
        let url = format!("http://user:p%40w@{addr}/a/inform?q");
        let r = client(SECOND * 5).post(&url, &[("Content-Type", "application/x-binary")], b"body", 20);
        let (r, error) = match r {
            Ok(r) => (r, String::new()),
            Err(e) => (Reply::default(), e.to_string().replace(&addr, "ADDR")),
        };
        let body_error = r.body_err.map_or_else(String::new, |e| e.to_string());
        let got = json!({"requests": *requests.lock().unwrap(), "status": r.status, "error": error,
            "body": String::from_utf8_lossy(&r.body), "body_error": body_error});
        assert_eq!(got, c.output, "{}", c.name);
    }
}

/// The number of the connection and the Host header of each request.
type Seen = Arc<Mutex<Vec<(i32, String)>>>;

/// A server for more than one request on a connection. It counts connections.
fn keeping(reply: &'static str, per_connection: usize) -> (SocketAddr, Seen) {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let seen = hosts.clone();
    std::thread::spawn(move || {
        for n in 1.. {
            let Ok((mut s, _)) = ln.accept() else { return };
            for _ in 0..per_connection {
                let Some((_, h, _)) = read_request(&mut s) else { break };
                seen.lock().unwrap().push((n, header(&h, "host")));
                base::ignore(s.write_all(reply.as_bytes()));
            }
        }
    });
    (addr, hosts)
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

#[test]
fn keeps_the_connection() {
    let (addr, seen) = keeping(OK, 2);
    let c = client(SECOND * 5);
    for _ in 0..5 {
        assert_eq!(c.post(&format!("http://{addr}/"), &[], b"x", 100).unwrap().body, b"ok");
        // The server closes after two, which has to be here before the next
        std::thread::sleep(Duration::from_millis(20));
    }
    let connections: Vec<String> = seen.lock().unwrap().iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(connections, ["1", "1", "2", "2", "3"]);
    // Not after an answer that says so, or that was not read to its end
    for reply in [
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nokok",
    ] {
        let (addr, seen) = keeping(reply, 1);
        let c = client(SECOND * 5);
        for _ in 0..2 {
            assert_eq!(c.get(&format!("http://{addr}/"), &[], 2).unwrap().body, b"ok");
        }
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}

/// The inform goes to the address learned at adoption, and still asks for the
/// host in its URL (inform::dial_context).
#[test]
fn host_header_with_another_address() {
    let (addr, seen) = keeping(OK, 9);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let names = asked.clone();
    let to = move |host: &str, port: u16, limit: Dur| {
        names.lock().unwrap().push(format!("{host} {port}"));
        dial("127.0.0.1", addr.port(), limit)
    };
    let c = Client::new(SECOND * 5, Box::new(to), Roots::system());
    for url in [
        "http://controller.test:8080/inform",
        "http://controller.test/inform",
        "http://[fe80::1%25br-lan]:8080/inform",
    ] {
        assert_eq!(c.post(url, &[], b"", 10).unwrap().status, 200);
    }
    assert_eq!(*asked.lock().unwrap(), ["controller.test 8080", "controller.test 80", "fe80::1%br-lan 8080"]);
    let hosts: Vec<String> = seen.lock().unwrap().iter().map(|(_, h)| h.clone()).collect();
    assert_eq!(hosts, ["controller.test:8080", "controller.test", "[fe80::1]:8080"]);
}

#[test]
fn one_time_for_everything() {
    // Silence, a slow drip in the headers, one in the body
    for (first, drip) in [
        ("", ""),
        ("HTTP/1.1 200 OK\r\n", "A: b\r\n"),
        ("HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n", "x"),
    ] {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = ln.accept().unwrap();
            base::ignore(s.write_all(first.as_bytes()));
            while s.write_all(drip.as_bytes()).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
                if drip.is_empty() {
                    std::thread::sleep(Duration::from_secs(2));
                    return;
                }
            }
        });
        let start = Instant::now();
        let r = client(Dur::millis(300)).get(&format!("http://{addr}/"), &[], 1 << 20);
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        match r {
            Err(e) => {
                assert!(drip != "x" && e.kind == Kind::Timeout);
                assert_eq!(e.to_string(), format!("Get \"http://{addr}/\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"));
            }
            Ok(r) => {
                assert!(drip == "x" && !r.body.is_empty());
                assert_eq!(
                    r.body_err.unwrap().to_string(),
                    "context deadline exceeded (Client.Timeout or context cancellation while reading body)"
                );
            }
        }
    }
}

#[test]
fn refused_and_wrong() {
    let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let c = client(SECOND);
    let say = |url: &str| c.get(url, &[], 10).unwrap_err().to_string();
    assert_eq!(
        say(&format!("http://{addr}/")),
        format!("Get \"http://{addr}/\": dial tcp {addr}: connect: connection refused")
    );
    assert_eq!(say("http:///x"), "Get \"http:///x\": http: no Host in request URL");
    assert_eq!(say("ftp://a.test/"), "Get \"ftp://a.test/\": unsupported protocol scheme \"ftp\"");
    assert!(say("http://a.test:99999/").contains("invalid port"));
    let e = c.get(&format!("http://{addr}/"), &[("X-API-KEY", "a\r\nB: c")], 10).unwrap_err();
    assert!(e.to_string().ends_with("net/http: invalid header field value for \"X-API-KEY\""));
}

/// An answer cut and changed at every byte.
#[test]
fn hostile_answers() {
    let good = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nA: b\r\n\r\n3;x\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nT: x\r\n\r\n";
    let mut raws: Vec<Vec<u8>> = (0..good.len()).map(|i| good[..i].to_vec()).collect();
    for i in 0..good.len() {
        for b in [0u8, b'\n', b' ', b':', b'f', b'-', 0xff] {
            let mut r = good.to_vec();
            r[i] = b;
            raws.push(r);
        }
    }
    let n = raws.len();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    std::thread::spawn(move || {
        for r in raws {
            let (mut s, _) = ln.accept().unwrap();
            read_request(&mut s);
            base::ignore(s.write_all(&r));
        }
    });
    let c = client(SECOND * 5);
    for _ in 0..n {
        *c.slot() = None;
        if let Ok(r) = c.get(&format!("http://{addr}/"), &[], 12) {
            assert!(r.body.len() <= 12);
        }
    }
}

#[test]
fn over_tls() {
    let case = golden::cases("http/tls.jsonl").remove(0);
    let text = |k: &str| case.input[k].as_str().unwrap().to_string();
    let addr = tls::tests::server(&text("chain"), &text("key"), OK);
    let roots = Roots::from_pem(text("roots").as_bytes()).unwrap();
    let to = move |_: &str, _: u16, limit: Dur| dial("127.0.0.1", addr.port(), limit);
    let c = Client::new(SECOND * 5, Box::new(to), roots);
    // The server takes one connection: The second request has to use it again
    for _ in 0..2 {
        let r = c.post("https://controller.test:8443/inform", &[], &[b'x'; 3000], 100).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A server that never stops to send records without data must not hold the
/// next request.
#[test]
fn endless_records() {
    let case = golden::cases("http/tls.jsonl").remove(0);
    let text = |k: &str| case.input[k].as_str().unwrap().to_string();
    let addr = tls::tests::server(&text("chain"), &text("key"), OK);
    let roots = Roots::from_pem(text("roots").as_bytes()).unwrap();
    let sock = dial("127.0.0.1", addr.port(), SECOND).unwrap();
    let tls = tls::connect(&sock, "controller.test", &roots, until(SECOND * 5)).unwrap();
    // Only what the peer sends counts here: a pair of sockets whose other end
    // writes the headers of empty records as fast as it can
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    let (mut from, _) = ln.accept().unwrap();
    std::thread::spawn(move || while from.write_all(&[20, 3, 3, 0, 1, 1]).is_ok() {});
    let key = (true, "controller.test".to_string(), 443);
    let mut c = Conn {
        key,
        ends: String::new(),
        sock,
        tls: Some(Box::new(tls)),
        keep: true,
        since: Instant::now(),
        buf: Vec::new(),
        at: 0,
    };
    std::thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    assert!(!c.quiet());
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
}
