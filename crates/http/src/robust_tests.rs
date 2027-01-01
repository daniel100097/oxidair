// SPDX-License-Identifier: GPL-2.0-or-later

//! Damaged requests and answers over real connections, and the parsers alone.

use super::*;
use base::ignore;
use base::robust::{each, golden, parts, text, unhex, Counting, Parts, Target};

#[global_allocator]
static COUNTING: Counting = Counting;

/// Both ends of a connection. What `data` has is there already, and no more comes.
fn sent(data: &[u8]) -> (TcpStream, TcpStream) {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut far = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    let near = ln.accept().unwrap().0;
    far.write_all(data.get(..32 << 10).unwrap_or(data)).unwrap(); // the system keeps as much
    far.shutdown(Shutdown::Write).unwrap();
    (near, far)
}

fn requests() -> Vec<Parts> {
    unhex(golden("http/server.jsonl", &[]), 0)
}

fn answers() -> Vec<Parts> {
    let mut seeds: Vec<Parts> = base::golden::cases("http/client.jsonl")
        .into_iter()
        .map(|c| parts(c.input.as_array().unwrap().iter().filter_map(|s| s.as_str())))
        .collect();
    seeds.push(parts([
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n0\r\nA: b\r\n\r\n",
    ]));
    seeds.push(parts(["HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\nbody"]));
    seeds
}

#[test]
fn robust_server() {
    let limits =
        Limits { read_header: Dur::secs(5), read: Dur::secs(5), write: Dur::secs(5), max_header: 8 << 10 };
    let handler = |r: &Request| {
        let query = r.query("ec");
        match r.path.len() % 3 {
            0 => Response::redirect(r, &query),
            1 => Response::redirect(r, &r.uri),
            _ => Response::new(200).header("X-Query", query).body(format!("{r:?}")),
        }
    };
    Target::new("http::server", requests()).run(|p| {
        let (near, mut far) = sent(&p[0]);
        let peer = near.peer_addr().unwrap();
        let conn = Conn { sock: Arc::new(near), closed: Arc::new(AtomicBool::new(false)) };
        serve_conn(conn, Client { peer, sender: None }, limits, &handler);
        let mut answer = Vec::new();
        ignore(far.read_to_end(&mut answer));
        assert!(answer.is_empty() || answer.starts_with(b"HTTP/1."), "no answer: {answer:?}");
    });
}

#[test]
fn robust_client() {
    Target::new("http::client", answers()).sequence().run(|p| {
        // One connection for each answer. A redirect after the last one gets none.
        let rest = Arc::new(Mutex::new((Vec::from(p).into_iter(), Vec::new())));
        let dial = move |_: &str, _: u16, _: Dur| {
            let mut rest = rest.lock().unwrap();
            let (near, far) = sent(&rest.0.next().ok_or_else(|| base::err!("no more"))?);
            rest.1.push(far);
            Ok(near)
        };
        let c = crate::Client::new(Dur::secs(5), Box::new(dial), crate::Roots::system());
        for limit in [100, 1 << 20] {
            let r =
                c.post("http://user:p%40w@192.0.2.1/a/inform?q", &[("Content-Type", "x")], b"body", limit);
            assert!(r.map_or(0, |r| r.body.len()) <= limit);
            ignore(c.get("http://192.0.2.1/", &[], limit));
        }
    });
}

#[test]
fn robust_heads_and_urls() {
    let mut seeds = requests();
    seeds.extend(answers().into_iter().flatten().map(|p| vec![p]));
    Target::new("http::head", seeds).run(|p| {
        let len = head::len(&p[0]).unwrap_or(p[0].len());
        let (first, headers) = head::split(&p[0][..len]);
        ignore(request_line(first));
        if let Ok(h) = headers {
            ignore((head::content_length(&h), head::all(&h, "host")));
        }
    });
    let base = Url::parse("http://user:pw@192.0.2.1:8080/a/b/../inform?x=1#f").unwrap();
    let mut seeds = golden("http/url.jsonl", &[]);
    seeds.extend(each([
        "/redirect?ec=a%41+b&url=http://[fe80::1%25br-lan]:80/../x;y=1",
        "a/./../b/?ec=1&&ec=%zz",
    ]));
    Target::new("http::url", seeds).run(|p| {
        let s = text(p, 0);
        ignore((url::decode(&s, true), url::query_get(&s, "ec"), absolute(&base, &s), escape_html(&s)));
        if let Ok(u) = url::join(&base, &s) {
            ignore((u.to_string(), absolute(&u, &s), url::join(&u, &s)));
        }
        if let Ok(u) = url::parse_target(&s) {
            ignore((u.request_uri(), u.to_string(), url::query_get(&u.query.unwrap_or_default(), "ec")));
        }
    });
}

#[test]
fn robust_certificates() {
    let der = |pem: &str| {
        let body: String = pem.lines().skip(1).take_while(|l| !l.starts_with('-')).collect();
        base::text::unbase64(&body).unwrap()
    };
    let chains = golden("http/tls.jsonl", &["chain"]);
    let seeds = each(chains.iter().take(8).map(|c| der(&text(c, 0))));
    Target::new("http::tls::validity", seeds).run(|p| ignore(crate::tls::validity(&p[0])));
    Target::new("http::Roots::from_pem", chains).every(4).run(|p| ignore(crate::Roots::from_pem(&p[0])));
}
