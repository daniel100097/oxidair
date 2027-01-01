// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;

#[test]
fn secrets_are_data() {
    assert_eq!(key_from("test-api-key", "missing").unwrap(), "test-api-key");
    assert!(key_from("", "").is_err());
    let file = b"# a comment\nexport UNIFI_API_KEY='$(echo ignored)'  \nUNIFI_API_KEY=second\n";
    assert_eq!(read_key(&file[..], "test").unwrap(), "$(echo ignored)");
    assert!(read_key(&b"UNIFI_API_KEY_FILE=other"[..], "test").is_err());
    assert_eq!(
        read_key(&vec![0; 65536][..], "test").unwrap_err().to_string(),
        "bufio.Scanner: token too long"
    );
}

#[test]
fn read_only_device_fields() {
    let input = br#"{"data":[{"MAC":"02:00:00:00:00:01","model":"U7PG2","type":"uap","name":null,"state":1,"adopted":false,"ip":"192.0.2.1","stats":[1,2,3]}]}"#;
    let repaired = rows::<Device>(br#"{"data":[{"name":"\ud800","name":null}]}"#).unwrap();
    assert_eq!(repaired[0].name, "�");
    let d = rows::<Device>(input).unwrap();
    assert_eq!(d[0].mac, "02:00:00:00:00:01");
    assert_eq!(d[0].name, "");
    assert_eq!(d[0].r#type, "uap");
    assert_eq!(d[0].state, 1);
    assert!(rows::<Device>(br#"{"data":[{"adopted":"yes"}]}"#).is_err());
    assert!(rows::<Device>(br#"{"data":[{"state":1.5}]}"#).is_err());
    for null in ["{}", "null", r#"{"data":null}"#] {
        assert_eq!(rows::<Device>(null.as_bytes()).unwrap(), []);
    }
}

#[test]
fn missing_and_failed_subsystems() {
    let mut h0 = Health::default();
    for (name, ok) in [("wan", true), ("lan", true), ("wlan", true), ("other", false)] {
        h0.ok.insert(name.into(), ok);
    }
    let mut h = h0.clone();
    h.ok.remove("wan");
    h.ok.insert("wlan".into(), false);
    assert_eq!(h.lost(&h0), ["wan", "wlan"]);
}

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;

#[derive(Clone, Copy)]
enum Trust {
    System,
    Private,
}
const HOST: &str = "controller.test";
const TEST_KEY: &str = "test-api-key";

// The dialer stays on loopback. Connecting starts one server for that
// socket, so rejected certificates and extra requests cannot hang accept.
fn console(
    host: &'static str,
    trust: Trust,
    replies: Vec<String>,
) -> (Client, std::sync::mpsc::Receiver<String>) {
    // Share the throwaway credentials from the HTTP tests.
    let case = base::golden::cases("http/tls.jsonl").into_iter().find(|c| c.name == "good").unwrap();
    let pem = |k: &str| case.input[k].as_str().unwrap().as_bytes();
    let certs =
        CertificateDer::pem_slice_iter(pem("chain")).collect::<std::result::Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_slice(pem("key")).unwrap();
    #[expect(deprecated, reason = "use the same ring provider as the client on every target")]
    let provider = rustls::crypto::ring::default_provider();
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let replies = std::sync::Mutex::new(replies.into_iter());
    let (tx, rx) = std::sync::mpsc::channel();
    let dial = move |to: &str, port: u16, timeout: Dur| {
        assert_eq!((to, port), (host, 443), "attempted to follow a redirect");
        let reply = replies.lock().unwrap().next().ok_or_else(|| err!("unexpected request"))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect_timeout(&listener.local_addr()?, timeout.std())?;
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(timeout.std()))?;
        socket.set_write_timeout(Some(timeout.std()))?;
        let tls = ServerConnection::new(config.clone()).unwrap();
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut socket = StreamOwned::new(tls, socket);
            let mut head = Vec::new();
            for byte in (&mut socket).take(8192).bytes() {
                let Ok(b) = byte else { return };
                head.push(b);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tx.send(String::from_utf8(head).unwrap()).unwrap();
            socket.write_all(reply.as_bytes()).unwrap();
            socket.flush().unwrap();
        });
        Ok(client)
    };
    let client = |ca: &str| Client::with_dial(host, "default", TEST_KEY, ca, Box::new(dial));
    let client = match trust {
        Trust::System => client(""),
        Trust::Private => {
            let suffix = u64::from_ne_bytes(base::rand::bytes().unwrap());
            let path = std::env::temp_dir().join(format!("console-{suffix}.pem"));
            File::create_new(&path).unwrap().write_all(pem("roots")).unwrap();
            let result = client(path.to_str().unwrap());
            std::fs::remove_file(path).unwrap();
            result
        }
    };
    (client.unwrap(), rx)
}

fn response(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn check_get(head: &str, path: &str) {
    assert!(head.starts_with(&format!("GET /proxy/network/api/s/default/stat/{path} HTTP/1.1\r\n")));
    assert!(head.lines().any(|line| line.eq_ignore_ascii_case(&format!("X-API-KEY: {TEST_KEY}"))));
}

#[test]
fn console_tls_verification() {
    let ok = response(r#"{"data":[]}"#);
    let (untrusted, _) = console(HOST, Trust::System, vec![ok.clone()]);
    let e = untrusted.devices().unwrap_err().to_string();
    assert!(e.contains("unknown authority"), "{e}");
    let (trusted, requests) = console(HOST, Trust::Private, vec![ok.clone()]);
    assert_eq!(trusted.devices().unwrap(), []);
    check_get(&requests.try_recv().unwrap(), "device");
    let (wrong, _) = console("wrong.example", Trust::Private, vec![ok]);
    let e = wrong.devices().unwrap_err().to_string();
    assert!(
        e.contains("certificate") && e.contains("wrong.example") && !e.contains("unknown authority"),
        "{e}"
    );
    let invalid = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    assert!(Client::new("console.invalid", "default", TEST_KEY, invalid).is_err());
}

#[test]
fn console_redirect_does_not_forward_api_key() {
    let redirect = "HTTP/1.1 302 Found\r\nLocation: http://other.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string();
    let (client, requests) = console(HOST, Trust::Private, vec![redirect]);
    assert_eq!(client.devices().unwrap_err().to_string(), "GET /stat/device: HTTP 302");
    check_get(&requests.try_recv().unwrap(), "device");
}

#[test]
fn console_health_reads_three_endpoints() {
    let (client, requests) = console(
        HOST,
        Trust::Private,
        vec![
            response(r#"{"data":[{"version":"10","uptime":60}]}"#),
            response(r#"{"data":[{"state":1},{"state":2}]}"#),
            response(r#"{"data":[{"subsystem":"wan","status":"ok"},{"subsystem":"wlan","status":"bad"}]}"#),
        ],
    );
    let h = client.health().unwrap();
    assert_eq!((h.uptime, h.devices, h.version.as_str()), (60, 2, "10"));
    assert!(h.ok["wan"] && !h.ok["wlan"]);
    for path in ["sysinfo", "device", "health"] {
        check_get(&requests.try_recv().unwrap(), path);
    }
}
