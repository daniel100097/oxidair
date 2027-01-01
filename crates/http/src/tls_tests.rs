// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use base::golden;
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection};
use std::net::TcpListener;

/// A server with the certificates of a case, for one connection. It answers
/// what it reads once with `reply`.
pub(crate) fn server(chain: &str, key: &str, reply: &'static str) -> std::net::SocketAddr {
    use std::io::{Read, Write};
    let chain: Vec<_> = CertificateDer::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
    let key: PrivateKeyDer<'_> = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut sock, _) = ln.accept().unwrap();
        let mut tls = ServerConnection::new(Arc::new(config)).unwrap();
        let mut s = rustls::Stream::new(&mut tls, &mut sock);
        let mut buf = [0; 4096];
        while matches!(s.read(&mut buf), Ok(1..)) {
            if s.write_all(reply.as_bytes()).is_err() {
                return;
            }
        }
    });
    addr
}

#[test]
fn golden_certificates() {
    for c in golden::cases("http/tls.jsonl") {
        let text = |k: &str| c.input[k].as_str().unwrap();
        let roots = Roots::from_pem(text("roots").as_bytes()).unwrap();
        let sock = TcpStream::connect(server(text("chain"), text("key"), "")).unwrap();
        let got = handshake(&sock, text("host"), &roots, base::Dur::secs(5)).err().map(|e| e.to_string());
        let got = got.unwrap_or_default();
        let got = got.split_once("current time").map_or(got.clone(), |(a, _)| format!("{a}current time X"));
        let want = match c.name.as_str() {
            // Refused as well. The recorded text also looks at the common name.
            "no names" => "tls: failed to verify certificate: x509: certificate is not valid for any names, but wanted to match controller.test",
            _ => c.output.as_str().unwrap(),
        };
        assert_eq!(got, want, "{}", c.name);
    }
}

#[test]
fn no_certificates() {
    assert!(Roots::from_pem(b"").is_none());
    assert!(Roots::from_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_none());
    let c = golden::cases("http/tls.jsonl").remove(0);
    let pem = c.input["roots"].as_str().unwrap();
    // A damaged block does not hide the others, and none counts twice
    let roots = Roots::from_pem(
        format!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{pem}{pem}").as_bytes(),
    );
    assert!(roots.is_some());
    let mut store = RootCertStore::empty();
    add(&mut store, format!("{pem}{pem}").as_bytes());
    assert_eq!(store.len(), 1);
}

#[test]
fn a_server_without_tls() {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let sock = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    std::io::Write::write_all(&mut ln.accept().unwrap().0, b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
    let e = handshake(&sock, "a.test", &Roots::system(), base::Dur::secs(5)).unwrap_err();
    assert_eq!(e.to_string(), "tls: first record does not look like a TLS handshake");
}

#[test]
fn validity_of_certificates() {
    assert_eq!(time(23, b"700101000000Z"), Some(0));
    assert_eq!(time(23, b"491231235959Z"), Some(2_524_607_999));
    assert_eq!(time(24, b"20270115080000Z"), Some(1_800_000_000));
    assert_eq!(time(24, b"20240229120000Z"), Some(1_709_208_000));
    for bad in
        [&b"7001010000Z"[..], b"700101000000", b"701301000000Z", b"690101000000Z", b"70010100000\xffZ", b""]
    {
        assert_eq!(time(23, bad), None);
    }
    let c = golden::cases("http/tls.jsonl").remove(0);
    let der = CertificateDer::pem_slice_iter(c.input["chain"].as_str().unwrap().as_bytes())
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(validity(&der), Some((1_577_836_800, 4_733_510_400)));
    for i in 0..der.len() {
        _ = validity(&der[..i]);
        let mut d = der.to_vec();
        d[i] ^= 0x85;
        _ = validity(&d);
    }
}
