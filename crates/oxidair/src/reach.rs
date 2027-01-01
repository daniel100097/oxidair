// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, clock, Dur, Result, Url};
use http::Roots;
use std::net::{IpAddr, TcpStream};

/// Whether the controller answers, over the routing of an inform POST and with
/// the system's trust roots, but without posting an inform. Returns the address
/// that it answered to.
pub(crate) fn reachable(inform_url: &str) -> Result<IpAddr> {
    let from = std::cell::Cell::new(None);
    let dial = |host: &str, port: u16, limit: Dur| {
        let conn = inform::dial_context(host, port, limit)?;
        from.set(Some(conn.local_addr()?.ip().to_canonical()));
        Ok(conn)
    };
    check_inform_endpoint(inform_url, Dur::secs(5), dial, &Roots::system())?;
    from.get().ok_or_else(|| base::err!("no connection"))
}

/// Whether the output of `ip addr show` has this address.
pub(crate) fn has_address(out: &str, ip: IpAddr) -> bool {
    out.lines().any(|line| {
        let mut w = line.split_whitespace();
        let (Some("inet" | "inet6"), Some(addr)) = (w.next(), w.next()) else { return false };
        addr.split('/').next().and_then(|a| a.parse::<IpAddr>().ok()) == Some(ip)
    })
}

/// Uses the same default ports as an HTTP client. A TCP listener alone does
/// not establish that the HTTPS controller is reachable.
pub(crate) fn check_inform_endpoint(
    raw: &str,
    limit: Dur,
    dial: impl Fn(&str, u16, Dur) -> Result<TcpStream>,
    roots: &Roots,
) -> Result<()> {
    let start = clock::now();
    let Some(u) = Url::parse(raw).ok().filter(|u| !u.hostname().is_empty()) else {
        bail!("invalid HTTP(S) inform URL");
    };
    let default = match u.scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => bail!("invalid HTTP(S) inform URL"),
    };
    let port = match u.port() {
        "" => default,
        p => p.parse().map_err(|_| base::err!("dial tcp: address {p}: invalid port"))?,
    };
    let conn = dial(u.hostname(), port, limit)?;
    if u.scheme == "https" {
        // Verify the URL host even if the dialer uses a learned address.
        http::handshake(&conn, u.hostname(), roots, limit - clock::since(start))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refused_bridge::{net_sig, refused_sig};
    use base::golden;
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use std::cell::RefCell;
    use std::io::Read;
    use std::net::TcpListener;
    use translate::Op;

    #[test]
    fn address_of_an_interface() {
        let out = "7: br-oxmgmt: <UP> mtu 1500\n    link/ether 02:00:00:00:00:a0 brd ff:ff:ff:ff:ff:ff\n    inet 192.0.2.60/24 brd 192.0.2.255 scope global br-oxmgmt\n    inet6 2001:db8::1/64 scope global\n";
        for (ip, want) in
            [("192.0.2.60", true), ("2001:db8::1", true), ("192.0.2.6", false), ("192.0.2.255", false)]
        {
            assert_eq!(has_address(out, ip.parse().unwrap()), want, "{ip}");
        }
        assert!(!has_address("", "192.0.2.60".parse().unwrap()));
    }

    #[test]
    fn a_listener() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/inform", l.local_addr().unwrap());
        assert_eq!(reachable(&url).unwrap().to_string(), "127.0.0.1");
        drop(l);
        assert!(reachable(&url).is_err(), "closed port: reachable");
        assert!(reachable("not a url").is_err(), "bad URL: reachable");
    }

    /// A TLS server, or one that only accepts. Neither may get a request.
    #[expect(deprecated, reason = "the note is about key exchanges, the program uses ring as well")]
    fn server(tls: Option<&serde_json::Value>) -> std::net::SocketAddr {
        let config = tls.map(|c| {
            let pem = |k: &str| c[k].as_str().unwrap().to_string();
            let chain = CertificateDer::pem_slice_iter(pem("chain").as_bytes()).map(Result::unwrap).collect();
            let key = PrivateKeyDer::from_pem_slice(pem("key").as_bytes()).unwrap();
            let config =
                rustls::ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into());
            let config = config.with_safe_default_protocol_versions().unwrap().with_no_client_auth();
            std::sync::Arc::new(config.with_single_cert(chain, key).unwrap())
        });
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        std::thread::spawn(move || {
            for sock in ln.incoming() {
                let mut sock = sock.unwrap();
                let Some(config) = &config else { continue };
                let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut buf = [0; 100];
                match rustls::Stream::new(&mut conn, &mut sock).read(&mut buf) {
                    Ok(0) | Err(_) => {}
                    Ok(_) => panic!("reachability check sent an HTTP request"),
                }
            }
        });
        addr
    }

    #[test]
    fn inform_endpoint() {
        let case = golden::cases("http/tls.jsonl").remove(0);
        let roots = Roots::from_pem(case.input["roots"].as_str().unwrap().as_bytes()).unwrap();
        let (secure, plain) = (server(Some(&case.input)), server(None));
        for (raw, want) in [
            ("http://controller.test/inform", "controller.test 80"),
            ("http://192.0.2.1:8080/inform", "192.0.2.1 8080"),
            ("https://controller.test/inform", "controller.test 443"),
            ("https://127.0.0.1:8443/inform", "127.0.0.1 8443"),
            ("http://[::1]/inform", "::1 80"),
            ("http://[::1]:9443/inform", "::1 9443"),
            ("ftp://example.com:21/inform", ""),
            ("https://:443/inform", ""),
        ] {
            let called = RefCell::new(String::new());
            let dial = |host: &str, port: u16, _: Dur| {
                *called.borrow_mut() = format!("{host} {port}");
                Ok(TcpStream::connect(secure)?)
            };
            let r = check_inform_endpoint(raw, Dur::secs(5), dial, &roots);
            assert_eq!(*called.borrow(), want, "{raw}");
            assert_eq!(r.is_ok(), !want.is_empty(), "{raw}: {r:?}");
        }
        assert!(reachable(&format!("https://{secure}")).is_err(), "untrusted TLS endpoint accepted");
        let dial = |_: &str, _: u16, _: Dur| Ok(TcpStream::connect(secure)?);
        let e =
            check_inform_endpoint("https://wrong.invalid/inform", Dur::secs(5), dial, &roots).unwrap_err();
        assert!(e.to_string().contains("not wrong.invalid"), "want hostname error, got {e}");
        // It accepts and says nothing, or hangs up
        let dial = |_: &str, _: u16, _: Dur| Ok(TcpStream::connect(plain)?);
        assert!(check_inform_endpoint("https://controller.test", Dur::millis(300), dial, &roots).is_err());
    }

    #[test]
    fn signature_of_network_changes() {
        let a = || Op::set("network.lan.proto", "dhcp", "static");
        let b = || Op::del("network.lan.ipaddr", "192.168.1.2");
        let w = || Op::set("wireless.radio0.channel", "6", "1");
        assert_eq!(net_sig(&[w()]), "", "no network change: a signature");
        assert_eq!(
            net_sig(&[a(), w(), b()]),
            net_sig(&[b(), a()]),
            "the same network changes: different signatures"
        );
        assert_ne!(net_sig(&[a()]), net_sig(&[a(), b()]), "different network changes: one signature");
    }

    #[test]
    fn signature_has_management_changes_only() {
        for key in ["proto", "ipaddr", "netmask", "gateway", "dns", "device"] {
            let op = Op::set(format!("network.lan.{key}"), "changed", "");
            assert_ne!(net_sig(&[op]), "", "ignored management change {key}");
        }
        for key in
            ["lan.dns_extra", "lan.delegate", "uow20.proto", "br.igmp_snooping", "uowbv20.ports", "uowvlan20"]
        {
            let op = Op::set(format!("network.{key}"), "changed", "");
            assert_eq!(net_sig(&[op]), "", "unrelated change in refusal: {key}");
        }
    }

    #[test]
    fn signature_of_an_old_refusal() {
        let sig = net_sig(&[
            Op::list("network.lan.dns", vec!["192.0.2.1".into()], ""),
            Op::del("network.lan.gateway", "192.0.2.2"),
            Op::set("network.lan.device", "br-lan.1", ""),
        ]);
        let old = format!(
            "\nuci delete network.uow20   (was 'interface')\n{sig}\nuci set network.lan.dns_extra='network.lan.dns'   (new)\n"
        );
        assert_eq!(refused_sig(&old), sig, "old refusal changed the management signature");
        assert_eq!(refused_sig(""), "");
    }

    // A release file from before the plan included bridge snooping. An
    // upgrade must not retry the same address just because the plan grew.
    #[test]
    fn refused_address_after_an_upgrade() {
        let old = "uci delete network.lan.ipaddr   (was '192.0.2.2')\nuci set network.lan.proto='dhcp'   (was 'static')";
        let plan = [
            Op::set("network.br.igmp_snooping", "1", ""),
            Op::set("network.br.uow_snooping", "1", ""),
            Op::del("network.lan.ipaddr", "192.0.2.2"),
            Op::set("network.lan.proto", "dhcp", "static"),
        ];
        let sig = refused_sig(old);
        assert!(!sig.is_empty() && sig == net_sig(&plan), "new multicast settings released an old refusal");
    }
}
