// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::{decode, encode, Cipher, DEFAULT_KEY_HEX};
use base::{golden, json::marshal, text::unhex};
use serde_json::json;
use std::net::{Ipv4Addr, TcpListener};

fn device() -> Device {
    Device {
        mac: vec![2, 0, 0, 0, 0, 1],
        ip: "192.0.2.7".into(),
        netmask: "255.255.255.0".into(),
        gateway: "192.0.2.1".into(),
        hostname: "unifi-openwrt-test".into(),
        inform_url: "http://192.0.2.1:8080/inform".into(),
        uptime: 42,
        time: 1794500000,
        ..Default::default()
    }
}

#[test]
fn pending_inform_offline() {
    let d = device();
    let js = marshal(&Value::Object(u7pg2_fields(&d).unwrap())).into_bytes();
    let packet = encode(&d.mac, DEFAULT_KEY_HEX, Cipher::Cbc, &js, None).unwrap();
    let (h, data) = decode(&packet, DEFAULT_KEY_HEX).unwrap();
    assert_eq!(h.flags, 3);
    let m: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(m["mac"], base::net::mac_string(&h.mac));
    for field in "mac serial model model_display type version ip hostname inform_url uptime time cfgversion x_authkey default _default_key state fw_caps isolated locating selfrun_beacon radio_table".split_whitespace(){
        assert!(m.get(field).is_some(),"{field}");
    }
    for (field,want) in json!({"model":"U7PG2","type":"uap","version":"6.8.2.15592","state":1,"default":true,"fw_caps":3,"inform_url":d.inform_url}).as_object().unwrap(){
        assert_eq!(&m[field],want);
    }
    assert!(m.get("udapi_caps").is_none() || m.get("udapi_version").is_some());
    assert_eq!(m["radio_table"].as_array().unwrap().len(), 2);
    let recorded =
        golden::cases("inform/encode.jsonl").into_iter().find(|c| c.name == "cbc pending").unwrap();
    let plain = unhex(recorded.input["plain"].as_str().unwrap()).unwrap();
    assert_eq!(m, serde_json::from_slice::<Value>(&plain).unwrap());
}

#[test]
fn golden_u7pg2_fields() {
    for c in golden::cases("inform/u7pg2_fields.jsonl") {
        let text = |key: &str| c.input[key].as_str().unwrap();
        let d = Device {
            mac: unhex(text("MAC")).unwrap(),
            ip: text("IP").into(),
            netmask: text("Netmask").into(),
            gateway: text("Gateway").into(),
            hostname: text("Hostname").into(),
            serial: text("Serial").into(),
            inform_url: text("InformURL").into(),
            uptime: c.input["Uptime"].as_i64().unwrap(),
            time: c.input["Time"].as_i64().unwrap(),
            radios: serde_json::from_value(c.input["Radios"].clone()).unwrap(),
            model: text("Model").into(),
            model_display: text("ModelDisplay").into(),
        };
        let got = match u7pg2_fields(&d) {
            Ok(m) => json!({"fields":m,"error":""}),
            Err(e) => json!({"fields":null,"error":e.to_string()}),
        };
        assert_eq!(got, c.output, "{}", c.name);
    }
}

#[test]
fn hostname_inform_url() {
    let mut r = Resolver::default();
    let mut calls = 0;
    let mut lookup = |h: &str| {
        calls += 1;
        if h == "unifi.test" {
            Ok(vec!["2001:db8::1".parse().unwrap(), "192.0.2.7".parse().unwrap()])
        } else {
            Err(err!("no such host"))
        }
    };
    let mut d = device();
    d.inform_url = "http://unifi.test:8080/inform".into();
    for _ in 0..2 {
        let m = fields(&d, |url| r.resolve(url, &mut lookup)).unwrap();
        assert_eq!(m["inform_ip"], "192.0.2.7");
        assert_eq!(m["inform_url"], d.inform_url);
    }
    for url in ["http://nowhere.test:8080/inform", "http://[fe80::1]:8080/inform", "http://"] {
        d.inform_url = url.into();
        assert!(fields(&d, |url| r.resolve(url, &mut lookup)).is_err());
    }
    assert_eq!(calls, 2);
}

#[test]
fn inform_ipv6() {
    let mut r = Resolver::default();
    for (url, want) in [
        ("http://[2001:db8::1]:8080/inform", "2001:db8::1"),
        ("http://[fe80::1%25br-lan]:8080/inform", "fe80::1%br-lan"),
        ("[fe80::1%br-lan]:8080", "fe80::1%br-lan"),
        ("http://v6only.test:8080/inform", "2001:db8::7"),
        ("http://[::ffff:192.0.2.7]:8080/inform", "192.0.2.7"),
    ] {
        let got = r
            .resolve(url, |h| {
                assert_eq!(h, "v6only.test");
                Ok(vec!["fe80::9".parse().unwrap(), "2001:db8::7".parse().unwrap()])
            })
            .unwrap();
        assert_eq!(got, want);
    }
}

#[test]
fn inform_ip_reported_without_zone() {
    let mut d = device();
    d.inform_url = "http://[fe80::1%25br-lan]:8080/inform".into();
    let m = u7pg2_fields(&d).unwrap();
    assert_eq!(m["inform_ip"], "fe80::1");
    assert_eq!(m["inform_url"], d.inform_url);
}

#[test]
fn inform_ip_exported() {
    assert_eq!(inform_ip("http://192.0.2.14:8080/inform").unwrap(), "192.0.2.14");
}

#[test]
fn inform_ip_user_info() {
    for (url, want) in [
        ("http://user:pw@192.0.2.1:8080/inform", "192.0.2.1"),
        ("http://user:p@w@192.0.2.1/inform", "192.0.2.1"),
        ("http://user:pw@[2001:db8::1]:8080/inform", "2001:db8::1"),
        ("http://192.0.2.1:8080/inform?mail=a@b", "192.0.2.1"),
        ("http://[fe80::1%25br-lan]:8080/inform", "fe80::1%br-lan"),
    ] {
        assert_eq!(inform_ip(url).unwrap(), want);
    }
}

#[test]
fn inform_ip_learned_addr() {
    let mut r = Resolver::default();
    for host in ["unifi.home.example", "ok.test", "192.0.2.1"] {
        r.learn(host, "192.0.2.14");
    }
    let mut resolve = |url: &str| {
        r.resolve(url, |name| {
            if name == "ok.test" {
                Ok(vec!["192.0.2.7".parse().unwrap()])
            } else {
                Err(err!("no such host"))
            }
        })
    };
    let ((), log) = log::capture(|| {
        for _ in 0..2 {
            assert_eq!(resolve("http://unifi.home.example:8080/inform").unwrap(), "192.0.2.14");
        }
    });
    assert_eq!(log.matches("does not resolve").count(), 1);
    assert!(log.contains("rebind_domain='home.example'"));
    assert_eq!(resolve("http://ok.test:8080/inform").unwrap(), "192.0.2.7");
    assert_eq!(resolve("http://192.0.2.1:8080/inform").unwrap(), "192.0.2.1");
    assert!(resolve("http://nowhere.test:8080/inform").is_err());
}

#[test]
fn dial_context_learned_addr() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let host = "ctrl.test";
    set_inform_addr(host, &Ipv4Addr::LOCALHOST.to_string());
    // Simulate a failed lookup without asking an external resolver.
    resolver().resolve(host, |_| Err(err!("no such host"))).unwrap();
    let stream = dial_context(host, addr.port(), Dur::secs(2)).unwrap();
    assert_eq!(stream.peer_addr().unwrap(), addr);
    assert_eq!(host_of(&format!("http://{host}:{}/inform", addr.port())), host);
}

#[test]
fn inform_ip_failed_lookup_remembered() {
    let time = clock::freeze(Time::unix(1800000000));
    let mut r = Resolver::default();
    let calls = std::cell::Cell::new(0);
    let lookup = |_: &str| {
        calls.set(calls.get() + 1);
        Err(err!("timeout"))
    };
    r.learn("ctrl.test", "192.0.2.9");
    for _ in 0..5 {
        assert_eq!(r.resolve("ctrl.test", lookup).unwrap(), "192.0.2.9");
    }
    assert_eq!(calls.get(), 1);
    time.advance(MINUTE * 2);
    r.resolve("ctrl.test", lookup).unwrap();
    assert_eq!(calls.get(), 2);
    calls.set(0);
    for _ in 0..3 {
        assert!(r.resolve("none.test", lookup).is_err());
    }
    r.learn("none.test", "192.0.2.11");
    assert_eq!(r.resolve("none.test", lookup).unwrap(), "192.0.2.11");
    assert_eq!(calls.get(), 3);
    time.advance(MINUTE);
    r.resolve("ctrl.test", |_| Ok(vec!["192.0.2.10".parse().unwrap()])).unwrap();
    time.advance(MINUTE * 5);
    assert_eq!(r.resolve("ctrl.test", lookup).unwrap(), "192.0.2.10");
}
