// SPDX-License-Identifier: GPL-2.0-or-later

//! Any request of a guest at the portal, over real connections.

use super::*;
use base::ignore;
use base::robust::{parts, Target};
use std::net::Shutdown;

#[test]
fn robust_portal() {
    let good = cookie(&json!({}));
    let head = |uri: &str| format!("GET {uri} HTTP/1.1\r\nHost: portal.test\r\n\r\n");
    let seeds = [
        head(&format!("/redirect?ec={good}")),
        head(&format!(
            "/redirect?ec={}",
            cookie(&json!({"expire": "1", "url": "http://example.com/?a=b#c"}))
        )),
        head("/redirect?x=%41;&ec=%zz&ec=a"),
        "POST /redirect?ec=a HTTP/1.0\r\nContent-Length: 5\r\n\r\nhello".into(),
    ];
    let asked = ["", "https://login.example.org/guest/?site=demo"]
        .map(|url| portal_ask(Known::default(), false, url));
    let mut from = 0u8;
    Target::new("oxidair portal", seeds.map(|s| parts([s]))).threads("portal").run(|p| {
        from = from.wrapping_add(1).max(1);
        for a in &asked {
            let mut c = connect(a.server.addr(), from.min(250));
            ignore((c.write_all(&p[0]), c.shutdown(Shutdown::Write)));
            ignore(c.read_to_end(&mut Vec::new()));
            while a.seen.try_recv().is_ok() {}
        }
    });
}

#[test]
fn robust_login_pages() {
    let seeds = [parts(["http://192.0.2.7:8880/guest/s/default/?a=b&", "Café <&>\"'%"])];
    Target::new("oxidair portal text", seeds).run(|p| {
        let (url, name) = (String::from_utf8_lossy(&p[0]), String::from_utf8_lossy(&p[1]));
        ignore((encode(&url), escape_html(&name), sum_cookie(&p[0])));
        ignore(portal_check(TEST_DEVICE_KEY, &url, &name, &[]));
    });
}
