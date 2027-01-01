// SPDX-License-Identifier: GPL-2.0-or-later

//! MAC addresses, interface numbers and URLs.

use crate::error::{ignore, Error, Result};
use crate::text::{hex_byte, quote, unhex};
use std::fmt::{self, Write};
use std::net::Ipv4Addr;

/// A MAC address of six bytes: `02:00:..`, `02-00-..`, `0200.0000.0001` or only
/// the digits.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let b = s.as_bytes();
    let (group, sep) = match (b.len(), b.get(2), b.get(4)) {
        (17, Some(c @ (b':' | b'-')), _) => (2, *c),
        (14, _, Some(b'.')) => (4, b'.'),
        (12, ..) => (12, b':'),
        _ => return None,
    };
    let mut digits = String::with_capacity(12);
    for part in b.split(|c| *c == sep) {
        if part.len() != group {
            return None;
        }
        digits.push_str(std::str::from_utf8(part).ok()?);
    }
    unhex(&digits)?.try_into().ok()
}

/// Lower case with colons, any length.
pub fn mac_string(mac: &[u8]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// The kernel's number of an interface.
#[expect(unsafe_code, reason = "a plain question to the C library")]
pub fn if_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: name ends with a zero byte and lives until the call returns.
    let n = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (n != 0).then_some(n)
}

/// Whether the kernel, a shell and nft take this as the name of an interface.
pub fn ifname_ok(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An address of one host outside of the link, in the internet or on the LAN.
pub fn is_global_unicast(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_broadcast() || a.is_loopback() || a.is_multicast() || a.is_link_local())
}

/// `host:port`, an IPv6 address in brackets.
pub fn split_host_port(s: &str) -> Option<(&str, &str)> {
    let (host, port) = s.rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(h) => h.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    (!host.contains(['[', ']']) && !port.contains(['[', ']'])).then_some((host, port))
}

/// A URL. Control characters, bad escapes and bad ports are refused, nearly
/// everything else is taken. Path and query stay as written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,           // lower case, "" = none
    pub opaque: String,           // mailto:x
    pub user: Option<String>,     // before the @, escaped
    pub host: String,             // with the port, unescaped
    pub path: String,             // as written, foreign bytes escaped
    pub query: Option<String>,    // Some("") for a bare "?"
    pub fragment: Option<String>, // as written
}

impl Url {
    pub fn parse(s: &str) -> Result<Url> {
        let url = Url::parts(s).and_then(|u| {
            unescape(u.fragment.as_deref().unwrap_or_default(), false)?;
            Ok(u)
        });
        url.map_err(|why| Error::new(format!("parse {}: {why}", quote(s))))
    }

    fn parts(s: &str) -> Result<Url, String> {
        let mut u = Url::default();
        let mut rest = match s.split_once('#') {
            Some((a, f)) => {
                u.fragment = (!f.is_empty()).then(|| f.to_string());
                a
            }
            None => s,
        };
        if rest.bytes().any(|b| b < b' ' || b == 0x7f) {
            return Err("net/url: invalid control character in URL".into());
        }
        if let Some(i) = rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))) {
            let (scheme, after) = rest.split_at_checked(i).unwrap_or(("", rest));
            if let Some(after) = after.strip_prefix(':') {
                if scheme.is_empty() {
                    return Err("missing protocol scheme".into());
                }
                if scheme.starts_with(|c: char| c.is_ascii_alphabetic()) {
                    u.scheme = scheme.to_ascii_lowercase();
                    rest = after;
                }
            }
        }
        if let Some((a, q)) = rest.split_once('?') {
            u.query = Some(q.to_string());
            rest = a;
        }
        if !rest.starts_with('/') {
            if !u.scheme.is_empty() {
                u.opaque = rest.to_string();
                return Ok(u);
            }
            if rest.split('/').next().is_some_and(|first| first.contains(':')) {
                return Err("first path segment in URL cannot contain colon".into());
            }
        }
        if let Some(after) = rest.strip_prefix("//").filter(|a| !u.scheme.is_empty() || !a.starts_with('/')) {
            let (authority, path) =
                after.split_at_checked(after.find('/').unwrap_or(after.len())).unwrap_or((after, ""));
            u.authority(authority)?;
            rest = path;
        }
        unescape(rest, false)?;
        u.path = escape(rest, b"\"<>\\^`{|} ");
        Ok(u)
    }

    fn authority(&mut self, a: &str) -> Result<(), String> {
        let host = match a.rsplit_once('@') {
            Some((user, host)) => {
                let ok = |c: char| c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c);
                if !user.chars().all(ok) {
                    return Err("net/url: invalid userinfo".into());
                }
                let (name, password) = user.split_once(':').map_or((user, None), |(n, p)| (n, Some(p)));
                let mut text = escape_user(&unescape(name, false)?);
                if let Some(p) = password {
                    text.push(':');
                    text.push_str(&escape_user(&unescape(p, false)?));
                }
                self.user = Some(text);
                host
            }
            None => a,
        };
        let port = match host.rfind('[') {
            Some(0) => {
                let v6 = host.strip_prefix('[').and_then(|h| h.rsplit_once(']'));
                let (addr, port) = v6.ok_or("missing ']' in host")?;
                let addr = unescape(addr, true)?;
                let (ip, zone) =
                    addr.split_once('%').map_or((addr.as_str(), None), |(ip, zone)| (ip, Some(zone)));
                if ip.parse::<Ipv4Addr>().is_ok() {
                    return Err("invalid IP-literal".into());
                }
                if ip.parse::<std::net::Ipv6Addr>().is_err() || zone == Some("") {
                    return Err(format!("invalid host: ParseAddr({}): unable to parse IP", quote(&addr)));
                }
                port
            }
            Some(_) => return Err("invalid IP-literal".into()),
            None => {
                // More than one colon is an error for http and https only.
                let web = matches!(self.scheme.as_str(), "http" | "https");
                let colon = if web { host.find(':') } else { host.rfind(':') };
                colon.and_then(|i| host.get(i..)).unwrap_or("")
            }
        };
        let digits = port.strip_prefix(':').unwrap_or(port);
        let good = port.is_empty() || (port.starts_with(':') && digits.bytes().all(|b| b.is_ascii_digit()));
        good.then_some(()).ok_or_else(|| format!("invalid port {} after host", quote(port)))?;
        self.host = unescape(host, true)?;
        Ok(())
    }

    /// The host without port and brackets.
    pub fn hostname(&self) -> &str {
        self.split_host().0
    }
    pub fn port(&self) -> &str {
        self.split_host().1
    }
    fn split_host(&self) -> (&str, &str) {
        let (host, port) = match self.host.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, p),
            _ => (self.host.as_str(), ""),
        };
        (host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host), port)
    }
    /// Path and query for a request line.
    pub fn request_uri(&self) -> String {
        let path = match (self.opaque.as_str(), self.path.as_str()) {
            ("", "") => "/",
            ("", path) => path,
            (opaque, _) => opaque,
        };
        match &self.query {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        }
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.scheme.is_empty() {
            write!(f, "{}:", self.scheme)?;
        }
        let authority = !self.host.is_empty() || self.user.is_some();
        if authority || (!self.scheme.is_empty() && !self.path.is_empty()) {
            f.write_str("//")?;
        }
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        // Either an opaque part or host and path, the other is empty.
        write!(f, "{}{}{}", self.opaque, escape(&self.host, b"%"), self.path)?;
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        if let Some(x) = &self.fragment {
            write!(f, "#{x}")?;
        }
        Ok(())
    }
}

/// Escapes everything above 0x7f and the bytes of `also`.
fn escape(s: &str, also: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b >= 0x80 || also.contains(&b) {
            ignore(write!(out, "%{b:02X}"));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Name or password of a URL: everything but letters, digits and a few signs.
fn escape_user(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+,;=".contains(&b) {
            out.push(char::from(b));
        } else {
            ignore(write!(out, "%{b:02X}"));
        }
    }
    out
}

/// Percent escapes. In a host only those of bytes above 0x7f are taken.
fn unescape(s: &str, host: bool) -> Result<String, String> {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, after)) = rest.split_first() {
        rest = after;
        if b == b'%' {
            let two = after.get(..2).unwrap_or(after);
            let Some(byte) = <[u8; 2]>::try_from(two).ok().and_then(hex_byte) else {
                let bad = [b"%", two].concat();
                return Err(format!("invalid URL escape {}", quote(bad)));
            };
            if host && byte < 0x80 && byte != b'%' {
                return Err(format!("invalid URL escape {}", quote([b"%", two].concat())));
            }
            out.push(byte);
            rest = after.get(2..).unwrap_or_default();
            continue;
        }
        if host && b < 0x80 && !b.is_ascii_alphanumeric() && !b"-_.~!$&'()*+,;=:[]<>\"".contains(&b) {
            return Err(format!("invalid character {} in host name", quote([b])));
        }
        out.push(b);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addresses() {
        let want = Some([2, 0, 0, 0, 0xab, 1]);
        for s in ["02:00:00:00:ab:01", "02-00-00-00-AB-01", "0200.0000.ab01", "02000000AB01"] {
            assert_eq!(parse_mac(s), want, "{s}");
        }
        for s in [
            "",
            "02:00:00:00:ab",
            "02:00:00:00:ab:0g",
            "02:00-00:00:ab:01",
            "02:00:00:00:ab:01:",
            "+2:00:00:00:ab:01",
        ] {
            assert_eq!(parse_mac(s), None, "{s}");
        }
        assert_eq!(mac_string(&[2, 0, 0xff]), "02:00:ff");
        assert_eq!((if_index("lo").is_some(), if_index("no-such-if")), (true, None));
    }

    #[test]
    fn golden_urls() {
        for c in crate::golden::cases("base/url.jsonl") {
            let s = c.input.as_str().unwrap();
            let want = |k: &str| c.output.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
            match Url::parse(s) {
                Err(e) => assert_eq!(e.to_string(), want("error"), "{s}"),
                Ok(u) => {
                    let got = [
                        ("error", String::new()),
                        ("scheme", u.scheme.clone()),
                        ("opaque", u.opaque.clone()),
                        ("host", u.host.clone()),
                        ("hostname", u.hostname().into()),
                        ("port", u.port().into()),
                        ("path", u.path.clone()),
                        ("request_uri", u.request_uri()),
                        ("string", u.to_string()),
                    ];
                    for (k, v) in got {
                        assert_eq!(v, want(k), "{s}: {k}");
                    }
                }
            }
        }
    }

    #[test]
    fn interface_names() {
        assert!(ifname_ok("phy0-ap0") && ifname_ok("wlan0.1_x"));
        for bad in ["", "a b", "a;b", "a/b", "abcdefghijklmnop", "é"] {
            assert!(!ifname_ok(bad), "{bad}");
        }
    }

    #[test]
    fn hosts_and_ports() {
        for (s, want) in [
            ("192.0.2.1:22", Some(("192.0.2.1", "22"))),
            (":2222", Some(("", "2222"))),
            ("[fe80::1]:22", Some(("fe80::1", "22"))),
            ("192.0.2.1", None),
            ("local", None),
            ("fe80::1:22", None),
            ("[::1:22", None),
            ("example:22]", None),
            ("", None),
        ] {
            assert_eq!(split_host_port(s), want, "{s}");
        }
    }

    #[test]
    fn urls() {
        let u = Url::parse("HTTP://user:pw@Example.test:8080/a%20b/c?x=1&y#top").unwrap();
        assert_eq!((u.scheme.as_str(), u.hostname(), u.port()), ("http", "Example.test", "8080"));
        assert_eq!(u.request_uri(), "/a%20b/c?x=1&y");
        assert_eq!(u.to_string(), "http://user:pw@Example.test:8080/a%20b/c?x=1&y#top");
        for (s, host, port) in [
            ("http://192.0.2.1", "192.0.2.1", ""),
            ("http://[2001:db8::1]:80/", "2001:db8::1", "80"),
            ("http://[2001:db8::1]", "2001:db8::1", ""),
            ("http://a:", "a", ""),
            ("//a/b", "a", ""),
            ("/only/path", "", ""),
            ("mailto:x", "", ""),
            ("", "", ""),
        ] {
            let u = Url::parse(s).unwrap();
            assert_eq!((u.hostname(), u.port()), (host, port), "{s}");
        }
        assert_eq!(Url::parse("http://ä.test/é b").unwrap().to_string(), "http://%C3%A4.test/%C3%A9%20b");
        for (s, uri, text) in [
            ("a:b?", "b?", "a:b?"),
            ("http://user:p@w@192.0.2.1/inform", "/inform", "http://user:p%40w@192.0.2.1/inform"),
            ("http://u!%41:@a/", "/", "http://u%21A:@a/"),
        ] {
            let u = Url::parse(s).unwrap();
            assert_eq!((u.request_uri().as_str(), u.to_string().as_str()), (uri, text));
        }
        for (s, why) in [
            ("http://a:b:c/", "invalid port \":b:c\" after host"),
            ("http://a:b/", "invalid port \":b\" after host"),
            ("http://a b/", "invalid character \" \" in host name"),
            ("http://[::1", "missing ']' in host"),
            ("http://a/%zz", "invalid URL escape \"%zz\""),
            ("http://a%41/", "invalid URL escape \"%41\""),
            (":a", "missing protocol scheme"),
            ("a:1/b\n", "net/url: invalid control character in URL"),
            ("1a:b", "first path segment in URL cannot contain colon"),
        ] {
            assert_eq!(Url::parse(s).unwrap_err().to_string(), format!("parse {}: {why}", quote(s)));
        }
    }
}
