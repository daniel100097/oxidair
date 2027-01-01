// SPDX-License-Identifier: GPL-2.0-or-later

use crate::guest_sys::resolve_ipv4;
use crate::Client;
use base::error::ignore;
use base::Dur;
use std::ffi::CString;
use std::io::Read;
use std::net::IpAddr;
use std::sync::mpsc;

impl Client {
    /// Uses the AP's resolver, for `limit` at most. A remote daemon has neither
    /// the guest callback socket nor the AP's view of DNS.
    pub fn guest_lookup(&self, name: &str, limit: Dur) -> Vec<IpAddr> {
        if !self.is_local() || !translate::guest_name(name) {
            return Vec::new();
        }
        lookup(name, limit)
    }
}

/// First /etc/hosts, then DNS without a search domain. The system's resolver has
/// no end of its own that fits, so it gets a thread. That one ends with the
/// system's timeout (a few seconds) when nobody waits any more.
fn lookup(name: &str, limit: Dur) -> Vec<IpAddr> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut hosts = Vec::new();
    if let Ok(f) = std::fs::File::open("/etc/hosts") {
        ignore(f.take(1 << 20).read_to_end(&mut hosts)); // what was read counts
    }
    let ips = static_hosts(&String::from_utf8_lossy(&hosts), name);
    if !ips.is_empty() {
        return ips;
    }
    let Ok(name) = CString::new(format!("{name}.")) else { return Vec::new() };
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::Builder::new().name("guest-dns".into());
    if worker.spawn(move || ignore(tx.send(resolve_ipv4(&name)))).is_err() {
        return Vec::new();
    }
    rx.recv_timeout(limit.std()).unwrap_or_default()
}

/// The IPv4 addresses that a hosts file has for a name.
fn static_hosts(hosts: &str, name: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for line in hosts.lines() {
        let mut w = line.split('#').next().unwrap_or_default().split_whitespace();
        let Some(Ok(ip)) = w.next().map(str::parse::<IpAddr>) else { continue };
        let named = w.any(|n| n.strip_suffix('.').unwrap_or(n).eq_ignore_ascii_case(name));
        if named && ip.to_canonical().is_ipv4() {
            ips.push(ip);
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_file() {
        let hosts = "127.0.0.1 localhost\n192.0.2.7\tLogin.example.org login # note other\n::1 login\n\
                     ::ffff:192.0.2.8 login\nbad login\n192.0.2.9 login.\n#192.0.2.10 login\n";
        let of = |name| static_hosts(hosts, name).iter().map(IpAddr::to_string).collect::<Vec<_>>();
        assert_eq!(of("login"), ["192.0.2.7", "::ffff:192.0.2.8", "192.0.2.9"]);
        assert_eq!(of("login.example.org"), ["192.0.2.7"]);
        assert!(of("other").is_empty() && of("example.org").is_empty() && of("").is_empty());
    }

    #[test]
    fn looked_up_on_the_ap_only() {
        let cl = Client::func(|_, _| panic!("something ran"));
        assert_eq!(cl.guest_lookup("localhost", Dur::secs(1)), Vec::<IpAddr>::new());
        let cl = Client::new(crate::Target { addr: "local".into(), ..Default::default() });
        assert_eq!(cl.guest_lookup("192.0.2.1", Dur::secs(1)), Vec::<IpAddr>::new());
        assert_eq!(
            cl.guest_lookup("localhost", Dur::secs(5)).first().map(IpAddr::to_string).as_deref(),
            Some("127.0.0.1")
        );
    }
}
