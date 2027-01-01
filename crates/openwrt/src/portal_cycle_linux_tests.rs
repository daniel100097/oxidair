// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::guest_testutil::*;
use base::error::ignore;
use base::exec::shell_within;
use base::Dur;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const PORTAL: &str = "http://192.0.2.1/guest/";

/// The scripts of the redirector, private to the test.
struct Cycle {
    dir: TempDir,
    addr: String,
    pre: &'static str,
}

impl Drop for Cycle {
    /// A failed start must not leave a server.
    fn drop(&mut self) {
        let pid = self.dir.read("unifi-portal.pid");
        if std::thread::panicking() && pid.trim().parse().is_ok_and(|n: u32| n > 1) {
            ignore(sh(&format!("kill -9 {pid}")));
        }
    }
}

impl Cycle {
    fn new(real_server: bool) -> Cycle {
        let dir = TempDir::new();
        if real_server {
            let free = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = free.local_addr().unwrap().to_string();
            return Cycle { dir, addr, pre: "uhttpd() { exec uhttpd -c /dev/null \"$@\"; }\n" };
        }
        // Block opening a FIFO. Keep the server arguments in /proc for
        // the pid check on reapply and stop.
        assert!(sh(&format!("mkfifo -m 600 {dir}/hold")).0);
        let pre = "uhttpd() { exec sh -c ': <hold' uhttpd \"$@\"; }\n";
        Cycle { dir, addr: "127.0.0.1:0".into(), pre }
    }

    /// Runs a script with the pid file, document root and CGI inputs in the
    /// directory of the test.
    fn run(&self, script: &str) {
        let local = script
            .replace("/var/run/", "./")
            .replace("/tmp/unifi-portal", "./legacy")
            .replace("/proc/net/arp", "/dev/null")
            .replace("/sys/class/net/br-lan/address", "/dev/null")
            .replace("ubus list 'hostapd.*'", ":")
            .replace(&format!("0.0.0.0:{PORTAL_PORT}"), &self.addr);
        let bound = local.contains(&format!("-p {} ", self.addr)) || !script.contains("uhttpd -f");
        assert!(bound, "portal is not bound to the test address");
        let script = format!("cd {} && set -e\n{}{local}", self.dir, self.pre);
        let t = Instant::now();
        shell_within(Dur::secs(5), &script).unwrap_or_else(|e| panic!("portal script: {e}"));
        // shell_within waits a second more for a pipe that a child keeps open
        assert!(t.elapsed() < Duration::from_secs(1), "the redirector keeps the provisioning pipes open");
    }

    fn pid(&self) -> u32 {
        let pid = self.dir.read("unifi-portal.pid").trim().parse().unwrap();
        assert!(pid > 1);
        pid
    }

    fn answers(&self) {
        let end = Instant::now() + Duration::from_secs(2);
        let mut c = loop {
            match TcpStream::connect(&self.addr) {
                Ok(c) => break c,
                // the listener may still be starting
                Err(e) => assert!(Instant::now() < end, "{e}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        write!(c, "GET /probe HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", self.addr).unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        let to = answer.lines().find_map(|l| l.strip_prefix("Location: ")).unwrap_or_default();
        assert!(answer.contains(" 302 ") && to.starts_with(&format!("{PORTAL}?id=")), "{answer}");
    }
}

/// The shell can return before the child has called exec. Conversely, an exited
/// child can still have an empty cmdline until reaped.
fn wait_for(pid: u32, running: bool) {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let ours = String::from_utf8_lossy(&cmdline).contains("oxidair/portal\0");
        if if running { ours } else { cmdline.is_empty() } {
            return;
        }
        assert!(Instant::now() < end, "{pid}: expected redirector running={running}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn portal_cycle(real_server: bool) {
    let c = Cycle::new(real_server);
    let start = portal_start(PORTAL);
    for _ in 0..2 {
        c.run(&start);
        let first = c.pid();
        wait_for(first, true);
        for fd in 0..3 {
            let link = std::fs::read_link(format!("/proc/{first}/fd/{fd}")).unwrap();
            assert_eq!(link.to_str(), Some("/dev/null"), "redirector fd {fd}");
        }
        c.run(&start);
        assert_eq!(c.pid(), first, "reapply replaced the redirector");
        if real_server {
            c.answers();
        }
        c.run(PORTAL_STOP);
        assert!(!c.dir.path("unifi-portal.pid").exists(), "portal pid file after stop");
        wait_for(first, false);
        if real_server {
            TcpListener::bind(&c.addr).expect("the port after stop");
        }
    }
}

// The redirector must outlive the shell without keeping either of the
// provisioning pipes open. Exercise the same scripts with a foreground
// stand-in on Linux and with OpenWrt's uhttpd when it is on PATH.
#[test]
fn redirector_with_a_stand_in() {
    portal_cycle(false);
}

#[test]
fn redirector_with_uhttpd() {
    if sh("command -v uhttpd").0 {
        portal_cycle(true);
    } else {
        eprintln!("skipped: no uhttpd on PATH");
    }
}
