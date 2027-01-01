// SPDX-License-Identifier: GPL-2.0-or-later

//! Sends this AP's log to the controller the UniFi way when system_cfg asks
//! for encrypted remote syslog (syslog.remote.encrypt): each logread line,
//! re-tagged "MODEL,mac,version:", sealed per datagram (`device::seal_syslog`).
//! Plain remote syslog stays with logd (translate's syslog.rs).

use crate::active::read_text;
use crate::daemon::Live;
use crate::vlan_guard::RetryDelay;
use base::{clock, ignore, log, Dur, Error, Result, StrMap, Time};
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};
use translate::parse_cfg;

/// What does not change while the daemon runs.
#[derive(Clone)]
pub(crate) struct SyslogDevice {
    pub model: String,
    /// lower case, without colons
    pub mac: String,
    pub hostname: String,
    pub live: Arc<Mutex<Live>>,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Target {
    host: String,
    port: String,
    key: String,
}

impl Target {
    /// None = the controller does not want it.
    fn of(cfg_path: &Path) -> Option<Target> {
        let c = parse_cfg(&read_text(cfg_path));
        let on = |k: &str| c.s(k) == "enabled";
        let (host, key) = (c.s("syslog.remote.ip"), c.s("syslog.remote.key"));
        if !on("syslog.status")
            || !on("syslog.remote.status")
            || !on("syslog.remote.encrypt")
            || host.is_empty()
            || key.len() != 64
        {
            return None;
        }
        let port = Some(c.s("syslog.remote.port")).filter(|p| !p.is_empty()).unwrap_or("5514");
        Some(Target { host: host.into(), port: port.into(), key: key.into() })
    }

    /// `host:port`, an IPv6 address in brackets.
    fn addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Runs as long as the program.
#[expect(clippy::infinite_loop, reason = "a thread of its own")]
pub(crate) fn syslog_forwarder(d: &SyslogDevice, cfg_path: &Path) {
    let mut f = Forwarder::new("logread");
    loop {
        f.look(d, Target::of(cfg_path));
        clock::sleep(Dur::secs(30));
    }
}

/// A `logread` that ran so long was fine: If it ends, the next one starts soon.
const RAN_WELL: Dur = Dur::secs(600);

/// Keeps a `logread -f` running while the controller wants the log.
struct Forwarder {
    program: &'static str,
    target: Option<Target>,
    running: Option<Syslog>,
    /// The log says where to, or why not.
    said: bool,
    retry: RetryDelay,
}

impl Forwarder {
    fn new(program: &'static str) -> Forwarder {
        Forwarder { program, target: None, running: None, said: false, retry: RetryDelay::default() }
    }

    fn look(&mut self, d: &SyslogDevice, want: Option<Target>) {
        if want != self.target {
            let ran = self.running.take().is_some();
            if let Some(old) = self.target.take().filter(|_| ran || self.said) {
                log!("SYSLOG: encrypted forwarding to {} stopped", old.addr());
            }
            *self = Forwarder { target: want, ..Forwarder::new(self.program) };
        }
        // logread ends with logd, which the router restarts for a change of
        // its settings.
        if let Some(ended) = self.running.take_if(|s| s.ended()) {
            if clock::since(ended.started) >= RAN_WELL {
                self.retry = RetryDelay::default();
            }
            drop(ended);
            if self.retry.failed() {
                log!("SYSLOG: logread ended, starting it again");
            }
        }
        let Some(to) = self.target.as_ref().filter(|_| self.running.is_none() && !self.retry.waiting())
        else {
            return;
        };
        match Syslog::start(self.program, d, to) {
            Err(e) => log!("SYSLOG: {e}"), // again in the next round
            Ok(s) => {
                if !std::mem::replace(&mut self.said, true) {
                    log!("SYSLOG: encrypted forwarding to {} (hash_id in informs)", to.addr());
                }
                self.running = Some(s);
            }
        }
    }
}

/// A `logread -f` whose lines go to the controller. Drop ends it.
struct Syslog {
    logread: Child,
    started: Time,
    sender: Option<JoinHandle<()>>,
}

impl Drop for Syslog {
    fn drop(&mut self) {
        ignore(self.logread.kill());
        ignore(self.logread.wait());
        if let Some(s) = self.sender.take() {
            ignore(s.join()); // logread's end of the pipe is closed
        }
    }
}

impl Syslog {
    /// It sends nothing any more.
    fn ended(&self) -> bool {
        self.sender.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn start(program: &str, d: &SyslogDevice, to: &Target) -> Result<Syslog> {
        let conn = dial_udp(&to.addr())?;
        let mut logread = Command::new(program)
            .arg("-f")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| Error::io("fork/exec", program, &e))?;
        let out = logread.stdout.take();
        let mut s = Syslog { logread, started: clock::now(), sender: None };
        let (d, key) = (d.clone(), to.key.clone());
        let tag = format!("{},{},{}:", d.model, d.mac, Live::get(&d.live).version);
        let send = move || {
            if let Some(out) = out {
                forward(out, &conn, &d, &key, &tag);
            }
        };
        s.sender = Some(Builder::new().name("syslog".into()).spawn(send)?);
        Ok(s)
    }
}

fn dial_udp(addr: &str) -> Result<UdpSocket> {
    let to = addr.to_socket_addrs()?.next().ok_or_else(|| Error::new("no address"))?;
    let any: SocketAddr = match to {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let conn = UdpSocket::bind(any)?;
    conn.connect(to)?;
    Ok(conn)
}

/// The most that is read of one line.
const LINE_LIMIT: usize = 8192;

fn forward(out: ChildStdout, conn: &UdpSocket, d: &SyslogDevice, key: &str, tag: &str) {
    let mut out = BufReader::new(out);
    let (mut tokens, mut last) = (100.0f64, clock::now());
    let mut failed = false;
    while let Some(line) = read_line(&mut out) {
        let now = clock::now();
        tokens = (tokens + now.since(last).seconds() * 50.0).min(100.0); // 50/s, bursts of 100
        last = now;
        if tokens < 1.0 {
            continue;
        }
        tokens -= 1.0;
        let line = uaf_syslog_line(&String::from_utf8_lossy(&line), &d.hostname, tag);
        let sent = device::seal_syslog(key, &Live::get(&d.live).hash_id, line.as_bytes())
            .and_then(|b| conn.send(&b).map_err(Error::from));
        if let Err(e) = sent {
            if !failed {
                failed = true;
                log!("SYSLOG: send: {e} (further errors not logged)");
            }
        }
    }
}

/// The next line without its end, None at the end of the input. What is
/// longer than `LINE_LIMIT` comes in pieces.
pub(crate) fn read_line(r: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let n = r.take(LINE_LIMIT as u64).read_until(b'\n', &mut line).ok()?;
    if n == 0 {
        return None;
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Some(line)
}

/// Turns a logread line ("Fri Nov 13 00:35:06 2026 daemon.err oxidair[550]: msg")
/// into a UniFi AP style syslog line
/// ("<27>Nov 13 00:35:06 OnHub U7PG2,085566770001,6.8.2.15592: oxidair[550]: msg").
pub(crate) fn uaf_syslog_line(line: &str, host: &str, tag: &str) -> String {
    let mut msg = line;
    // A day below 10 has a second space before it.
    let mut word = || {
        let (w, rest) = msg.trim_start_matches(' ').split_once(' ')?;
        msg = rest;
        Some(w)
    };
    let head = [(); 6].map(|()| word());
    let [Some(_), Some(month), Some(day), Some(time), Some(_), Some(source)] = head else {
        return format!("<14>{} {host} {tag} {line}", clock::now().local("%b %e %H:%M:%S"));
    };
    let pri = source.split_once('.').map_or(14, |(fac, lvl)| facility(fac) << 3 | level(lvl));
    format!("<{pri}>{month} {day:>2} {time} {host} {tag} {msg}")
}

fn facility(name: &str) -> u32 {
    const NAMES: [&str; 24] = [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
        "", "", "", "", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
    ];
    (0..).zip(NAMES).find(|(_, n)| *n == name && !name.is_empty()).map_or(0, |(i, _)| i)
}

fn level(name: &str) -> u32 {
    match name {
        "alert" => 1,
        "crit" => 2,
        "err" => 3,
        "warn" | "warning" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => 0, // emerg, and what is not known
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::log::capture;

    #[test]
    fn a_line_like_a_unifi_ap() {
        let tag = "U7PG2,020000000001,6.8.2.15592:";
        for (line, want) in [
            (
                "Fri Nov 13 00:35:06 2026 daemon.err oxidair[550]: msg  two",
                "<27>Nov 13 00:35:06 OnHub U7PG2,020000000001,6.8.2.15592: oxidair[550]: msg  two",
            ),
            (
                "Fri Nov 13 00:35:06 2026 local3.warning x: y",
                "<156>Nov 13 00:35:06 OnHub U7PG2,020000000001,6.8.2.15592: x: y",
            ),
            (
                "Fri Nov 13 00:35:06 2026 odd x: y",
                "<14>Nov 13 00:35:06 OnHub U7PG2,020000000001,6.8.2.15592: x: y",
            ),
        ] {
            assert_eq!(uaf_syslog_line(line, "OnHub", tag), want);
        }
        assert!(uaf_syslog_line("short", "h", "t").starts_with("<14>"));
        assert!(uaf_syslog_line("short", "h", "t").ends_with(" h t short"));
        assert_eq!((facility("local7"), facility("local8"), facility("ftp"), facility("")), (23, 0, 11, 0));
    }

    // Cut at each space, this line would lose its time.
    #[test]
    fn a_day_below_ten() {
        assert_eq!(
            uaf_syslog_line("Tue Nov  3 00:35:06 2026 daemon.err oxidair[550]: a  b", "OnHub", "T:"),
            "<27>Nov  3 00:35:06 OnHub T: oxidair[550]: a  b"
        );
    }

    #[test]
    fn logread_ends() {
        const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let clock = clock::freeze(Time::unix(1_000_000));
        let dir = crate::tool_tests::TempDir::new();
        let program = dir.join("logread");
        std::fs::write(&program, "#!/bin/sh\necho 'Fri Nov 13 00:35:06 2026 daemon.err oxidair: hi'\n")
            .unwrap();
        std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let controller = UdpSocket::bind("127.0.0.1:0").unwrap();
        controller.set_read_timeout(Some(Dur::secs(10).std())).unwrap();
        let live = Live { hash_id: "0123456789abcdef".into(), ..Live::default() };
        let d = SyslogDevice {
            model: "U7PG2".into(),
            mac: "020000000001".into(),
            hostname: "ap".into(),
            live: Arc::new(Mutex::new(live)),
        };
        let port = controller.local_addr().unwrap().port().to_string();
        let to = Target { host: "127.0.0.1".into(), port, key: KEY.into() };
        let mut f = Forwarder::new(Box::leak(program.to_str().unwrap().to_string().into_boxed_str()));
        // One line arrives each time that logread runs, and then it has ended.
        let arrives = |f: &Forwarder| {
            let mut b = [0; 4096];
            let n = controller.recv(&mut b).unwrap();
            let (_, line) = device::open_syslog(KEY, &b[..n]).unwrap();
            assert!(line.ends_with(b"oxidair: hi"));
            while !f.running.as_ref().unwrap().ended() {
                std::thread::yield_now();
            }
        };
        let ((), logged) = capture(|| {
            f.look(&d, Some(to.clone()));
            arrives(&f);
            for pause in [30, 60, 120, 240, 480, 600, 600] {
                f.look(&d, Some(to.clone()));
                assert!(f.running.is_none(), "no pause");
                clock.advance(Dur::secs(pause - 1));
                f.look(&d, Some(to.clone()));
                assert!(f.running.is_none(), "too early, pause {pause}");
                clock.advance(Dur::secs(1));
                f.look(&d, Some(to.clone()));
                arrives(&f);
            }
            clock.advance(RAN_WELL);
            f.look(&d, Some(to.clone()));
            assert_eq!(f.retry.delay, Dur::secs(30), "it ran well before it ended");
            f.look(&d, None);
            f.look(&d, None);
        });
        let to = to.addr();
        let want = format!("SYSLOG: encrypted forwarding to {to} (hash_id in informs)\nSYSLOG: logread ended, starting it again\nSYSLOG: logread ended, starting it again\nSYSLOG: encrypted forwarding to {to} stopped\n");
        assert_eq!(logged, want);
    }

    #[test]
    fn lines() {
        let long = vec![b'x'; LINE_LIMIT + 5];
        let input = [&b"a\r\n\n"[..], &long, b"\nend"].concat();
        let mut r = BufReader::new(input.as_slice());
        let got: Vec<usize> = std::iter::from_fn(|| read_line(&mut r)).map(|l| l.len()).collect();
        assert_eq!(got, [1, 0, LINE_LIMIT, 5, 3]);
    }
}
