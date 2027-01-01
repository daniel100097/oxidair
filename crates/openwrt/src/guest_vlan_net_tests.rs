// SPDX-License-Identifier: GPL-2.0-or-later

//! Sends packets through the real rules, with OpenWrt's own nft, udhcpc, uhttpd
//! and dnsmasq. The network namespace that it runs in is the AP, so it only runs
//! when asked, as root in a router or a container without a network, with the
//! static test binary of this crate (`cargo test --no-run`):
//!
//! ```text
//! OXIDAIR_GUEST_NETTEST=1 ./openwrt.test guest_vlan_packets --nocapture
//! ```
//!
//! It needs net.ipv4.ip_forward=1, net.ipv4.conf.all.arp_ignore=1,
//! net.ipv4.conf.{all,default}.rp_filter=0 and
//! net.ipv6.conf.{all,default}.disable_ipv6=0.
//!
//! There is no Wi-Fi: A guest's interface is one end of a veth pair, and
//! hostapd's answers are made up.

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::guest::GUEST_BOOT_FILE;
use crate::guest_arp::GUEST_LAN_SCRIPT;
use crate::testing::TempDir;
use crate::{neighbor_macs, save_syn, sender_mac, GuestGrant, GuestStation};
use base::clock::{now, HOUR};
use base::exec;
use crossbeam_channel::{bounded, Receiver};
use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CONSOLE: &str = "192.0.2.7";
const LAN_HOST: &str = "192.0.2.50";
const AP_LAN: &str = "192.0.2.2";
const INTERNET: &str = "203.0.113.200";
const HOSTILE: &str = "198.51.100.66";
const FAR: &str = "203.0.113.67";

/// The few system calls that the standard library does not have.
mod sys {
    use std::ffi::c_int;
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    fn done(r: c_int) -> io::Result<()> {
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    /// Gives this thread a network namespace of its own.
    #[expect(unsafe_code, reason = "namespaces")]
    pub(super) fn new_network() -> io::Result<()> {
        // SAFETY: No pointers.
        done(unsafe { libc::unshare(libc::CLONE_NEWNET) })
    }
    /// Moves this thread into a network namespace.
    #[expect(unsafe_code, reason = "namespaces")]
    pub(super) fn enter(ns: BorrowedFd<'_>) -> io::Result<()> {
        // SAFETY: No pointers.
        done(unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) })
    }
    #[expect(unsafe_code, reason = "raw Ethernet frames")]
    pub(super) fn packet_socket() -> io::Result<OwnedFd> {
        // SAFETY: No pointers.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        done(fd)?;
        // SAFETY: fd is new and belongs to nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    /// Hears every frame of this thread's namespace, without waiting.
    #[expect(unsafe_code, reason = "raw Ethernet frames")]
    pub(super) fn packet_ear() -> io::Result<OwnedFd> {
        const ALL: u16 = 3u16.to_be(); // ETH_P_ALL
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: No pointers.
        let fd = unsafe { libc::socket(libc::AF_PACKET, kind, ALL.into()) };
        done(fd)?;
        // SAFETY: fd is new and belongs to nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[expect(unsafe_code, reason = "raw Ethernet frames")]
    pub(super) fn send_frame(socket: BorrowedFd<'_>, interface: u32, frame: &[u8]) -> io::Result<()> {
        // struct sockaddr_ll: family, protocol, interface, type and lengths, address
        let [f0, f1] = u16::try_from(libc::AF_PACKET).unwrap_or_default().to_ne_bytes();
        let halen = u32::from_ne_bytes([0, 0, 0, 6]);
        let to: [u32; 5] = [u32::from_ne_bytes([f0, f1, 0, 0]), interface, halen, 0, 0];
        // SAFETY: frame and to are valid for reads of the lengths given.
        let n = unsafe {
            libc::sendto(socket.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0, to.as_ptr().cast(), 20)
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    /// A permanent entry of the neighbour table. `request` is a struct arpreq.
    #[expect(unsafe_code, reason = "busybox ip cannot do it everywhere")]
    pub(super) fn set_neighbor(socket: BorrowedFd<'_>, request: &[u8; 68]) -> io::Result<()> {
        const SIOCSARP: u16 = 0x8955;
        // SAFETY: request is as long as the kernel's struct arpreq.
        done(unsafe { libc::ioctl(socket.as_raw_fd(), SIOCSARP.into(), request.as_ptr()) })
    }
}

/// An AP (the namespace of the test), the switch it is plugged into, and hosts
/// around it.
struct GuestLab {
    ap: Client,
    /// a process in each namespace, which keeps it
    pid: BTreeMap<&'static str, u32>,
    ns: BTreeMap<&'static str, File>,
    servers: RefCell<BTreeMap<String, Child>>,
    children: RefCell<Vec<Child>>,
    dir: TempDir,
    failed: Cell<usize>,
    /// of the subtest that runs
    failed_here: Cell<usize>,
    started: Instant,
}

/// Says what is wrong and goes on.
macro_rules! check {
    ($l:expr, $ok:expr, $($t:tt)*) => {
        if !$ok { $l.error(&format!($($t)*)); }
    };
}

#[path = "guest_reach_net_tests.rs"]
mod reach;

const LOOPBACK: &str = "ip link set lo up; ";

impl Drop for GuestLab {
    fn drop(&mut self) {
        let servers = std::mem::take(&mut *self.servers.borrow_mut());
        for mut c in self.children.borrow_mut().drain(..).chain(servers.into_values()) {
            base::error::ignore(c.kill());
            base::error::ignore(c.wait());
        }
    }
}

impl GuestLab {
    fn new() -> GuestLab {
        let mut l = GuestLab {
            ap: Client::func(|_, _| Ok(Vec::new())),
            pid: BTreeMap::new(),
            ns: BTreeMap::new(),
            servers: RefCell::default(),
            children: RefCell::default(),
            dir: TempDir::new(),
            failed: Cell::new(0),
            failed_here: Cell::new(0),
            started: Instant::now(),
        };
        l.ns.insert("ap", File::open("/proc/self/ns/net").unwrap());
        for ns in ["switch", "router", "lan", "hostile", "far", "g77", "g78", "glan"] {
            let hold = thread::spawn(|| {
                sys::new_network()?;
                Command::new("sleep").arg("600").spawn()
            });
            let hold = hold.join().unwrap().unwrap();
            l.ns.insert(ns, File::open(format!("/proc/{}/ns/net", hold.id())).unwrap());
            l.pid.insert(ns, hold.id());
            l.children.borrow_mut().push(hold);
        }
        l.sh("ap", "mkdir -p /tmp/resolv.conf.d /var/run; echo nameserver 192.0.2.1 > /tmp/resolv.conf.d/resolv.conf.auto; ip link set lo up");
        l.cable("ap", "lan1", "switch", "s-ap");
        l.cable("switch", "s-rt", "router", "up0");
        l.cable("switch", "s-lan", "lan", "eth0");
        l.cable("switch", "s-h", "hostile", "h0");
        l.cable("switch", "s-far", "far", "h0");
        for (ifname, ns) in [("phy0-ap2", "glan"), ("phy0-ap3", "g77"), ("phy0-ap4", "g78")] {
            l.cable("ap", ifname, ns, "wl0");
        }
        l.sh("switch", "ip link add sw type bridge; for p in s-ap s-rt s-lan s-h s-far; do ip link set $p master sw; done; ip link set sw up");
        l.sh("ap", "ip link add br-lan type bridge; ip link set lan1 master br-lan; ip link set phy0-ap2 master br-lan
ip addr add 192.0.2.2/24 dev br-lan; ip link set br-lan up; ip route add default via 192.0.2.1
for v in 77:3 78:4; do ip link add link lan1 name lan1.${v%:*} type vlan id ${v%:*}; ip link add br-uow${v%:*} type bridge
ip link set lan1.${v%:*} master br-uow${v%:*}; ip link set phy0-ap${v#*:} master br-uow${v%:*}; ip link set lan1.${v%:*} up; ip link set br-uow${v%:*} up; done");
        l.sh(
            "router",
            &format!(
                "{LOOPBACK}ip addr add 192.0.2.1/24 dev up0; ip addr add 203.0.113.200/32 dev lo
for v in 77 78; do ip link add link up0 name up0.$v type vlan id $v; ip link set up0.$v up; done
ip addr add 198.51.100.1/24 dev up0.77; ip addr add 203.0.113.1/25 dev up0.78"
            ),
        );
        l.sh("lan", &format!("{LOOPBACK}ip addr add 192.0.2.7/24 dev eth0; ip addr add 192.0.2.50/24 dev eth0; ip route add default via 192.0.2.1"));
        l.sh("hostile", &format!("{LOOPBACK}ip link add link h0 name h0.77 type vlan id 77; ip link set h0.77 up; ip addr add 198.51.100.66/24 dev h0.77; ip route add default via 198.51.100.1"));
        l.sh("far", &format!("{LOOPBACK}ip link add link h0 name h0.78 type vlan id 78; ip link set h0.78 up; ip addr add 203.0.113.67/25 dev h0.78; ip route add default via 203.0.113.1"));

        // hostapd has one station on each guest interface
        let macs = format!(
            "case $1 in *phy0-ap2) m={};; *phy0-ap3) m={};; *phy0-ap4) m={};; esac\n",
            l.mac("glan", "wl0"),
            l.mac("g77", "wl0"),
            l.mac("g78", "wl0")
        );
        l.dir.program(
            "bin/ubus",
            &format!(
                r#"#!/bin/sh
[ "$1" = list ] && {{ printf 'hostapd.phy0-ap2\nhostapd.phy0-ap3\nhostapd.phy0-ap4\n'; exit; }}
shift; {macs}echo "{{\"clients\":{{\"$m\":{{\"assoc\":true,\"authorized\":true}}}}}}""#
            ),
        );
        l.dir.program("bin/iw", &format!("#!/bin/sh\nshift; {macs}printf \"Station $m (on $1)\\n\\tassociated at [boottime]:\\t5.001s\\n\""));
        let bin = l.dir.path("bin");
        l.ap = Client::func(move |cmd, input| {
            exec::shell(&format!("PATH={bin}:$PATH\nexport PATH\n{cmd}"), input)
        });
        l.dhcp("lan", "192.0.2.100,192.0.2.120", &["--dhcp-option=3,192.0.2.1"]);
        l
    }

    fn error(&self, text: &str) {
        eprintln!("        {text}");
        self.failed.set(self.failed.get() + 1);
        self.failed_here.set(self.failed_here.get() + 1);
    }

    /// A part of the test with a name.
    fn part(&self, name: &str, f: impl FnOnce()) {
        let t = Instant::now();
        self.failed_here.set(0);
        f();
        let result = if self.failed_here.get() == 0 { "PASS" } else { "FAIL" };
        eprintln!(
            "    --- {result}: {name} ({:.2}s, {:.0} s in all)",
            t.elapsed().as_secs_f64(),
            self.started.elapsed().as_secs_f64()
        );
    }

    /// Runs `f` on a thread in the namespace. Sockets and programs that it makes
    /// stay there.
    fn in_ns<T: Send>(&self, ns: &str, f: impl FnOnce() -> T + Send) -> T {
        let fd = self.ns[ns].as_fd();
        thread::scope(|s| {
            s.spawn(move || {
                sys::enter(fd).unwrap();
                f()
            })
            .join()
            .unwrap()
        })
    }

    fn sh(&self, ns: &str, script: &str) -> String {
        let out = self.in_ns(ns, || exec::either(exec::shell(script, None)));
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Connects two of the namespaces.
    fn cable(&self, a: &str, ifa: &str, b: &str, ifb: &str) {
        // busybox ip names the other end itself: veth0
        self.sh("ap", &format!("ip link add uowa type veth peer name veth0; ip link set veth0 name uowb; ip link set uowb netns {}", self.pid[b]));
        self.sh(b, &format!("ip link set uowb name {ifb}; ip link set {ifb} up"));
        if a != "ap" {
            self.sh("ap", &format!("ip link set uowa netns {}", self.pid[a]));
        }
        self.sh(a, &format!("ip link set uowa name {ifa}; ip link set {ifa} up"));
    }

    fn mac(&self, ns: &str, dev: &str) -> String {
        let out = self.sh(ns, &format!("ip link show dev {dev}"));
        let (_, mac) = out.split_once("link/ether ").unwrap_or_else(|| panic!("{ns} {dev}: {out}"));
        mac.split(' ').next().unwrap().to_string()
    }

    /// Starts the router's DHCP and DNS server for a network, in place of the one
    /// before.
    fn dhcp(&self, vlan: &str, pool: &str, opts: &[&str]) {
        if let Some(mut old) = self.servers.borrow_mut().remove(vlan) {
            old.kill().unwrap();
            old.wait().unwrap();
        }
        let dev = if vlan == "lan" { "up0".to_string() } else { format!("up0.{vlan}") };
        if vlan == "77" {
            self.sh("router", "ip addr del 192.0.2.193/25 dev up0.77; ip addr del 192.0.2.194/24 dev up0.77");
            if pool.starts_with("192.0.2.129") {
                self.sh("router", "ip addr add 192.0.2.193/25 dev up0.77 noprefixroute");
            } else if pool.starts_with("192.0.2.") {
                self.sh("router", "ip addr add 192.0.2.194/24 dev up0.77 noprefixroute");
            }
        }
        let id = self.started.elapsed().as_nanos();
        let (leases, log) = (self.dir.path(&format!("leases-{vlan}-{id}")), format!("log-{vlan}-{id}"));
        let errors = File::create(self.dir.path(&log)).unwrap();
        let mut c = Command::new("dnsmasq");
        c.args([
            "-k",
            "--conf-file=/dev/null",
            "--user=root",
            "--group=root",
            "--pid-file=",
            "--no-hosts",
            "--no-resolv",
            "--no-ping",
            "--address=/#/203.0.113.200",
        ])
        .args(["--bind-interfaces", "--except-interface=lo", "--dhcp-authoritative"])
        .arg(format!("--interface={dev}"))
        .arg(format!("--dhcp-leasefile={leases}"))
        .arg(format!("--dhcp-range={pool}"))
        .args(opts)
        .stdin(Stdio::null())
        .stderr(errors);
        let mut c = self.in_ns("router", move || c.spawn()).unwrap();
        thread::sleep(Duration::from_millis(200));
        let log = self.dir.read(&log).unwrap_or_default();
        let ended = c.try_wait().unwrap();
        self.servers.borrow_mut().insert(vlan.into(), c);
        assert!(ended.is_none() && !log.contains("failed"), "dnsmasq: {log}");
    }

    /// The address of a host's guest interface.
    fn address(&self, ns: &str) -> String {
        let out = self.sh(ns, r#"ip -4 -o addr show dev wl0 | awk '{sub("/.*", "", $4); print $4}'"#);
        out.trim().to_string()
    }

    /// Asks for an address like a client that joins, and returns it.
    fn lease(&self, ns: &str) -> String {
        self.sh(ns, "ip link set lo up; ip -4 addr flush dev wl0; udhcpc -n -q -t 3 -T 1 -i wl0");
        self.address(ns)
    }

    fn dial(&self, ns: &str, addr: &str, wait: Duration) -> io::Result<TcpStream> {
        self.in_ns(ns, || TcpStream::connect_timeout(&socket_addr(addr), wait))
    }

    /// Checks which TCP ports a host can reach.
    fn open(&self, ns: &str, want: bool, addrs: &[&str]) {
        // a host asks for a MAC once a second
        let wait = Duration::from_millis(if want { 3000 } else { 700 });
        let fd = self.ns[ns].as_fd();
        let results: Vec<(&str, io::Result<TcpStream>)> = thread::scope(|s| {
            let dial = |a| {
                let t = s.spawn(move || {
                    sys::enter(fd).unwrap();
                    TcpStream::connect_timeout(&socket_addr(a), wait)
                });
                (a, t)
            };
            let all: Vec<_> = addrs.iter().copied().map(dial).collect();
            all.into_iter().map(|(a, t)| (a, t.join().unwrap())).collect()
        });
        for (a, r) in results {
            // A refusal would mean that the packet got there
            let silent = r.as_ref().is_err_and(|e| {
                e.kind() == ErrorKind::TimedOut || e.raw_os_error() == Some(libc::EHOSTUNREACH)
            });
            let ok = if want { r.is_ok() } else { silent };
            check!(self, ok, "{ns} to {a}: {r:?}, want open = {want}");
        }
    }

    /// Accepts connections on a port.
    fn serve(&self, ns: &str, addr: &str) -> Receiver<TcpStream> {
        let ln = self.in_ns(ns, || TcpListener::bind(addr)).unwrap_or_else(|e| panic!("{ns} {addr}: {e}"));
        save_syn(ln.as_fd()).unwrap();
        let (tx, rx) = bounded(100);
        thread::spawn(move || {
            for c in ln.incoming().flatten() {
                // Nobody has to take them: One too many is closed
                base::error::ignore(tx.try_send(c));
            }
        });
        rx
    }

    /// Does what the daemon's redirector does with the sender's MAC.
    fn redirector(&self, portal: &str) {
        let conns = self.serve("ap", &format!("0.0.0.0:{PORTAL_VLAN_PORT}"));
        let (portal, ap) = (portal.to_string(), self.mac("ap", "br-lan"));
        thread::spawn(move || {
            for c in conns {
                let mac = sender_mac(c.as_fd()).unwrap_or_default();
                let head = read_head(&c);
                let uri = head.split(' ').nth(1).unwrap_or_default();
                let host = head.lines().find_map(|l| l.strip_prefix("Host: ")).unwrap_or_default();
                let to = format!("http://{host}{uri}").replace('?', "%3F").replace('=', "%3D");
                let answer = format!("HTTP/1.1 302 Found\r\nLocation: {portal}?id={mac}&ap={ap}&t=1&url={to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                base::error::ignore(io::Write::write_all(&mut &c, answer.as_bytes()));
            }
        });
    }

    /// The head of the answer to a GET of `http://<addr><uri>`.
    fn get(&self, ns: &str, addr: &str, uri: &str) -> io::Result<String> {
        let c = self.dial(ns, &format!("{addr}:80"), Duration::from_secs(3))?;
        let request = format!("GET {uri} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        io::Write::write_all(&mut &c, request.as_bytes())?;
        let head = read_head(&c);
        if head.starts_with("HTTP/1.") {
            Ok(head)
        } else {
            Err(ErrorKind::TimedOut.into())
        }
    }

    /// Whether a page of the internet is answered at all.
    fn redirected(&self, ns: &str) -> bool {
        self.get(ns, INTERNET, "/").is_ok()
    }

    fn dns(&self, ns: &str, server: &str) -> bool {
        self.sh(ns, &format!("nslookup test.example.com {server}")).contains(INTERNET)
    }

    /// Whether a datagram gets from one host to another.
    fn udp(&self, from: &str, to: &str, addr: &str) -> bool {
        self.udp_ports(from, to, addr, 0, 9999)
    }

    fn udp_ports(&self, from: &str, to: &str, addr: &str, sport: u16, dport: u16) -> bool {
        let heard = self.in_ns(to, || UdpSocket::bind(("0.0.0.0", dport))).unwrap();
        self.in_ns(from, || {
            let c = UdpSocket::bind(("0.0.0.0", sport)).unwrap();
            c.connect((addr, dport)).unwrap();
            for _ in 0..5 {
                base::error::ignore(c.send(b"x")); // what comes back does not count
                thread::sleep(Duration::from_millis(20));
            }
        });
        heard.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
        heard.recv_from(&mut [0; 10]).is_ok()
    }

    /// Asks for `ip` from many made-up addresses, in its subnet and in others.
    /// `tag` comes between the addresses and the type.
    fn arp_flood(&self, ns: &str, dev: &str, ip: &str, tag: &[u8]) {
        let frames: Vec<Vec<u8>> = (0..1000u16)
            .map(|k| {
                let [hi, lo] = k.to_be_bytes();
                let inside = u8::try_from(160 + k / 2 % 90).unwrap();
                let from = if k % 2 == 1 { [198, 18, hi, lo] } else { [198, 51, 100, inside] };
                arp_request([2, 0, 0, 9, hi, lo], from, octets(ip), tag)
            })
            .collect();
        self.frames(ns, dev, &frames);
    }

    /// Asks for `ip` in the name of another host.
    fn arp(&self, ns: &str, dev: &str, mac: &str, from: &str, ip: &str) {
        let mac = base::net::parse_mac(mac).unwrap();
        self.frames(ns, dev, &[arp_request(mac, octets(from), octets(ip), &[])]);
    }

    fn frames(&self, ns: &str, dev: &str, frames: &[Vec<u8>]) {
        self.in_ns(ns, || {
            let index = base::net::if_index(dev).unwrap();
            let socket = sys::packet_socket().unwrap();
            for f in frames {
                sys::send_frame(socket.as_fd(), index, f).unwrap();
            }
        });
    }

    /// Sets a permanent neighbour entry.
    fn neighbor(&self, ns: &str, dev: &str, ip: &str, mac: &str) {
        let family = |f: i32| u16::try_from(f).unwrap().to_ne_bytes();
        let mut request = [0u8; 68]; // address, MAC, flags, mask, interface
        request[..2].copy_from_slice(&family(libc::AF_INET));
        request[4..8].copy_from_slice(&octets(ip));
        request[16..18].copy_from_slice(&1u16.to_ne_bytes()); // Ethernet
        request[18..24].copy_from_slice(&base::net::parse_mac(mac).unwrap());
        request[32..36].copy_from_slice(&6u32.to_ne_bytes()); // complete, permanent
        request[52..52 + dev.len()].copy_from_slice(dev.as_bytes());
        self.in_ns(ns, || {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            sys::set_neighbor(socket.as_fd(), &request).unwrap();
        });
    }

    fn vlans(&self, g: &Guest) -> BTreeMap<String, GuestVLAN> {
        let (state, r) = self.ap.guest_vlans(g, "192.0.2.8");
        r.unwrap();
        state.into_iter().map(|s| (s.id.clone(), s)).collect()
    }

    /// Waits until the guests of a VLAN are let in. The AP's address there.
    fn wait(&self, g: &Guest, id: &str) -> String {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            let s = self.vlans(g)[id].clone();
            if let (Some(a), "") = (s.addr, s.problem.as_str()) {
                return a.addr().to_string();
            }
            assert!(Instant::now() < end, "VLAN {id}: {s:?}\n{}", self.sh("ap", GUEST_VLAN_STATUS));
            thread::sleep(Duration::from_millis(300));
        }
    }

    fn set(&self, g: &Guest) -> bool {
        let (cleared, r) = self.ap.set_guest(&interfaces(), g);
        if let Err(e) = r {
            panic!("{e}\n{}", self.sh("ap", &format!("{GUEST_LAN_SCRIPT}\nip addr; ip route; cat /proc/net/arp; ping -c1 -W1 192.0.2.1 2>&1")));
        }
        cleared
    }

    /// The VLANs whose guests are let in.
    fn gate(&self) -> String {
        self.sh("ap", guest_gate_script!())
    }

    fn stations(&self) -> BTreeMap<String, GuestStation> {
        self.ap.guest_stations().unwrap().0
    }

    fn grant(&self, stations: &[(&str, GuestStation)]) {
        let grants = stations.iter().map(|(mac, station)| {
            (mac.to_string(), GuestGrant { station: station.clone(), end: now() + HOUR })
        });
        self.ap.set_guest_grants(&grants.collect()).unwrap();
    }

    /// Logs these guests in.
    fn login(&self, when: &str, guests: &[&str]) {
        let live = self.stations();
        let grants: Vec<(String, GuestStation)> = guests
            .iter()
            .map(|ns| {
                let mac = self.mac(ns, "wl0");
                let mut st = live.get(&mac).cloned().unwrap_or_default();
                if st.vlan {
                    st.ip = self.address(ns).parse().ok();
                }
                assert!(st.ip.is_some(), "{when}: {ns} has no address: {live:?}");
                (mac, st)
            })
            .collect();
        let grants: Vec<(&str, GuestStation)> = grants.iter().map(|(m, s)| (m.as_str(), s.clone())).collect();
        self.grant(&grants);
    }

    /// A guest of another AP, on the VLAN's cable side, and the addresses that
    /// lead to the AP or through it.
    fn attack(&self, own: &str, open: bool) {
        let local = self.sh(
            "ap",
            r#"ip -6 -o addr show dev br-uow77 | awk '$4 ~ /^fe80/ {sub("/.*", "", $4); print $4}'"#,
        );
        let mut to = Vec::new();
        for a in [own, AP_LAN, &format!("[{}%h0.77]", local.trim())] {
            for port in ["22", "80", "2222", "5300", "8086", "8882", "53"] {
                if !open || port == "22" {
                    to.push(format!("{a}:{port}"));
                }
            }
        }
        self.open("hostile", open, &to.iter().map(String::as_str).collect::<Vec<_>>());
        for (from, to, addr) in
            [("hostile", "lan", LAN_HOST), ("hostile", "far", FAR), ("lan", "hostile", HOSTILE)]
        {
            let got = self.udp(from, to, addr);
            check!(self, got == open, "from {from} through the AP to {to} arrived: {got}, want {open}");
        }
    }
}

fn interfaces() -> Vec<String> {
    ["phy0-ap2", "phy0-ap3", "phy0-ap4"].map(String::from).to_vec()
}

fn octets(ip: &str) -> [u8; 4] {
    ip.parse::<Ipv4Addr>().unwrap().octets()
}

/// Also `[fe80::1%h0]:22`. The name is that of this thread's namespace.
fn socket_addr(s: &str) -> SocketAddr {
    let Some((ip, rest)) = s.strip_prefix('[').and_then(|s| s.split_once('%')) else {
        return s.parse().unwrap();
    };
    let (dev, port) = rest.split_once("]:").unwrap();
    let scope = base::net::if_index(dev).unwrap();
    SocketAddrV6::new(ip.parse().unwrap(), port.parse().unwrap(), 0, scope).into()
}

/// Reads up to the empty line, for 4 seconds at most.
fn read_head(mut c: &TcpStream) -> String {
    let end = Instant::now() + Duration::from_secs(4);
    let mut head = Vec::new();
    let mut b = [0; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || c.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match c.read(&mut b) {
            Ok(n) if n > 0 => head.extend(&b[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn arp_request(mac: [u8; 6], from: [u8; 4], to: [u8; 4], tag: &[u8]) -> Vec<u8> {
    [&[255; 6][..], &mac, tag, &[8, 6, 0, 1, 8, 0, 6, 4, 0, 1], &mac, &from, &[0; 6], &to].concat()
}

/// The functions of the uplink watcher, with stand-ins for what it asks.
fn watcher(port: &str) -> String {
    let (functions, _) =
        crate::mesh::MESH_SCRIPT.split_once("\nMESH_UOW=\n").expect("the functions in mesh.sh");
    let stubs = r#"
ubus() { echo "$*"; }
jsonfilter() { read l; case "$l" in *br-uow*) l=${l##*br-uow}; echo PORT.${l%%\"*} ;; *device\ status) echo PORT ;; esac; }
uci() { [ -n "$UPLINK" ] || return 1; case "$*" in *.uow_mesh) echo uplink;; *) echo wifi-iface;; esac; }
logger() { echo "$*" >&2; }
last=phy1-sta0
[ -s $H ] && held=$(cat $H)
"#;
    functions.to_string() + &stubs.replace("PORT", port)
}

#[test]
fn guest_vlan_packets() {
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if std::env::var("OXIDAIR_GUEST_NETTEST").as_deref() != Ok("1") || !root {
        eprintln!("skipped: needs root in a container without a network (see the top of the file)");
        return;
    }
    let l = &GuestLab::new();
    let strings = |v: &[&str]| v.iter().copied().map(String::from).collect::<Vec<_>>();
    let g = &Guest {
        portal: true,
        portal_host: "login.example.org".into(),
        portal_url: "http://login.example.org:8880/guest/s/default/".into(),
        portal_ips: vec![CONSOLE.parse().unwrap()],
        pre_names: strings(&["social.example.org"]),
        pre_ips: vec![LAN_HOST.parse().unwrap()],
        restricted: strings(&["192.0.2.0/24", "10.0.0.0/8"]),
        vlans: strings(&["77", "78"]),
        ..Guest::default()
    };
    const ROUTES: &str = "ip -4 route show";
    const DNS: &str = "cat /tmp/resolv.conf.d/resolv.conf.auto";
    let (routes, dns) = (&l.sh("ap", ROUTES), &l.sh("ap", DNS));
    let problem = |id: &str| l.vlans(g)[id].problem.clone();
    let kill_client = |ids: &[&str]| {
        let files: Vec<String> = ids.iter().map(|id| format!("{GUEST_VLAN_DIR}/br-uow{id}.pid")).collect();
        l.sh("ap", &format!("kill -9 $(cat {})", files.join(" ")));
    };

    // The AP's services, on every address
    for port in ["22", "80", "2222"] {
        l.serve("ap", &format!("[::]:{port}"));
    }
    let callback = &l.serve("ap", "0.0.0.0:8882");
    l.redirector(&g.portal_url); // the daemon's, for guests on a VLAN
    for (ns, port) in [("lan", "22"), ("lan", "8880"), ("lan", "8444"), ("lan", "443"), ("router", "443")] {
        l.serve(ns, &format!("[::]:{port}"));
    }

    // At the start of the AP: The guests are cut off, and the AP is protected
    l.ap.save_guest_boot(&interfaces(), g).unwrap();
    let out = l.sh("ap", &format!("nft -f {GUEST_BOOT_FILE} 2>&1; nft list tables"));
    assert_eq!(out, "table bridge unifi_guest\ntable inet unifi_guest_port\ntable inet unifi_guest_vlan\ntable bridge unifi_guest_vlan\ntable bridge unifi_vlan\n", "the rules for the start of the AP");
    let table = l.ap.guest_table().unwrap();
    check!(l, table.as_ref().is_some_and(|t| t.closed && t.ifnames.len() == 3), "{table:?}");

    l.set(g);
    let s = l.vlans(g);
    assert!(
        !s["77"].problem.is_empty() && !s["78"].problem.is_empty() && l.gate() == "gates\n",
        "guests let in without an address: {s:?}, {}",
        l.gate()
    );
    let out = l.sh("ap", "nft list table inet unifi_guest_vlan; ip -4 -o addr show");
    assert!(
        out.contains("br-uow78") && !out.contains("198.51.100."),
        "no protection ahead of the address:\n{out}"
    );
    check!(l, l.lease("g77").is_empty(), "a guest got a lease while its VLAN was closed");

    // VLAN 77 has a DHCP server that also names routes and servers. VLAN 78
    // has none.
    l.dhcp(
        "77",
        "198.51.100.100,198.51.100.110",
        &[
            &format!("--dhcp-option=3,{HOSTILE}"),
            &format!("--dhcp-option=6,{HOSTILE}"),
            &format!("--dhcp-option=42,{HOSTILE}"),
            &format!("--dhcp-option-force=121,{LAN_HOST}/32,{HOSTILE},0.0.0.0/1,{HOSTILE}"),
        ],
    );
    let first = l.wait(g, "77");
    assert!(first.starts_with("198.51.100.10") || first == "198.51.100.110", "address {first}");
    check!(l, !problem("78").is_empty(), "VLAN 78 is open without an address");
    let out = l.sh("ap", "ip -4 route show table local dev br-uow77");
    check!(l, !out.contains("broadcast"), "a broadcast address of the lease is taken:\n{out}");
    let got = l.sh("ap", ROUTES);
    check!(
        l,
        got == *routes && l.sh("ap", DNS) == *dns,
        "the routes or DNS servers of the AP changed:\n{got}\nbefore:\n{routes}"
    );

    l.dhcp("77", "198.51.100.120,198.51.100.130", &["--dhcp-option=3,198.51.100.1"]); // for the guests
    let ip77 = &l.lease("g77");
    assert!(ip77.starts_with("198.51.100.1"), "no lease for the guest on VLAN 77: {ip77:?}");
    let ip_lan = &l.lease("glan");
    assert!(ip_lan.starts_with("192.0.2."), "no lease for the guest on br-lan: {ip_lan:?}");
    let ip = l.lease("g78");
    check!(l, ip.is_empty(), "the guest on VLAN 78 got {ip}");

    let own = first.as_str();
    let at = |ip: &str, port: &str| format!("{ip}:{port}");
    let open = |ns: &str, want: bool, to: &[(&str, &str)]| {
        let to: Vec<String> = to.iter().map(|(ip, port)| at(ip, port)).collect();
        l.open(ns, want, &to.iter().map(String::as_str).collect::<Vec<_>>());
    };

    l.part("before the login", || {
        check!(l, l.dns("g77", "198.51.100.1"), "no DNS on the guest's own network");
        // The network's DHCP server names a public one, which is not reachable
        check!(l, l.dns("g77", "203.0.113.53"), "the AP does not answer in the place of a public DNS server");
        for ns in ["g77", "glan"] {
            match l.get(ns, INTERNET, "/page?x=1") {
                Err(e) => l.error(&format!("{ns}: not redirected: {e}")),
                Ok(head) => {
                    let want =
                        format!("{}?id={}&ap={}&t=", g.portal_url, l.mac(ns, "wl0"), l.mac("ap", "br-lan"));
                    let to = head.lines().find_map(|h| h.strip_prefix("Location: ")).unwrap_or_default();
                    let ok = head.contains(" 302 ")
                        && to.starts_with(&want)
                        && to.contains("http://203.0.113.200/page%3Fx%3D1");
                    check!(l, ok, "{ns}: {head:?}, want {want:?}");
                }
            }
            open(ns, true, &[(CONSOLE, "8880"), (CONSOLE, "8444"), (LAN_HOST, "443")]);
            open(
                ns,
                false,
                &[(INTERNET, "443"), (CONSOLE, "22"), (LAN_HOST, "22"), (AP_LAN, "22"), (AP_LAN, "8085")],
            );
        }
        open(
            "g77",
            false,
            &[
                (own, "22"),
                (own, "8085"),
                (own, "8086"),
                (own, "5300"),
                (own, "2222"),
                (own, "53"),
                ("198.51.100.1", "443"),
            ],
        );
        l.sh("g78", "ip addr add 203.0.113.50/25 dev wl0; ip route add default via 203.0.113.1"); // it cannot help itself
        open("g78", false, &[(CONSOLE, "8880"), (INTERNET, "80")]);
        // The ports of DHCP lead to the guest's own network and no further
        let out = l.udp_ports("g77", "far", FAR, 68, 67)
            || l.udp_ports("glan", "far", FAR, 68, 67)
            || l.udp_ports("g77", "far", FAR, 4000, 67);
        check!(l, !out, "UDP gets out before the login");
        check!(l, l.udp_ports("router", "far", FAR, 68, 67), "the host of the test hears nothing");
    });

    l.part("LAN redirect after logout", || {
        let mac = l.mac("glan", "wl0");
        let live = l.stations();
        let st = live.get(&mac).filter(|s| s.ip == ip_lan.parse().ok());
        let Some(st) = st else { panic!("LAN association: {live:?}") };
        l.grant(&[(&mac, st.clone())]);
        let conns = l.serve("router", "[::]:80");
        let c = l.dial("glan", &at(INTERNET, "80"), Duration::from_secs(3)).unwrap();
        let peer = conns.recv_timeout(Duration::from_secs(3)).expect("a connection");
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let send = || {
            io::Write::write_all(&mut &c, b"x").unwrap();
            (&peer).read_exact(&mut [0])
        };
        send().unwrap();
        l.grant(&[]);
        let r = send();
        check!(
            l,
            r.as_ref().is_err_and(|e| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
            "after logout: {r:?}"
        );
    });

    l.part("web access before login", || {
        let mut allowed = g.clone();
        allowed.pre_ips.push(INTERNET.parse().unwrap());
        l.set(&allowed);
        for ns in ["glan", "g77"] {
            open(ns, true, &[(INTERNET, "443")]);
            open(ns, false, &[(CONSOLE, "22")]);
        }
        l.set(g);
        for ns in ["glan", "g77"] {
            open(ns, false, &[(INTERNET, "443")]);
        }
    });

    l.part("login", || {
        let mac = &l.mac("g77", "wl0");
        // The console redirects the browser to its own address
        let _c =
            l.dial("g77", &at(CONSOLE, "8882"), Duration::from_secs(3)).expect("the callback reaches the AP");
        let conn = callback.recv().unwrap();
        let (peer, local) = (conn.peer_addr().unwrap().ip(), conn.local_addr().unwrap().ip());
        check!(l, peer.to_string() == *ip77 && local.to_string() == own, "callback from {peer} to {local}");
        let got = neighbor_macs(peer, local);
        check!(l, got == [mac.as_str()], "neighbours of {peer}: {got:?}, want {mac}");
        // The connection itself says who sent it, whatever the table says
        let got = sender_mac(conn.as_fd());
        check!(l, got.as_ref() == Some(mac), "the callback comes from {got:?}, want {mac}");
        // The guest was on br-lan before, and somebody there uses its address
        l.sh("ap", &format!("ip neigh add 192.0.2.99 lladdr {mac} dev br-lan 2>/dev/null || true"));
        let live = l.stations();
        let st = live.get(mac).filter(|s| s.ip == ip77.parse().ok() && s.iface == "phy0-ap3");
        let Some(st) = st else { panic!("stations {live:?}") };
        let login = st.id();
        l.grant(&[(mac, st.clone())]);
        open("g77", true, &[(INTERNET, "443")]);
        open("g77", false, &[(LAN_HOST, "22"), (CONSOLE, "22"), (own, "22"), (own, "8085")]);
        base::error::ignore(l.dial("g77", &at(CONSOLE, "8882"), Duration::from_secs(3)));
        // A forged ARP packet from the cable gives the guest another address
        l.arp("hostile", "h0.77", mac, "198.51.100.201", own);
        thread::sleep(Duration::from_millis(100));
        let live = l.stations();
        let out = l.sh("ap", "cat /proc/net/arp");
        check!(l, out.contains("198.51.100.201"), "the forged packet did nothing:\n{out}");
        let st = live.get(mac).and_then(|s| s.keeps(&login)).filter(|s| s.ip == ip77.parse().ok());
        let Some(st) = st else { panic!("a forged ARP packet ends the login: {live:?}") };
        // The checks above can outlast the six-second grant on a slow AP.
        // Renew the same login before testing what the sync does to it.
        l.grant(&[(mac, st)]);
        // A sync with the other VLAN still waiting takes nothing away
        l.vlans(g);
        open("g77", true, &[(INTERNET, "443")]);
        thread::sleep(Duration::from_millis(6500)); // no renewal
        open("g77", false, &[(INTERNET, "443")]);
    });

    // The AP is their router now, whether it wants to or not
    l.neighbor("hostile", "h0.77", own, &l.mac("ap", "br-uow77"));
    l.sh("hostile", &format!("for d in {AP_LAN} {LAN_HOST} {FAR}; do ip route replace $d via {own}; done"));
    l.sh("lan", &format!("ip route replace {HOSTILE} via {AP_LAN}"));
    l.sh("far", &format!("ip route replace {HOSTILE} via 203.0.113.1"));
    // Ways to the VLANs, which the AP does not have by itself
    l.sh(
        "ap",
        &format!("ip -4 addr add 203.0.113.9/25 dev br-uow78; ip -4 route add {HOSTILE} dev br-uow77"),
    );
    l.part("hostile", || l.attack(own, false));
    l.part("hostile without the protection", || {
        // Shows that the packets above do get there without the rules
        l.sh("ap", "nft delete table inet unifi_guest_vlan");
        l.attack(own, true);
    });
    let p = problem("77");
    check!(l, p.is_empty(), "the protection did not come back: {p}");
    l.part("hostile again", || l.attack(own, false));
    l.sh("ap", &format!("ip -4 addr flush dev br-uow78; ip -4 route del {HOSTILE} dev br-uow77"));

    l.part("neighbour table", || {
        let flood = |tag: &[u8]| {
            l.sh("ap", "ip neigh flush dev br-uow77");
            l.arp_flood("hostile", "h0.77", own, tag);
            l.sh("ap", "cat /proc/net/arp").matches("02:00:00:09:").count()
        };
        const VLAN_0: &[u8] = &[0x81, 0, 0, 0];
        let (n, tagged) = (flood(&[]), flood(VLAN_0));
        check!(l, n <= 40 && tagged == 0, "{n} entries, {tagged} with a tag for VLAN 0");
        l.sh("ap", "nft delete table bridge unifi_guest_vlan");
        let (n, tagged) = (flood(&[]), flood(VLAN_0));
        check!(
            l,
            n >= 300 && tagged >= 300,
            "{n} and {tagged} entries without a limit: The flood of the test is none"
        );
        l.sh("ap", "ip neigh flush dev br-uow77");
        let p = problem("77");
        check!(l, p.is_empty(), "the limit did not come back: {p}");
    });

    l.part("lost address", || {
        l.sh("ap", &format!("interface=br-uow77 {GUEST_VLAN_DIR}/event deconfig"));
        check!(l, l.gate() == "gates\n", "guests are still let in after the end of the lease: {}", l.gate());
        let out = l.sh("ap", "ip -4 addr show dev br-uow77");
        check!(l, !out.contains("inet "), "the address is still there: {out}");
        open("g77", false, &[(CONSOLE, "8880")]);
        check!(l, !problem("77").is_empty(), "open without a lease");
        // Only the way in is closed: It opens again
        kill_client(&["77"]);
        l.wait(g, "77");
        l.sh("ap", r#"nft delete element bridge unifi_guest guest_vlans '{ "br-uow77" }'"#);
        l.wait(g, "77");
        open("g77", true, &[(CONSOLE, "8880")]);
    });

    // Something takes the address away and leaves the lease
    l.part("removed address", || {
        l.sh("ap", &format!("ip -4 addr flush dev br-uow77; ip -4 rule del pref {GUEST_VLAN_PREF}"));
        check!(l, !l.redirected("g77"), "a portal without an address");
        let p = problem("77");
        check!(l, p.is_empty(), "the address did not come back: {p}");
        check!(l, l.redirected("g77"), "no portal");
    });

    // The client renews its lease with a packet to the server's address, which
    // has to get through the protection, both ways
    l.part("renewal", || {
        let lease = format!("{GUEST_VLAN_DIR}/br-uow77.lease");
        let before = l.sh(
            "ap",
            &format!("cat {lease}; mv {lease} {lease}.old; kill -USR1 $(cat {GUEST_VLAN_DIR}/br-uow77.pid)"),
        );
        let mut after = String::new();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(500));
            after = l.sh("ap", &format!("cat {lease} 2>/dev/null"));
            if !after.is_empty() {
                break;
            }
        }
        check!(l, !after.is_empty() && after == before, "lease {after:?}, before {before:?}");
        l.sh("ap", &format!("mv -n {lease}.old {lease}; rm -f {lease}.old"));
    });

    let current = RefCell::new(String::new());
    l.part("changed address", || {
        let old = l.wait(g, "77");
        l.dhcp("77", "198.51.100.140,198.51.100.150", &["--dhcp-option=3,198.51.100.1"]);
        kill_client(&["77"]);
        let new = l.wait(g, "77");
        assert!(new != old && new.starts_with("198.51.100.1"), "address {new}, before {old}");
        check!(l, l.redirected("g77"), "no portal on the new address");
        let out = l.sh("ap", "ip rule show; nft list table inet unifi_guest_vlan");
        check!(l, !out.contains(&format!("{old} ")), "something still names {old}:\n{out}");
        *current.borrow_mut() = new;
    });
    let own = current.borrow().clone();
    let own = own.as_str();
    /// The way of the hostile host through the AP is there for one attack.
    fn attack_by_route(l: &GuestLab, own: &str) {
        l.sh("ap", &format!("ip -4 route add {HOSTILE} dev br-uow77"));
        l.attack(own, false);
        l.sh("ap", &format!("ip -4 route del {HOSTILE} dev br-uow77"));
    }

    l.part("the bridge is made again", || {
        l.sh("ap", "ip link del br-uow77; ip link add br-uow77 type bridge; ip link set lan1.77 master br-uow77; ip link set phy0-ap3 master br-uow77; ip link set br-uow77 up");
        l.neighbor("hostile", "h0.77", own, &l.mac("ap", "br-uow77"));
        attack_by_route(l, own);
        l.wait(g, "77");
        check!(l, l.redirected("g77"), "no portal");
    });

    l.part("firewall", || {
        // As fw4 has it for an interface without a zone
        l.sh(
            "ap",
            "nft -f - <<'N'
table inet fw4 {
	chain input { type filter hook input priority 0; policy drop;
		iif lo accept
		ct state established,related accept
		iifname \"br-lan\" accept
	}
}
N",
        );
        check!(l, !l.redirected("g77"), "the firewall of the test blocks nothing");
        l.wait(g, "77");
        check!(l, l.redirected("g77"), "no portal behind the firewall");
        open("hostile", false, &[(own, "22"), (own, "8085")]);
    });

    l.part("bad leases", || {
        for pool in ["192.0.2.200,192.0.2.201", "192.0.2.129,192.0.2.129,255.255.255.128"] {
            const WANT: &str = "is in that network on br-lan already";
            l.dhcp("77", pool, &[]);
            kill_client(&["77"]);
            let end = Instant::now() + Duration::from_secs(10);
            let mut p = problem("77");
            while !p.contains(WANT) && Instant::now() < end {
                thread::sleep(Duration::from_millis(300));
                p = problem("77");
            }
            let same = l.gate() == "gates\n" && l.sh("ap", ROUTES) == *routes;
            check!(l, p.contains(WANT) && same, "{pool}: {p}, {}", l.gate());
            let out = l.sh("ap", "ip -4 addr show dev br-uow77");
            check!(l, !out.contains("inet "), "{pool}: the AP took it: {out}");
        }
    });

    l.part("two VLANs", || {
        l.dhcp("77", "198.51.100.100,198.51.100.110", &[]);
        l.dhcp("78", "203.0.113.20,203.0.113.30,255.255.255.128", &["--dhcp-option=3,203.0.113.1"]);
        kill_client(&["77", "78"]);
        l.wait(g, "77");
        l.wait(g, "78");
        let ip = l.lease("g78");
        assert!(ip.starts_with("203.0.113."), "no lease on VLAN 78: {ip:?}");
        for ns in ["g77", "g78", "glan"] {
            check!(l, l.redirected(ns), "{ns}: no portal");
        }
        l.sh("ap", "ip link set br-uow78 down; ip -4 addr flush dev br-uow78");
        let s = l.vlans(g);
        check!(l, !s["78"].problem.is_empty() && s["77"].problem.is_empty(), "{s:?}");
        for ns in ["g77", "glan"] {
            check!(l, l.redirected(ns), "{ns}: no portal without VLAN 78");
        }
    });

    // The AP loses its cable and uplinks over Wi-Fi. The watcher's own functions
    // change the ports. The other end is on the same switch, as a parent AP is.
    l.part("wireless uplink", || {
        // netifd gives a bridge its address, so it does not change with the ports
        l.sh("ap", "for b in br-lan br-uow77 br-uow78; do ip link set $b address $(cat /sys/class/net/$b/address); done; ip link set br-uow78 up");
        l.wait(g, "78");
        l.cable("ap", "phy1-sta0", "switch", "s-mesh");
        let ask = || l.sh("glan", "ip neigh flush dev wl0; ip neigh flush dev wl0");
        let all = &["glan", "g77", "g78"];
        l.set(g);
        l.wait(g, "78");
        for ns in all {
            assert!(!l.lease(ns).is_empty(), "{ns} has no lease");
        }
        l.redirected("glan"); // the AP learns its address
        l.login("on the cable", all);
        open("glan", true, &[(INTERNET, "443")]);

        let watcher = watcher("lan1");
        l.sh("ap", &format!("{watcher}UPLINK=1; hold; carry; ip link set phy1-sta0 master br-lan; true"));
        l.sh("switch", "ip link set s-mesh master sw");
        let out = l.sh("ap", "ls /sys/class/net/br-lan/brif /sys/class/net/br-uow77/brif /sys/class/net/br-uow78/brif");
        assert!(!out.contains("lan1") && out.contains("uowm77") && out.contains("uowm78"), "the bridges have {out}");
        // The rules still name the cable
        ask();
        l.login("before the sync", all);
        open("glan", false, &[(INTERNET, "443")]);
        assert!(!l.set(g), "another uplink cleared the bindings");
        l.vlans(g);
        ask();
        l.login("over the mesh", all);
        for ns in all {
            open(ns, true, &[(INTERNET, "443")]);
            open(ns, false, &[(LAN_HOST, "22"), (CONSOLE, "22")]);
        }
        attack_by_route(l, own);
        check!(l, !l.lease("glan").is_empty() && !l.lease("g77").is_empty(), "no new lease over the mesh");

        // The parent does not carry VLAN 78: Its guests alone are cut off
        l.sh("switch", "nft add table bridge x; nft 'add chain bridge x f { type filter hook forward priority 0; }'
nft add rule bridge x f iifname s-mesh vlan id 78 drop; nft add rule bridge x f oifname s-mesh vlan id 78 drop");
        kill_client(&["78"]);
        l.vlans(g);
        let s = l.vlans(g);
        check!(l, !s["78"].problem.is_empty() && s["77"].problem.is_empty(), "{s:?}");
        l.login("without VLAN 78", all);
        open("g77", true, &[(INTERNET, "443")]);
        open("glan", true, &[(INTERNET, "443")]);
        open("g78", false, &[(INTERNET, "443")]);
        l.sh("switch", "nft delete table bridge x");

        // Back to the cable
        l.sh("ap", "ip link set phy1-sta0 nomaster");
        l.sh("ap", &format!("{watcher}release; ip link del phy1-sta0"));
        assert!(!l.set(g), "on the cable again: cleared");
        l.wait(g, "77");
        ask();
        l.login("on the cable again", &["glan", "g77"]);
        open("glan", true, &[(INTERNET, "443")]);
        open("g77", true, &[(INTERNET, "443")]);
    });

    l.part("portal off", || {
        let off = Guest { portal: false, vlans: Vec::new(), ..g.clone() };
        l.set(&off);
        l.vlans(&off);
        let out = l.sh("ap", &format!("nft list ruleset; ip rule show; ip -4 route show table all; ip -4 -o addr show; ps w; ls {GUEST_VLAN_DIR}"));
        for gone in ["unifi_guest_vlan", "guest_vlan_mac", "990:", "table 99", "unreachable", "dev br-uow", "br-uow77 ", "br-uow78 ", "udhcpc -f", "--port=5300 --interface", ".lease"] {
            check!(l, !out.contains(gone), "{gone:?} is still there");
        }
        let got = l.sh("ap", ROUTES);
        check!(l, got == *routes, "routes:\n{got}\nbefore:\n{routes}");
        open("g77", true, &[(INTERNET, "443")]);
        l.sh("ap", &format!("nft delete table inet fw4; ip -4 route add {HOSTILE} dev br-uow77"));
        l.neighbor("ap", "br-uow77", HOSTILE, &l.mac("hostile", "h0.77"));
        l.attack(own, false);
        l.sh("ap", "nft delete table bridge unifi_vlan");
        l.ap.check_vlans(false).unwrap();
        l.attack(own, false);
    });
    assert_eq!(l.failed.get(), 0, "checks failed");
}

/// The frames and addresses of this test network, which the packets depend on.
#[test]
fn lab_helpers() {
    let f = arp_request([2, 0, 0, 0, 0, 3], [192, 0, 2, 3], [192, 0, 2, 1], &[0x81, 0, 0, 0]);
    assert_eq!((f.len(), &f[12..18]), (46, &[0x81, 0, 0, 0, 8, 6][..]));
    assert_eq!(socket_addr("192.0.2.1:22").to_string(), "192.0.2.1:22");
    let SocketAddr::V6(a) = socket_addr("[fe80::1%lo]:22") else { panic!() };
    assert_eq!(
        (a.ip().to_string().as_str(), a.port(), Some(a.scope_id())),
        ("fe80::1", 22, base::net::if_index("lo"))
    );
    let functions = watcher("lan1");
    assert!(
        functions.contains("echo lan1.${l%%")
            && functions.contains("hold()")
            && functions.contains("carry()")
    );
}
