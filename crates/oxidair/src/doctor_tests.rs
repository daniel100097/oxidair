// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Mutex;

pub(crate) const TEST_KEY: &str = "00112233445566778899aabbccddeeff";
const MAC: &str = "02:00:00:00:00:01";
const URL: &str = "http://192.0.2.1:8080/inform";
const COLLECT: &str = r#"=== board
{"model":"Test AP"}
=== wstatus
{"radio0":{"up":true,"config":{"band":"2g"},"interfaces":[]},"radio1":{"up":true,"config":{"band":"5g"},"interfaces":[]}}
=== devphy
radio0 phy0
radio1 phy1
=== lan
    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan
02:00:00:00:00:01
"#;
const BRIDGE: &str = "if [ -d /sys/module/nft_meta_bridge ] || ls /lib/modules/*/nft_meta_bridge.ko \
                      >/dev/null 2>&1; then echo yes; fi";
const POLICY: &str = "uci show wireless; uci show system; uci show network";

pub(crate) struct Ap {
    root: TempDir,
    pub(crate) dir: PathBuf,
    proc: PathBuf,
    pub(crate) uci: String,
    pub(crate) setup: String,
    pub(crate) collect: String,
    pub(crate) features: String,
    pub(crate) policy: String,
    pub(crate) bridge: String,
    pub(crate) fail: Option<(&'static str, &'static str)>,
    pub(crate) state: State,
    pub(crate) save: bool,
    pub(crate) anon: bool,
    resolve: Arc<Resolve>,
    dial_err: Option<Error>,
    pub(crate) dialled: Vec<(String, u16, Dur)>,
    pub(crate) ran: Arc<Mutex<Vec<String>>>,
}

fn proc_entry(dir: &Path, pid: u32, parent: u32, args: &[&str]) {
    let path = dir.join(pid.to_string());
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("cmdline"), args.join("\0") + "\0").unwrap();
    fs::write(path.join("stat"), format!("{pid} (u) w) S {parent} 1 1 0")).unwrap();
}

fn daemon_args(mac: &str) -> Vec<&str> {
    vec!["/usr/bin/oxidair", "-ap", "local", "-mac", mac, "-model", "U7PG2", "-apply"]
}

impl Ap {
    pub(crate) fn golden(input: &serde_json::Value) -> Self {
        let mut a = Ap::new();
        let s = |k: &str| input[k].as_str().unwrap().to_string();
        a.uci = s("uci");
        a.setup = s("setup");
        a.collect = s("collect");
        a.features = s("features");
        a.policy = s("policy");
        a.bridge = s("bridge");
        a.save = false;
        if !input["state"].is_null() {
            fs::DirBuilder::new().mode(0o700).create(&a.dir).unwrap();
            fs::write(a.dir.join("state.json"), input["state"].to_string()).unwrap();
        }
        a
    }

    pub(crate) fn new() -> Self {
        let root = TempDir::new();
        let proc = root.join("proc");
        proc_entry(&proc, 1, 0, &["/sbin/procd"]);
        proc_entry(&proc, 100, 1, &daemon_args(MAC));
        Self {
            dir: root.join("state"),
            root,
            proc,
            uci: format!(
                "oxidair.main=unifi\n\
                 oxidair.main.enabled='1'\n\
                 oxidair.main.model='U7PG2'\n\
                 oxidair.main.inform_url='{URL}'\n"
            ),
            setup: "bridge\n\
                    boot\n\
                    have hostapd\n\
                    have hostapd_runs\n\
                    have hostapd_cli\n\
                    have nft\n\
                    have apk\n\
                    have veth\n\
                    free 50000\n\
                    route br-lan 192.0.2.1\n\
                    net 192.0.2.2/24\n"
                .into(),
            collect: COLLECT.into(),
            features: "radius\n11r\n11k\n11v\nciphers:phy0\nccmp:phy0\n".into(),
            policy: String::new(),
            bridge: "yes\n".into(),
            fail: None,
            state: State {
                key: TEST_KEY.into(),
                adopted: true,
                confirmed: true,
                inform_url: URL.into(),
                ..Default::default()
            },
            save: true,
            anon: false,
            resolve: Arc::new(|_| Ok("192.0.2.1".into())),
            dial_err: None,
            dialled: Vec::new(),
            ran: Arc::default(),
        }
    }

    pub(crate) fn set(&mut self, line: &str) {
        writeln!(self.uci, "oxidair.main.{line}").unwrap();
    }

    pub(crate) fn remove_daemon(&self) {
        fs::remove_file(self.proc.join("100/cmdline")).unwrap();
    }

    pub(crate) fn client(&self) -> Client {
        let ran = self.ran.clone();
        let tools = "usteerd\n".to_string();
        let (uci, setup, collect, bridge, features, policy, fail) = (
            self.uci.clone(),
            self.setup.clone(),
            self.collect.clone(),
            self.bridge.clone(),
            self.features.clone(),
            self.policy.clone(),
            self.fail,
        );
        Client::func(move |cmd, input| {
            assert!(input.is_none(), "unexpected stdin for {cmd}");
            ran.lock().unwrap().push(cmd.into());
            let (name, text) = if cmd == "uci show oxidair" {
                ("uci", &uci)
            } else if cmd == openwrt::setup_script() {
                ("setup", &setup)
            } else if cmd == openwrt::collect_script() {
                ("collect", &collect)
            } else if cmd == BRIDGE {
                ("bridge", &bridge)
            } else if cmd.starts_with(r#"b=$(readlink -f "$(command -v hostapd)")"#) {
                ("features", &features)
            } else if cmd == POLICY {
                ("policy", &policy)
            } else if cmd == crate::status::TOOLS_SCRIPT {
                ("tools", &tools)
            } else {
                panic!("command outside read-only list: {cmd:?}")
            };
            let out = text.as_bytes().to_vec();
            if let Some((_, why)) = fail.filter(|(f, _)| *f == name) {
                return Err(base::exec::Failed { out, err: err!("{why}") });
            }
            Ok(out)
        })
    }

    pub(crate) fn write_state(&self) {
        if !self.dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(&self.dir).unwrap();
        }
        self.state.save(self.dir.join("state.json")).unwrap();
    }

    #[expect(clippy::redundant_closure_for_method_calls, reason = "Doctor::run has one lifetime only")]
    pub(crate) fn run(&mut self) -> (String, u8) {
        let ap = self.client();
        self.with_doctor(&ap, |d| d.run())
    }

    pub(crate) fn with_doctor<T>(
        &mut self,
        ap: &Client,
        run: impl FnOnce(&mut Doctor<'_>) -> T,
    ) -> (String, T) {
        if self.save {
            self.write_state();
        }
        let mut out = Vec::new();
        let done = {
            let mut d = Doctor::new(ap, &self.dir, self.anon, &mut out);
            d.proc = &self.proc;
            d.own_pid = 999;
            d.resolve = self.resolve.clone();
            d.dial = Box::new(|host, port, limit| {
                self.dialled.push((host.into(), port, limit));
                self.dial_err.clone().map_or(Ok(()), Err)
            });
            run(&mut d)
        };
        (String::from_utf8(out).unwrap(), done)
    }
}

pub(crate) fn tree(dir: &Path) -> Vec<String> {
    let mut out = vec![];
    for path in std::iter::once(dir.to_owned()).chain(fs::read_dir(dir).unwrap().map(|e| e.unwrap().path())) {
        let m = fs::metadata(&path).unwrap();
        out.push(format!(
            "{} {} {} {:?}",
            path.display(),
            m.permissions().mode(),
            m.len(),
            m.modified().unwrap()
        ));
    }
    out.sort();
    out
}

#[test]
fn doctor_checks() {
    fn check(change: fn(&mut Ap), want: &str) {
        let mut a = Ap::new();
        change(&mut a);
        let (out, code) = a.run();
        let (start, part) = want.split_once('|').unwrap();
        assert!(out.lines().any(|l| l.starts_with(start) && l.contains(part)), "{want}\n{out}");
        assert!(out
            .lines()
            .filter(|l| l.starts_with("WARN") || l.starts_with("FAIL"))
            .all(|l| l.contains(". Fix: ")));
        assert_eq!(code, u8::from(out.contains("FAIL  ")), "{out}");
    }
    fn refused(a: &mut Ap) {
        a.dial_err = Some(err!("dial tcp 192.0.2.1:8080: connect: connection refused"));
    }
    check(|a| a.fail = Some(("uci", "not found")), "FAIL  config: |Run this as root");
    check(|_| {}, "OK    model: |(U7PG2)");
    check(|a| a.set("model='NOPE'"), "FAIL  model: |\"NOPE\"");
    check(
        |a| a.set("model='NOPE'"),
        "FAIL  model: |main.model=CODE; uci commit oxidair; /etc/init.d/oxidair restart",
    );
    check(|_| {}, "OK    service: |Enabled");
    check(|a| a.set("enabled='0'"), "WARN  service: |main.enabled=1");
    check(|a| a.set("apply='0'"), "INFO  apply: |logged, not applied");
    check(|a| a.set("discovery='1'\noxidair.main.discovery_from='lan'"), "WARN  discovery: |discovery_from");
    check(|a| a.setup = a.setup.replace("boot\n", ""), "WARN  boot: |/etc/init.d/oxidair enable");
    check(|a| a.set("model='U7PRO'"), "WARN  daemon options: |model \"U7PG2\", and");
    check(|a| a.set("model='NOPE'"), "WARN  daemon options: |Do not restart it yet");
    check(|a| a.set("mesh_downlink='1'"), "WARN  daemon options: |mesh_downlink off");
    check(|a| a.set("scan_neighbors='0'"), "WARN  daemon options: |scan_neighbors on");
    check(
        |a| {
            let mut args = daemon_args(MAC);
            args.extend(["-mesh-downlink", "-no-scan-neighbors"]);
            proc_entry(&a.proc, 100, 1, &args);
        },
        "WARN  daemon options: |mesh_downlink on and scan_neighbors off",
    );
    check(|a| a.set("apply='0'"), "WARN  daemon options: |apply on");
    check(
        |a| {
            proc_entry(
                &a.proc,
                100,
                1,
                &["/usr/bin/oxidair", "-ap", "local", "-mac", MAC, "-model", "u7pg2"],
            );
        },
        "WARN  daemon options: |with apply off",
    );
    check(|_| {}, "OK    daemon: |process 100");
    check(|a| a.remove_daemon(), "FAIL  daemon: |no daemon is running");
    check(
        |a| {
            a.remove_daemon();
            a.set("enabled='0'");
        },
        "INFO  daemon: |Not running",
    );
    check(|a| proc_entry(&a.proc, 200, 1, &daemon_args(MAC)), "FAIL  daemon: |process 100, 200");
    check(|_| {}, "OK    state: |mode 700");
    check(
        |a| {
            a.write_state();
            fs::set_permissions(&a.dir, fs::Permissions::from_mode(0o755)).unwrap();
        },
        "WARN  state: |chmod 700",
    );
    check(|a| a.save = false, "INFO  state: |not there yet");
    check(
        |a| {
            a.save = false;
            fs::write(&a.dir, []).unwrap();
        },
        "FAIL  state: |cannot be read",
    );
    check(|_| {}, "OK    adoption: |Adopted");
    check(|a| a.state.confirmed = false, "WARN  adoption: |not answered");
    check(
        |a| {
            a.state.adopted = false;
            a.state.confirmed = false;
        },
        "INFO  adoption: |Click Adopt",
    );
    check(
        |a| {
            a.write_state();
            a.save = false;
            fs::write(a.dir.join("state.json"), "{").unwrap();
        },
        "FAIL  adoption: |does not start",
    );
    check(|_| {}, "OK    inform_url: |IP address");
    check(|a| a.set("inform_url='http://unifi.example:8080/inform'"), "WARN  inform_url: |host name");
    check(|a| a.set("inform_url='192.0.2.1'"), "WARN  inform_url: |uses the address in its state");
    check(
        |a| {
            a.save = false;
            a.set("inform_url='192.0.2.1'");
        },
        "FAIL  inform_url: |no http",
    );
    check(|a| a.state.inform_url = "http://192.0.2.9:8080/inform".into(), "INFO  inform address: |192.0.2.9");
    check(
        |a| {
            a.state.adopted = false;
            a.state.inform_url = "http://192.0.2.9:8080/inform".into();
        },
        "WARN  inform address: |rm /etc/oxidair/state/state.json",
    );
    // The daemon has noted the option it was started with
    check(
        |a| {
            a.state.adopted = false;
            a.state.inform_url = "http://192.0.2.9:8080/inform".into();
            a.state.inform_option = a.state.inform_url.clone();
        },
        "WARN  inform address: |was changed. Fix: /etc/init.d/oxidair restart",
    );
    check(
        |a| {
            a.state.adopted = false;
            a.state.inform_url = "http://192.0.2.9:8080/inform".into();
            a.state.inform_option = URL.into();
        },
        "INFO  inform address: |A controller gave the AP this address",
    );
    check(|a| a.state.inform_url.clear(), "FAIL  controller: |in the state");
    check(|_| {}, "OK    controller: |No inform was sent");
    check(
        |a| a.state.inform_url = "https://192.0.2.1/inform".into(),
        "OK    controller: |certificate was not checked",
    );
    check(refused, "FAIL  controller: |connection refused");
    check(
        |a| a.dial_err = Some(err!("deadline").with_kind(base::error::Kind::Timeout)),
        "FAIL  controller: |no answer in 5 s",
    );
    check(
        |a| a.resolve = Arc::new(|_| Err(err!("host has no address"))),
        "FAIL  controller: |DNS lookup of its host name failed",
    );
    check(
        |a| a.state.inform_url = "http://[fe80::1]:8080/inform".into(),
        "FAIL  controller: |needs the AP's interface as its zone. Fix: Add the zone",
    );
    check(
        |a| a.state.inform_url = "http://[fe80::1%25br-lan]:8080/inform".into(),
        "OK    controller: |No inform",
    );
    check(
        |a| {
            refused(a);
            a.save = false;
            a.set("discovery='1'");
        },
        "WARN  controller: |can still find the AP",
    );
    check(
        |a| {
            refused(a);
            a.save = false;
            a.remove_daemon();
            a.set("enabled='0'");
        },
        "WARN  controller: |has not run yet",
    );
    check(|a| a.fail = Some(("setup", "no")), "FAIL  access point: |Run this as root");
    check(|a| a.fail = Some(("collect", "exit status 1")), "FAIL  access point: |exit status 1");
    check(|_| {}, "OK    br-lan: |02:00:00:00:00:01, IPv4 address 192.0.2.2");
    check(|a| a.setup = a.setup.replace("bridge\n", ""), "FAIL  br-lan: |no interface br-lan");
    check(
        |a| a.collect = a.collect.replace("    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan\n", ""),
        "WARN  br-lan: |no IPv4 address",
    );
    check(|a| a.collect = a.collect.replace("02:00:00:00:00:01\n", "\n"), "FAIL  br-lan: |no usable MAC");
    check(
        |a| {
            a.collect = a.collect.replace(MAC, "03:00:00:00:00:01");
            a.remove_daemon();
        },
        "FAIL  br-lan: |no usable MAC",
    );
    check(
        |a| proc_entry(&a.proc, 100, 1, &daemon_args("02:00:00:00:00:77")),
        "FAIL  br-lan: |started with MAC address 02:00:00:00:00:77",
    );
    check(|a| a.setup += "meshmac br-lan\n", "WARN  mesh: |same MAC address as br-lan");
    check(|_| {}, "OK    gateway: |192.0.2.1");
    check(|a| a.setup = a.setup.replace("route br-lan", "route wan"), "WARN  gateway: |through wan");
    check(|_| {}, "OK    radios: |radio0 2.4 GHz, radio1 5 GHz");
    check(
        |a| {
            a.collect =
                a.collect.replace(r#""radio1":{"up":true"#, r#""radio1":{"disabled":true,"up":false"#);
        },
        "INFO  radios off: |radio1. To switch one on: uci set wireless.radio1.disabled=0",
    );
    check(
        |a| a.collect = a.collect.replace(r#"{"up":true"#, r#"{"disabled":true,"up":false"#),
        "WARN  radios: |All are disabled",
    );
    check(
        |a| {
            a.setup += "wireless\n";
            a.setup += r#"{"radio0":{"up":true},"radio1":{"up":false,"retry_setup_failed":true}}"#;
        },
        "WARN  radios: |given up starting radio1. Fix: Look for the cause in logread",
    );
    check(
        |a| {
            a.setup += "wireless\n";
            a.setup += r#"{"radio0":{"up":false,"pending":true}}"#;
        },
        "OK    radios: |radio0",
    );
    check(
        |a| a.collect = "=== board\n{}\n=== wstatus\n{}\n=== lan\n02:00:00:00:00:01\n".into(),
        "FAIL  radios: |No Wi-Fi radio found",
    );
    check(|_| {}, "OK    hostapd: |Full build");
    check(
        |a| a.setup = a.setup.replace("have hostapd\n", ""),
        "FAIL  hostapd: |apk add wpad-mbedtls && /etc/init.d/wpad enable && /etc/init.d/wpad start",
    );
    check(
        |a| {
            a.setup = a.setup.replace("have hostapd_runs\n", "") + "wpad wpad-mbedtls\n";
        },
        "FAIL  hostapd: |does not run, so there is no Wi-Fi. A full flash can cut the \
         file off. Fix: Free some flash space, then over a cable: apk update && apk del \
         wpad-mbedtls && apk add wpad-mbedtls && /etc/init.d/wpad enable",
    );
    check(
        |a| {
            a.setup = a.setup.replace("have hostapd_runs\n", "").replace("have apk\n", "")
                + "wpad wpad-basic-mbedtls\n";
        },
        "FAIL  hostapd: |opkg update && opkg remove wpad-basic-mbedtls && opkg install \
         wpad-basic-mbedtls && /etc/init.d/wpad enable",
    );
    check(
        |a| {
            a.setup += "wpad wpad-basic-mbedtls\n";
            a.features = "11r\n".into();
        },
        "WARN  hostapd: |without 802.11k, 802.11v, WPA-Enterprise. Fix: Over a cable, \
         as the Wi-Fi restarts (50000 kB of flash space are free, 3072 kB are needed): \
         if { df -k /overlay 2>/dev/null || df -k /; } | awk '/%/ { f = $(NF-2) } END { \
         exit (f+0 < 3072) }'; then apk update && { apk del wpad-basic-mbedtls && apk \
         add wpad-mbedtls || { apk del wpad-mbedtls; apk add wpad-basic-mbedtls; }; } && \
         /etc/init.d/wpad enable && /etc/init.d/wpad start; else echo 'Not started: The \
         swap needs 3072 kB of free flash space'; false; fi",
    );
    check(
        |a| a.setup = a.setup.replace("free 50000", "free 3072") + "wpad wpad-basic-mbedtls\n",
        "WARN  hostapd: |(3072 kB of flash space are free, 3072 kB are needed): if { df",
    );
    check(
        |a| a.setup = a.setup.replace("free 50000", "free 3071") + "wpad wpad-basic-mbedtls\n",
        "WARN  hostapd: |Fix: Free some flash space first. A swap for wpad-mbedtls \
         needs 3072 kB and 3071 kB are free.",
    );
    check(
        |a| a.setup = a.setup.replace("have apk\n", "") + "wpad wpad-basic-wolfssl\n",
        "WARN  hostapd: |opkg update && { opkg remove wpad-basic-wolfssl && opkg \
         install wpad-wolfssl && hostapd -v 2>&1 | grep -q 'hostapd v' || { opkg remove \
         wpad-wolfssl; opkg install wpad-basic-wolfssl; }; } && /etc/init.d/wpad enable",
    );
    check(|a| a.features = a.features.replace("11v\n", ""), "WARN  hostapd: |no 802.11v");
    check(|a| a.fail = Some(("features", "exit status 2")), "WARN  hostapd: |cannot be read");
    check(|a| a.features = a.features.replace("ciphers:phy0\nccmp:phy0\n", ""), "INFO  iw: |iw-full");
    check(|_| {}, "OK    hostapd-utils: |Installed");
    check(
        |a| a.setup = a.setup.replace("have hostapd_cli\n", ""),
        "WARN  hostapd-utils: |apk update && apk add hostapd-utils",
    );
    check(|_| {}, "OK    nftables: |Installed");
    check(|a| a.setup = a.setup.replace("have nft\n", ""), "WARN  nftables: |apk add nftables");
    check(|_| {}, "OK    kmod-nft-bridge: |Installed");
    check(|a| a.bridge.clear(), "WARN  kmod-nft-bridge: |guest isolation");
    check(|_| {}, "OK    kmod-veth: |Installed");
    check(|a| a.setup = a.setup.replace("have veth\n", ""), "WARN  kmod-veth: |fast roaming");
}

#[test]
fn doctor_reads_only() {
    let mut a = Ap::new();
    a.write_state();
    let before = tree(&a.dir);
    a.save = false;
    let (out, code) = a.run();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\n0 failed, 0 warning(s)"), "{out}");
    assert_eq!(tree(&a.dir), before);
    assert_eq!(a.dialled, [("192.0.2.1".into(), 8080, TIMEOUT)]);
    assert!(!a.ran.lock().unwrap().is_empty());
    assert!(!out.contains(TEST_KEY));
    check_connection(true);
}

// An actual loopback socket must see EOF immediately, including with HTTPS.
fn check_connection(http: bool) {
    use std::net::TcpListener;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut a = Ap::new();
    let scheme = if http { "http" } else { "https" };
    a.state.inform_url = format!("{scheme}://{}/inform", listener.local_addr().unwrap());
    a.write_state();
    let ap = a.client();
    let mut out = Vec::new();
    let mut d = Doctor::new(&ap, &a.dir, false, &mut out);
    d.proc = &a.proc;
    d.own_pid = 999;
    d.resolve = a.resolve;
    assert_eq!(d.run(), 0);
    listener.set_nonblocking(true).unwrap();
    let mut stream = listener.accept().unwrap().0;
    stream.set_read_timeout(Some(clock::SECOND.std())).unwrap();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert!(listener.accept().is_err());
}

#[test]
fn https_connect_only() {
    let mut a = Ap::new();
    a.state.inform_url = "https://[2001:db8::1]/inform".into();
    a.run();
    assert_eq!(a.dialled, [("2001:db8::1".into(), 443, TIMEOUT)]);
    check_connection(false);
}

#[test]
fn anon() {
    for raw in [
        "http://admin:hunter2@unifi.home.example:8080/inform",
        "http://[2001:db8::1]:8080/inform",
        "http://198.51.100.7:8080/inform",
    ] {
        let mut a = Ap::new();
        a.anon = true;
        a.state.inform_url = raw.into();
        a.uci = a.uci.replace(URL, raw);
        a.collect = a.collect.replace(MAC, "0a:11:22:33:44:55");
        let (out, _) = a.run();
        for bad in ["home.example", "2001:db8", "198.51.100", "192.0.2.", "0a:11:22", "hunter2", "admin"] {
            assert!(!out.contains(bad), "{bad} in {out}");
        }
        assert!(out.contains(":8080/inform accepts"), "{out}");
    }
}

#[test]
fn find_daemons() {
    let p = TempDir::new();
    proc_entry(&p, 2, 1, &[]);
    fs::create_dir_all(p.join("self")).unwrap();
    fs::write(p.join("meminfo"), []).unwrap();
    proc_entry(&p, 10, 1, &daemon_args(MAC));
    proc_entry(&p, 11, 10, &daemon_args(MAC));
    proc_entry(&p, 12, 1, &["oxidair", "wire-probe", "192.0.2.1", "2", "lan1"]);
    proc_entry(&p, 13, 1, &["oxidair", "-doctor"]);
    proc_entry(&p, 14, 1, &["oxidair", "--dump=-"]);
    proc_entry(&p, 15, 1, &["logread", "-e", "oxidair"]);
    proc_entry(&p, 16, 1, &["oxidair", "-ap", "local"]);
    proc_entry(&p, 17, 1, &["oxidair", "mesh-parent"]);
    let found = daemons(&p, 16).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].pid, 10);
    assert_eq!(arg_value(&found[0].args, "mac").as_deref(), Some(MAC));
    assert_eq!(arg_value(&found[0].args, "url"), None);
}

#[test]
fn mac_forms() {
    let mut a = Ap::new();
    proc_entry(&a.proc, 100, 1, &daemon_args("02-00-00-00-00-01"));
    assert_eq!(a.run().1, 0);
    a.anon = true;
    proc_entry(&a.proc, 100, 1, &daemon_args("0A-11-22-33-44-55"));
    let (out, code) = a.run();
    assert_eq!(code, 1);
    assert!(!out.to_lowercase().contains("0a-11") && !out.contains("0a:11"));
}

#[test]
fn discovery_list() {
    for (list, bad) in
        [("'192.0.2.1'", false), ("'192.0.2.1' '192.0.2.0/24'", false), ("'192.0.2.1' 'lan'", true)]
    {
        let mut a = Ap::new();
        a.set("discovery='1'");
        a.set(&format!("discovery_from={list}"));
        assert_eq!(a.run().0.contains("WARN  discovery: "), bad);
    }
}

#[test]
fn slow_lookup() {
    for (slow, learned, want) in
        [(false, false, "unifi.example"), (true, false, ""), (true, true, "192.0.2.1")]
    {
        let mut a = Ap::new();
        a.state.inform_url = "http://unifi.example:8080/inform".into();
        if learned {
            a.state.inform_addr.insert("unifi.example".into(), "192.0.2.1".into());
        }
        let (send, recv) = crossbeam_channel::bounded(1);
        a.resolve = Arc::new(move |_| {
            if slow {
                base::ignore(recv.recv_timeout(Dur::secs(21).std()));
            } else {
                clock::sleep(Dur::millis(50));
            }
            Ok("192.0.2.1".into())
        });
        let start = clock::now();
        let (out, code) = a.run();
        base::ignore(send.try_send(()));
        assert!(clock::since(start) < TIMEOUT + Dur::secs(2));
        if want.is_empty() {
            assert_eq!(code, 1);
            assert!(a.dialled.is_empty() && out.contains("FAIL  controller: "));
        } else {
            assert_eq!(code, 0, "{out}");
            assert_eq!(a.dialled, [(want.into(), 8080, TIMEOUT)]);
            assert!(out.contains("OK    controller: "));
        }
        assert_eq!(out.contains("DNS server gave no answer"), want.is_empty());
    }
}

#[test]
fn prints_as_it_goes() {
    let a = Ap::new();
    a.write_state();
    let ap = a.client();
    let path = a.root.join("report");
    let mut out = fs::File::create(&path).unwrap();
    let mut d = Doctor::new(&ap, &a.dir, false, &mut out);
    d.proc = &a.proc;
    d.own_pid = 999;
    d.resolve = Arc::new(move |_| {
        assert!(fs::read_to_string(&path).unwrap().contains("OK    adoption: "));
        Ok("192.0.2.1".into())
    });
    d.dial = Box::new(|_, _, _| Ok(()));
    assert_eq!(d.run(), 0);
}

#[test]
fn no_swap_without_space() {
    let mut a = Ap::new();
    a.setup = a.setup.replace("free 50000", "free 1500") + "wpad wpad-basic-mbedtls\n";
    let (out, code) = a.run();
    assert_eq!(code, 0);
    assert!(out.contains("1500 kB are free") && !out.contains("apk del"));
}

#[test]
fn iw_hint() {
    for apk in [true, false] {
        let mut a = Ap::new();
        a.features = "radius\n11r\n11k\n11v\n".into();
        if !apk {
            a.setup = a.setup.replace("have apk\n", "");
        }
        let out = a.run().0;
        assert!(out.contains("INFO  iw: "));
        assert_eq!(out.contains("iw-full"), apk);
    }
}

#[test]
fn diagnose_arguments() {
    for args in [
        "-doctor -ap 192.0.2.2:22",
        "-doctor -plan",
        "-plan -anon",
        "-anon",
        "-doctor extra",
        "-plan extra",
        "-doctor -state /tmp/x",
        "-plan -model U7PRO",
        "-plan -uplink-port wan",
    ] {
        let args: Vec<_> = args.split_whitespace().map(str::to_string).collect();
        let (o, g) = Options::parse("oxidair", &args).unwrap();
        assert_eq!(diagnose(&g, &o), 2);
    }
}

#[test]
fn port_hint() {
    let mut a = Ap::new();
    a.save = false;
    for i in 1..=4 {
        writeln!(a.collect, "=== port lan{i}\nmac=02:00:00:00:00:{i:02x}\noper=down").unwrap();
    }
    let out = a.run().0;
    assert!(out.contains("4 Ethernet ports") && out.contains("U6-IW (U6IW)"), "{out}");
    a.set("model='U6IW'");
    assert!(!a.run().0.contains("choose an in-wall model"));
    a.set("model='U7PG2'");
    a.collect = COLLECT.to_string()
        + r#"=== port eth0
mac=02:00:00:00:00:01
=== switchmeta
{"switch0":{"ports":[{"num":0,"device":"eth0"},{"num":1,"role":"lan","index":1}]}}
=== swconfig switch0
Port 1:
 link: port:1 link:down
"#;
    let out = a.run().0;
    assert!(out.contains("INFO  swconfig") && !out.contains("choose an in-wall model"), "{out}");
}

#[test]
fn rollback_archive() {
    let mut a = Ap::new();
    let dir = a.root.join("failed-rollback");
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(a.run().1, 0);
    fs::write(dir.join("check"), []).unwrap();
    let (out, code) = a.run();
    assert_eq!(code, 1);
    assert!(out.contains("FAIL  rollback:") && out.contains("failed-rollback privately"));
}

fn fake_proc(path: &Path, entries: &serde_json::Value) {
    for (name, data) in entries.as_object().unwrap() {
        let (pid, file) = name.split_once('/').unwrap();
        assert!(pid.parse::<u32>().is_ok() && matches!(file, "cmdline" | "stat"));
        fs::create_dir_all(path.join(pid)).unwrap();
        fs::write(path.join(name), data.as_str().unwrap()).unwrap();
    }
}

#[test]
fn golden_tools() {
    let args = ["oxidair".into(), "-model=a--b".into()];
    assert_eq!(arg_value(&args, "model").as_deref(), Some("a-b"));
    for c in base::golden::cases("uow/arg_value.jsonl") {
        let args: Vec<String> = serde_json::from_value(c.input["args"].clone()).unwrap();
        let v = arg_value(&args, c.input["name"].as_str().unwrap());
        assert_eq!(
            serde_json::json!({"value":v.as_deref().unwrap_or_default(),"ok":v.is_some()}),
            c.output,
            "{}",
            c.name
        );
    }
    for c in base::golden::cases("uow/daemons.jsonl") {
        let p = TempDir::new();
        fake_proc(&p, &c.input["proc"]);
        let found = daemons(&p, u32::try_from(c.input["self"].as_u64().unwrap()).unwrap()).unwrap();
        let got: Vec<_> = found.iter().map(|p| serde_json::json!({"pid":p.pid,"args":p.args})).collect();
        assert_eq!(serde_json::Value::Array(got), c.output, "{}", c.name);
    }
    for c in base::golden::cases("uow/swap_wpad.jsonl") {
        let su = Setup {
            apk: c.input["apk"].as_bool().unwrap(),
            basic_wpad: c.input["basic"].as_str().unwrap().into(),
            ..Default::default()
        };
        assert_eq!(swap_wpad(&su, c.input["full"].as_str().unwrap()), c.output, "{}", c.name);
    }
}

#[test]
fn golden_doctor() {
    for c in base::golden::cases("uow/doctor.jsonl") {
        let input = &c.input;
        let mut a = Ap::golden(input);
        let s = |k: &str| input[k].as_str().unwrap().to_string();
        a.anon = input["anon"].as_bool().unwrap();
        a.proc = a.root.join("golden");
        fake_proc(&a.proc, &input["proc"]);
        let ip = s("resolve");
        a.resolve = Arc::new(move |_| Ok(ip.clone()));
        let (out, code) = a.run();
        let got = out.replace(a.dir.to_str().unwrap(), AP_STATE_DIR);
        base::golden::same(&c.name, &got, c.output["text"].as_str().unwrap());
        assert_eq!(code, c.output["code"], "{}", c.name);
    }
}

fn run_swap(apk: bool, df: &str, fail: &str) -> std::process::Output {
    let su = Setup { apk, basic_wpad: "wpad-basic-mbedtls".into(), ..Default::default() };
    let swap = swap_wpad(&su, "wpad-mbedtls").replace("/etc/init.d/wpad", "wpad");
    // Run the recommendation with shell functions standing in for every
    // package and service operation. Only awk and grep are external.
    let script = r#"package() {
    case "$1" in del|remove) set -- remove "$2";; add|install) set -- add "$2";; esac
    case "$2" in wpad-basic-mbedtls) set -- "$1 basic";; wpad-mbedtls) set -- "$1 full";; esac
    echo "$1" >&2
    [ "$1" != "$FAIL" ]
}
apk() { package "$@"; }
opkg() { package "$@"; }
hostapd() { [ "$FAIL" = hostapd ] || echo 'hostapd v2.12-devel' >&2; return 1; }
wpad() { echo "wpad $1" >&2; }
"#;
    std::process::Command::new("/bin/sh")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("FAIL", fail)
        .args(["-c", &format!("{script}df() {{\n{df}\n}}\n{swap}")])
        .output()
        .unwrap()
}

fn df_stub(device: &str, free: i64) -> String {
    format!(
        "echo 'Filesystem           1K-blocks      Used Available Use% Mounted \
         on'\nprintf '%b 60000 1000 {free} 2%% /overlay\\n' '{device}'"
    )
}

#[test]
fn swap() {
    for apk in [true, false] {
        let back = "update,remove basic,add full,remove full,add basic,wpad enable,wpad start";
        for (fail, want) in [
            ("", "update,remove basic,add full,wpad enable,wpad start"),
            ("update", "update"),
            ("remove basic", "update,remove basic,remove full,add basic,wpad enable,wpad start"),
            ("add full", back),
            ("hostapd", back),
        ] {
            if apk && fail == "hostapd" {
                continue;
            }
            let out = run_swap(apk, &df_stub("/dev/loop0", 3072), fail);
            assert_eq!(
                String::from_utf8_lossy(&out.stderr).trim().replace('\n', ","),
                want,
                "apk {apk}, {fail}"
            );
        }
    }
}

#[test]
fn swap_needs_space() {
    for (df, starts) in [
        (df_stub("/dev/loop0", 3072), true),
        (df_stub("/dev/loop0", 3071), false),
        (df_stub("/dev/loop0", 0), false),
        (df_stub("/dev/a-device-with-a-long-name\\n", 50000), true),
        (df_stub("/dev/a-device-with-a-long-name\\n", 1500), false),
        (format!("[ \"$2\" = /overlay ] && return 1\n{}", df_stub("/dev/root", 50000)), true),
        (format!("[ \"$2\" = /overlay ] && return 1\n{}", df_stub("/dev/root", 1500)), false),
        ("return 1".into(), false),
    ] {
        for apk in [true, false] {
            let out = run_swap(apk, &df, "");
            assert_eq!(out.status.success(), starts, "{df}");
            assert_eq!(!out.stderr.is_empty(), starts, "{df}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                if starts { "" } else { "Not started: The swap needs 3072 kB of free flash space\n" }
            );
        }
    }
}

#[test]
fn swap_text() {
    for (name, basic, full, opkg) in [
        ("packaging/install.sh", "$basic", "$full", true),
        ("docs/packaging.md", "wpad-basic-mbedtls", "wpad-mbedtls", false),
    ] {
        let text = fs::read_to_string(base::golden::root().join(name)).unwrap();
        for apk in [true, false] {
            let su = Setup { apk, basic_wpad: basic.into(), ..Default::default() };
            if apk || opkg {
                assert!(text.contains(&swap_wpad(&su, full)), "{name}");
            }
        }
    }
}

#[test]
fn swap_text_postinst() {
    let makefile = fs::read_to_string(base::golden::root().join("packaging/openwrt/oxidair/Makefile"))
        .unwrap()
        .replace("$$", "$");
    let start = "for f in /lib/apk/packages/wpad-basic";
    let (_, body) = makefile.split_once(start).unwrap();
    let (body, _) = body.split_once("\ndone\n").unwrap();
    for list in ["lib/apk/packages", "usr/lib/opkg/info"] {
        let root = TempDir::new();
        let dir = root.join(list);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("wpad-basic-mbedtls.list"), []).unwrap();
        let script = format!("{start}{body}\ndone\n")
            .replace("/usr/lib/opkg/", &format!("{}/usr/lib/opkg/", root.display()))
            .replace("/lib/apk/", &format!("{}/lib/apk/", root.display()));
        let out = std::process::Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-c", &script])
            .output()
            .unwrap();
        let su = Setup {
            apk: list.contains("apk"),
            basic_wpad: "wpad-basic-mbedtls".into(),
            ..Default::default()
        };
        let want = swap_wpad(&su, "wpad-mbedtls");
        let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains(&format!("oxidair:   {want}\n")), "{text}");
    }
}
