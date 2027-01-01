// SPDX-License-Identifier: GPL-2.0-or-later

//! -doctor and -plan run next to the daemon. Both only read and neither
//! sends an inform, since a second one under the AP's key would compete with it.

use crate::{flag::Given, options::Options};
use base::net::{mac_string, parse_mac};
use base::{clock, err, quote, Dur, Error, Result, StrMap, Time, Url};
use device::State;
use openwrt::{Client, Setup, Snapshot, Target};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

pub(crate) const AP_STATE_DIR: &str = "/etc/oxidair/state";

#[derive(Debug)]
pub(crate) struct Process {
    pid: u32,
    args: Vec<String>,
}

/// One check, for `-status`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Check {
    pub(crate) result: &'static str,
    #[serde(rename = "check")]
    pub(crate) name: String,
    pub(crate) found: String,
    pub(crate) fix: String,
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    let mut args = args.iter().skip(1);
    while let Some(a) = args.next() {
        // The first double dash counts as one dash.
        let a = a.replacen("--", "-", 1);
        let (key, value) = match a.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (a.as_str(), None),
        };
        if key.strip_prefix('-') == Some(name) {
            return Some(value.or_else(|| args.next().map(String::as_str)).unwrap_or_default().into());
        }
    }
    None
}

fn proc_file(path: &Path) -> io::Result<String> {
    let mut b = Vec::new();
    // /proc files have no useful metadata length. Bound the read in case
    // a process has moved the end of its command line.
    fs::File::open(path)?.take(2 * 1024 * 1024).read_to_end(&mut b)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn parent_pid(proc: &Path, pid: u32) -> Option<u32> {
    let stat = proc_file(&proc.join(pid.to_string()).join("stat")).ok()?;
    // "pid (name) state ppid", where the name itself can contain ')'.
    stat.rsplit(')').next()?.split_whitespace().nth(1)?.parse().ok()
}

pub(crate) fn daemons(proc: &Path, own_pid: u32) -> io::Result<Vec<Process>> {
    let mut entries = fs::read_dir(proc)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut found = Vec::new();
    for e in entries {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        if pid == own_pid {
            continue;
        }
        let Ok(cmd) = proc_file(&e.path().join("cmdline")) else { continue }; // ended meanwhile
        let mut words = cmd.trim_end_matches('\0').split('\0');
        if words.next().and_then(|a| Path::new(a).file_name()).is_none_or(|a| a != "oxidair")
            || matches!(words.next(), Some("wire-probe" | "mesh-parent"))
        {
            continue;
        }
        let args: Vec<_> = cmd.trim_end_matches('\0').split('\0').map(String::from).collect();
        if !["models", "suggest", "dump", "doctor", "plan", "status"]
            .iter()
            .any(|name| arg_value(&args, name).is_some())
        {
            found.push(Process { pid, args });
        }
    }
    // A command the daemon starts has its parent's command line for a moment.
    let pids: BTreeSet<_> = found.iter().map(|p| p.pid).collect();
    found.retain(|p| !parent_pid(proc, p.pid).is_some_and(|id| pids.contains(&id)));
    Ok(found)
}

pub(crate) fn diagnose(given: &Given, o: &Options) -> u8 {
    if o.status_on || o.quick {
        return crate::status::command(given, o);
    }
    // The init script's config supplies these options. Refuse flags we would
    // otherwise silently ignore, and name the last of them.
    let other = given.names.iter().rev().copied().find(|k| !matches!(*k, "doctor" | "plan" | "anon" | "ap"));
    let bad = if !o.doctor_on && !o.plan_on {
        "-anon works with -doctor only".into()
    } else if let Some(other) = other {
        format!("-{other} does not go with -doctor or -plan: They read the options in /etc/config/oxidair")
    } else if let Some(arg) = given.args.first() {
        format!("unexpected argument {}", quote(arg))
    } else if !matches!(o.ap_addr.as_str(), "" | "local") {
        "-doctor and -plan run on the AP itself: Leave out -ap".into()
    } else if o.doctor_on && o.plan_on {
        "give -doctor or -plan, not both".into()
    } else if o.plan_on && o.anon {
        "-anon works with -doctor only: The plan names SSIDs".into()
    } else {
        let ap = Client::new(Target { addr: "local".into(), timeout: clock::MINUTE, ..Default::default() });
        let mut out = io::stdout().lock();
        let dir = Path::new(AP_STATE_DIR);
        if o.plan_on {
            return crate::showplan::show_plan(&mut out, &Arc::new(ap), dir);
        }
        // A DNS lookup otherwise logs the controller name.
        base::log::quiet();
        return Doctor::new(&ap, dir, o.anon, &mut out).run();
    };
    base::ignore(writeln!(io::stderr(), "{bad}"));
    2
}

#[derive(Default)]
pub(crate) struct ApConfig {
    pub(crate) mesh_up: bool,
    pub(crate) mesh_down: bool,
    scan_neighbors: bool,
    pub(crate) enabled: bool,
    pub(crate) apply: bool,
    pub(crate) ft_relay: bool,
    pub(crate) force_11k: bool,
    discovery: bool,
    pub(crate) model: String,
    pub(crate) inform_url: String,
    pub(crate) uplink_port: String,
    discovery_from: String,
}

pub(crate) fn read_ap_config(ap: &Client) -> Result<ApConfig> {
    let output = ap.run("uci show oxidair")?;
    let u = translate::parse_uci(&String::from_utf8_lossy(&output));
    let option = |name: &str| u.s(&format!("oxidair.main.{name}"));
    let string = |name: &str, default: String| match option(name) {
        "" => default,
        value => value.into(),
    };
    // These are the words that OpenWrt's config_get_bool takes.
    let flag = |name: &str, default| match option(name) {
        "1" | "on" | "true" | "yes" | "enabled" => true,
        "0" | "off" | "false" | "no" | "disabled" => false,
        _ => default,
    };
    let defaults = Options::default();
    Ok(ApConfig {
        mesh_up: flag("mesh_uplink", false),
        mesh_down: flag("mesh_downlink", false),
        enabled: flag("enabled", false),
        apply: flag("apply", true),
        ft_relay: flag("ft_relay", true),
        force_11k: flag("force_11k", false),
        discovery: flag("discovery", false),
        model: string("model", defaults.model_code),
        inform_url: string("inform_url", defaults.inform_url),
        scan_neighbors: flag("scan_neighbors", true),
        uplink_port: option("uplink_port").into(),
        discovery_from: option("discovery_from").replace("' '", " ").trim_matches('\'').into(),
    })
}

type Resolve = dyn Fn(&str) -> Result<String> + Send + Sync;
type Dial<'a> = dyn FnMut(&str, u16, Dur) -> Result<()> + 'a;

pub(crate) struct Doctor<'a> {
    ap: &'a Client,
    pub(crate) state_dir: &'a Path,
    pub(crate) proc: &'a Path,
    pub(crate) own_pid: u32,
    dial: Box<Dial<'a>>,
    resolve: Arc<Resolve>,
    anon: bool,
    w: &'a mut dyn Write,
    /// What was printed, for `-status`.
    pub(crate) checks: Vec<Check>,
    scrub: Box<dyn FnMut(&str) -> String>,
    warned: usize,
    failed: usize,
    /// New settings are not confirmed yet. The AP is not always readable then.
    pub(crate) applying: bool,
}

impl<'a> Doctor<'a> {
    pub(crate) fn new(ap: &'a Client, state_dir: &'a Path, anon: bool, w: &'a mut dyn Write) -> Self {
        Self {
            ap,
            state_dir,
            proc: Path::new("/proc"),
            own_pid: std::process::id(),
            // Connect and close without writing even a TLS handshake.
            dial: Box::new(|host, port, timeout| inform::dial_context(host, port, timeout).map(drop)),
            resolve: Arc::new(inform::inform_ip),
            anon,
            w,
            checks: Vec::new(),
            scrub: Box::new(openwrt::text_scrubber()),
            warned: 0,
            failed: 0,
            applying: false,
        }
    }

    fn line(&mut self, result: &'static str, check: &str, found: &str, fix: &str) {
        self.checks.push(Check { result, name: check.into(), found: found.into(), fix: fix.into() });
        let fix = if fix.is_empty() { String::new() } else { format!(". Fix: {fix}") };
        let mut text = format!("{result:<4}  {check}: {found}{fix}\n");
        if self.anon {
            text = (self.scrub)(&text);
        }
        // Print as we go, so even a check which hangs can be located.
        base::ignore(self.w.write_all(text.as_bytes()));
    }
    fn ok(&mut self, check: &str, found: &str) {
        self.line("OK", check, found, "");
    }
    fn info(&mut self, check: &str, found: &str) {
        self.line("INFO", check, found, "");
    }
    fn warn(&mut self, check: &str, found: &str, fix: &str) {
        self.warned = self.warned.saturating_add(1);
        self.line("WARN", check, found, fix);
    }
    fn fail(&mut self, check: &str, found: &str, fix: &str) {
        self.failed = self.failed.saturating_add(1);
        self.line("FAIL", check, found, fix);
    }

    pub(crate) fn run(&mut self) -> u8 {
        if self
            .state_dir
            .parent()
            .and_then(|p| fs::read_dir(p.join("failed-rollback")).ok())
            .is_some_and(|mut dir| matches!(dir.next(), Some(Ok(_))))
        {
            self.fail(
                "rollback",
                "An earlier change could not be restored",
                "Check free flash space and the current network and Wi-Fi settings. Save \
                 /etc/oxidair/failed-rollback privately, then remove that directory after \
                 checking the AP",
            );
        }
        let cfg = read_ap_config(self.ap);
        if let Ok(cfg) = &cfg {
            self.config(cfg);
        } else {
            self.fail(
                "config",
                "/etc/config/oxidair cannot be read",
                "Run this as root on the AP, with the package installed",
            );
        }
        let running = self.daemon(cfg.as_ref().is_ok_and(|c| c.enabled));
        if let Ok(cfg) = &cfg {
            if let Ok(state) = self.state() {
                self.controller(cfg, state.as_ref());
            }
            self.options(cfg, &running);
        }
        self.access_point(&cfg.unwrap_or_default(), &running);
        base::ignore(writeln!(
            self.w,
            "\n{} failed, {} warning(s). Nothing was changed.",
            self.failed, self.warned
        ));
        if self.anon {
            base::ignore(writeln!(
                self.w,
                "MAC and IPv4 addresses and the controller's name are replaced. Read the output \
                 before you share it."
            ));
        } else {
            base::ignore(writeln!(
                self.w,
                "The output can hold addresses of your network. For a bug report use: oxidair -doctor -anon"
            ));
        }
        u8::from(self.failed != 0)
    }

    fn config(&mut self, cfg: &ApConfig) {
        if let Some(m) = models::lookup(&cfg.model) {
            self.ok("model", &format!("{} ({})", m.display, m.code));
        } else {
            self.fail(
                "model",
                &format!("{} is no UniFi model the daemon knows, so it does not start", quote(&cfg.model)),
                "Pick one from oxidair -ap local -suggest and set it with uci set \
                 oxidair.main.model=CODE; uci commit oxidair; \
                 /etc/init.d/oxidair restart",
            );
        }
        if cfg.enabled {
            self.ok("service", "Enabled in /etc/config/oxidair");
        } else {
            self.warn(
                "service",
                "Switched off in /etc/config/oxidair",
                "uci set oxidair.main.enabled=1; uci commit oxidair; \
                 /etc/init.d/oxidair start",
            );
        }
        if !cfg.apply {
            self.info(
                "apply",
                "Option apply is 0: The controller's settings are logged, not applied. oxidair -plan shows them",
            );
        }
        if cfg.discovery && discovery::check_from(&cfg.discovery_from).is_err() {
            self.warn(
                "discovery",
                "Option discovery_from has an entry that is no address and no network, so \
                 discovery stays off",
                "uci set oxidair.main.discovery_from=ADDRESS; uci commit oxidair; \
                 /etc/init.d/oxidair restart",
            );
        }
    }

    fn options(&mut self, cfg: &ApConfig, running: &[Process]) {
        for p in running {
            let mut old = Vec::new();
            if let Some(v) = arg_value(&p.args, "model").filter(|v| !v.eq_ignore_ascii_case(&cfg.model)) {
                old.push(format!("model {}", quote(&v)));
            }
            let on = |name| arg_value(&p.args, name).is_some_and(|v| v != "false");
            for (name, actual, configured) in [
                ("apply", on("apply"), cfg.apply),
                ("mesh_downlink", on("mesh-downlink"), cfg.mesh_down),
                ("scan_neighbors", !on("no-scan-neighbors"), cfg.scan_neighbors),
            ] {
                if actual != configured {
                    old.push(format!("{name} {}", if actual { "on" } else { "off" }));
                }
            }
            if !old.is_empty() {
                let fix = if models::lookup(&cfg.model).is_some() {
                    "/etc/init.d/oxidair restart"
                } else {
                    "Do not restart it yet, as it does not start with the model in the config. Set \
                     a known model first (see the model line)"
                };
                self.warn(
                    "daemon options",
                    &format!(
                        "The running daemon was started with {}, and /etc/config/oxidair says otherwise",
                        old.join(" and ")
                    ),
                    fix,
                );
                return;
            }
        }
    }

    fn daemon(&mut self, enabled: bool) -> Vec<Process> {
        let Ok(found) = daemons(self.proc, self.own_pid) else {
            self.warn("daemon", "The running processes cannot be read", "Run this as root on the AP");
            return Vec::new();
        };
        match found.as_slice() {
            [] if enabled => self.fail(
                "daemon",
                "The service is enabled and no daemon is running",
                "/etc/init.d/oxidair start, then read logread -e oxidair",
            ),
            [] => self.info("daemon", "Not running"),
            [p] => self.ok("daemon", &format!("One is running (process {})", p.pid)),
            many => {
                let pids = many.iter().map(|p| p.pid.to_string()).collect::<Vec<_>>().join(", ");
                self.fail(
                    "daemon",
                    &format!(
                        "{} daemons are running (process {pids}), and only one may inform for an AP",
                        many.len()
                    ),
                    "/etc/init.d/oxidair stop, then kill the process that is left, then \
                     /etc/init.d/oxidair start",
                );
            }
        }
        found
    }

    // An unreadable state stops the controller check. A missing one uses the
    // config. Never print the keys in either case.
    fn state(&mut self) -> Result<Option<State>, ()> {
        let dir = self.state_dir.display();
        let m = match fs::metadata(self.state_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.info("state", &format!("{dir} is not there yet: The first start makes it"));
                return Ok(None);
            }
            Ok(fi) if fi.is_dir() => fi.permissions().mode() & 0o777,
            _ => {
                self.fail(
                    "state",
                    &format!("{dir} cannot be read as a directory"),
                    "Run this as root on the AP",
                );
                return Err(());
            }
        };
        if m == 0o700 {
            self.ok("state", &format!("{dir} has mode 700"));
        } else {
            self.warn(
                "state",
                &format!("{dir} has mode {m:o}, not 700, and it holds the device key"),
                &format!("chmod 700 {dir}"),
            );
        }
        let file = self.state_dir.join("state.json");
        let Ok(state) = State::load(&file) else {
            self.fail(
                "adoption",
                &format!("{} cannot be read, so the daemon does not start", file.display()),
                "Run this as root. If it still fails, remove the AP in the UniFi, delete the \
                 file and adopt again",
            );
            return Err(());
        };
        match &state {
            Some(st) if st.adopted && st.confirmed => self.ok("adoption", "Adopted"),
            Some(st) if st.adopted => self.warn(
                "adoption",
                "The AP has a key, and the controller has not answered with it yet",
                "Read logread -e oxidair, and see the controller check",
            ),
            _ => {
                self.info(
                    "adoption",
                    "Not adopted yet: Click Adopt in the UniFi once the AP is listed there",
                );
            }
        }
        if let Some(st) = state.as_ref().filter(|s| s.rolled_back && s.system_cfg_n > 0) {
            let mut why = st.rollback_reason.to_string();
            if st.rollback_at > 0 {
                why.push_str(&Time::unix(st.rollback_at).utc(", %Y-%m-%dT%H:%M:%SZ"));
            }
            // Set before the settings are applied, until it is known how that went
            self.applying = st.retry_on_start;
            if self.applying {
                self.info(
                    "settings",
                    &format!(
                        "New settings are being applied and are not confirmed yet ({why}). After \
                         an interruption the AP tries again by itself. Look again in six minutes"
                    ),
                );
            } else {
                self.warn(
                    "settings",
                    &format!("The last settings were rolled back: {why}"),
                    "Check logread -e oxidair, correct the settings in UniFi and provision the AP again",
                );
            }
        }
        Ok(state)
    }
}

const DNS_SLOW: &str = "The DNS server gave no answer for its host name in 5 s";
const TIMEOUT: Dur = Dur::secs(5);

fn literal_host(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|u| {
        let h = u.hostname();
        h.parse::<IpAddr>().is_ok()
            || h.split_once('%')
                .is_some_and(|(address, zone)| !zone.is_empty() && address.parse::<Ipv6Addr>().is_ok())
    })
}

fn dial_error(e: &Error) -> String {
    if e.kind == base::error::Kind::Timeout {
        return "no answer in 5 s".into();
    }
    // Do not leak address or resolver details into an anonymous report.
    let msg = e.to_string();
    if let Some((_, why)) = msg.rsplit_once("connect: ") {
        if matches!(
            why,
            "connection refused"
                | "no route to host"
                | "network is unreachable"
                | "permission denied"
                | "cannot assign requested address"
                | "connection reset by peer"
                | "operation not permitted"
                | "network is down"
        ) {
            return format!("connect: {why}");
        }
    }
    "its host has no usable address on this AP".into()
}

/// Without what could hold a login or a token.
pub(crate) fn bare_url(raw: &str) -> Option<Url> {
    let u = Url::parse(raw).ok()?;
    Some(Url { user: None, query: None, fragment: None, ..u })
}

impl Doctor<'_> {
    fn show_url(&self, raw: &str) -> String {
        let Some(mut u) = bare_url(raw) else { return "the inform URL".into() };
        if self.anon && u.hostname().parse::<Ipv4Addr>().is_err() {
            u.host = match u.port() {
                "" => "controller.example".into(),
                p => format!("controller.example:{p}"),
            };
        }
        u.to_string()
    }

    fn controller(&mut self, cfg: &ApConfig, state: Option<&State>) {
        const SET_URL: &str = "uci set oxidair.main.inform_url=http://ADDRESS:8080/inform; uci commit \
                               oxidair; /etc/init.d/oxidair restart";
        let forget =
            format!("/etc/init.d/oxidair stop; rm {AP_STATE_DIR}/state.json; /etc/init.d/oxidair start");
        let bad = !device::valid_inform_url(&cfg.inform_url);
        if bad && state.is_some() {
            self.warn(
                "inform_url",
                "The option is no http or https URL. The daemon uses the address in its state for now",
                SET_URL,
            );
        } else if bad {
            self.fail("inform_url", "The option is no http or https URL", SET_URL);
            return;
        } else if !literal_host(&cfg.inform_url) {
            self.warn(
                "inform_url",
                "The option has a host name, which works only if this AP can resolve it",
                SET_URL,
            );
        } else {
            self.ok("inform_url", "The option has an IP address");
        }
        let mut raw = &cfg.inform_url;
        let adopted = state.is_some_and(|st| st.adopted);
        if let Some(st) = state.filter(|st| st.inform_url != cfg.inform_url) {
            raw = &st.inform_url;
            let shown = self.show_url(raw);
            if adopted {
                self.info(
                    "inform address",
                    &format!(
                        "The daemon uses {shown} from its state, not option inform_url: The controller \
                         can move an adopted AP to another address"
                    ),
                );
            } else if !bad && !st.inform_option.is_empty() && st.inform_option == cfg.inform_url {
                self.info(
                    "inform address",
                    &format!("The daemon uses {shown} from its state: A controller gave the AP this address"),
                );
            } else if !bad && !st.inform_option.is_empty() {
                self.warn(
                    "inform address",
                    &format!("The daemon uses {shown} from its state. The option inform_url was changed"),
                    "/etc/init.d/oxidair restart",
                );
            } else if !bad {
                self.warn(
                    "inform address",
                    &format!(
                        "The daemon uses {shown} from its state. A changed option inform_url has no \
                         effect while state.json is there"
                    ),
                    &forget,
                );
            }
        }
        let Some(u) = Url::parse(raw).ok().filter(|_| device::valid_inform_url(raw)) else {
            self.fail("controller", "The inform URL in the state is no http or https URL", &forget);
            return;
        };
        if let Some(st) = state {
            for (host, ip) in &st.inform_addr {
                inform::set_inform_addr(host, ip);
            }
        }
        let mut host = u.hostname();
        let mut why = String::new();
        let mut fix = "Check the address and port of the controller, its firewall and the AP's cable";
        if host.parse::<Ipv6Addr>().is_ok_and(|a| a.is_unicast_link_local()) {
            why = " has a link-local address, which needs the AP's interface as its zone".into();
            fix = "Add the zone to the address, as in http://[fe80::1%25br-lan]:8080/inform";
        } else if let Err(e) = self.lookup(raw) {
            let fallback = state.map_or("", |st| st.inform_addr.s(host));
            fix = "Check the AP's DNS server, or use the controller's IP address in the inform URL";
            if e.is(DNS_SLOW) && !fallback.is_empty() {
                host = fallback;
            } else {
                why = format!(" cannot be reached: {e}");
            }
        }
        let tls = u.scheme == "https";
        if why.is_empty() {
            let port = match u.port() {
                "" => Ok(if tls { 443 } else { 80 }),
                value => value.parse().map_err(|_| err!("invalid port")),
            };
            if let Err(e) = port.and_then(|p| (self.dial)(host, p, TIMEOUT)) {
                why = format!(" does not accept a TCP connection ({})", dial_error(&e));
            }
        }
        let shown = self.show_url(raw);
        if why.is_empty() {
            let mut text = format!("{shown} accepts a TCP connection. No inform was sent");
            if tls {
                text.push_str(", and the TLS certificate was not checked");
            }
            self.ok("controller", &text);
        } else {
            let why = shown + &why;
            if cfg.discovery && !adopted {
                self.warn(
                    "controller",
                    &format!("{why}. With discovery the controller can still find the AP"),
                    fix,
                );
            } else if !cfg.enabled && state.is_none() {
                self.warn("controller", &format!("{why}. The service is off and has not run yet"), fix);
            } else {
                self.fail("controller", &why, fix);
            }
        }
    }

    // DNS and the connection each have five seconds. A resolver that takes
    // longer may still finish after this one-shot command has returned.
    fn lookup(&self, raw: &str) -> Result<()> {
        let resolve = self.resolve.clone();
        let raw = raw.to_owned();
        let (tx, rx) = crossbeam_channel::bounded(1);
        let failed = || err!("The DNS lookup of its host name failed");
        std::thread::Builder::new()
            .name("lookup".into())
            .spawn(move || {
                base::ignore(tx.send(resolve(&raw)));
            })
            .map_err(|_| failed())?;
        match rx.recv_timeout(TIMEOUT.std()) {
            Ok(Ok(_)) => Ok(()),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => Err(Error::mark(DNS_SLOW)),
            _ => Err(failed()),
        }
    }

    fn access_point(&mut self, cfg: &ApConfig, running: &[Process]) {
        let Ok(su) = self.ap.setup() else {
            self.fail("access point", "The AP cannot be read", "Run this as root on the AP");
            return;
        };
        if cfg.enabled && !su.boot {
            self.warn("boot", "The service does not start when the AP starts", "/etc/init.d/oxidair enable");
        }
        if !su.bridge {
            self.fail(
                "br-lan",
                "There is no interface br-lan, and the daemon takes the AP's MAC address from it",
                "Name the LAN bridge br-lan in /etc/config/network",
            );
            self.packages(cfg, &su);
            return;
        }
        let snap = match self.ap.collect() {
            Ok(s) => s,
            Err(_) if self.applying => {
                self.info(
                    "access point",
                    "It cannot be read while new settings are being applied. Look again in six minutes",
                );
                self.packages(cfg, &su);
                return;
            }
            Err(e) => {
                let why = e.to_string().split_whitespace().collect::<Vec<_>>().join(" ");
                self.fail(
                    "access point",
                    &format!("The daemon cannot read this AP ({why})"),
                    "Run this as root. If it still fails, report it with the output of oxidair -dump -",
                );
                self.packages(cfg, &su);
                return;
            }
        };
        self.lan(&su, &snap, running);
        if snap.ports.len() >= 3 && models::lookup(&cfg.model).is_some_and(|m| m.rear_uplink_port() == 0) {
            self.info(
                "ports",
                &format!(
                    "{} Ethernet ports. For port squares and wired clients in UniFi, choose an \
                     in-wall model such as U6-IW (U6IW) before adoption",
                    snap.ports.len()
                ),
            );
        }
        if snap.ports.iter().any(|p| !p.switch.is_empty()) {
            self.info(
                "swconfig",
                "UniFi can show the switch jacks. Set their VLANs and port state in OpenWrt",
            );
        }
        self.radios(&su, &snap);
        self.hostapd(&su);
        self.packages(cfg, &su);
    }

    fn lan(&mut self, su: &Setup, snap: &Snapshot, running: &[Process]) {
        let mac = parse_mac(&snap.mac);
        let started = running
            .iter()
            .rev()
            .filter_map(|p| arg_value(&p.args, "mac").as_deref().and_then(parse_mac))
            .find(|m| Some(*m) != mac);
        match (mac, started) {
            (Some([first, ..]), _) if first & 1 != 0 => self.bad_mac(),
            (None, _) => self.bad_mac(),
            (Some(m), Some(v)) => self.fail(
                "br-lan",
                &format!(
                    "The daemon was started with MAC address {} and br-lan has {} now",
                    mac_string(&v),
                    mac_string(&m)
                ),
                "/etc/init.d/oxidair restart",
            ),
            _ if snap.ip.is_empty() => self.warn(
                "br-lan",
                &format!("MAC address {}, no IPv4 address", snap.mac),
                "Give the interface lan an address, unless the AP is managed on another interface",
            ),
            _ => self.ok("br-lan", &format!("MAC address {}, IPv4 address {}", snap.mac, snap.ip)),
        }
        if !su.mesh_mac.is_empty() {
            self.warn(
                "mesh",
                &format!(
                    "The wireless uplink has the same MAC address as {}: A UniFi AP as the parent \
                     drops what this AP itself sends, while its Wi-Fi clients work",
                    su.mesh_mac
                ),
                "See logread -e unifi-mesh. A WLAN for this AP on 5 GHz gives the uplink \
                 another address on most devices",
            );
        }
        match su.guest_lan() {
            Ok(()) => {
                self.ok(
                    "gateway",
                    &format!("{} is reached through {}, in its subnet", su.gateway, su.route_dev),
                );
            }
            Err(why) => {
                self.warn("gateway",&format!("{why}: Guests on the shared LAN stay cut off, and other Wi-Fi clients get no \
                           address if the cable is not in a port of br-lan"),
                "Put the cable in a port of br-lan, with the AP's address on br-lan (README, Requirements)");
            }
        }
    }

    fn bad_mac(&mut self) {
        self.fail(
            "br-lan",
            "br-lan has no usable MAC address, and the daemon does not start without one",
            "Check the ports of br-lan in /etc/config/network",
        );
    }

    fn radios(&mut self, su: &Setup, snap: &Snapshot) {
        let radios = snap
            .radios
            .iter()
            .map(|r| {
                let name = if r.section.is_empty() { &r.phy } else { &r.section };
                let band = match r.band.as_str() {
                    "ng" => "2.4 GHz",
                    "6e" => "6 GHz",
                    _ => "5 GHz",
                };
                let mut text = format!("{name} {band}");
                if !r.hw_name.is_empty() {
                    base::ignore(write!(text, " ({})", r.hw_name));
                }
                text
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut switch_on = String::new();
        for r in &snap.off_radios {
            base::ignore(write!(switch_on, "uci set wireless.{r}.disabled=0; "));
        }
        switch_on += "uci commit wireless; wifi; /etc/init.d/oxidair restart";
        let off = snap.off_radios.join(", ");
        if radios.is_empty() && !off.is_empty() {
            self.warn(
                "radios",
                &format!(
                    "All are disabled in /etc/config/wireless ({off}), so the UniFi shows the AP \
                     without radios"
                ),
                &format!("Leave it if that is wanted, else {switch_on}"),
            );
        } else if radios.is_empty() {
            self.fail(
                "radios",
                "No Wi-Fi radio found",
                "Install the Wi-Fi driver of this AP, and rpcd-mod-iwinfo",
            );
        } else {
            if su.failed_radios.is_empty() {
                self.ok("radios", &radios);
            } else {
                self.warn(
                    "radios",
                    &format!("{radios}. OpenWrt has given up starting {}", su.failed_radios.join(", ")),
                    "Look for the cause in logread | grep -E 'netifd|hostapd'",
                );
            }
            if !off.is_empty() {
                self.info(
                    "radios off",
                    &format!(
                        "Disabled in /etc/config/wireless and not shown in the UniFi: {off}. To switch \
                         one on: {switch_on}"
                    ),
                );
            }
        }
    }

    fn hostapd(&mut self, su: &Setup) {
        if !su.hostapd {
            self.fail(
                "hostapd",
                "Neither hostapd nor wpad is installed, so there is no Wi-Fi",
                &(install(su, "wpad-mbedtls") + START_WPAD),
            );
            return;
        }
        if !su.hostapd_runs {
            self.fail(
                "hostapd",
                "It is installed and does not run, so there is no Wi-Fi. A full flash can cut the file off",
                &format!("Free some flash space, then over a cable: {}", reinstall_wpad(su)),
            );
            return;
        }
        let f = self.ap.features();
        if !f.probe_error.is_empty() {
            self.warn(
                "hostapd",
                &format!("Its features cannot be read ({})", f.probe_error),
                "Run oxidair -doctor again",
            );
            return;
        }
        let missing = [(f.k, "802.11k"), (f.v, "802.11v"), (f.r, "802.11r"), (f.radius, "WPA-Enterprise")]
            .into_iter()
            .filter_map(|(has, name)| (!has).then_some(name))
            .collect::<Vec<_>>()
            .join(", ");
        if !su.basic_wpad.is_empty() {
            let full = su.basic_wpad.replacen("-basic", "", 1);
            let mut text = format!("{} is a basic build, without the runtime deny list", su.basic_wpad);
            if !missing.is_empty() {
                base::ignore(write!(text, " and without {missing}"));
            }
            let fix = if su.free_kb < SWAP_SPACE {
                format!(
                    "Free some flash space first. A swap for {full} needs {SWAP_SPACE} kB and {} kB \
                     are free. Without that room the AP can end up without hostapd",
                    su.free_kb
                )
            } else {
                format!(
                    "Over a cable, as the Wi-Fi restarts ({} kB of flash space are free, \
                     {SWAP_SPACE} kB are needed): {}",
                    su.free_kb,
                    swap_wpad(su, &full)
                )
            };
            self.warn("hostapd", &text, &fix);
        } else if !missing.is_empty() {
            self.warn(
                "hostapd",
                &format!("It has no {missing}"),
                "Install a full wpad, for example wpad-mbedtls (README, Requirements)",
            );
        } else {
            self.ok("hostapd", "Full build: 802.11k, 802.11v, 802.11r, WPA-Enterprise");
        }
        if f.ccmp.is_empty() {
            let mut text =
                "It does not list the radio ciphers. Only WPA-Enterprise uses the list".to_string();
            if su.apk {
                text += ", and the optional package iw-full has it";
            }
            self.info("iw", &text);
        }
    }

    fn packages(&mut self, cfg: &ApConfig, su: &Setup) {
        self.package(
            su,
            su.hostapd_cli,
            "hostapd-utils",
            "blocking a client at once and MAC filter changes without a Wi-Fi restart",
        );
        self.package(su, su.nft, "nftables", "guest WLANs, and rate limits without tc");
        if self.ap.guest_bridge() {
            self.ok("kmod-nft-bridge", "Installed (guest isolation and VLAN protection)");
        } else {
            self.warn(
                "kmod-nft-bridge",
                "Missing guest isolation and VLAN protection. Existing VLAN WLANs stay on \
                 without local protection, new ones wait",
                &install(su, "kmod-nft-bridge"),
            );
        }
        if cfg.ft_relay {
            self.package(su, su.veth, "kmod-veth", "fast roaming with UniFi APs");
        }
    }

    fn package(&mut self, su: &Setup, has: bool, pkg: &str, why: &str) {
        if has {
            self.ok(pkg, &format!("Installed ({why})"));
        } else {
            self.warn(pkg, &format!("Not found. It is needed for {why}"), &install(su, pkg));
        }
    }
}

fn install(su: &Setup, pkg: &str) -> String {
    if su.apk {
        format!("apk update && apk add {pkg}")
    } else {
        format!("opkg update && opkg install {pkg}")
    }
}

// Removing a package in the image may free no space. Leave room both
// for the full build (1900 kB) and for restoring the basic one (1112 kB).
const SWAP_SPACE: i64 = 3072;
const START_WPAD: &str = " && /etc/init.d/wpad enable && /etc/init.d/wpad start";

fn swap_wpad(su: &Setup, full: &str) -> String {
    // Refresh lists before removing anything. Remove a failed full install
    // first so it no longer conflicts with the basic package in /etc/apk/world.
    // opkg can report success on a full flash, so check hostapd itself.
    let basic = &su.basic_wpad;
    let swap = if su.apk {
        format!(
            "apk update && {{ apk del {basic} && apk add {full} || {{ apk del {full}; apk \
             add {basic}; }}; }}"
        )
    } else {
        format!(
            "opkg update && {{ opkg remove {basic} && opkg install {full} && hostapd -v \
             2>&1 | grep -q 'hostapd v' || {{ opkg remove {full}; opkg install {basic}; }}; \
             }}"
        )
    };
    // df puts a long device name on its own line.
    format!(
        "if {{ df -k /overlay 2>/dev/null || df -k /; }} | awk '/%/ {{ f = $(NF-2) }} \
         END {{ exit (f+0 < {SWAP_SPACE}) }}'; then {swap}{START_WPAD}; else echo 'Not \
         started: The swap needs {SWAP_SPACE} kB of free flash space'; false; fi"
    )
}

fn reinstall_wpad(su: &Setup) -> String {
    let w = &su.wpad;
    let command = if w.is_empty() {
        install(su, "wpad-mbedtls")
    } else if su.apk {
        format!("apk update && apk del {w} && apk add {w}")
    } else {
        format!("opkg update && opkg remove {w} && opkg install {w}")
    };
    command + START_WPAD
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
pub(crate) mod tests;
