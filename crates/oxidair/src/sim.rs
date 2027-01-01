// SPDX-License-Identifier: GPL-2.0-or-later

//! A simulated AP for the tests.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::string_slice,
    clippy::format_push_string,
    reason = "tests"
)]

use crate::daemon::{Core, Daemon};
use crate::guest::GUEST_CALM;
use crate::options::Options;
use crate::scan::Scanner;
use crate::tool_tests::TempDir;
use base::clock::{self, Frozen, SECOND};
use base::exec::{Failed, Output};
use base::json::json;
use base::text::cut;
use base::{err, Dur, Time};
use openwrt::Client;
use regex_lite::Regex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;

/// The second in which every simulation begins.
pub(crate) const SIM_START: Time = Time::unix(1_000_000_000);
pub(crate) const DEVS: [&str; 2] = ["radio0", "radio1"];

/// An AP with two radios on a clock of its own. UCI, netifd's report
/// and the air differ while a radio restarts. The SSID of a guest WLAN starts
/// with G, that of an ordinary one with O. One with F can change roles.
/// After rollback it has the role of the last successful plan.
///
/// Its clock follows the test's: Every command and every look at the state
/// first lets the seconds pass that the daemon has slept.
#[derive(Default)]
pub(crate) struct Ap {
    /// seconds
    pub t: i64,
    thread: Option<ThreadId>,
    pub rnd: Rnd,
    /// radios can take a minute to restart, or to get on the air
    pub slow: bool,
    pub uci: Vec<Section>,
    pub radios: BTreeMap<&'static str, Radio>,
    /// the guest rules are loaded, for ifs
    pub table: bool,
    pub ifs: Vec<String>,
    pub marker: String,
    /// the ruleset that is loaded next
    rules: String,
    pub loaded: String,
    /// sections with a schedule
    pub sched: Vec<String>,
    pub wlans: Vec<Wlan>,
    pub n: usize,

    /// nft loads fail
    pub broken: bool,
    /// the radios stay down after an apply
    pub sick: bool,
    /// the apply reports an error
    pub stuck: bool,
    /// the interfaces cannot be read
    pub blind: bool,
    /// no kmod-nft-bridge
    pub no_bridge: bool,
    /// netifd lists no radio, whatever is on the air
    pub no_radios: bool,
    /// the same after a reload, only for a plan
    pub no_plan: bool,
    /// rules were loaded that do not block the LAN
    pub weak: bool,
    /// the last ones set
    pub grants: String,
    /// requested roles for SSIDs with F
    pub guest: BTreeMap<String, bool>,
    /// roles before a failed apply
    confirmed: Option<(BTreeMap<String, bool>, Vec<Wlan>)>,
    pub backup: Vec<Section>,
    pub reloads: usize,
    pub reads: usize,
    /// seconds with a guest WLAN on the air without rules
    pub open: usize,
    /// seconds with an ordinary one that has them
    pub covered: usize,
    pub apply_time: i64,
    pub rollback_time: i64,
    /// when the last rollback was done
    pub rolled_back: i64,
    /// OpenWrt 25.12 and later
    pub counts_named: bool,
    /// for the next restart: down, named, up
    pub late: Option<[i64; 3]>,

    /// Stations stay associated while a radio restarts, and the kernel
    /// renames the interfaces after netifd reports the new names. air has the
    /// kernel's names.
    pub survive: bool,
    /// sync_ap runs
    syncing: bool,
    /// times the learned sets were emptied
    pub clearings: usize,
    /// the clearing that a guest WLAN was last disconnected for
    kicked_at: BTreeMap<String, usize>,
    /// guest WLANs with stations that lost their bindings
    pub unbound: BTreeSet<String>,
    /// interface and SSID
    pub kicks: Vec<String>,
    /// disconnects that should not be
    pub bad: Vec<String>,
    /// What changed the AP, with the second, for the recorded sequences.
    pub events: Option<Vec<String>>,
    state_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Section {
    pub name: String,
    pub kind: String,
    pub opt: BTreeMap<String, String>,
}

pub(crate) fn section(name: &str, kind: &str, opt: &[(&str, &str)]) -> Section {
    let opt = opt.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Section { name: name.into(), kind: kind.into(), opt }
}

impl Section {
    fn get(&self, opt: &str) -> &str {
        self.opt.get(opt).map_or("", String::as_str)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Bss {
    pub sec: String,
    pub name: String,
    pub ssid: String,
}

#[derive(Default)]
pub(crate) struct Radio {
    /// on the air
    pub air: Vec<Bss>,
    /// as netifd has them
    pub names: Vec<Bss>,
    /// when a restart takes the old ones down, names the new ones, has them on the air
    at: Option<[i64; 3]>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Wlan {
    pub ssid: String,
    pub slot: usize,
    pub on: bool,
    pub sched: bool,
    pub radios: [bool; 2],
}

pub(crate) fn wlan(ssid: &str, slot: usize, radios: [bool; 2]) -> Wlan {
    Wlan { ssid: ssid.into(), slot, on: true, sched: false, radios }
}

/// A WLAN on the first radio.
pub(crate) fn sim_on(ssid: &str, slot: usize) -> Wlan {
    wlan(ssid, slot, [true, false])
}

/// Random numbers of our own, or those of a recorded sequence.
pub(crate) enum Rnd {
    Seed(u64),
    /// Recorded numbers of 63 bits, in order.
    Drawn(VecDeque<i64>),
}

impl Default for Rnd {
    fn default() -> Self {
        Rnd::Seed(0)
    }
}

impl Rnd {
    /// A number from 0 to below `n`. A drawn one is used as it was when the
    /// sequence was recorded.
    pub(crate) fn intn(&mut self, n: i64) -> i64 {
        match self {
            Rnd::Seed(s) => {
                // splitmix64
                *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *s;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let n = u64::try_from(n).expect("a bound above 0");
                i64::try_from((z ^ (z >> 31)) % n).expect("below an i64")
            }
            Rnd::Drawn(q) => {
                let mut next = || q.pop_front().expect("more random numbers than recorded") >> 32;
                if n & (n - 1) == 0 {
                    return next() & (n - 1);
                }
                let most = (1i64 << 31) - 1 - (1i64 << 31) % n;
                loop {
                    let v = next();
                    if v <= most {
                        return v % n;
                    }
                }
            }
        }
    }
    /// The place of one of `len` things.
    pub(crate) fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.intn(i64::try_from(len).unwrap())).unwrap()
    }
    pub(crate) fn one_in(&mut self, n: i64) -> bool {
        self.intn(n) == 0
    }
}

static SCHEDULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(unifi_\w+) (?:on|off) - 0 0").unwrap());
static KICK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"hostapd\.([\w.-]+) (get_clients|del_client)").unwrap());

/// The strings in double quotes.
fn quoted(s: &str) -> Vec<String> {
    s.split('"').skip(1).step_by(2).map(Into::into).collect()
}

/// A short stand-in for a text in the event log (FNV-1a).
fn digest(s: &str) -> String {
    let h = s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    format!("{h:016x}")
}

impl Ap {
    /// Lets the seconds pass that the daemon has slept.
    fn catch_up(&mut self) {
        if self.thread != Some(std::thread::current().id()) {
            return; // without the test's clock
        }
        let now = clock::now().since(SIM_START).as_secs();
        while self.t < now {
            self.step();
        }
    }

    fn event(&mut self, text: impl FnOnce() -> String) {
        if let Some(e) = &mut self.events {
            e.push(format!("{} {}", self.t, text()));
        }
    }

    pub(crate) fn find(&mut self, name: &str) -> Option<&mut Section> {
        self.uci.iter_mut().find(|x| x.name == name)
    }

    pub(crate) fn opt(&self, sec: &str, opt: &str) -> String {
        self.uci.iter().find(|x| x.name == sec).map_or("", |x| x.get(opt)).into()
    }

    pub(crate) fn set(&mut self, sec: &str, opt: &str, value: &str) {
        self.find(sec).unwrap().opt.insert(opt.into(), value.into());
    }

    fn show(&self) -> (String, String) {
        let (mut uci, mut ids) = (String::new(), String::new());
        for x in &self.uci {
            uci += &format!("wireless.{}={}\n", x.name, x.kind);
            if x.kind == "wifi-iface" {
                ids += &format!("{}\n", x.name);
            }
            for (k, v) in &x.opt {
                uci += &format!("wireless.{}.{k}='{v}'\n", x.name);
            }
        }
        (uci, ids)
    }

    /// The interfaces that UCI asks for, named as OpenWrt does it.
    fn bsses(&self, dev: &str) -> Vec<Bss> {
        let mut n = 0;
        let off = self.opt(dev, "disabled") == "1";
        let mut out = Vec::new();
        for x in &self.uci {
            if x.kind != "wifi-iface" || off || x.get("device") != dev || x.get("disabled") == "1" {
                continue;
            }
            let mut name = x.get("ifname").to_string();
            if name.is_empty() {
                name = format!("phy{}-ap{n}", &dev[5..]);
                n += 1;
            } else if self.counts_named {
                n += 1;
            }
            out.push(Bss { sec: x.name.clone(), name, ssid: x.get("ssid").into() });
        }
        out
    }

    pub(crate) fn reload(&mut self, all: bool) {
        self.reloads += 1;
        for dev in DEVS {
            if !all && self.radios[dev].at.is_none() && self.bsses(dev) == self.radios[dev].air {
                continue;
            }
            let mut down = self.t + self.rnd.intn(4);
            if self.slow && self.rnd.one_in(3) {
                down += 35 + self.rnd.intn(20);
            }
            let named = down + 1 + self.rnd.intn(5);
            let mut up = named + self.rnd.intn(2);
            if self.survive {
                up = named + self.rnd.intn(GUEST_CALM.as_secs());
            }
            if self.slow && self.rnd.one_in(2) {
                up = named + 62; // radar check
            }
            let at = match self.late {
                Some(late) => late.map(|l| self.t + l),
                None => [down, named, up],
            };
            self.radios.get_mut(dev).unwrap().at = Some(at);
        }
    }

    fn step(&mut self) {
        self.t += 1;
        for dev in DEVS {
            let Some([down, named, up]) = self.radios[dev].at else { continue };
            if self.t < down {
                continue;
            }
            let mut names = self.bsses(dev);
            let r = self.radios.get_mut(dev).unwrap();
            if !self.survive {
                for b in r.air.drain(..) {
                    self.unbound.remove(&format!("{dev} {}", b.ssid));
                }
            }
            if self.t < named {
                for n in &mut names {
                    n.name.clear();
                }
            }
            if self.t >= up {
                for b in &r.air {
                    if !names.iter().any(|n| n.ssid == b.ssid) {
                        self.unbound.remove(&format!("{dev} {}", b.ssid));
                    }
                }
                r.air.clone_from(&names);
                r.at = None;
            }
            r.names = names;
        }
        let wrong = self.wrong();
        self.open += usize::from(wrong.iter().any(|w| w.starts_with('G')));
        self.covered += usize::from(wrong.iter().any(|w| w.starts_with('O')));
    }

    /// The kind of a WLAN. None for one with F where the controller does not
    /// have it, with its role.
    fn role(&self, ssid: &str, dev: &str) -> (bool, bool) {
        if !ssid.starts_with('F') {
            return (ssid.starts_with('G'), true);
        }
        let (roles, wlans) = match &self.confirmed {
            Some((roles, wlans)) if self.sick || self.rejected() => (roles, wlans),
            _ => (&self.guest, &self.wlans),
        };
        let radio = usize::from(dev == DEVS[1]);
        let known = wlans.iter().any(|w| w.ssid == ssid && w.radios[radio]);
        (roles.get(ssid).copied().unwrap_or_default(), known)
    }

    /// The daemon has noted that the settings were rolled back.
    fn rejected(&self) -> bool {
        std::fs::read_to_string(&self.state_path).is_ok_and(|s| s.contains("\"rolled_back\": true"))
    }

    /// The learned sets are empty now. Every guest that is associated
    /// needs a new lease.
    fn cleared(&mut self) {
        self.clearings += 1;
        for dev in DEVS {
            for b in &self.radios[dev].air {
                if self.role(&b.ssid, dev) == (true, true) {
                    self.unbound.insert(format!("{dev} {}", b.ssid));
                }
            }
        }
    }

    /// Answers the two scripts of kick_guests. Its objects have the
    /// kernel's names. Each interface has one station.
    fn hostapd(&mut self, name: &str, call: &str) -> String {
        for dev in DEVS {
            let Some(b) = self.radios[dev].air.iter().find(|b| b.name == name).cloned() else { continue };
            if call == "get_clients" {
                return format!(
                    "{{\"ssid\":\"{}\"}}\n=== clients\n{{\"clients\":{{\"02:00:00:00:00:0a\":{{}}}}}}",
                    b.ssid
                );
            }
            let key = format!("{dev} {}", b.ssid);
            let (guest, known) = self.role(&b.ssid, dev);
            let at = self.kicked_at.get(&key).copied().unwrap_or_default();
            if self.syncing || known && !guest || at == self.clearings {
                self.bad.push(format!(
                    "{} on {name} at {}: during an apply {}, guest {guest}, clearing {}",
                    b.ssid, self.t, self.syncing, self.clearings
                ));
            }
            self.kicked_at.insert(key.clone(), self.clearings);
            self.kicks.push(format!("{name} {}", b.ssid));
            self.event(|| format!("kick {name} {}", b.ssid));
            self.unbound.remove(&key);
            return "1\n".into();
        }
        "none\n".into()
    }

    /// The interfaces on the air that break a rule: A guest WLAN
    /// without the guest rules, or an ordinary one with them.
    pub(crate) fn wrong(&self) -> Vec<String> {
        let mut out = Vec::new();
        for dev in DEVS {
            for b in &self.radios[dev].air {
                let (guest, known) = self.role(&b.ssid, dev);
                if known && (self.table && self.ifs.contains(&b.name)) != guest {
                    out.push(format!("{}: {} on {}", if guest { "G" } else { "O" }, b.ssid, b.name));
                }
            }
        }
        out
    }

    pub(crate) fn status(&self) -> String {
        if self.no_radios {
            return "{}".into();
        }
        let mut m = serde_json::Map::new();
        for dev in DEVS {
            let ifs: Vec<_> = self.radios[dev]
                .names
                .iter()
                .map(
                    |b| json!({"section": b.sec, "ifname": b.name, "config": {"mode": "ap", "ssid": b.ssid}}),
                )
                .collect();
            let radio = json!({
                "up": !self.sick, "disabled": self.opt(dev, "disabled") == "1",
                "config": {"band": self.opt(dev, "band")}, "interfaces": ifs,
            });
            m.insert(dev.into(), radio);
        }
        serde_json::Value::Object(m).to_string()
    }

    /// The station dump: One guest, on G1.
    fn stations(&self) -> String {
        let mut out = "00000000-0000-4000-8000-000000000001\n192.0.2.3 0x1 0x2 02:00:00:00:00:0a * br-lan\n"
            .to_string();
        for b in self.radios.values().flat_map(|r| &r.air) {
            let (mut clients, mut dump) = ("", String::new());
            if b.ssid == "G1" {
                clients = r#""02:00:00:00:00:0a":{"assoc":true,"authorized":true}"#;
                dump = format!(
                    "Station 02:00:00:00:00:0a (on {})\n\tassociated at [boottime]: 123.001s\n",
                    b.name
                );
            }
            out += &format!("\nBSS {} br-lan\n{{\"clients\":{{{clients}}}}}\nIW\n{dump}", b.name);
        }
        out
    }

    pub(crate) fn command(&mut self, cmd: &str, stdin: &[u8]) -> Output {
        self.catch_up();
        let stdin = String::from_utf8_lossy(stdin).into_owned();
        if stdin.contains("flush set bridge unifi_guest guest_leases") {
            self.cleared();
        }
        let busy = || Err(Failed::new(err!("nft: busy")));
        let kick = KICK.captures(cmd).filter(|_| !cmd.contains("for o"));
        let out = if cmd.starts_with("t=$(nft list tables bridge)") {
            if self.broken {
                return busy();
            }
            if self.table {
                let kind = if self.marker.is_empty() { "closed" } else { "rules" };
                format!("table\n{kind}\n{}\n", self.ifs.join("\n"))
            } else {
                String::new()
            }
        } else if cmd.contains("random/boot_id") {
            self.stations()
        } else if stdin.starts_with("flush set bridge unifi_guest authorized") {
            if self.grants != stdin {
                let d = digest(&stdin);
                self.event(|| format!("grants {d}"));
            }
            self.grants = stdin;
            String::new()
        } else if let Some(m) = kick {
            self.hostapd(&m[1], &m[2])
        } else if self.blind && (cmd.contains("=== ids") || cmd.contains("=== devphy")) {
            return Err(Failed::new(err!("ubus: not found")));
        } else if cmd.contains("=== ids") {
            self.reads += 1;
            let (uci, ids) = self.show();
            let named = if self.counts_named { "uow.counts_named=1\n" } else { "" };
            let mut out = format!("{named}{uci}=== ids\n{ids}=== status\n{}", self.status());
            if cmd.contains("=== netdevs") {
                out += "\n=== netdevs\n";
                for b in self.radios.values().flat_map(|r| &r.air) {
                    out += &format!("{}\n", b.name);
                }
            }
            out
        } else if cmd.starts_with("uci show wireless") {
            self.show().0
        } else if cmd.contains("=== devphy") {
            if self.no_plan && self.reloads > 0 {
                "=== board\n{}\n=== wstatus\n{}\n".into()
            } else {
                let status = self.status();
                format!("=== board\n{{}}\n=== wstatus\n{status}\n=== devphy\nradio0 phy0\nradio1 phy1\n")
            }
        } else if cmd.contains(r#"echo "=== hostapd""#) {
            self.status()
        } else if cmd.contains("brforward") {
            let mut out = "ip 192.0.2.2\nnet 192.0.2.2/24\nmac 02:00:00:00:00:02\ngateway 192.0.2.1 02:00:00:00:00:01\nport lan1 0x0003\n020000000001 3 0 12 0\n".to_string();
            if self.table {
                out += &format!("marker {}\ncovered {}\n", self.marker, self.ifs.join("\ncovered "));
            }
            for b in self.radios.values().flat_map(|r| &r.air) {
                out += &format!("live {}\n", b.name);
            }
            out
        } else {
            return self.change_ap(cmd, stdin).map(String::into_bytes);
        };
        Ok(out.into_bytes())
    }

    fn change_ap(&mut self, cmd: &str, stdin: String) -> Result<String, Failed> {
        if cmd.contains("cat > /var/run/oxidair/guest.nft") {
            self.rules = stdin;
        } else if cmd.contains("nft_meta_bridge") {
            return Ok(if self.no_bridge { "" } else { "yes\n" }.into());
        } else if cmd.contains("nft -f /var/run") {
            if self.broken {
                return Err(Failed::new(err!("nft: busy")));
            }
            self.loaded = self.rules.clone();
            if self.rules.contains("\ndelete table ") {
                self.cleared();
            }
            let (_, l, _) = cut(&self.rules, "set guest_ifs {");
            self.ifs = quoted(cut(l, "\n").0);
            let (_, m, _) = cut(&self.rules, "chain guest_policy_"); // the closed rules have none
            let m = cut(m, " ").0.to_string();
            self.table = true;
            self.weak |= !m.is_empty() && !self.rules.contains("192.168.0.0/16");
            self.marker = format!("guest_policy_{m}");
            let (ifs, d) = (self.ifs.join(" "), digest(&self.rules));
            self.event(|| format!("load {ifs} {d}"));
        } else if cmd == "nft -f -" && stdin.contains("guest_ifs") {
            if !self.table || self.broken {
                return Err(Failed::new(err!("no table")));
            }
            self.ifs = quoted(&stdin);
            let (ifs, d) = (self.ifs.join(" "), digest(&stdin));
            self.event(|| format!("names {ifs} {d}"));
        } else if cmd.contains("nft delete table bridge unifi_guest") {
            self.table = false;
            self.ifs.clear();
            self.event(|| "table gone".into());
        } else if cmd.contains("S=/etc/oxidair/schedule.sh") {
            self.sched = SCHEDULE.captures_iter(cmd).map(|m| m[1].to_string()).collect();
            let sched = self.sched.join(" ");
            self.event(|| format!("schedules {sched}"));
        } else if cmd.contains("uci batch") {
            self.backup = self.uci.clone();
            self.event(|| format!("apply\n{}", stdin.trim_end()));
            stdin.split('\n').for_each(|l| self.batch_line(l));
            clock::sleep(SECOND * self.apply_time);
            self.catch_up();
            self.reload(false);
            if self.stuck {
                return Err(Failed::new(err!("timeout")));
            }
            return Ok("applied\n".into());
        } else if cmd.contains("active=/etc/oxidair/restoring-") {
            self.uci = self.backup.clone();
            self.sick = false;
            self.event(|| "rollback".into());
            self.reload(true);
            clock::sleep(SECOND * self.rollback_time);
            self.catch_up();
            self.rolled_back = self.t;
        }
        Ok(String::new())
    }

    fn batch_line(&mut self, l: &str) {
        let (key, val, set) = cut(l.strip_prefix("set wireless.").unwrap_or(l), "=");
        let (sec, opt, is_opt) = cut(key.strip_prefix("delete wireless.").unwrap_or(key), ".");
        let val = val.trim_matches('\'');
        match self.find(sec) {
            None if set && !is_opt => self.uci.push(section(sec, val, &[])),
            Some(x) if set && is_opt => drop(x.opt.insert(opt.into(), val.into())),
            Some(x) if is_opt => drop(x.opt.remove(opt)),
            Some(_) if l.starts_with("delete ") => self.uci.retain(|x| x.name != sec),
            _ => {}
        }
    }

    /// The controller's settings for these WLANs.
    pub(crate) fn config(&self) -> String {
        let mut out = "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.2.phyname=wifi1\nradio.2.ieee_mode=11naht20\n".to_string();
        for w in &self.wlans {
            for r in (0..2).filter(|r| w.radios[*r]) {
                let (n, ssid) = (w.slot * 2 + r + 1, &w.ssid);
                let status = if w.on { "enabled" } else { "disabled" };
                let guest =
                    ssid.starts_with('G') || ssid.starts_with('F') && self.guest.get(ssid) == Some(&true);
                out += &format!("wireless.{n}.ssid={ssid}\nwireless.{n}.parent=wifi{r}\nwireless.{n}.devname=ath{n}\nwireless.{n}.security=none\nwireless.{n}.status={status}\naaa.{n}.devname=ath{n}\naaa.{n}.wpa=0\naaa.{n}.is_guest={guest}\n");
                if w.sched {
                    out += &format!("wireless.{n}.schedule_enabled=enabled\n");
                }
            }
        }
        out
    }

    /// Alters one WLAN of the controller.
    pub(crate) fn change(&mut self) -> String {
        self.n += 1;
        let ssid = format!("{}{}", ["G", "G", "O", "O", "F"][self.rnd.index(5)], self.n);
        let guest = self.rnd.one_in(2);
        self.guest.insert(ssid.clone(), guest);
        if self.wlans.is_empty() || self.rnd.one_in(4) && self.wlans.len() < 4 {
            let slot = (0..4).find(|n| !self.wlans.iter().any(|w| w.slot == *n)).unwrap();
            let sched = self.rnd.one_in(4);
            let both = self.rnd.one_in(2);
            self.wlans.push(Wlan { ssid: ssid.clone(), slot, on: true, sched, radios: [true, both] });
            return format!("add {ssid}");
        }
        let i = self.rnd.index(self.wlans.len());
        let what = self.rnd.intn(5);
        let w = &mut self.wlans[i];
        let old = w.ssid.clone();
        match what {
            0 => {
                self.wlans.remove(i);
                format!("remove {old}")
            }
            1 => {
                w.ssid.clone_from(&ssid); // the same section, of either kind
                format!("rename {old} {ssid}")
            }
            2 => {
                w.on = !w.on;
                format!("{old} on={}", w.on)
            }
            3 => {
                let guest = self.guest.entry(old.clone()).or_default();
                *guest = !*guest;
                format!("{old} guest={guest}")
            }
            _ => {
                w.radios[1] = !w.radios[1];
                format!("{old} radio1={}", w.radios[1])
            }
        }
    }

    pub(crate) fn on_air(&self) -> Vec<String> {
        self.radios.values().flat_map(|r| &r.air).map(|b| b.ssid.clone()).collect()
    }
}

/// The simulated AP with a daemon that manages it.
pub(crate) struct Sim {
    pub d: Daemon,
    pub ap: Arc<Client>,
    /// For the closures of a test. `s` is the way to look at it.
    pub ap_state: Arc<Mutex<Ap>>,
    pub log: String,
    capturing: bool,
    /// the plan's retry
    plan_wait: i64,
    plan_at: i64,
    pub dir: TempDir,
    _clock: Frozen,
}

fn lock(ap: &Mutex<Ap>) -> MutexGuard<'_, Ap> {
    ap.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sim {
    pub(crate) fn new(seed: u64) -> Sim {
        Sim::with(Rnd::Seed(seed))
    }

    pub(crate) fn with(rnd: Rnd) -> Sim {
        let clock = clock::freeze(SIM_START);
        let dir = TempDir::new();
        let state = Ap {
            rnd,
            thread: Some(std::thread::current().id()),
            uci: vec![
                section("radio0", "wifi-device", &[("band", "2g")]),
                section("radio1", "wifi-device", &[("band", "5g")]),
            ],
            radios: DEVS.map(|d| (d, Radio::default())).into(),
            state_path: dir.join("state.json"),
            ..Ap::default()
        };
        let ap_state = Arc::new(Mutex::new(state));
        let answers = ap_state.clone();
        let ap =
            Arc::new(Client::func(move |cmd, stdin| lock(&answers).command(cmd, stdin.unwrap_or_default())));
        let mut d = Daemon::test(&ap, &dir);
        d.core.x.s.cfg_version = "0".into();
        d.core.x.s.inform_url = "http://192.0.2.1/inform".into();
        d.core.x.s.guest_token = crate::guest::tests::TEST_DEVICE_KEY.into();
        Sim {
            d,
            ap,
            ap_state,
            log: String::new(),
            capturing: false,
            plan_wait: 0,
            plan_at: 0,
            dir,
            _clock: clock,
        }
    }

    /// The AP as it is now. Let go of it before the daemon runs again.
    pub(crate) fn s(&self) -> MutexGuard<'_, Ap> {
        let mut s = lock(&self.ap_state);
        s.catch_up();
        s
    }

    /// Collects what the daemon logs.
    pub(crate) fn run<T>(&mut self, f: impl FnOnce(&mut Sim) -> T) -> T {
        if self.capturing {
            return f(self);
        }
        self.capturing = true;
        let (t, log) = base::log::capture(|| f(self));
        self.capturing = false;
        self.log += &log;
        t
    }

    /// Starts the daemon again. It forgets the guests that it still had to
    /// disconnect.
    pub(crate) fn restart(&mut self) {
        self.s().unbound.clear();
        let old = &mut self.d.core;
        let x = std::mem::take(&mut old.x);
        let mut core = Core::new(Options::default(), true, x, &self.dir);
        core.acls_synced = old.acls_synced; // the AP still has them
        self.d = Daemon::new(core, self.ap.clone(), None, Scanner::default());
    }

    pub(crate) fn sync(&mut self) {
        self.run(|s| {
            s.s().syncing = true;
            let ap = s.ap.clone();
            s.d.sync_ap(&ap);
            s.s().syncing = false;
            if !s.d.core.x.s.rolled_back && !s.d.core.wait.waiting_for_radios {
                let mut a = s.s();
                a.confirmed = Some((a.guest.clone(), a.wlans.clone()));
            }
            s.d.guests.synced(&mut s.d.core);
        });
    }

    pub(crate) fn write_cfg(&self, cfg: &str) {
        std::fs::write(self.d.core.cfg_path(), cfg).unwrap();
    }

    /// Has the controller send these WLANs.
    pub(crate) fn send(&mut self, wlans: &[Wlan]) {
        let cfg = {
            let mut s = self.s();
            s.wlans = wlans.to_vec();
            s.config()
        };
        self.write_cfg(&cfg);
        self.sync();
    }

    /// A second passes, without the daemon.
    pub(crate) fn step(&mut self) {
        clock::sleep(SECOND);
        drop(self.s());
    }

    pub(crate) fn tick(&mut self) {
        self.run(|s| s.d.guests.tick(&mut s.d.core));
    }

    /// The main loop.
    pub(crate) fn idle(&mut self, seconds: i64) {
        self.run(|s| {
            for i in 0..seconds {
                s.step();
                if i % 2 == 0 {
                    s.tick();
                }
                if i % 10 == 0 && s.d.guests.due(&mut s.d.core) {
                    s.sync();
                }
                if i % 10 == 0 {
                    s.retry();
                }
            }
        });
    }

    /// Plans again after a read without radios, at the pace of the recorded
    /// sequences.
    pub(crate) fn retry(&mut self) {
        let t = self.s().t;
        let wait = &mut self.d.core.wait;
        if wait.enterprise_wait == Dur::ZERO {
            self.plan_wait = 0;
            return;
        }
        if self.plan_wait == 0 {
            self.plan_wait = crate::enterprise::ENTERPRISE_WAIT_MIN.as_secs();
            self.plan_at = t + self.plan_wait;
        }
        if t < self.plan_at && !wait.enterprise_next.is_zero() {
            return;
        }
        wait.enterprise_next = Time::ZERO;
        self.plan_wait = (2 * self.plan_wait).min(crate::enterprise::ENTERPRISE_WAIT_MAX.as_secs());
        self.plan_at = t + self.plan_wait;
        self.run(|s| {
            let ap = s.ap.clone();
            if s.d.check_enterprise(&ap) {
                s.sync();
            }
        });
    }
}
