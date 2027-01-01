// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(
    clippy::arithmetic_side_effects,
    clippy::format_push_string,
    clippy::type_complexity,
    reason = "tests"
)]

use super::*;
use crate::daemon::Daemon;
use crate::tool_tests::TempDir;
use base::clock::Frozen;
use base::exec::Failed;
use base::text::cut;
use base::{err, json};
use openwrt::{Client, GuestGrant, GuestStation, GuestTable, GuestVLAN, Radio, Snapshot};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

pub(crate) const GUEST_CONFIG: &str = "wireless.1.ssid=Guests
wireless.1.parent=wifi0
wireless.1.devname=ath0
aaa.1.devname=ath0
aaa.1.is_guest=true
redirector.status=enabled
redirector.url=http://192.0.2.1/guest/
";
pub(crate) const GUEST_VLAN_CONFIG_END: &str =
    "bridge.2.devname=br0.77\nbridge.2.port.1.devname=ath0\nbridge.2.port.2.devname=eth0.77\n";
pub(crate) const TEST_DEVICE_KEY: &str = "0123456789abcdef0123456789abcdef";
pub(crate) const GUEST_MAC: &str = "02:00:00:00:00:03";
pub(crate) const GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

pub(crate) fn guest_vlan_config() -> String {
    format!("{GUEST_CONFIG}{GUEST_VLAN_CONFIG_END}")
}

pub(crate) fn guest_station() -> GuestStation {
    GuestStation {
        iface: "phy0-ap0".into(),
        boot: "boot1".into(),
        since: "12.456s".into(),
        ip: Some(GUEST_IP),
        vlan: false,
        missing: false,
    }
}

pub(crate) fn strings<S: ToString>(s: &[S]) -> Vec<String> {
    s.iter().map(ToString::to_string).collect()
}

/// A stand-in for the AP. The tests change what it answers and read what it
/// was asked for.
#[derive(Default)]
pub(crate) struct FakeGuestAp(Mutex<Fake>);

#[derive(Default)]
pub(crate) struct Fake {
    pub vlan_checks: usize,
    pub answers: BTreeMap<String, Vec<IpAddr>>,
    pub lookups: usize,
    pub rules: usize,
    pub grants: usize,
    pub grant_err: Option<Error>,
    pub read_err: Option<Error>,
    pub guest_err: Option<Error>,
    /// of set_guest alone
    pub set_err: Option<Error>,
    pub collect_err: Option<Error>,
    /// for the gateway
    pub looks: usize,
    /// how long such a look takes
    pub look_time: Dur,
    /// looks and grants in order
    pub steps: Vec<&'static str>,
    /// grants replaced by none
    pub cleared: usize,
    /// interfaces of hostapd, None = all
    pub up: Option<Vec<String>>,
    pub stations: BTreeMap<String, GuestStation>,
    pub installed: BTreeMap<String, GuestGrant>,
    /// "<section> <ssid> <interface>"
    pub wifi: Vec<String>,
    pub wifi_err: Option<Error>,
    pub no_bridge: bool,
    /// the radio's wifi-device is not known
    pub no_device: bool,
    /// changes of the rules
    pub calls: Vec<String>,
    /// of the names
    pub reads: usize,
    /// set_guest clears the bindings
    pub clears: bool,
    /// the interface and SSID, by kick_guests, or the MAC
    pub kicks: Vec<String>,
    pub kicked: usize,
    pub kick_err: Option<Error>,
    pub vlans: Vec<GuestVLAN>,
    pub vlans_err: Option<Error>,
    /// the VLANs and the controller it was asked for
    pub vlan_calls: Vec<String>,
    /// guest_vlans looks whether somebody listens there
    pub dial: Option<std::net::SocketAddr>,
    /// the interfaces by save_guest_boot
    pub boots: Vec<String>,
    pub boot_err: Option<Error>,
    /// what guest_table reports: None, or Some(closed)
    pub table: Option<bool>,
    pub table_err: Option<Error>,
}

fn result<T>(e: Option<&Error>, ok: T) -> Result<T> {
    match e {
        Some(e) => Err(e.clone()),
        None => Ok(ok),
    }
}

impl FakeGuestAp {
    pub(crate) fn f(&self) -> MutexGuard<'_, Fake> {
        self.0.lock().unwrap()
    }
    #[track_caller]
    pub(crate) fn want(&self, what: &str, want: &[&str]) {
        assert_eq!(std::mem::take(&mut self.f().calls), want, "{what}");
    }
    #[track_caller]
    pub(crate) fn want_kicks(&self, what: &str, want: &[&str]) {
        assert_eq!(std::mem::take(&mut self.f().kicks), want, "{what}: disconnected");
    }
}

impl GuestAp for FakeGuestAp {
    fn guest_lookup(&self, name: &str, _limit: Dur) -> Vec<IpAddr> {
        let mut f = self.f();
        f.lookups += 1;
        f.answers.get(name).cloned().unwrap_or_default()
    }
    fn collect(&self) -> Result<Snapshot> {
        let f = self.f();
        let section = if f.no_device { "" } else { "radio0" };
        let vap = Radio { ssid: "Guests".into(), iface: "phy0-ap0".into(), ..Radio::default() };
        let radio =
            Radio { section: section.into(), phy: "phy0".into(), vaps: vec![vap], ..Radio::default() };
        result(f.collect_err.as_ref(), Snapshot { radios: vec![radio], ..Snapshot::default() })
    }
    fn wifi_state(&self) -> Result<WifiState> {
        let mut f = self.f();
        f.reads += 1;
        result(f.wifi_err.as_ref(), ())?;
        let (uci, js) = wifi_reading(&f.wifi);
        WifiState::parse(&format!("{uci}=== status\n{js}"))
    }
    fn set_guest_ifs(&self, ifs: &[String], forget: bool) -> Result<()> {
        let mut f = self.f();
        f.calls.push(format!("{}names {}", if forget { "forget, " } else { "" }, ifs.join(" ")));
        result(f.set_err.as_ref(), ())
    }
    fn guest_bridge(&self) -> bool {
        !self.f().no_bridge
    }
    fn check_vlans(&self, _planned: bool) -> Result<()> {
        self.f().vlan_checks += 1;
        Ok(())
    }
    fn guest_table(&self) -> Result<Option<GuestTable>> {
        let f = self.f();
        result(f.table_err.as_ref(), f.table.map(|closed| GuestTable { closed, ifnames: Vec::new() }))
    }
    fn close_guest(&self, ifs: &[String]) -> Result<()> {
        self.f().calls.push(format!("close {}", ifs.join(" ")));
        Ok(())
    }
    fn save_guest_boot(&self, ifs: &[String], g: &Guest) -> Result<()> {
        let mut f = self.f();
        let vlans = if g.vlans.is_empty() { String::new() } else { format!(" vlan {}", g.vlans.join(" ")) };
        f.boots.push(ifs.join(" ") + &vlans);
        result(f.boot_err.as_ref(), ())
    }
    fn station_ssid(&self, _mac: &str) -> String {
        "Guests".into()
    }
    fn set_guest(&self, ifs: &[String], _g: &Guest) -> (bool, Result<()>) {
        let mut f = self.f();
        f.rules += 1;
        f.table = Some(false);
        f.calls.push(format!("load {}", ifs.join(" ")));
        (f.clears, result(f.set_err.as_ref(), ()).and_then(|()| result(f.guest_err.as_ref(), ())))
    }
    fn kick(&self, mac: &str) -> Result<()> {
        let mut f = self.f();
        f.kicks.push(mac.into());
        result(f.kick_err.as_ref(), ())
    }
    fn kick_guests(&self, iface: &str, ssid: &str, vlan: &str) -> (usize, Result<()>) {
        let mut f = self.f();
        f.kicks.push(format!("{iface} {ssid} {vlan}").trim_end().into());
        (f.kicked, result(f.kick_err.as_ref(), ()))
    }
    fn guest_gateway(&self, _ifs: &[String]) -> Result<()> {
        let mut f = self.f();
        f.looks += 1;
        f.steps.push("look");
        clock::sleep(f.look_time);
        result(f.guest_err.as_ref(), ())
    }
    fn guest_vlans(&self, g: &Guest, controller: &str) -> (Vec<GuestVLAN>, Result<()>) {
        let mut f = self.f();
        f.vlan_calls.push(format!("{} {controller}", g.vlans.join(",")));
        let up = f.dial.is_none_or(|at| std::net::TcpStream::connect(at).is_ok());
        f.steps.push(if up { "vlans" } else { "vlans without the portal" });
        (f.vlans.clone(), result(f.vlans_err.as_ref(), ()))
    }
    fn guest_stations(&self) -> Result<(BTreeMap<String, GuestStation>, Vec<String>)> {
        let f = self.f();
        let up = f.up.clone().unwrap_or_else(|| strings(&["phy0-ap0", "phy1-ap0"]));
        result(f.read_err.as_ref(), (f.stations.clone(), up))
    }
    fn set_guest_grants(&self, grants: &BTreeMap<String, GuestGrant>) -> Result<()> {
        let mut f = self.f();
        if grants.is_empty() {
            f.cleared += 1;
        } else {
            f.grants += 1;
        }
        f.steps.push("grant");
        f.installed = grants.clone();
        result(f.grant_err.as_ref(), ())
    }
}

/// Builds a reading from "<section> <ssid> <interface>". An interface "-" is one that netifd
/// has not named yet, "off" a disabled section, "off:<name>" one that is
/// disabled in UCI while netifd still reports it.
pub(crate) fn wifi_reading<S: AsRef<str>>(wifi: &[S]) -> (String, String) {
    let (mut uci, mut ids, mut ifs) = (String::new(), String::new(), Vec::new());
    for l in wifi {
        let f: Vec<&str> = l.as_ref().split_whitespace().collect();
        let (sec, ssid) = (f[0], f[1]);
        ids += &format!("{sec}\n");
        uci += &format!("wireless.{sec}=wifi-iface\nwireless.{sec}.device='radio0'\nwireless.{sec}.mode='ap'\nwireless.{sec}.ssid='{ssid}'\n");
        let name = match f[2].strip_prefix("off") {
            Some(name) => {
                uci += &format!("wireless.{sec}.disabled='1'\n");
                name
            }
            None => f[2],
        };
        let mode = if sec == "unifi_mesh" { "sta" } else { "ap" };
        if !name.is_empty() {
            let ifname = name.trim_matches([':', '-']);
            ifs.push(json::json!({"section": sec, "ifname": ifname, "config": {"mode": mode, "ssid": ssid}}));
        }
    }
    let status = json::json!({"radio0": {"up": true, "config": {"band": "2g"}, "interfaces": ifs}});
    (format!("{uci}=== ids\n{ids}"), status.to_string())
}

/// A daemon with the stand-in for its guest rules, on a clock that only the
/// test moves.
pub(crate) struct Rig {
    pub d: Daemon,
    pub ap: Arc<FakeGuestAp>,
    pub clock: Frozen,
    _dir: TempDir,
}

impl Deref for Rig {
    type Target = GuestRuntime;
    fn deref(&self) -> &GuestRuntime {
        &self.d.guests
    }
}
impl DerefMut for Rig {
    fn deref_mut(&mut self) -> &mut GuestRuntime {
        &mut self.d.guests
    }
}

pub(crate) fn no_ap() -> Arc<Client> {
    Arc::new(Client::func(|_, _| Err(Failed::new(err!("no AP")))))
}

/// An adopted AP with a portal whose sockets are open to the test, too.
pub(crate) fn new_guest_runtime(apply: bool) -> Rig {
    let clock = clock::freeze(clock::now().wall());
    let dir = TempDir::new();
    let ap = Arc::new(FakeGuestAp::default());
    ap.f().stations.insert(GUEST_MAC.into(), guest_station());
    ap.f().wifi = strings(&["g Guests phy0-ap0"]);
    let mut d = Daemon::test(&no_ap(), &dir);
    d.core.apply = apply;
    d.core.x.s.adopted = true;
    d.core.x.s.cfg_version = "0".into();
    d.core.x.dev = inform::Device {
        mac: vec![2, 0, 0, 0, 0, 1],
        ip: "192.0.2.2".into(),
        netmask: "255.255.255.0".into(),
        gateway: "192.0.2.1".into(),
        hostname: "test".into(),
        ..inform::Device::default()
    };
    d.core.x.s.key = TEST_DEVICE_KEY.into();
    d.core.x.s.inform_url = "http://192.0.2.1/inform".into();
    d.core.x.s.guest_token = TEST_DEVICE_KEY.into();
    let portal = PortalService::test(TEST_DEVICE_KEY, "02:00:00:00:00:01");
    d.guests = GuestRuntime::new(ap.clone(), Some(portal));
    Rig { d, ap, clock, _dir: dir }
}

/// A runtime without a portal, so without a socket.
pub(crate) fn guest_test<S: ToString>(wifi: &[S]) -> Rig {
    let mut x = new_guest_runtime(true);
    x.portal = None;
    x.ap.f().wifi = strings(wifi);
    let (cfg, _, _) = cut(GUEST_CONFIG, "redirector.");
    x.write_cfg(cfg);
    x
}

impl Rig {
    pub(crate) fn write_cfg(&self, cfg: &str) {
        std::fs::write(self.d.core.cfg_path(), cfg).unwrap();
    }
    pub(crate) fn wifi<S: ToString>(&self, wifi: &[S]) {
        self.ap.f().wifi = strings(wifi);
    }
    pub(crate) fn sync(&mut self) {
        self.d.guests.sync(&mut self.d.core);
    }
    pub(crate) fn retry(&mut self) {
        self.d.guests.sync_guests(&mut self.d.core, true);
    }
    pub(crate) fn tick(&mut self) {
        self.d.guests.tick(&mut self.d.core);
    }
    pub(crate) fn before(&mut self, ops: &[Op]) -> (bool, Plan) {
        let mut p = Plan { ops: ops.to_vec(), ..Plan::default() };
        (self.d.guests.before(&mut self.d.core, &mut p), p)
    }
    pub(crate) fn follow(&mut self, d: Dur) {
        self.d.guests.follow(&self.d.core, d);
    }
    pub(crate) fn restore(&mut self, names: &[String]) {
        self.d.guests.restore(&self.d.core, names);
    }
    pub(crate) fn track(&mut self) {
        self.d.guests.track(&self.d.core);
    }
    pub(crate) fn look(&mut self) {
        self.d.guests.look(&mut self.d.core);
    }
    pub(crate) fn sync_vlans(&mut self) {
        self.d.guests.sync_vlans(&self.d.core);
    }
    pub(crate) fn refresh_grants(&mut self, force: bool) {
        self.d.guests.refresh_grants(&mut self.d.core, force);
    }
    pub(crate) fn after_reboot(&mut self) {
        self.d.guests.after_reboot(&mut self.d.core);
    }
    /// The controller's answer to an inform, as in the main loop.
    pub(crate) fn reply(&mut self, r: &serde_json::Value) -> Outcome {
        let c = &mut self.d.core;
        let before = c.x.s.cfg_version.clone();
        let o = c.x.handle(r.to_string().as_bytes(), clock::now()).unwrap();
        if o.changed {
            c.x.s.save(c.state_path()).unwrap();
        }
        let same = before == c.x.s.cfg_version;
        if o.reset || same {
            self.d.guests.after_reply(&mut self.d.core, &o);
        }
        if !same {
            self.sync();
        }
        o
    }
    pub(crate) fn config(&mut self, cfg: &str) -> Outcome {
        self.reply(&json::json!({"_type": "setparam", "system_cfg": cfg}))
    }
    pub(crate) fn versioned(&mut self, cfg: &str, version: &str) -> Outcome {
        self.reply(&json::json!({"_type": "setparam", "system_cfg": cfg, "cfgversion": version}))
    }
}

pub(crate) fn set_op(key: &str, value: &str) -> Op {
    Op::set(format!("wireless.{key}"), value, "")
}

fn new_guest_ops() -> Vec<Op> {
    vec![
        Op::add("wireless.unifi_radio0_1", "wifi-iface"),
        set_op("unifi_radio0_1.device", "radio0"),
        set_op("unifi_radio0_1.mode", "ap"),
        set_op("unifi_radio0_1.ssid", "Guests"),
    ]
}

/// The rules are loaded before the apply, for the name the new WLAN gets.
/// When it comes up as foreseen nothing changes any more.
#[test]
fn rules_before_apply() {
    let mut x = guest_test(&["a Home phy0-ap0"]);
    x.before(&new_guest_ops());
    x.ap.want("before the apply", &["load phy0-ap1"]);
    x.wifi(&["a Home phy0-ap0", "unifi_radio0_1 Guests -"]); // Apply returns with UCI changed
    x.follow(SECOND);
    x.wifi(&["a Home phy0-ap0", "unifi_radio0_1 Guests phy0-ap1"]);
    x.follow(SECOND);
    x.ap.want("while the Wi-Fi starts", &[]);
    x.before(&[set_op("a.isolate", "1")]);
    x.ap.want("an apply that renames nothing", &[]);
}

/// A guest WLAN is switched on in front of an ordinary one, which moves up.
/// Both names have rules while netifd reports the old ones. After that the
/// ordinary WLAN's name has none.
#[test]
fn follows_reload() {
    let mut x = guest_test(&["a Home phy0-ap0", "g Guests phy0-ap1", "b IoT phy0-ap2"]);
    x.sync();
    x.ap.want("start", &["load phy0-ap1"]);
    x.before(&[set_op("a.disabled", "1")]);
    x.ap.want("before", &["load phy0-ap0 phy0-ap1"]);
    let applied = x.guests.clone();
    x.wifi(&["a Home off:phy0-ap0", "g Guests phy0-ap1", "b IoT phy0-ap2"]);
    x.follow(SECOND);
    x.ap.want("netifd reports the old names", &[]);
    x.wifi(&["a Home off", "g Guests phy0-ap1", "b IoT phy0-ap2"]);
    x.follow(SECOND);
    x.ap.want("some of the old names are left", &[]);
    x.wifi(&["a Home off", "g Guests phy0-ap0", "b IoT phy0-ap1"]);
    x.follow(GUEST_CALM);
    x.ap.want("the kernel can still have the old names", &[]);
    x.follow(SECOND);
    x.ap.want("the ordinary WLAN has a guest's old name", &["names phy0-ap0"]);
    // a rollback gives the old name back
    x.restore(&applied);
    x.ap.want("before the rollback", &["names phy0-ap0 phy0-ap1"]);
    // a name that nobody foresaw
    x.wifi(&["a Home phy0-ap0", "g Guests guest0", "b IoT phy0-ap1"]);
    x.follow(SECOND);
    x.ap.want("another name", &["forget, names guest0 phy0-ap0 phy0-ap1", "load guest0 phy0-ap0 phy0-ap1"]);
    // it is not as numbered, so only the end of the wait gives names up
    x.settle_by = clock::now();
    x.follow(SECOND);
    x.ap.want("the wait is over", &["names guest0"]);
}

/// Names that change without the daemon are followed from tick.
#[test]
fn follows_in_tick() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.ap.f().calls.clear();
    x.wifi(&["a Home phy0-ap0", "g Guests phy0-ap1"]);
    x.tick();
    x.ap.want("too soon", &[]);
    x.next_look = Time::ZERO;
    x.tick();
    let load = "load phy0-ap0 phy0-ap1";
    x.ap.want("renamed", &["forget, names phy0-ap0 phy0-ap1", load, load]);
    clock::sleep(GUEST_CALM);
    x.tick();
    x.ap.want("the old name goes", &["names phy0-ap1", "load phy0-ap1"]);
    x.next_look = Time::ZERO;
    x.tick();
    x.ap.want("no change", &[]);
}

/// When the AP cannot be read, rules of the same settings stay. Without them
/// the known guest interfaces are cut off. Both are tried again.
#[test]
fn closed_when_unreadable() {
    let mut x = guest_test(&["a Home phy0-ap0", "g Guests phy0-ap1"]);
    x.sync();
    x.ap.f().calls.clear();
    x.ap.f().wifi_err = Some(err!("no ubus"));
    x.sync();
    x.ap.want("the rules are in force", &[]);
    x.after_reboot();
    x.ap.want("the reboot took the rules away", &["close phy0-ap1"]);
    x.ap.f().wifi_err = None;
    x.tick();
    x.ap.want("too soon", &[]);
    x.next_look = Time::ZERO;
    x.tick();
    x.ap.want("readable again", &["load phy0-ap1"]);

    // other settings that cannot be brought in force
    let (cfg, _, _) = cut(GUEST_CONFIG, "redirector.");
    x.write_cfg(&format!("{cfg}ipset.1.name=guest_restricted\nipset.1.entry.1.value=192.0.2.0/24\n"));
    x.ap.f().collect_err = Some(err!("no ubus"));
    x.sync();
    x.ap.want("new settings", &["close phy0-ap1"]);
}

/// A retry that cannot read the AP leaves the portal open only while the rules
/// are those of the controller's settings.
#[test]
fn retry_with_other_settings() {
    for other in [false, true] {
        let mut x = guest_test(&["g Guests phy0-ap0"]);
        x.write_cfg(GUEST_CONFIG);
        x.d.core.x.s.system_cfg_n = 1;
        x.sync();
        if other {
            x.write_cfg(&format!(
                "{GUEST_CONFIG}ipset.1.name=guest_restricted\nipset.1.entry.1.value=192.0.2.0/24\n"
            ));
        }
        x.ap.f().collect_err = Some(err!("no ubus"));
        x.retry();
        assert_eq!(x.ifaces.is_empty(), other, "the portal is open");
    }
}

/// Radios without a wifi-device are a failed reading, not an AP without guest
/// WLANs. before keeps the names that are in the rules.
#[test]
fn keeps_what_it_knows() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.guests = strings(&["phy0-ap0", "phy0-ap7"]);
    x.ap.f().calls.clear();
    x.before(&[
        Op::add("wireless.a", "wifi-iface"),
        set_op("a.device", "radio0"),
        set_op("a.ssid", "Guests"),
    ]);
    x.ap.want("before", &["load phy0-ap0 phy0-ap1 phy0-ap7"]);
    x.ap.f().no_device = true;
    x.sync();
    x.ap.want("radios not known", &[]);
    assert!(x.failing && !x.sections.is_empty(), "taken for a reading");
}

/// A guest WLAN in a section without a name is switched off before a section
/// ahead of it is deleted, as that changes its number.
#[test]
fn kept_off_before_deletion() {
    let mut x = guest_test(&["unifi_radio0_1 Home phy0-ap0", "@wifi-iface[1] Guests phy0-ap1"]);
    x.ap.f().set_err = Some(Error::mark(ERR_GUEST_OPEN));
    let (kept, p) = x.before(&[Op::del("wireless.unifi_radio0_1", "")]);
    assert!(kept && p.ops.len() == 2 && p.ops[0].key == "wireless.@wifi-iface[1].disabled", "{:?}", p.ops);
}

/// Rules that fail to load are tried again: With the next reading during an
/// apply, and every 30 seconds after it, also when nothing could be cut off.
#[test]
fn load_retry() {
    for fail in [err!("nft: busy"), Error::mark(ERR_GUEST_OPEN)] {
        let mut x = guest_test(&["g Guests phy0-ap0"]);
        x.ap.f().set_err = Some(fail.clone());
        x.before(&[]);
        x.follow(SECOND);
        x.sync();
        x.ap.want("failing", &["load phy0-ap0"; 3]);
        for _ in 0..3 {
            assert_eq!(x.next_look.since(clock::now()), GUEST_RETRY, "{fail}");
            x.next_look = Time::ZERO;
            x.tick();
            x.ap.want("still failing", &["load phy0-ap0"]);
        }
        x.ap.f().set_err = None;
        x.next_look = Time::ZERO;
        x.tick();
        x.ap.want("again", &["load phy0-ap0"]);
        x.next_look = Time::ZERO;
        x.tick();
        x.follow(SECOND);
        x.ap.want("done", &[]);
        // the rules are gone: Load them all
        x.ap.f().set_err = Some(err!("nft: no such table"));
        x.wifi(&["a Home phy0-ap0", "g Guests phy0-ap1"]);
        x.follow(SECOND);
        x.ap.want("no table", &["forget, names phy0-ap0 phy0-ap1", "load phy0-ap0 phy0-ap1"]);
    }
}

/// The guest WLAN reuses an ordinary one's section, and the apply is rolled
/// back. The ordinary WLAN has no guest rules then.
#[test]
fn section_reused_rollback() {
    let mut x = guest_test(&["unifi_radio0_1 IoT phy0-ap0"]);
    x.sync();
    x.ap.f().calls.clear();
    x.before(&[set_op("unifi_radio0_1.ssid", "Guests")]);
    x.ap.want("before", &["load phy0-ap0"]);
    let applied = x.guests.clone();
    x.wifi(&["unifi_radio0_1 Guests phy0-ap0"]);
    x.follow(SECOND);
    x.restore(&applied);
    x.wifi(&["unifi_radio0_1 IoT phy0-ap0"]);
    x.follow(GUEST_CALM + SECOND);
    x.ap.want("rolled back", &["names "]);
    x.sync();
    for _ in 0..5 {
        x.next_look = Time::ZERO;
        x.tick();
    }
    assert!(x.guests.is_empty(), "guest rules on {:?}", x.guests);
}

/// Without a guest WLAN the names are not read and nothing is cut off.
#[test]
fn no_guest_wlan() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.write_cfg("wireless.1.ssid=Guests\nwireless.1.devname=ath0\naaa.1.devname=ath0\n");
    x.before(&new_guest_ops());
    x.sync();
    x.follow(SECOND);
    x.next_look = Time::ZERO;
    x.tick();
    x.ap.want("no guest WLAN", &["load "]);
    assert_eq!(x.ap.f().reads, 0);
}

/// sync_ap on a stand-in for the whole AP, which records what matters in order.
#[test]
fn rules_in_sync_ap() {
    #[derive(Default)]
    struct Ap {
        wifi: Vec<&'static str>,
        steps: Vec<String>,
        rules: String,
    }
    let (home, guest) = ("unifi_radio0_2 Home phy0-ap0", "unifi_radio0_1 Guests phy0-ap1");
    let add = [vec![home], vec![home, guest]];
    // the first WLAN goes, the others move up
    let moved = [
        vec!["a Old phy0-ap0", guest, "unifi_radio0_2 Home phy0-ap2"],
        vec!["a Old off", "unifi_radio0_1 Guests phy0-ap0", "unifi_radio0_2 Home phy0-ap1"],
    ];
    let rolled_back = [
        r#"rules "phy0-ap0", "phy0-ap1""#,
        "schedules",
        "apply",
        r#"names "phy0-ap0""#,
        r#"names "phy0-ap0" "phy0-ap1""#,
        "rollback",
        r#"names "phy0-ap1""#,
    ];
    // no rules, no kmod-nft-bridge, sick, the Wi-Fi before and after the apply
    let cases: [(&str, bool, bool, bool, &[Vec<&'static str>; 2], &[&str]); 4] = [
        ("healthy", false, false, false, &add, &[r#"rules "phy0-ap1""#, "schedules", "apply"]),
        ("rolled back", false, false, true, &moved, &rolled_back),
        ("no rules", true, false, false, &add, &["schedules", "apply"]),
        ("no kmod-nft-bridge", true, true, false, &add, &["schedules", "apply"]),
    ];
    for (name, no_rules, no_bridge, sick, wifi, want) in cases {
        let mut x = guest_test(&[""; 0]);
        let (cfg, _, _) = cut(GUEST_CONFIG, "redirector.");
        x.write_cfg(
            &(cfg.replacen("ath0\naaa", "ath0\nwireless.1.security=none\naaa", 1)
                + "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\naaa.1.wpa=0\nwireless.2.ssid=Home\nwireless.2.parent=wifi0\nwireless.2.devname=ath1\naaa.2.devname=ath1\naaa.2.wpa=0\n"),
        );
        let [first, then] = wifi.clone();
        let state = Arc::new(Mutex::new(Ap { wifi: first.clone(), ..Ap::default() }));
        let seen = state.clone();
        let ap = Arc::new(Client::func(move |cmd, stdin| {
            let mut a = state.lock().unwrap();
            let stdin = String::from_utf8_lossy(stdin.unwrap_or_default()).into_owned();
            let (uci, status) = wifi_reading(&a.wifi);
            let uci = format!("wireless.radio0=wifi-device\nwireless.radio0.band='2g'\n{uci}");
            Ok(if cmd.contains("=== ids") {
                format!("{uci}=== status\n{status}")
            } else if cmd.starts_with("uci show wireless") {
                cut(&uci, "=== ids").0.into()
            } else if cmd.contains("=== devphy") {
                format!("=== board\n{{}}\n=== wstatus\n{status}\n=== devphy\nradio0 phy0\n")
            } else if cmd.contains(r#"echo "=== hostapd""#) {
                if sick {
                    status.replacen(r#""up":true"#, r#""up":false"#, 1)
                } else {
                    status
                }
            } else if cmd.contains("nft_meta_bridge") {
                if no_bridge { "" } else { "yes\n" }.into()
            } else if stdin.contains("set guest_ifs") {
                let rules = cut(&stdin, "set guest_ifs { type ifname; elements = { ").1;
                a.rules = cut(rules, " }").0.into();
                String::new()
            } else if cmd == "nft -f -" && stdin.contains("guest_ifs") {
                let names = stdin.lines().filter_map(|l| l.split_once("guest_ifs { "));
                let names: Vec<&str> = names.map(|(_, n)| n.trim_end_matches(" }")).collect();
                a.steps.push(format!("names {}", names.join(" ")));
                String::new()
            } else if cmd.contains("nft -f /var/run") {
                if no_rules {
                    return Err(Failed::new(err!("nft: busy")));
                }
                let rules = format!("rules {}", a.rules);
                a.steps.push(rules);
                String::new()
            } else {
                if cmd.contains("S=/etc/oxidair/schedule.sh") {
                    a.steps.push("schedules".into());
                } else if cmd.contains("uci batch") {
                    a.steps.push("apply".into());
                    a.wifi = then.clone();
                    return Ok(b"applied\n".to_vec());
                } else if cmd.contains("active=/etc/oxidair/restoring-") {
                    a.steps.push("rollback".into());
                    a.wifi = first.clone();
                }
                String::new()
            }
            .into_bytes())
        }));
        x.d.guests.ap = ap.clone();
        x.d.sync_ap(&ap);
        assert_eq!(seen.lock().unwrap().steps, want, "{name}");
    }
}

#[test]
fn rules_missing() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.ap.want("initial", &["load phy0-ap0"]);
    x.ap.f().table_err = Some(err!("nft busy"));
    clock::sleep(GUEST_EVERY);
    x.tick();
    x.ap.want("read error", &[]);
    x.ap.f().table_err = None;
    clock::sleep(GUEST_EVERY);
    x.tick();
    x.ap.want("present", &[]);
    x.ap.f().table = None;
    clock::sleep(GUEST_EVERY);
    x.tick();
    x.ap.want("restore", &["close phy0-ap0", "load phy0-ap0"]);
    x.ap.f().table = Some(true);
    clock::sleep(MINUTE);
    x.tick();
    x.ap.want("boot rules", &["load phy0-ap0"]);
}

/// The address of a guest VLAN can take a while. The login page does not wait for
/// it, and after a restart of the daemon not for the first plan either.
#[test]
fn redirect_early() {
    let mut x = new_guest_runtime(true);
    x.write_cfg(&guest_vlan_config());
    x.ap.f().wifi = strings(&["cfg1 Guests phy0-ap0"]);
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    x.portal.as_mut().unwrap().redirect_addr = free.to_string();
    let listens = || std::net::TcpStream::connect(free).is_ok();
    let first = |x: &mut Rig, closed: bool, names: &[&str]| {
        let t = GuestTable { closed, ifnames: strings(names) };
        x.d.guests.redirect_first(&x.d.core, &t);
        listens()
    };
    assert!(!first(&mut x, true, &["phy0-ap0"]), "the rules from the start of the AP");
    assert!(!first(&mut x, false, &[]), "no rules");
    x.d.core.x.s.adopted = false;
    assert!(!first(&mut x, false, &["phy0-ap0"]), "not adopted");
    x.d.core.x.s.adopted = true;
    x.d.core.apply = false;
    assert!(!first(&mut x, false, &["phy0-ap0"]), "log-only");
    x.d.core.apply = true;
    x.write_cfg(GUEST_CONFIG);
    assert!(!first(&mut x, false, &["phy0-ap0"]), "no guest VLAN");
    x.write_cfg(&guest_vlan_config());
    assert!(!first(&mut x, false, &["phy0-ap0"]), "no settings yet");
    x.d.core.x.s.system_cfg_n = 1;
    assert!(first(&mut x, false, &["phy0-ap0"]), "the login page waits for the first plan");
    assert!(!x.portal.as_ref().unwrap().running(), "a login before the rules of this run");

    x.portal.as_mut().unwrap().stop();
    assert!(!listens());
    x.ap.f().dial = Some(free);
    x.sync();
    assert!(x.portal.as_ref().unwrap().running() && listens());
    assert_eq!(x.ap.f().steps, ["vlans"]);
    // The first plan finds that the controller has taken the portal away
    let (cfg, _, _) = cut(GUEST_CONFIG, "redirector.");
    x.write_cfg(&format!("{cfg}{GUEST_VLAN_CONFIG_END}"));
    x.sync();
    assert!(!listens(), "a login page without a portal");
}

#[test]
fn vlan_check() {
    let mut x = new_guest_runtime(false);
    x.sync_vlans();
    assert_eq!(x.ap.f().vlan_checks, 0, "log-only");
    x.d.core.apply = true;
    x.sync_vlans();
    assert_eq!(x.ap.f().vlan_checks, 1, "no guest WLANs");
}

/// The loop without a network, and the way to its ticks.
fn test_loop() -> (crate::run::Loop, crossbeam_channel::Sender<std::time::Instant>) {
    let dial = Box::new(|_: &str, _: u16, _: Dur| Err(err!("no network")));
    let (ticks, tick) = crossbeam_channel::bounded(1);
    let l = crate::run::Loop {
        http: http::Client::new(SECOND, dial, http::Roots::system()),
        stop: crossbeam_channel::never(),
        adopt: crossbeam_channel::never(),
        tick,
        overrides: BTreeMap::new(),
        model: String::new(),
        mac: String::new(),
        last_health: Time::ZERO,
        last_listing: String::new(),
        wlan_bad_checks: 0,
    };
    (l, ticks)
}

/// A change of the rules by somebody else loads them again at once.
#[test]
fn nft_wake() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.ap.f().calls.clear();
    let (wake, woken) = crossbeam_channel::bounded(1);
    x.nft_wake = woken;
    wake.send(()).unwrap();
    let (l, _ticks) = test_loop();
    let end = crossbeam_channel::after(Dur::millis(30).std());
    assert!(!x.d.wait_inform(None, &l, crossbeam_channel::never(), end));
    x.ap.want("table change", &["load phy0-ap0"]);
    assert!(x.loaded, "guest policy missing");
}

/// The main loop runs tick, which looks for the gateway as well.
#[test]
fn tick_in_main_loop() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.gateway_retry = clock::now();
    let (l, ticks) = test_loop();
    ticks.send(std::time::Instant::now()).unwrap();
    let end = crossbeam_channel::after(Dur::millis(30).std());
    assert!(!x.d.wait_inform(None, &l, crossbeam_channel::never(), end));
    assert_eq!(x.ap.f().looks, 1);
}

/// The main loop goes on with guest WLANs that were kept off.
#[test]
fn due_in_main_loop() {
    let run: String = include_str!("run.rs").split_whitespace().collect();
    assert!(
        run.contains("self.guests.due(&mutself.core){self.resync_ap(ap);"),
        "the main loop does not ask due"
    );
}

/// A client change brings the inform forward, but not before the floor.
#[test]
fn changes_wait_for_the_floor() {
    use crate::leaves::CLIENT_INFORM_FLOOR;
    // how much of the wait is over when the change comes, and what is left of the floor
    for (over, left) in [(CLIENT_INFORM_FLOOR - Dur::millis(300), 300), (Dur::secs(16), 0)] {
        let mut x = guest_test(&["g Guests phy0-ap0"]);
        x.sync();
        x.gateway_retry = clock::now();
        {
            let mut f = x.ap.f();
            f.look_time = over;
            f.guest_err = Some(Error::mark(ERR_GUEST_GATEWAY));
        }
        let (l, ticks) = test_loop();
        let (wake, changed) = crossbeam_channel::bounded(1);
        ticks.send(std::time::Instant::now()).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            wake.send(()).unwrap();
            std::time::Instant::now()
        });
        let end = crossbeam_channel::after(Dur::secs(20).std());
        assert!(!x.d.wait_inform(None, &l, changed, end));
        let waited = sender.join().unwrap().elapsed().as_millis();
        assert!((left..left + 2000).contains(&waited), "{waited} ms after a change at {over}, want {left}");
    }
}
