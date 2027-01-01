// SPDX-License-Identifier: GPL-2.0-or-later

use crate::countries::country_alpha2;
use crate::duplicate::{mesh_vap, prefer_wlan, wlan_ssid};
use crate::enterprise::{enterprise, enterprise_requested, keep_enterprise, radius_conflict};
use crate::management::{current, Management};
use crate::meshdown::{mesh_down_vap, plan_mesh_down};
use crate::multicast::MulticastWLANs;
use crate::network::plan_network;
use crate::owe::{owe, owe_requested};
use crate::owe_pair::{owe_pairs, OweRole};
use crate::ppsk::{has_tagged_key, private_keys, remove_private_keys, PrivateKey};
use crate::rates::{radio_rate_ops, wlan_rates, WlanRate};
use crate::schedule::wlan_schedule;
use crate::stamgr::{plan_outdoor, plan_stamgr};
use crate::syslog::plan_syslog;
use crate::vlan::{existing_vlan, plan_vlans, vlan_networks};
use crate::{acls_from_uci, qos_limits, vaps, Schedule, MESH_DOWN_SECTION, VAP};
use base::text::{cut, hex, list, quoted_list};
use base::{quote, StrMap};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;

/// system_cfg as key -> value. A missing key reads as "" (`cfg.s(key)`).
pub type Cfg = BTreeMap<String, String>;

pub fn parse_cfg(text: &str) -> Cfg {
    let mut c = Cfg::new();
    for line in text.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            if !k.starts_with('#') {
                c.insert(k.trim().into(), v.into());
            }
        }
    }
    c
}

/// `uci show wireless` as key -> value (quotes stripped).
pub type UCI = BTreeMap<String, String>;

pub fn parse_uci(text: &str) -> UCI {
    let mut u = UCI::new();
    for line in text.split('\n') {
        let Some((k, v)) = line.split_once('=') else { continue };
        // uci show closes the quotes, escapes an apostrophe and opens
        // them again. Only unescape a single value, never a list.
        let single = v
            .strip_prefix('\'')
            .and_then(|v| v.strip_suffix('\''))
            .filter(|inner| !inner.replace(r"'\''", "").contains('\''));
        u.insert(k.into(), single.map_or_else(|| v.into(), |inner| inner.replace(r"'\''", "'")));
    }
    u
}

/// One UCI change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    /// e.g. wireless.radio1.htmode
    pub key: String,
    pub change: Change,
    pub old: String,
    pub secret: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Set(String),
    /// Replaces all values of a list option. Never empty.
    List(Vec<String>),
    Del,
}

impl Op {
    fn new(key: impl Into<String>, change: Change, old: impl Into<String>) -> Op {
        Op { key: key.into(), change, old: old.into(), secret: false }
    }
    pub fn set(key: impl Into<String>, value: impl Into<String>, old: impl Into<String>) -> Op {
        Op::new(key, Change::Set(value.into()), old)
    }
    /// A new section of this kind.
    pub fn add(section: impl Into<String>, kind: impl Into<String>) -> Op {
        Op::set(section, kind, "")
    }
    /// No values at all are a plain "", which `uci` takes as a deletion.
    pub fn list(key: impl Into<String>, values: Vec<String>, old: impl Into<String>) -> Op {
        let change = if values.is_empty() { Change::Set(String::new()) } else { Change::List(values) };
        Op::new(key, change, old)
    }
    pub fn del(key: impl Into<String>, old: impl Into<String>) -> Op {
        Op::new(key, Change::Del, old)
    }
    pub fn secret(self) -> Op {
        self.secret_if(true)
    }
    pub fn secret_if(mut self, secret: bool) -> Op {
        self.secret = secret;
        self
    }
    /// The new value of a plain option, "" for a list or a deletion.
    pub fn value(&self) -> &str {
        match &self.change {
            Change::Set(v) => v,
            _ => "",
        }
    }
    /// The new values of a list option, none for anything else.
    pub fn values(&self) -> &[String] {
        match &self.change {
            Change::List(v) => v,
            _ => &[],
        }
    }
    pub fn is_del(&self) -> bool {
        self.change == Change::Del
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Op { key, change, secret, .. } = self;
        // Root can put any hostapd option there, a RADIUS secret too
        let hidden = key.ends_with(".hostapd_bss_options") && !self.old.is_empty();
        let old = if hidden { "<hidden>" } else { &self.old };
        match change {
            Change::List(v) if *secret => {
                write!(f, "uci set list {key}=<hidden>   ({} value(s))", v.len())
            }
            Change::List(v) => {
                write!(f, "uci set list {key}={}   (was {})", quoted_list(v), quote(old))
            }
            Change::Del => write!(f, "uci delete {key}   (was {})", mask(old, *secret)),
            Change::Set(v) if old.is_empty() => write!(f, "uci set {key}={}   (new)", mask(v, *secret)),
            Change::Set(v) => {
                write!(f, "uci set {key}={}   (was {})", mask(v, *secret), mask(old, *secret))
            }
        }
    }
}

fn mask(v: &str, secret: bool) -> String {
    if !secret || v.is_empty() {
        return format!("'{v}'");
    }
    // nothing derived from the value: Even a short hash lets whoever reads
    // the log test guesses against it
    "<secret>".into()
}

/// The changes plus what was deliberately not translated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The requested WLANs use managed VLAN bridges.
    pub managed_vlans: bool,
    /// AP sections to check after the reload.
    pub required_aps: BTreeMap<String, VAP>,
    /// wifi-devices that must still be enabled after apply.
    pub enabled_radios: Vec<String>,
    pub ops: Vec<Op>,
    /// Decisions and clamps worth reading.
    pub notes: Vec<String>,
    /// system_cfg sections not handled (yet).
    pub skipped: Vec<String>,
    /// WLAN broadcast schedules (the AP enforces them).
    pub schedules: Vec<Schedule>,
    /// The wanted MAC filter of every planned WLAN section, changed or
    /// not (openwrt's live_acl decides from it whether a plan can be applied
    /// without a Wi-Fi reload).
    pub acls: Vec<ACL>,
    /// An Enterprise WLAN was kept as it is or left off only because the AP's
    /// capabilities could not be read, and why. None when no WLAN is waiting
    /// for them.
    pub enterprise_deferred: Option<String>,
    /// No plan, including schedules and ACLs.
    pub no_radios: bool,
    /// System and management IP settings only.
    pub wired_only: bool,
    /// What became of each WLAN of the controller, one per radio.
    pub wlans: Vec<PlannedWLAN>,
}

/// A WLAN of the controller on one radio, for the status page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlannedWLAN {
    pub ssid: String,
    /// The wifi-device, "" = this AP does not have the radio.
    pub device: String,
    /// "uow20" for VLAN 20, "" = the LAN
    pub network: String,
    pub guest: bool,
    /// Switched on in the controller.
    pub on: bool,
    pub scheduled: bool,
    /// Why it is left off, "" = it is not.
    pub off: String,
    /// The notes of the plan about this WLAN.
    pub notes: Vec<String>,
}

/// The MAC filter a WLAN section should have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ACL {
    /// UCI wifi-iface section, e.g. "unifi_radio0_4".
    pub section: String,
    pub policy: Policy,
    /// Lower case. Empty for `Policy::None`.
    pub macs: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// No filter: no macfilter option.
    #[default]
    None,
    Deny,
    Allow,
}

impl Policy {
    pub fn as_str(self) -> &'static str {
        match self {
            Policy::None => "",
            Policy::Deny => "deny",
            Policy::Allow => "allow",
        }
    }
    pub(crate) fn parse(s: &str) -> Policy {
        match s {
            "deny" => Policy::Deny,
            "allow" => Policy::Allow,
            _ => Policy::None,
        }
    }
}

/// A channel chosen by the daemon for a radio on "auto".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoChannel {
    pub channel: i64,
    /// The UCI htmode the channel was chosen for.
    pub htmode: String,
}

/// Reports whether a system_cfg section (the part of a key before the first
/// dot) is translated.
pub fn handled(section: &str) -> bool {
    matches!(
        section,
        "qos"
            | "bandsteering"
            | "radio"
            | "aaa"
            | "wireless"
            | "system"
            | "locale"
            | "ntpclient"
            | "macacl"
            | "users"
            | "netconf"
            | "dhcpc"
            | "route"
            | "resolv"
            | "syslog"
            | "ledbar"
            | "snmp"
            | "stamgr"
            | "vlan"
            | "bridge"
            | "switch"
    )
}

/// What the AP's software supports (see openwrt's `Client::features`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// New VLAN WLANs must wait.
    pub defer_vlans: bool,
    /// Keep the current bridge after a management rollback.
    pub refused_bridge: bool,
    /// The AP keeps its address in the network where it is now: The VLAN that
    /// the controller wants for it was rolled back.
    pub keep_management: bool,
    /// A wireless uplink may come up on this AP (-mesh-uplink).
    pub mesh_uplink: bool,
    /// The cable is in the jack of a switch that only swconfig can set up.
    pub swconfig: bool,
    /// The AP's MAC address, for the bridge of its management VLAN.
    pub mac: String,

    pub tdls: bool,
    pub pmksa: bool,
    /// netifd generates both BSSes from one wifi-iface.
    pub owe_transition: bool,
    /// hostapd and OpenWrt both support Enhanced Open.
    pub owe: bool,
    /// Address the daemon reaches the AP on (static IPs must keep it).
    pub ap_addr: String,
    /// Explicit uplink port (-uplink-port) for tagged VLAN bridges. Empty =
    /// first br-lan port.
    pub uplink_port: String,
    /// Trusted uplink port (-uplink-port or gateway FDB) for switch-port /
    /// bridge-vlan management.
    pub switch_uplink: String,
    /// UniFi port_idx -> OpenWrt netdev name for downlink Ethernet ports
    /// (switch section).
    pub switch_ports: BTreeMap<i64, String>,
    pub k: bool,
    pub v: bool,
    pub r: bool,

    /// nftables bridge hooks available.
    pub bridge_filter: bool,
    /// Kernel bridge snooping and multicast_to_unicast on AP ports.
    pub bridge_multicast: bool,
    /// 802.11k on for every WLAN, whatever the controller sends (-force-11k).
    /// The controller's WLAN field rrm_enabled has no switch in its UI, so
    /// system_cfg says 11k.status=disabled unless it was set through the API.
    /// Still needs `k`.
    pub force11k: bool,
    /// Other APs may uplink to this one (-mesh-downlink). It is the vendor
    /// element for that network (`mesh_element`). Empty = off.
    pub mesh_down: String,
    /// The radio names we report to the controller and their band ("wifi0" ->
    /// "2g"). When set, system_cfg radios with other names are ignored (the
    /// controller can remember radios that do not exist).
    pub phys: Option<BTreeMap<String, String>>,
    /// The UCI wifi-device behind each reported radio name. With two radios in
    /// one band (5 GHz low and high) each name keeps its own device. Without
    /// it a band maps to its first wifi-device.
    pub sections: BTreeMap<String, String>,
    /// After the daemon has waited for radio discovery.
    pub allow_wired_only: bool,
    /// The (min, max) dBm the hardware offers per reported radio name for the
    /// current country. The controller's medium/low modes are relative to the
    /// max. Unknown radios keep the maximum (and a note).
    pub tx_power: BTreeMap<String, (i64, i64)>,
    /// Per UCI wifi-device, the channel the daemon chose after hostapd's
    /// automatic selection failed on that radio (openwrt's acs.rs). Used while
    /// the controller asks for "auto" with the same htmode.
    pub auto_channel: BTreeMap<String, AutoChannel>,
    /// wifiN -> usable channel -> radar detection required.
    pub channels: BTreeMap<String, BTreeMap<i64, bool>>,
    /// The daemon can relay 802.11r key-exchange frames between hostapd and
    /// UniFi APs on this AP (crate ftrelay). Only then a WLAN with fast roaming
    /// gets the controller's mobility domain and key. Without, it keeps
    /// OpenWrt's own, and clients do a full login when they move between this
    /// AP and a UniFi AP.
    pub ft_relay: bool,
    /// SSIDs on which another AP of the LAN offers WPA2 (WPA3) without its
    /// fast-roaming key type. This AP then leaves that type off too (see
    /// openwrt's `RoamingPeers`). Used only with `ft_relay`: without it this AP
    /// is in a mobility domain of its own.
    pub no_ft_psk: BTreeSet<String>,
    pub no_ft_sae: BTreeSet<String>,
    /// The AP's Wi-Fi scripts cut a hostapd_bss_options entry at every space
    /// (the shell scripts, OpenWrt up to 24.10), so an entry may hold one word
    /// only.
    pub split_bss_options: bool,
    /// Legacy netifd rejects keyless BSSes before it sets the default path for
    /// the generated station key file.
    pub requires_psk_file: bool,
    /// Controller radio names with advertised AP/VLAN support. If the radios
    /// could not be read (None), PPSK skips the check. Dynamic RADIUS VLANs
    /// need confirmed AP/VLAN support.
    pub apvlan: Option<BTreeSet<String>>,

    /// `radius` and `dynamic_vlan` come from hostapd. `eap_sha256` also needs
    /// netifd to know the WPA3 Enterprise key management modes.
    pub radius: bool,
    pub eap_sha256: bool,
    pub dynamic_vlan: bool,
    /// A failed probe says nothing about Enterprise support.
    pub enterprise_unknown: bool,
    /// Why `enterprise_unknown` is set, for the log.
    pub probe_error: String,
    /// The AP was read but showed no radio, not even one switched off.
    pub no_radios: bool,
    /// Per radio, like `apvlan`. No entry = not known.
    pub ccmp: BTreeMap<String, bool>,
    pub cmac: BTreeMap<String, bool>,
}

/// Wanted options of one section, option -> value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Opts(BTreeMap<&'static str, String>);

impl Opts {
    /// The value, "" when the option is not there.
    pub(crate) fn s(&self, opt: &str) -> &str {
        self.0.get(opt).map_or("", String::as_str)
    }
    pub(crate) fn set(&mut self, opt: &'static str, value: impl Into<String>) {
        self.0.insert(opt, value.into());
    }
    pub(crate) fn remove(&mut self, opt: &str) {
        self.0.remove(opt);
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.0.iter().map(|(k, v)| (*k, v.as_str()))
    }
}

impl<V: Into<String>, const N: usize> From<[(&'static str, V); N]> for Opts {
    fn from(opts: [(&'static str, V); N]) -> Self {
        Opts(opts.into_iter().map(|(k, v)| (k, v.into())).collect())
    }
}

/// A radio of the AP that the controller has settings for.
#[derive(Clone, Copy)]
struct Placed<'a> {
    band: &'a str,
    /// The wifi-device.
    sec: &'a str,
}

/// Where the controller's radio names lead on this AP.
struct Radios<'a> {
    f: &'a Features,
    /// band -> first wifi-device
    by_band: BTreeMap<&'a str, &'a str>,
    /// phyname -> band, for the radios this AP reports
    phy_band: BTreeMap<&'a str, &'a str>,
}

impl<'a> Radios<'a> {
    fn section(&self, phy: &str, band: &str) -> Option<&'a str> {
        let own = self.f.sections.get(phy).map(String::as_str).filter(|s| !s.is_empty());
        own.or_else(|| self.by_band.get(band).copied())
    }
    fn place(&self, phy: &str) -> Option<Placed<'a>> {
        let band = self.phy_band.get(phy).copied()?;
        Some(Placed { band, sec: self.section(phy, band)? })
    }
}

/// aaa.N (security) + wireless.N (vap) on one radio.
struct Wlan<'a> {
    n: &'a str,
    band: &'a str,
    ssid: &'a str,
    sec: &'a str,
    enc: &'static str,
    note: String,
    /// Its section now, "" = none.
    ifs: String,
    keys: Vec<PrivateKey>,
    /// Enterprise only.
    radius: Option<Opts>,
    /// Enterprise, and the capabilities could not be read.
    unknown: bool,
}

impl Wlan<'_> {
    fn off(&mut self, note: &str) {
        self.enc = "";
        self.note = note.into();
    }
}

/// What all WLANs share while their sections are planned.
struct Shared<'a> {
    cfg: &'a Cfg,
    cur: &'a UCI,
    f: &'a Features,
    /// VAP devname -> network of the tagged WLANs.
    vlan_net: &'a Cfg,
    /// The network of the others.
    lan_net: &'static str,
    pairs: &'a BTreeMap<String, OweRole>,
    /// VLANs with a usable uplink.
    vids: &'a [String],
    /// Networks with multicast enhancement.
    enhance: BTreeSet<String>,
    /// (SSID, wifi-device) of the wanted WLANs -> their index.
    wanted: BTreeMap<(&'a str, &'a str), usize>,
    /// Sections taken by a wanted WLAN.
    held: BTreeSet<String>,
    /// Sections that a renamed WLAN takes over.
    reused: BTreeSet<String>,
    /// Sections with local settings that keep a WLAN off.
    conflict: BTreeSet<String>,
    /// Sections the cleanup must leave alone.
    keep: BTreeSet<String>,
    rates: BTreeMap<String, Vec<WlanRate>>,
}

/// Computes the UCI changes that make the AP match system_cfg. Settings the AP
/// cannot honour are clamped (left off) and noted.
pub fn plan(cfg: &Cfg, cur: &UCI, f: &Features) -> Plan {
    let mut r = Plan::default();
    // During a netifd restart no radio may be visible. An empty wanted
    // set would disable every WLAN and remove its managed RADIUS options.
    if f.no_radios {
        if f.allow_wired_only && !has_wireless(cur) {
            r.wired_only = true;
            let stay = Management::stay(cfg, cur);
            r.plan_wired(cfg, cur, f, &stay);
            sort_ops(&mut r.ops);
        } else {
            r.no_radios = true;
            r.note("AP reported no radios, skipping plan");
        }
        return r;
    }
    let mut radios = Radios { f, by_band: ap_radios(cur), phy_band: BTreeMap::new() };
    if !r.plan_radios(cfg, cur, &mut radios) {
        return Plan {
            no_radios: true,
            notes: vec!["no requested enabled radio found, skipping plan".into()],
            ..Plan::default()
        };
    }

    let (vlan_net, mut requested) = vlan_networks(cfg, f);
    r.managed_vlans = !requested.is_empty();
    let deferring;
    let f = if f.refused_bridge && !f.defer_vlans {
        deferring = Features { defer_vlans: true, ..f.clone() };
        &deferring
    } else {
        f
    };
    if f.defer_vlans {
        let here = current(cur).map(|(_, id)| id);
        requested
            .retain(|id| cur.s(&format!("network.uowvlan{id}")) == "device" || here == Some(id.as_str()));
    }
    let mut vlan_plan = Plan::default();
    let (vlan_ops, vids, management) = plan_vlans(cfg, cur, f, &mut vlan_plan, &requested);
    if let Some(ssid) = guest_without_portal(cfg, &vlan_net).filter(|_| !management.vid.is_empty()) {
        r.note(format!("{}: guests of the untagged network are cut off while the AP has its address in VLAN {}: The portal needs an address of the AP there. Give this WLAN a VLAN", quote(ssid), management.vid));
    }
    let pairs = owe_pairs(cfg, f, &vlan_net);

    let mut s = Shared {
        cfg,
        cur,
        f,
        vlan_net: &vlan_net,
        lan_net: management.lan_net(),
        pairs: &pairs,
        vids: &vids,
        enhance: BTreeSet::new(),
        wanted: BTreeMap::new(),
        held: BTreeSet::new(),
        reused: BTreeSet::new(),
        conflict: BTreeSet::new(),
        keep: BTreeSet::new(),
        rates: BTreeMap::new(),
    };
    let (mut wlans, unplaced) = r.choose_wlans(&mut s, &radios);
    let mut multicast = MulticastWLANs::default();
    let mut noted = Vec::new();
    for wl in &mut wlans {
        let from = r.notes.len();
        r.secure_wlan(&mut s, wl, &mut multicast);
        noted.push(r.notes.get(from..).unwrap_or_default().to_vec());
    }
    s.enhance = multicast.plan(cur, f, &vids, &vlan_ops, &management, &mut r);
    // Every WLAN that already has a section is known now, so a new one can
    // not take the section of another.
    for (wl, mut notes) in wlans.iter().zip(noted) {
        let from = r.notes.len();
        let off = r.plan_wlan(&mut s, wl);
        notes.extend_from_slice(r.notes.get(from..).unwrap_or_default());
        let planned = PlannedWLAN { device: wl.sec.into(), off, notes, ..planned_wlan(cfg, &vlan_net, wl.n) };
        r.wlans.push(planned);
    }
    r.ops.extend(remove_private_keys(cur, &mut s.keep));
    let ops = radio_rate_ops(&s.rates, cur, &mut r);
    r.ops.extend(ops);
    let ops = plan_stamgr(cfg, cur, &mut r);
    r.ops.extend(ops);
    let ops = plan_outdoor(cfg, cur, &mut r);
    r.ops.extend(ops);
    r.remove_unwanted(&s, &wlans, &unplaced);

    if !r.schedules.is_empty() {
        let sections =
            radios.phy_band.keys().filter_map(|phy| Some((phy.to_string(), radios.place(phy)?.sec.into())));
        r.name_scheduled_guests(cur, &vaps(cfg, &sections.collect()));
    }

    let device = |radio: &str| {
        let band = radios.phy_band.get(radio).copied().unwrap_or_default();
        // A radio that is not reported has no band, so no section either.
        let sec = radios.place(radio).map_or("", |p| p.sec);
        (band.to_string(), sec.to_string())
    };
    plan_mesh_down(cfg, cur, f, &mut r, &device, &|ssid, sec| s.wanted.contains_key(&(ssid, sec)));

    r.plan_wired(cfg, cur, f, &management);
    // A deferred Enterprise WLAN still needs its current VLAN bridges.
    r.ops.extend(vlan_ops.into_iter().filter(|op| !op.is_del() || !s.keep.contains(&op.key)));
    r.notes.append(&mut vlan_plan.notes);

    let tops: BTreeSet<&str> = cfg.keys().map(|k| cut(k, ".").0).filter(|top| !handled(top)).collect();
    r.skipped = tops.into_iter().map(Into::into).collect();
    sort_ops(&mut r.ops);
    r
}

/// The SSID of an untagged guest WLAN that is on and has the portal.
fn guest_without_portal<'a>(cfg: &'a Cfg, vlan_net: &Cfg) -> Option<&'a str> {
    if cfg.s("redirector.status") != "enabled" {
        return None;
    }
    let n = indices(cfg, "wireless").into_iter().find(|n| {
        let w = planned_wlan(cfg, vlan_net, n);
        w.guest && w.on && w.network.is_empty()
    })?;
    Some(wlan_ssid(cfg, n))
}

/// What the controller says about the WLAN n.
fn planned_wlan(cfg: &Cfg, vlan_net: &Cfg, n: &str) -> PlannedWLAN {
    let (w, a) = (|o: &str| cfg.s(&format!("wireless.{n}.{o}")), |o: &str| cfg.s(&format!("aaa.{n}.{o}")));
    PlannedWLAN {
        ssid: wlan_ssid(cfg, n).into(),
        network: vlan_net.s(w("devname")).into(),
        guest: a("is_guest") == "true",
        on: w("status") != "disabled" && a("status") != "disabled",
        scheduled: w("schedule_enabled") == "enabled",
        ..PlannedWLAN::default()
    }
}

impl Plan {
    pub(crate) fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }

    /// Deletes the option `key` when it is there.
    pub(crate) fn del(&mut self, cur: &UCI, key: String) {
        if let Some(old) = cur.get(&key) {
            self.ops.push(Op::del(key, old));
        }
    }

    fn require_ap(&mut self, section: &str, device: &str, ssid: &str, scheduled: bool) {
        if self.enabled_radios.iter().any(|r| r == device) {
            let ap = VAP { device: device.into(), ssid: ssid.into(), scheduled, ..VAP::default() };
            self.required_aps.insert(section.into(), ap);
        }
    }

    fn plan_wired(&mut self, cfg: &Cfg, cur: &UCI, f: &Features, m: &Management) {
        let ops = plan_system(cfg, cur, self);
        self.ops.extend(ops);
        let ops = plan_network(cfg, cur, &f.ap_addr, m, self);
        self.ops.extend(ops);
    }

    /// Plans the wifi-devices and fills in the bands of `radios`. false: The
    /// reading of the AP is not complete, there can be no plan.
    fn plan_radios<'a>(&mut self, cfg: &'a Cfg, cur: &UCI, radios: &mut Radios<'a>) -> bool {
        let f = radios.f;
        let (mut disabling, mut missing_enabled) = (false, false);
        for n in indices(cfg, "radio") {
            let p = format!("radio.{n}.");
            let get = |opt: &str| cfg.s(&format!("{p}{opt}"));
            let phy = cfg.s(&format!("{p}phyname"));
            let mode = get("ieee_mode");
            let mut band = "5g";
            if mode.contains("ng") || phy == "wifi0" && !mode.contains("na") {
                band = "2g";
            }
            if let Some(phys) = &f.phys {
                let Some(b) = phys.get(phy) else {
                    missing_enabled |= get("status") != "disabled";
                    self.note(format!("radio.{n} ({phy}): not a radio this AP reports, ignored"));
                    continue;
                };
                band = b;
            }
            radios.phy_band.insert(phy, band);
            let Some(sec) = radios.section(phy, band) else {
                self.note(format!("radio.{n} ({phy}, {mode}): no {band} radio on this AP, skipped"));
                continue;
            };
            let k = format!("wireless.{sec}.");
            let old = |opt: &str| cur.s(&format!("{k}{opt}"));
            let mut want = Opts::default();
            if get("status") == "disabled" {
                want.set("disabled", "1");
                // Keep the radio in the inform, unlike one disabled locally.
                want.set("uow_disabled", "1");
                disabling |= old("disabled") != "1";
            } else {
                self.enabled_radios.push(sec.into());
                if !old("uow_disabled").is_empty() {
                    self.del(cur, format!("{k}uow_disabled"));
                }
                want.set("disabled", "0");
            }
            let channel = self.radio_channel(cfg, &p, band, f.channels.get(phy));
            if !channel.is_empty() {
                want.set("channel", channel); // "auto" or a number
            }
            let ht = htmode(mode, old("htmode"));
            if !ht.is_empty() {
                want.set("htmode", ht);
            }
            self.auto_channels(cfg, &p, cur, &k, &mut want, band, sec, f);
            let (cc, raw) = country_code(get("countrycode"), cfg.s("radio.countrycode"));
            if let Some(cc) = cc {
                want.set("country", cc);
            } else if !raw.is_empty() {
                self.note(format!(
                    "radio {sec}: unknown country code {} from the controller: country left as it is",
                    quote(raw)
                ));
            }
            let limits = f.tx_power.get(phy).copied();
            self.tx_power(get("txpower"), get("txpower_mode"), limits, sec, &k, &mut want, cur);
            self.ops.extend(diff(&k, &want, cur));
        }
        // An incomplete reading can leave just the radio to switch off.
        // Wait for the others before touching either the devices or their WLANs.
        !(disabling && missing_enabled && self.enabled_radios.is_empty())
    }

    /// The WLANs to set up, one per SSID and radio: The rest of the daemon tells
    /// WLANs apart by these two. Also the SSIDs listed for a radio that is not
    /// here now.
    fn choose_wlans<'a>(
        &mut self,
        s: &mut Shared<'a>,
        radios: &Radios<'a>,
    ) -> (Vec<Wlan<'a>>, BTreeSet<&'a str>) {
        let cfg = s.cfg;
        let mut wlans: Vec<Wlan<'a>> = Vec::new();
        let mut unplaced = BTreeSet::new();
        for n in indices(cfg, "wireless") {
            let w = format!("wireless.{n}.");
            if s.pairs.get(n) == Some(&OweRole::Hidden) {
                continue;
            }
            if mesh_vap(cfg, &w) {
                if s.f.mesh_down.is_empty() || !mesh_down_vap(cfg, n) {
                    self.note(format!("wireless.{n}: mesh/uplink vap, not translated (for mesh children see the option mesh_downlink; the wireless uplink is the mesh_uplink watcher)"));
                }
                continue; // plan_mesh_down
            }
            let ssid = wlan_ssid(cfg, n);
            if cfg.s(&format!("{w}element_adopt")) == "enabled" {
                // UniFi's hidden adoption SSID (new UniFi devices join it to be
                // adopted over Wi-Fi). Translated like any WLAN; it is hidden.
                self.note(format!("wireless.{n}: element-adopt hidden SSID {}", quote(ssid)));
            }
            let parent = cfg.s(&format!("{w}parent"));
            let Some(Placed { band, sec }) = radios.place(parent) else {
                self.note(format!(
                    "wireless.{n} ({} on {parent}): radio not on this AP, ignored",
                    quote(ssid)
                ));
                let off = "radio not on this AP".into();
                self.wlans.push(PlannedWLAN { off, ..planned_wlan(cfg, s.vlan_net, n) });
                unplaced.insert(ssid);
                continue;
            };
            let mut wl = Wlan {
                n,
                band,
                ssid,
                sec,
                enc: "",
                note: String::new(),
                ifs: String::new(),
                keys: Vec::new(),
                radius: None,
                unknown: false,
            };
            if let Some(first) = s.wanted.get(&(ssid, sec)).and_then(|i| wlans.get_mut(*i)) {
                if prefer_wlan(cfg, s.vlan_net, first.n, n) == n {
                    std::mem::swap(first, &mut wl);
                }
                self.note(format!(
                    "wireless.{} ({} on {sec}): same SSID and radio as wireless.{}, ignored",
                    wl.n,
                    quote(ssid),
                    first.n
                ));
                continue;
            }
            s.wanted.insert((ssid, sec), wlans.len());
            wlans.push(wl);
        }
        (wlans, unplaced)
    }

    /// Finds the security of a WLAN and the section that it has now.
    fn secure_wlan(&mut self, s: &mut Shared<'_>, wl: &mut Wlan<'_>, multicast: &mut MulticastWLANs) {
        let (cfg, cur, f, vids) = (s.cfg, s.cur, s.f, s.vids);
        let (w, a) = (format!("wireless.{}.", wl.n), format!("aaa.{}.", wl.n));
        let wopt = |opt: &str| cfg.s(&format!("{w}{opt}"));
        let aopt = |opt: &str| cfg.s(&format!("{a}{opt}"));
        let disabled = wopt("status") == "disabled" || aopt("status") == "disabled";
        let network = s.vlan_net.s(wopt("devname"));
        let has_uplink = |network: &str| {
            let id = network.strip_prefix("uow").unwrap_or(network);
            vids.iter().any(|v| v == id)
        };
        match s.pairs.get(wl.n) {
            Some(OweRole::Open) => wl.enc = "owe",
            Some(OweRole::Invalid) => wl.off("unsupported or incomplete OWE transition pair"),
            _ if owe_requested(cfg, &a) => (wl.enc, wl.note) = owe(cfg, &a, &w, f),
            _ if enterprise_requested(cfg, &a) => {
                if f.enterprise_unknown && aopt("wpa.key.1.mgmt") == "WPA-EAP" && !disabled {
                    wl.unknown = true;
                    wl.off("Enterprise capabilities unknown, off until they are known");
                } else {
                    match enterprise(cfg, wl.n, wl.band, network, vids, f) {
                        Ok((enc, radius)) => {
                            wl.enc = enc;
                            wl.radius = Some(radius);
                            if !network.is_empty() && !has_uplink(network) {
                                wl.off("Enterprise VLAN has no usable uplink");
                            }
                        }
                        Err(why) => wl.off(&why),
                    }
                }
            }
            _ => (wl.enc, wl.note) = encryption(cfg, &a),
        }
        match private_keys(cfg, wl.n, wl.enc, network, f) {
            Ok(keys) => wl.keys = keys,
            Err(why) => wl.off(&why),
        }
        if !wl.enc.is_empty() && !disabled && aopt("radius.macacl.status") == "enabled" {
            self.note(format!(
                "wireless.{}: RADIUS MAC authentication is not supported: Everybody with the password gets in",
                wl.n
            ));
        }
        let off = wl.enc.is_empty() && !wl.unknown || disabled;
        wl.ifs = find_iface(cur, wl.sec, wl.ssid, !off && wopt("schedule_enabled") != "enabled");
        let radius_vlan = wl.radius.as_ref().is_some_and(|r| !r.s("dynamic_vlan").is_empty());
        if f.defer_vlans
            && !wl.enc.is_empty()
            && !existing_vlan(cur, &wl.ifs, network, &wl.keys, radius_vlan, vids)
        {
            wl.off(if f.refused_bridge {
                "VLAN waiting for the LAN bridge change"
            } else {
                "VLAN waiting for local protection (install kmod-nft-bridge)"
            });
        }
        if !disabled {
            let dynamic = has_tagged_key(&wl.keys) || radius_vlan || wl.unknown;
            multicast.add(cfg, &w, network, cur, &wl.ifs, dynamic, vids);
        }
        if !wl.ifs.is_empty() {
            s.held.insert(wl.ifs.clone());
        }
    }

    /// An Enterprise WLAN stays as it is while the capabilities are not known.
    /// It still counts for what is planned outside its section. false: Its
    /// section is not an Enterprise one.
    fn defer_enterprise(&mut self, s: &mut Shared<'_>, wl: &Wlan<'_>) -> bool {
        let why = if s.f.probe_error.is_empty() { "unknown cause" } else { &s.f.probe_error };
        self.enterprise_deferred = Some(why.into());
        if !keep_enterprise(s.cur, &wl.ifs, &mut s.keep) {
            return false;
        }
        self.note(format!("wireless.{}: Enterprise capabilities unknown, leaving WLAN unchanged", wl.n));
        // A disabled one without uow_radius was left off by an earlier plan: A
        // schedule must not turn it on.
        let old = |opt: &str| s.cur.s(&format!("wireless.{}.{opt}", wl.ifs));
        let on = old("disabled") != "1";
        if on || !old("uow_radius").is_empty() {
            let w = format!("wireless.{}.", wl.n);
            let sched = wlan_schedule(s.cfg, &w, &wl.ifs);
            if on || sched.is_some() {
                self.require_ap(&wl.ifs, wl.sec, wl.ssid, sched.is_some());
            }
            self.schedules.extend(sched);
            s.add_rate(wl, &w);
            self.acls.extend(acls_from_uci(s.cur, &[&wl.ifs]));
        }
        true
    }

    /// The answer is why it is left off, "" = it is not.
    fn plan_wlan(&mut self, s: &mut Shared<'_>, wl: &Wlan<'_>) -> String {
        if wl.unknown && self.defer_enterprise(s, wl) {
            return String::new();
        }
        let (cfg, cur, f) = (s.cfg, s.cur, s.f);
        let Wlan { n, ssid, sec, .. } = *wl;
        let (w, a) = (format!("wireless.{n}."), format!("aaa.{n}."));
        let wopt = |opt: &str| cfg.s(&format!("{w}{opt}"));
        let aopt = |opt: &str| cfg.s(&format!("{a}{opt}"));
        let (mut enc, mut note) = (wl.enc, wl.note.as_str());
        let radius = wl.radius.as_ref();
        let no_radius = Opts::default();
        let ifs = if wl.ifs.is_empty() { s.free_section(wl) } else { wl.ifs.clone() };
        let k = format!("wireless.{ifs}.");
        let old = |opt: &str| cur.s(&format!("{k}{opt}"));
        // A renamed WLAN may reuse the section for the same wireless.N.
        if radius.is_some_and(|radius| radius_conflict(cur, &ifs, radius)) {
            (enc, note) = ("", "local authentication settings conflict with external RADIUS");
            s.conflict.insert(ifs.clone());
        }
        if enc.is_empty() {
            // Never broadcast a WLAN with a different security type than
            // the one configured: leave it off (and do not create it).
            self.note(format!("wireless.{n} ({} on {sec}): {note}: left off", quote(ssid)));
            if !wl.ifs.is_empty() {
                if !old("uow_radius").is_empty() {
                    self.radius_options(cur, &k, &no_radius);
                }
                if old("disabled") != "1" {
                    self.ops.push(Op::set(format!("{k}disabled"), "1", old("disabled")));
                }
            }
            return note.into();
        }
        if wl.ifs.is_empty() {
            s.held.insert(ifs.clone());
            let section = format!("wireless.{ifs}");
            if cur.s(&section) == "wifi-iface" {
                // A rename can keep the same wireless.N. Cleanup below
                // still sees the old SSID on the section we just chose.
                s.reused.insert(ifs.clone());
            } else {
                self.note(format!("new wifi-iface {ifs} for {} on {sec}", quote(ssid)));
                self.ops.push(Op::add(section, "wifi-iface"));
            }
        }
        self.del(cur, format!("{k}{DUPLICATE_OPT}"));
        let sched = wlan_schedule(cfg, &w, &ifs);
        let on = wopt("status") != "disabled" && aopt("status") != "disabled";
        let mut want = Opts::from([
            ("device", sec),
            ("mode", "ap"),
            ("network", s.lan_net),
            ("ssid", ssid),
            ("disabled", bool_str(!on)),
            ("hidden", bool_str(wopt("hide_ssid") == "true" || aopt("hide_ssid") == "true")),
            ("isolate", bool_str(wopt("l2_isolation") == "enabled")),
            ("uapsd", bool_str(wopt("uapsd") == "enabled")), // OpenWrt default 1, UniFi default off
        ]);
        // hostapd covers only the BSS. Isolate its bridge port from the
        // other isolated ports too, including the other band of this WLAN.
        // Leave an existing local bridge policy alone when switching off.
        if want.s("isolate") == "1" {
            if !matches!(old("bridge_isolate"), "1" | "on" | "yes" | "true") {
                want.set("bridge_isolate", "1");
                want.set("uow_bridge_isolate", "1");
            }
        } else if old("uow_bridge_isolate") == "1" {
            self.del(cur, format!("{k}bridge_isolate"));
            self.del(cur, format!("{k}uow_bridge_isolate"));
        }
        let network = s.vlan_net.s(wopt("devname"));
        if !network.is_empty() {
            want.set("network", network);
        }
        if on {
            self.require_ap(&ifs, sec, ssid, sched.is_some());
            if sched.is_some() {
                // the AP's schedule script owns "disabled" for this WLAN
                want.remove("disabled");
                self.schedules.extend(sched);
            }
        }
        want.set("encryption", enc);
        self.wlan_options(cfg, &a, &w, cur, &k, &mut want);
        if note.contains("WPA3") && !old("encryption").contains("sae") {
            note = ""; // nothing to lose: the interface had no WPA3
        }
        if !note.is_empty() {
            self.note(format!("{ifs} ({} on {sec}): {note}", quote(ssid)));
        }
        if enc == "owe" {
            self.owe_options(cur, &k, &mut want, s.pairs.get(n) == Some(&OweRole::Open));
        } else if enc != "none" {
            want.set("ieee80211w", pmf(aopt("pmf.status"), aopt("pmf.mode")));
        }
        for (opt, what, on, supported) in [
            (
                "ieee80211r",
                "802.11r (fast roaming)",
                radius.is_none() && enc != "owe" && aopt("ft.status") == "enabled",
                f.r,
            ),
            ("ieee80211k", "802.11k", aopt("11k.status") == "enabled" || f.force11k, f.k),
            ("bss_transition", "802.11v (BSS transition)", aopt("bss_transition") == "enabled", f.v),
        ] {
            if supported {
                want.set(opt, bool_str(on));
                continue;
            }
            if on {
                self.note(format!(
                    "{ifs}: {what} requested but this AP's hostapd lacks it: left off (needs full wpad)"
                ));
            }
            // not even "0": a hostapd without the feature rejects the
            // key itself (bss_transition without CONFIG_WNM_AP)
            self.del(cur, format!("{k}{opt}"));
        }
        let dtim = wopt("dtim_period");
        if !dtim.is_empty() {
            want.set("dtim_period", dtim);
        }
        // min data rate: OpenWrt applies rates per radio only (the iface
        // options are not passed to hostapd). Collect per radio.
        if on {
            s.add_rate(wl, &w);
        }
        for o in ["supported_rates", "basic_rate"] {
            self.del(cur, format!("{k}{o}"));
        }
        let ft_lists = self.plan_ft(cfg, &a, ssid, &ifs, &mut want, cur, &k, f);
        let (policy, macs) = mac_acl(cfg, wopt("devname"));
        if policy != Policy::None {
            want.set("macfilter", policy.as_str());
        }
        // a section with a macfile option gets that file's MACs added to
        // the maclist by OpenWrt, which the live path would drop: it
        // stays out of acls and takes the normal reload path
        if old("macfile").is_empty() {
            self.acls.push(ACL { section: ifs.clone(), policy, macs: macs.clone() });
        }
        self.ops.extend(diff(&k, &want, cur));
        if policy == Policy::None {
            // OpenWrt accepts only macfilter allow|deny ("disable" breaks the
            // radio): no filter = no macfilter option.
            for o in ["macfilter", "maclist"] {
                self.del(cur, format!("{k}{o}"));
            }
        } else if !list_eq(old("maclist"), &macs) {
            self.ops.push(Op::list(format!("{k}maclist"), macs, old("maclist")));
        }
        self.ops.extend(ft_lists);
        self.bss_options(s, wl, &ifs, &a, &w, enc, &want);
        if has_tagged_key(&wl.keys)
            && qos_limits(cfg).iter().any(|l| l.devname == wopt("devname") || l.devname == aopt("devname"))
        {
            self.note(format!(
                "{ifs} ({} on {sec}): rate limit does not cover clients on tagged PPSK keys",
                quote(ssid)
            ));
        }
        if radius.is_some() || !old("uow_radius").is_empty() {
            self.radius_options(cur, &k, radius.unwrap_or(&no_radius));
        }
        if let Some(radius) = radius {
            // For CCMP, netifd defaults to AES-128-CMAC unless a local
            // ieee80211w_mgmt_cipher overrides it.
            let cipher = old("ieee80211w_mgmt_cipher");
            if want.s("ieee80211w") != "0" && !matches!(cipher, "" | "AES-128-CMAC") {
                self.ops.push(Op::del(format!("{k}ieee80211w_mgmt_cipher"), cipher));
            }
            let mut vlans: &[String] = &[];
            let v = radius.s("dynamic_vlan");
            let key = format!("{k}dynamic_vlan");
            if !v.is_empty() {
                s.keep.insert(format!("wireless.{ifs}"));
                self.ops.extend(diff(&k, &Opts::from([("dynamic_vlan", v)]), cur));
                vlans = s.vids;
            } else if cur.contains_key(&key) {
                s.keep.insert(format!("wireless.{ifs}"));
                self.ops.push(Op::del(key, ""));
            }
            self.plan_stations(cur, &ifs, &[], vlans, &mut s.keep);
        } else if !wl.keys.is_empty() {
            s.keep.insert(format!("wireless.{ifs}"));
            self.ops.extend(diff(&k, &Opts::from([("dynamic_vlan", "1")]), cur));
            self.plan_stations(cur, &ifs, &wl.keys, &[], &mut s.keep);
        } else {
            let psk = aopt("wpa.psk");
            if !psk.is_empty() && enc != "none" && old("key") != psk {
                self.ops.push(Op::set(format!("{k}key"), psk, old("key")).secret());
            }
        }
        String::new()
    }

    /// hostapd_bss_options, the lines that go to hostapd as they are.
    #[expect(clippy::too_many_arguments, reason = "all of one WLAN")]
    fn bss_options(
        &mut self,
        s: &Shared<'_>,
        wl: &Wlan<'_>,
        ifs: &str,
        a: &str,
        w: &str,
        enc: &str,
        want: &Opts,
    ) {
        let (cfg, cur, f) = (s.cfg, s.cur, s.f);
        let k = format!("wireless.{ifs}.");
        // Key management as a UAP advertises it. OpenWrt adds WPA-PSK-SHA256
        // whenever PMF is optional; a UAP does not (it advertises "PSK SAE"),
        // and some older Macs ignore a BSS that offers it: seen in testing,
        // a laptop never tried the OpenWrt AP even at -30 dBm (docs/internals.md).
        let mut opts = Vec::new();
        let relayed = !want.s("mobility_domain").is_empty();
        let no_ft = NoFT {
            sae: relayed && f.no_ft_sae.contains(wl.ssid),
            psk: relayed && f.no_ft_psk.contains(wl.ssid),
        };
        for (off, what) in [(no_ft.sae, "WPA3"), (no_ft.psk, "WPA2")] {
            if off {
                self.note(format!("{ifs}: fast roaming for {what} clients left off: another AP of this WLAN does not offer it"));
            }
        }
        let km = key_mgmt(cfg, a, enc, want.s("ieee80211r") == "1", no_ft);
        if f.split_bss_options && km.contains(' ') {
            // The second word would become a config line of its own,
            // and hostapd then refuses the whole radio. No override
            // (a stale one is removed below): OpenWrt's own list works.
            self.note(format!(
                "{ifs}: key management left to OpenWrt (this OpenWrt version cannot take {})",
                quote(&km)
            ));
        } else if !km.is_empty() {
            opts.push(format!("wpa_key_mgmt={km}"));
        }
        self.extra_bss_options(cfg, a, enc, f, &mut opts);
        let network = want.s("network");
        if (self.filter_local(cfg, w, &k, network, cur, f) || s.enhance.contains(network))
            && want.s("disabled") != "1"
            && want.s("isolate") != "1"
        {
            opts.push("ap_isolate=1".into()); // send local frames through the bridge too
        }
        let key = format!("{k}hostapd_bss_options");
        let old = cur.s(&key);
        if !list_eq(old, &opts) {
            self.ops.push(if opts.is_empty() { Op::del(key, old) } else { Op::list(key, opts, old) });
        }
    }

    /// AP interfaces the controller no longer wants: The daemon's own sections
    /// are deleted, as they hold the WLAN's key. Those of the user are disabled.
    /// So are those of a radio that is not reported now: The names wifiN are
    /// positions, so its WLANs can count for another radio.
    fn remove_unwanted(&mut self, s: &Shared<'_>, wlans: &[Wlan<'_>], unplaced: &BTreeSet<&str>) {
        let cur = s.cur;
        let mut removed = BTreeSet::new();
        for (key, _) in cur.iter().filter(|(_, v)| *v == "wifi-iface") {
            let name = key.strip_prefix("wireless.").unwrap_or(key);
            let get = |opt: &str| cur.s(&format!("{key}.{opt}"));
            if get("mode") != "ap" || s.reused.contains(name) || name == MESH_DOWN_SECTION {
                continue;
            }
            let (ssid, device) = (get("ssid"), get("device"));
            let mut wanted = s.wanted.get(&(ssid, device)).and_then(|i| wlans.get(*i));
            let mut why = "is not in the controller's config".to_string();
            if wanted.is_none()
                && own_section(name, device)
                && s.f.sections.values().any(|dev| dev == device)
                && !unplaced.contains(ssid)
                && !s.conflict.contains(name)
            {
                removed.insert(name);
                self.note(format!("{name} ({}) {why}: would be deleted", quote(ssid)));
                continue;
            }
            if wanted.is_none() && !get("uow_radius").is_empty() {
                self.radius_options(cur, &format!("{key}."), &Opts::default());
            }
            if let Some(wl) = wanted.filter(|_| !s.held.contains(name)) {
                // It would keep its own password and security on air.
                wanted = None;
                why = format!("has the SSID and radio of the managed section {}", wl.ifs);
                // One that is off already needs the mark only if find_iface could
                // take it by name.
                if get(DUPLICATE_OPT).is_empty() && (get("disabled") != "1" || name < wl.ifs.as_str()) {
                    self.ops.push(Op::set(format!("{key}.{DUPLICATE_OPT}"), "1", ""));
                }
            }
            if wanted.is_none() && get("disabled") != "1" {
                self.ops.push(Op::set(format!("{key}.disabled"), "1", get("disabled")));
                self.note(format!("{name} ({}) {why}: would be disabled", quote(ssid)));
            }
        }
        // uci refuses an option of a section that is gone.
        self.ops.retain(|op| {
            let key = op.key.strip_prefix("wireless.").unwrap_or(&op.key);
            !removed.contains(cut(key, ".").0)
        });
        self.ops.extend(removed.into_iter().map(|s| Op::del(format!("wireless.{s}"), "wifi-iface")));
    }

    /// Makes a WLAN's 802.11r settings those of a UniFi AP, so clients can
    /// fast-roam between this AP and UniFi APs: the same mobility domain, keys
    /// fetched from the AP of the client's first login (not computed from the
    /// password, which UniFi APs do not do), and the wildcard key holders with
    /// the controller's key (aaa.N.iapp_key), as UniFi firmware writes them.
    /// The frames themselves need the daemon's relay (`Features::ft_relay`).
    /// Without it, or with fast roaming off, the options go back to OpenWrt's
    /// defaults. It fills want and returns the ops for the two list options.
    #[expect(clippy::too_many_arguments, reason = "all of one WLAN")]
    fn plan_ft(
        &mut self,
        cfg: &Cfg,
        a: &str,
        ssid: &str,
        ifs: &str,
        want: &mut Opts,
        cur: &UCI,
        k: &str,
        f: &Features,
    ) -> Vec<Op> {
        let key = cfg.s(&format!("{a}iapp_key"));
        let valid = key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit());
        let mut on = want.s("ieee80211r") == "1" && valid;
        if on && !f.ft_relay {
            self.note(format!("{ifs}: fast roaming to and from UniFi APs is not possible here (it needs the option ft_relay, the kernel's veth driver, package kmod-veth, and the daemon running on the AP): clients do a full login when they move between this AP and a UniFi AP"));
            on = false;
        }
        if on
            && f.split_bss_options
            && want.s("encryption") == "sae-mixed"
            && (f.no_ft_psk.contains(ssid) || f.no_ft_sae.contains(ssid))
        {
            // The shell scripts cannot pass a list of key types. OpenWrt's
            // default would advertise both FT types despite the peer limit.
            self.note(format!("{ifs}: fast roaming left off: this OpenWrt version cannot match the configured peer's key types on a mixed WPA2/WPA3 WLAN"));
            want.set("ieee80211r", "0");
            on = false;
        }
        let mut ops = Vec::new();
        if on {
            want.set("mobility_domain", mobility_domain(ssid));
            want.set("pmk_r1_push", "1");
            want.set("ft_psk_generate_local", "0");
        } else {
            for o in ["mobility_domain", "pmk_r1_push", "ft_psk_generate_local"] {
                self.del(cur, format!("{k}{o}"));
            }
        }
        let key = key.to_ascii_lowercase();
        for (opt, holder) in
            [("r0kh", "ff:ff:ff:ff:ff:ff,*,"), ("r1kh", "00:00:00:00:00:00,00:00:00:00:00:00,")]
        {
            let name = format!("{k}{opt}");
            let old = cur.get(&name);
            if !on {
                ops.extend(old.map(|old| Op::del(name, old).secret()));
                continue;
            }
            let want = vec![format!("{holder}{key}")];
            let old = old.map_or("", String::as_str);
            if !list_eq(old, &want) {
                ops.push(Op::list(name, want, old).secret());
            }
        }
        ops
    }
}

impl Shared<'_> {
    fn add_rate(&mut self, wl: &Wlan<'_>, w: &str) {
        let rates = wlan_rates(self.cfg, w, wl.band);
        let rate = WlanRate { ssid: wl.ssid.into(), rates, band: wl.band.into() };
        self.rates.entry(wl.sec.into()).or_default().push(rate);
    }

    /// The section for a WLAN that has none. Its number can change between
    /// configs, so another WLAN may live in the section of this number. The names
    /// after it (unifi_radio0_2x2, x3, ...) are never the first choice of any
    /// WLAN.
    fn free_section(&self, wl: &Wlan<'_>) -> String {
        let base = format!("unifi_{}_{}", wl.sec, wl.n);
        let get = |s: &str, opt: &str| self.cur.s(&format!("wireless.{s}.{opt}"));
        // Also a duplicate of another WLAN.
        let taken =
            |s: &str| self.held.contains(s) || self.wanted.contains_key(&(get(s, "ssid"), get(s, "device")));
        if !taken(&base) {
            return base;
        }
        // The schedule script may switch a section on before its new settings
        // are written: No old extra section for such a WLAN.
        let scheduled = self.cfg.s(&format!("wireless.{}.schedule_enabled", wl.n)) == "enabled";
        let usable = |s: &String| !taken(s) && (!scheduled || get(s, "disabled") != "1");
        (2..u32::MAX).map(|i| format!("{base}x{i}")).find(usable).unwrap_or(base)
    }
}

fn has_wireless(cur: &UCI) -> bool {
    under(cur, "wireless.").any(|(_, kind)| kind == "wifi-device" || kind == "wifi-iface")
}

/// Puts a new section before its options, and the sections without a name
/// (@wifi-iface[0]) before the named ones: Deleting a section changes the
/// numbers of those behind it.
pub fn sort_ops(ops: &mut [Op]) {
    ops.sort_by(|a, b| a.key.cmp(&b.key));
}

/// `plan` made this section, unifi_<radio>_<N> or unifi_<radio>_<N>x<M>.
pub(crate) fn own_section(s: &str, device: &str) -> bool {
    let Some(n) = s.strip_prefix("unifi_").and_then(|s| s.strip_prefix(device)?.strip_prefix('_')) else {
        return false;
    };
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    !device.is_empty() && n.split_once('x').map_or(number(n), |(n, m)| number(n) && number(m))
}

/// The entries whose key starts with `prefix`, as (rest of the key, value).
pub(crate) fn under<'a, 'p>(
    m: &'a BTreeMap<String, String>,
    prefix: &'p str,
) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a, 'p> {
    m.range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
        .map_while(move |(k, v)| Some((k.strip_prefix(prefix)?, v.as_str())))
}

/// The numbers N of `top.N.` in the order of their value.
pub(crate) fn indices<'a>(cfg: &'a Cfg, top: &str) -> Vec<&'a str> {
    let mut out: Vec<(i64, &str)> = Vec::new();
    for (rest, _) in under(cfg, &format!("{top}.")) {
        let Some((n, _)) = rest.split_once('.') else { continue };
        // The keys are sorted: Those of one N follow each other.
        if out.last().is_some_and(|l| l.1 == n) {
            continue;
        }
        if let Ok(i) = n.parse() {
            out.push((i, n));
        }
    }
    out.sort_by_key(|o| o.0);
    out.into_iter().map(|o| o.1).collect()
}

/// wifi-iface boolean options that OpenWrt treats as 1 when absent.
fn default_on(opt: &str) -> bool {
    matches!(opt, "uapsd" | "wmm" | "ft_psk_generate_local")
}

pub(crate) fn diff(prefix: &str, want: &Opts, cur: &UCI) -> Vec<Op> {
    let mut ops = Vec::new();
    for (opt, v) in want.iter() {
        let k = format!("{prefix}{opt}");
        let old = cur.get(&k);
        if old.is_some_and(|old| old == v) {
            continue;
        }
        // UCI defaults: an absent boolean option means 0 (except the few
        // OpenWrt defaults to 1).
        if old.is_none() && v == "0" && opt != "wpa_group_rekey" && opt != "txpower" && !default_on(opt) {
            continue;
        }
        ops.push(Op::set(k, v, old.map_or("", String::as_str)));
    }
    ops
}

/// Maps band ("2g", "5g") to the first wifi-device of that band. A second
/// radio in the same band (the OnHub's radio2) is left alone.
pub(crate) fn ap_radios(cur: &UCI) -> BTreeMap<&str, &str> {
    let mut out = BTreeMap::new();
    for (sec, _) in under(cur, "wireless.").filter(|(_, kind)| *kind == "wifi-device") {
        let band = cur.s(&format!("wireless.{sec}.band"));
        if !band.is_empty() {
            out.entry(band).or_insert(sec);
        }
    }
    out
}

/// Marks a section that `plan` switched off because another one has the SSID
/// and radio of its WLAN. OpenWrt does not know the option.
const DUPLICATE_OPT: &str = "uow_duplicate";

/// The AP section with this SSID on this radio, "" when there is none. A marked
/// duplicate has old settings, so it counts only when all are marked. Of several
/// the one in use counts for a WLAN that should be on air now (`on`): A section
/// that is enabled, a unifi_ one before one of the user's own. When that says
/// nothing (all are disabled, or the WLAN is off or on a schedule, which sets
/// "disabled" too) it is the first by name.
fn find_iface(cur: &UCI, device: &str, ssid: &str, on: bool) -> String {
    let get = |s: &str, opt: &str| cur.s(&format!("wireless.{s}.{opt}"));
    let mut names: Vec<&str> = cur
        .iter()
        .filter(|(k, v)| {
            let get = |opt: &str| cur.s(&format!("{k}.{opt}"));
            *v == "wifi-iface" && get("device") == device && get("ssid") == ssid && get("mode") == "ap"
        })
        .map(|(k, _)| k.strip_prefix("wireless.").unwrap_or(k))
        .filter(|s| *s != MESH_DOWN_SECTION)
        .collect();
    names.sort_unstable();
    let marked = |s: &&str| !get(s, DUPLICATE_OPT).is_empty();
    if !names.iter().all(marked) {
        names.retain(|s| !marked(s));
    }
    let mut best = names.first();
    if on {
        let mut enabled = names.iter().filter(|s| get(s, "disabled") != "1").peekable();
        best = enabled.peek().copied().or(best);
        best = enabled.find(|s| s.starts_with("unifi_")).or(best);
    }
    best.copied().unwrap_or_default().into()
}

/// Maps UniFi ieee_mode (11nght20, 11naht40, 11acvht80, ...) to OpenWrt htmode.
/// On a 5 GHz radio that already runs VHT, HE or EHT, n-mode widths keep that
/// mode at the new width (the UniFi names a U7PG2's AC radio "na"). HT has no 80
/// or 160 MHz, so those widths are at least VHT.
fn htmode(mode: &str, cur: &str) -> String {
    if mode.is_empty() {
        return String::new();
    }
    let width = ["160", "80", "40"].into_iter().find(|w| mode.ends_with(w)).unwrap_or("20");
    let family = if mode.contains("he") {
        "HE"
    } else if mode.contains("vht") {
        "VHT"
    } else {
        let running = ["EHT", "HE", "VHT"].into_iter().find(|fam| cur.starts_with(fam));
        match running.filter(|_| mode.contains("na")) {
            Some(fam) => fam,
            None if width == "80" || width == "160" => "VHT",
            None => "HT",
        }
    };
    format!("{family}{width}")
}

/// The alpha-2 country for a radio (its own code, else the global one) and the
/// controller's numeric code, "" when none was sent.
fn country_code<'a>(per: &'a str, global: &'a str) -> (Option<&'static str>, &'a str) {
    let raw = if per.is_empty() { global } else { per };
    (country_alpha2(raw.trim_start_matches('0')), raw)
}

/// Maps aaa.N.wpa* to an OpenWrt encryption value and a note. "" means the
/// security type is not supported and the WLAN must stay off.
pub(crate) fn encryption(cfg: &Cfg, a: &str) -> (&'static str, String) {
    let get = |opt: &str| cfg.s(&format!("{a}{opt}"));
    let no = |why: String| ("", why);
    if get("wpa").is_empty() && get("wpa.psk").is_empty() {
        // The controller's open branch also carries WEP (security=wep64,
        // wep128, aes128) and Enhanced Open (wpa3.support, or OWE as the
        // key management or in the name of its partner): OWE has its own
        // capability checks in plan.
        let security = get("security");
        if !matches!(security, "" | "none" | "open") {
            return no(format!("security {} (WEP) is not supported", quote(security)));
        }
        const OWE: &str = "Enhanced Open (OWE) is not supported";
        if get("wpa3.support") == "enabled"
            || !get("owe_devname").is_empty()
            || !get("owe_transition_ifname").is_empty()
        {
            return no(OWE.into());
        }
        if get("radius.macacl.status") == "enabled" {
            return no(
                "RADIUS MAC authentication is not supported, and nothing else protects this WLAN".into()
            );
        }
        for i in indices(cfg, &format!("{a}wpa.key")) {
            match get(&format!("wpa.key.{i}.mgmt")) {
                "" | "NONE" => {}
                "OWE" => return no(OWE.into()),
                m => return no(format!("key mgmt {} without WPA is not supported", quote(m))),
            }
        }
        return ("none", String::new());
    }
    let mgmt = key_mgmts(cfg, a);
    let has = |m: &str| mgmt.contains(&m);
    let sae = has("SAE");
    // UniFi lists only SAE for a WPA2/WPA3 network and marks the mix with
    // wpa3.transition (seen live on Network 10.6).
    let psk = has("WPA-PSK") || has("WPA-PSK-SHA256") || sae && get("wpa3.transition") == "enabled";
    if sae {
        return (if psk { "sae-mixed" } else { "sae" }, String::new());
    }
    if psk {
        return (
            "psk2+ccmp",
            "WPA2-only from the controller (no SAE): this interface would lose WPA3".into(),
        );
    }
    if !mgmt.is_empty() {
        // Enterprise settings are validated separately by plan.
        return no(format!("key mgmt {} is not supported", list(&mgmt)));
    }
    if get("wpa") == "2" && !indices(cfg, &format!("{a}radius.auth")).is_empty() {
        return no("WPA with a RADIUS server but no key management".into());
    }
    ("psk2+ccmp", "no key mgmt listed, assumed WPA2-PSK".into())
}

/// The controller's list of key managements, aaa.N.wpa.key.M.mgmt.
fn key_mgmts<'a>(cfg: &'a Cfg, a: &str) -> Vec<&'a str> {
    (1..=4).flat_map(|i| cfg.s(&format!("{a}wpa.key.{i}.mgmt")).split_whitespace()).collect()
}

/// The key types that get no fast roaming.
#[derive(Clone, Copy, Default)]
struct NoFT {
    sae: bool,
    psk: bool,
}

/// hostapd's wpa_key_mgmt for a WPA network, built like a UAP does from the
/// controller's list ("SAE" plus wpa3.transition means WPA-PSK too), with FT
/// variants when 802.11r is on, except those in `no_ft`. "" = leave it to
/// OpenWrt (open networks, or nothing recognised).
fn key_mgmt(cfg: &Cfg, a: &str, enc: &str, ft: bool, no_ft: NoFT) -> String {
    if enc == "none" {
        return String::new();
    }
    let mut mgmt = key_mgmts(cfg, a);
    if enc == "sae-mixed" && cfg.s(&format!("{a}wpa3.transition")) == "enabled" {
        mgmt.push("WPA-PSK");
    }
    let mut out = Vec::new();
    for (m, fast) in [
        ("SAE", (!no_ft.sae).then_some("FT-SAE")),
        ("WPA-PSK", (!no_ft.psk).then_some("FT-PSK")),
        ("WPA-PSK-SHA256", None),
    ] {
        if mgmt.contains(&m) {
            out.push(m);
            out.extend(fast.filter(|_| ft));
        }
    }
    out.join(" ")
}

pub(crate) fn pmf(status: &str, mode: &str) -> &'static str {
    match (status, mode) {
        ("enabled", "2") => "2",
        ("enabled", _) => "1",
        _ => "0",
    }
}

/// Lower case: one character for each, whatever stands beside it.
pub(crate) fn lower(s: &str) -> String {
    s.chars().filter_map(|c| c.to_lowercase().next()).collect()
}

pub(crate) fn bool_str(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}

/// Timezone (POSIX TZ string, as OpenWrt's system.timezone) and NTP servers.
/// cur must include `uci show system`.
fn plan_system(cfg: &Cfg, cur: &UCI, r: &mut Plan) -> Vec<Op> {
    let mut ops = Vec::new();
    if !cur.contains_key("system.@system[0]") {
        return ops;
    }
    let tz = match cfg.s("system.timezone") {
        "" => cfg.s("locale.timezone"),
        tz => tz,
    };
    let old = cur.s("system.@system[0].timezone");
    if !tz.is_empty() && old != tz {
        ops.push(Op::set("system.@system[0].timezone", tz, old));
        let zone = cur.s("system.@system[0].zonename");
        if !zone.is_empty() {
            // zonename would override timezone where zoneinfo is installed
            ops.push(Op::del("system.@system[0].zonename", zone));
        }
    }
    ops.extend(plan_syslog(cfg, cur, r));
    if cfg.s("ntpclient.status") == "enabled" {
        let servers: Vec<String> = indices(cfg, "ntpclient")
            .into_iter()
            .filter(|n| cfg.s(&format!("ntpclient.{n}.status")) != "disabled")
            .map(|n| cfg.s(&format!("ntpclient.{n}.server")).to_string())
            .filter(|server| !server.is_empty())
            .collect();
        let old = cur.s("system.ntp.server");
        if servers.is_empty() {
        } else if !cur.contains_key("system.ntp") {
            r.note("no system.ntp section on the AP: NTP servers not set");
        } else if !list_eq(old, &servers) {
            ops.push(Op::list("system.ntp.server", servers, old));
        }
    }
    ops
}

/// The OpenWrt macfilter policy and MAC list for the VAP devname, from
/// system_cfg's macacl section. An empty deny list (the controller's default)
/// is no filter.
pub(crate) fn mac_acl(cfg: &Cfg, devname: &str) -> (Policy, Vec<String>) {
    let none = (Policy::None, Vec::new());
    if cfg.s("macacl.status") != "enabled" || devname.is_empty() {
        return none;
    }
    let entries = indices(cfg, "macacl");
    let Some(n) = entries.into_iter().find(|n| cfg.s(&format!("macacl.{n}.devname")) == devname) else {
        return none;
    };
    let get = |opt: &str| cfg.s(&format!("macacl.{n}.{opt}"));
    let policy = Policy::parse(get("acl.policy"));
    if get("status") != "enabled" || get("acl.status") != "enabled" || policy == Policy::None {
        return none;
    }
    let macs: Vec<String> = indices(cfg, &format!("macacl.{n}.acl"))
        .into_iter()
        .filter(|m| get(&format!("acl.{m}.status")) != "disabled")
        .map(|m| lower(get(&format!("acl.{m}.mac"))))
        .filter(|mac| !mac.is_empty())
        .collect();
    if policy == Policy::Deny && macs.is_empty() {
        return none;
    }
    (policy, macs)
}

/// Compares a list option as `uci show` prints it (one value: a. More: 'a' 'b')
/// with the wanted values.
pub(crate) fn list_eq<T: AsRef<str>>(cur: &str, want: &[T]) -> bool {
    if let [one] = want {
        let one = one.as_ref();
        return cur == one || cur.strip_prefix('\'').and_then(|c| c.strip_suffix('\'')) == Some(one);
    }
    let quoted: Vec<String> = want.iter().map(|v| format!("'{}'", v.as_ref())).collect();
    cur == quoted.join(" ")
}

/// The 802.11r mobility domain UniFi firmware gives a WLAN: the first two bytes
/// of SHA-1("salt" + the SSID padded with zeros to 32 bytes), as hostapd's four
/// hex digits. (OpenWrt's own default is the start of MD5(SSID), so the two
/// never match by themselves.)
pub fn mobility_domain(ssid: &str) -> String {
    let mut padded = [0; 32];
    padded.iter_mut().zip(ssid.bytes()).for_each(|(to, b)| *to = b);
    let sum = Sha1::new().chain_update("salt").chain_update(padded).finalize();
    hex(sum.get(..2).unwrap_or_default())
}

#[cfg(test)]
#[path = "translate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sections_tests.rs"]
mod sections_tests;
