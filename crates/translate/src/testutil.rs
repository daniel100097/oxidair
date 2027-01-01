// SPDX-License-Identifier: GPL-2.0-or-later

//! What the tests of several files share: small configs, an AP that takes a
//! plan like `uci batch` does, and generated controller configs.

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use crate::duplicate::winners;
use crate::translate::{encryption, own_section};
use crate::{parse_cfg, parse_uci, plan, Cfg, Change, Features, Op, Plan, Schedule, UCI};
use base::StrMap;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const CUR: &str = "wireless.radio0=wifi-device
wireless.radio0.band='2g'
wireless.radio0.channel='6'
wireless.radio0.htmode='HT20'
wireless.radio0.txpower='23'
wireless.radio0.country='US'
wireless.radio1=wifi-device
wireless.radio1.band='5g'
wireless.radio1.channel='36'
wireless.radio1.htmode='VHT80'
wireless.radio1.country='US'
wireless.radio2=wifi-device
wireless.radio2.band='5g'
wireless.radio2.disabled='1'
wireless.ap0=wifi-iface
wireless.ap0.device='radio0'
wireless.ap0.mode='ap'
wireless.ap0.network='lan'
wireless.ap0.ssid='home'
wireless.ap0.encryption='sae-mixed'
wireless.ap0.ieee80211w='1'
wireless.ap0.key='s3cret-pass'
";

pub(crate) const CFG: &str = "radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
radio.1.channel=6
radio.1.txpower=23
radio.1.countrycode=840
radio.2.phyname=wifi1
radio.2.ieee_mode=11naht80
radio.2.channel=36
radio.2.txpower=23
radio.2.countrycode=840
aaa.1.ssid=home
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=SAE
aaa.1.wpa3.support=enabled
aaa.1.wpa3.transition=enabled
aaa.1.pmf.status=enabled
aaa.1.pmf.mode=1
aaa.1.wpa.psk=s3cret-pass
wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.1.usage=user
wireless.2.ssid=element-abc
wireless.2.parent=wifi0
wireless.2.hide_ssid=true
wireless.2.element_adopt=enabled
aaa.2.ssid=element-abc
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-PSK
aaa.2.wpa.psk=elem-pass-1
wireless.3.ssid=vwire-x
wireless.3.parent=wifi1
wireless.3.vwire=enabled
mesh.status=disabled
";

pub(crate) const PRIVATE_CFG: &str = "radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-PSK
aaa.1.dynamic_vlan=1
aaa.1.wpa.psk=unused-example
aaa.1.wpa.psk_file.status=enabled
aaa.1.wpa.psk_file.1.psk=example-tagged
aaa.1.wpa.psk_file.1.vlanid=77
aaa.1.wpa.psk_file.2.psk=example-native
";

pub(crate) const ENTERPRISE_CFG: &str = "radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=home
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-EAP
aaa.1.wpa.1.pairwise=CCMP
aaa.1.wpa3.support=enabled
aaa.1.wpa3.transition=disabled
aaa.1.pmf.status=enabled
aaa.1.pmf.mode=2
aaa.1.ft.status=enabled
aaa.1.radius.auth.1.ip=192.0.2.1
aaa.1.radius.auth.1.port=1812
aaa.1.radius.auth.1.secret=example-auth
aaa.1.radius.acct.1.ip=192.0.2.2
aaa.1.radius.acct.1.port=1813
aaa.1.radius.acct.1.secret=example-acct
";

pub(crate) fn map<const N: usize>(pairs: [(&str, &str); N]) -> BTreeMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect()
}

pub(crate) fn set<const N: usize>(items: [&str; N]) -> BTreeSet<String> {
    items.into_iter().map(Into::into).collect()
}

pub(crate) fn flags<const N: usize>(pairs: [(&str, bool); N]) -> BTreeMap<String, bool> {
    pairs.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

/// Sets options: `put(&mut u, [("wireless.ap0.key", "x")])`.
pub(crate) fn put<K: AsRef<str>, const N: usize>(m: &mut BTreeMap<String, String>, pairs: [(K, &str); N]) {
    for (k, v) in pairs {
        m.insert(k.as_ref().into(), v.into());
    }
}

/// An AP interface with these options, device and SSID.
pub(crate) fn add_iface(u: &mut UCI, section: &str, device: &str, ssid: &str) {
    u.insert(section.into(), "wifi-iface".into());
    for (opt, v) in [("mode", "ap"), ("device", device), ("ssid", ssid)] {
        u.insert(format!("{section}.{opt}"), v.into());
    }
}

/// A small `uci batch`: It changes u as the AP would and leaves it in the form
/// `parse_uci` gives.
#[track_caller]
pub(crate) fn apply_ops(u: &mut UCI, ops: &[Op]) {
    for op in ops {
        if let [config, section, _] = op.key.split('.').collect::<Vec<_>>()[..] {
            let known = !u.s(&format!("{config}.{section}")).is_empty();
            assert!(known || op.is_del(), "option set in a section that does not exist: {op}");
        }
        match &op.change {
            Change::Del => {
                let options = format!("{}.", op.key);
                u.retain(|k, _| *k != op.key && !k.starts_with(&options));
            }
            Change::List(v) => {
                let v = if let [one] = &v[..] { one.clone() } else { format!("'{}'", v.join("' '")) };
                u.insert(op.key.clone(), v);
            }
            Change::Set(v) => {
                u.insert(op.key.clone(), v.clone());
            }
        }
    }
}

/// Plans and puts the changes into u.
#[track_caller]
pub(crate) fn replan(c: &Cfg, u: &mut UCI, f: &Features) -> Plan {
    let r = plan(c, u, f);
    apply_ops(u, &r.ops);
    r
}

pub(crate) fn op<'a>(r: &'a Plan, key: &str) -> Option<&'a Op> {
    r.ops.iter().find(|op| op.key == key)
}

pub(crate) fn has_note(r: &Plan, part: &str) -> bool {
    r.notes.iter().any(|n| n.contains(part))
}

/// One WLAN of a generated controller config.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TestWLAN {
    pub(crate) ssid: String,
    /// open, wpa2, wpa3, mixed, ppsk, eap
    pub(crate) sec: &'static str,
    pub(crate) key: String,
    pub(crate) vlan: &'static str,
    pub(crate) mac: &'static str,
    pub(crate) radio: usize,
    pub(crate) isolate: bool,
    pub(crate) hidden: bool,
    pub(crate) disabled: bool,
    pub(crate) scheduled: bool,
}

impl TestWLAN {
    pub(crate) fn new(ssid: &str, sec: &'static str, key: &str) -> TestWLAN {
        TestWLAN { ssid: ssid.into(), sec, key: key.into(), ..TestWLAN::default() }
    }
    pub(crate) fn open(ssid: &str) -> TestWLAN {
        TestWLAN::new(ssid, "open", "")
    }
    pub(crate) fn wpa(ssid: &str) -> TestWLAN {
        TestWLAN::new(ssid, "wpa2", &format!("password-of-{ssid}"))
    }
    fn encryption(&self) -> &'static str {
        match self.sec {
            "open" => "none",
            "wpa2" | "ppsk" => "psk2+ccmp",
            "wpa3" => "sae",
            "mixed" => "sae-mixed",
            _ => "",
        }
    }
    fn device(&self) -> String {
        format!("radio{}", self.radio)
    }
}

/// Numbers the WLANs from 1 in the given order, as the controller does.
pub(crate) fn test_cfg(ws: &[TestWLAN]) -> Cfg {
    let mut c = parse_cfg(
        "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.1.channel=6
radio.2.phyname=wifi1\nradio.2.ieee_mode=11naht80\nradio.2.channel=36
macacl.status=enabled",
    );
    let on_off = |on: bool| if on { "enabled" } else { "disabled" };
    let mut ports: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, w) in ws.iter().enumerate() {
        let n = i + 1;
        let (p, a, dev) = (format!("wireless.{n}."), format!("aaa.{n}."), format!("vap{n}"));
        let mut set = |k: String, v: &str| c.insert(k, v.into());
        set(format!("{p}ssid"), &w.ssid);
        set(format!("{a}ssid"), &w.ssid);
        set(format!("{p}parent"), &format!("wifi{}", w.radio));
        set(format!("{p}devname"), &dev);
        set(format!("{a}devname"), &dev);
        set(format!("{p}status"), on_off(!w.disabled));
        set(format!("{p}l2_isolation"), on_off(w.isolate));
        set(format!("{p}hide_ssid"), &w.hidden.to_string());
        if w.scheduled {
            set(format!("{p}schedule_enabled"), "enabled");
            set(format!("{p}schedule_mon.0"), "0800-1200");
        }
        let mgmt = match w.sec {
            "wpa2" | "ppsk" => "WPA-PSK",
            "wpa3" | "mixed" => "SAE",
            "eap" => "WPA-EAP",
            _ => "",
        };
        if w.sec != "open" {
            set(format!("{a}wpa"), "2");
            set(format!("{a}wpa.key.1.mgmt"), mgmt);
        }
        match w.sec {
            "open" => {}
            "ppsk" => {
                set(format!("{a}dynamic_vlan"), "1");
                set(format!("{a}wpa.psk_file.status"), "enabled");
                set(format!("{a}wpa.psk_file.1.psk"), &w.key);
                set(format!("{a}wpa.psk_file.1.vlanid"), "99");
            }
            _ => {
                set(format!("{a}wpa.psk"), &w.key);
            }
        }
        if w.sec == "mixed" {
            set(format!("{a}wpa3.transition"), "enabled");
        }
        if !w.mac.is_empty() {
            let m = format!("macacl.{n}.");
            set(format!("{m}devname"), &dev);
            set(format!("{m}status"), "enabled");
            set(format!("{m}acl.status"), "enabled");
            set(format!("{m}acl.policy"), "allow");
            set(format!("{m}acl.1.mac"), w.mac);
        }
        if !w.vlan.is_empty() {
            let port = ports.entry(w.vlan).or_default();
            *port += 1;
            set(format!("bridge.{}.devname", w.vlan), &format!("br0.{}", w.vlan));
            set(format!("bridge.{}.port.{port}.devname", w.vlan), &dev);
        }
    }
    c
}

/// An AP with two radios and no WLANs.
pub(crate) fn test_uci() -> UCI {
    parse_uci(
        "wireless.radio0=wifi-device\nwireless.radio0.band='2g'
wireless.radio1=wifi-device\nwireless.radio1.band='5g'
network.lan=interface\nnetwork.lan.device='br-lan'
network.br=device\nnetwork.br.name='br-lan'\nnetwork.br.ports='eth0'",
    )
}

/// Whether w, the later one, goes before old on the same SSID and radio.
fn better(w: &TestWLAN, old: &TestWLAN) -> bool {
    if w.disabled != old.disabled {
        return old.disabled;
    }
    let eap = old.sec == "eap";
    if eap != (w.sec == "eap") {
        return eap;
    }
    old.sec == "open" && w.sec != "open" && w.sec != "eap"
}

/// (SSID, wifi-device)
pub(crate) type WlanID = (String, String);

/// The WLANs `plan` sets up, on air or not.
pub(crate) fn wanted_wlans(ws: &[TestWLAN]) -> BTreeMap<WlanID, &TestWLAN> {
    let mut want: BTreeMap<WlanID, &TestWLAN> = BTreeMap::new();
    for w in ws {
        let first = want.entry((w.ssid.clone(), w.device())).or_insert(w);
        if better(w, first) {
            *first = w;
        }
    }
    want.retain(|_, w| w.sec != "eap");
    want
}

/// The daemon installs the schedules before it applies the plan, and the
/// schedule script then switches on each section that is in its window. These are
/// the WLANs that would come up with other security than wanted, all windows
/// being open.
pub(crate) fn stale_starts(u: &UCI, ss: &[Schedule], ws: &[TestWLAN]) -> BTreeMap<WlanID, String> {
    let want = wanted_wlans(ws);
    let mut out = BTreeMap::new();
    for x in ss {
        let get = |opt: &str| u.s(&format!("wireless.{}.{opt}", x.section));
        if get("disabled") != "1" {
            continue;
        }
        let k = (get("ssid").to_string(), get("device").to_string());
        let fine = want.get(&k).is_some_and(|w| {
            let key = match w.sec {
                "ppsk" => u.s(&format!("wireless.uowppsk_{}_s1.key", x.section)),
                _ => get("key"),
            };
            get("encryption") == w.encryption() && (w.sec == "open" || key == w.key)
        });
        if !fine {
            out.insert(k, x.section.clone());
        }
    }
    out
}

/// Compares every AP interface of u with the WLANs the controller wants, both
/// ways. Of WLANs with one SSID and radio the best one counts.
pub(crate) fn check_air(u: &UCI, ws: &[TestWLAN]) -> Result<(), String> {
    let mut want = wanted_wlans(ws);
    want.retain(|_, w| !w.disabled);
    let mut seen = BTreeSet::new();
    for (s, _) in u.iter().filter(|(_, v)| *v == "wifi-iface") {
        let get = |opt: &str| u.s(&format!("{s}.{opt}"));
        if get("disabled") == "1" {
            continue;
        }
        let k = (get("ssid").to_string(), get("device").to_string());
        let Some(w) = want.get(&k) else {
            return Err(format!("{s}: {k:?} is on air and not wanted"));
        };
        if !seen.insert(k.clone()) {
            return Err(format!("{s}: {k:?} is on air twice"));
        }
        let network = if w.vlan.is_empty() { "lan".into() } else { format!("uow{}", w.vlan) };
        let name = s.strip_prefix("wireless.").unwrap_or(s);
        let station = u.s(&format!("wireless.uowppsk_{name}_s1.key"));
        if station != if w.sec == "ppsk" { w.key.as_str() } else { "" } {
            return Err(format!("{s}: {k:?} has the private key {station:?}"));
        }
        let mut opts = vec![("encryption", w.encryption()), ("network", &network), ("maclist", w.mac)];
        match w.sec {
            "ppsk" => opts.push(("key", "")),
            "open" => {}
            _ => opts.push(("key", &w.key)),
        }
        for (o, x) in opts {
            if get(o) != x {
                return Err(format!("{s}: {k:?} has {o} {:?}, want {x:?}", get(o)));
            }
        }
        for (o, x) in [("isolate", w.isolate), ("hidden", w.hidden), ("macfilter", !w.mac.is_empty())] {
            if !matches!(get(o), "" | "0") != x {
                return Err(format!("{s}: {k:?} has {o} {:?}, want {x}", get(o)));
            }
        }
    }
    // the schedule may have it off
    want.retain(|k, w| !w.scheduled || seen.contains(k));
    if seen.len() != want.len() {
        return Err(format!("{} of {} WLANs on air", seen.len(), want.len()));
    }
    Ok(())
}

pub(crate) fn test_features() -> Features {
    Features {
        k: true,
        v: true,
        r: true,
        apvlan: Some(set(["wifi0", "wifi1"])),
        phys: Some(map([("wifi0", "2g"), ("wifi1", "5g")])),
        sections: map([("wifi0", "radio0"), ("wifi1", "radio1")]),
        ..Features::default()
    }
}

/// Plans and applies ws, checks the result, and checks that a second plan has
/// nothing left to do.
#[track_caller]
pub(crate) fn step(u: &mut UCI, ws: &[TestWLAN]) -> Result<(), String> {
    let (c, f) = (test_cfg(ws), test_features());
    let r = plan(&c, u, &f);
    apply_ops(u, &r.ops);
    check_air(u, ws)?;
    let left = plan(&c, u, &f).ops;
    if !left.is_empty() {
        return Err(format!("second plan: {}", lines(&left)));
    }
    for (s, _) in u.iter().filter(|(_, v)| *v == "wifi-iface") {
        let (ssid, device) = (u.s(&format!("{s}.ssid")), u.s(&format!("{s}.device")));
        if own_section(s.strip_prefix("wireless.").unwrap_or(s), device)
            && !ws.iter().any(|w| w.ssid == ssid && w.device() == device)
        {
            return Err(format!("{s} is left of the deleted WLAN {ssid:?}"));
        }
    }
    Ok(())
}

/// The ops as the log shows them.
pub(crate) fn lines(ops: &[Op]) -> String {
    ops.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
}

/// The entry N that counts for an SSID and radio, "" when there is none.
pub(crate) fn winner(c: &Cfg, ssid: &str, radio: &str) -> String {
    let found = winners(c).into_iter().find(|(_, k)| k.ssid == ssid && k.radio == radio);
    found.map_or_else(String::new, |(n, _)| n)
}

/// The encryption of aaa.1.
pub(crate) fn enc(c: &Cfg) -> (&'static str, String) {
    encryption(c, "aaa.1.")
}

/// Numbers for generated tests, the same in every run (splitmix64).
pub(crate) struct Rand(pub(crate) u64);

impl Rand {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }
    pub(crate) fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    pub(crate) fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// Runs a long test in four threads. Each number stands for itself.
pub(crate) fn in_parts(all: std::ops::Range<u64>, run: impl Fn(std::ops::Range<u64>) + Sync) {
    let part = all.end.div_ceil(4).max(1);
    std::thread::scope(|threads| {
        for start in all.clone().step_by(usize::try_from(part).unwrap()) {
            let run = &run;
            threads.spawn(move || run(start..(start + part).min(all.end)));
        }
    });
}
