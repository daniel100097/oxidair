// SPDX-License-Identifier: GPL-2.0-or-later

//! The guest rules match interfaces by name, so they can be loaded before an
//! interface exists. OpenWrt (23.05 and later) numbers a radio's AP interfaces
//! in the order of their UCI sections and skips the disabled ones: phy0-ap0,
//! phy0-ap1. A WLAN that is switched on or off renames those behind it, and a
//! guest WLAN can get the name an ordinary one had.

use crate::Client;
use base::json::{self, Field, FromJson};
use base::net::ifname_ok;
use base::text::cut;
use base::{bail, quote, Error, Result, StrMap};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use translate::{Op, UCI, VAP};

/// The Wi-Fi configuration in UCI and the AP interfaces that netifd has set up.
/// During a reload these can still be the old ones.
#[derive(Clone, Debug, Default)]
pub struct WifiState {
    uci: UCI,
    /// wifi-iface sections as they stand in the file
    order: Vec<String>,
    /// by section, also one that is gone from UCI
    up: BTreeMap<String, WifiIface>,
    /// netifd listed no radio
    empty: bool,
    /// kernel interfaces without a settled name in netifd
    lingering: Vec<String>,
    /// the interface of the wireless uplink (mesh.rs), "" = none
    station: String,
}

/// It has no name while it starts.
#[derive(Clone, Debug, Default)]
struct WifiIface {
    name: String,
    ssid: String,
    device: String,
}

/// What `guest_ifnames` finds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestNames {
    /// the interfaces of the guest WLANs
    pub live: Vec<String>,
    /// the names that those without one can get
    pub foreseen: Vec<String>,
    /// netifd has caught up with UCI
    pub settled: bool,
}

/// uci calls a section without a name @wifi-iface[0], as plan does. netifd calls
/// it as uci -X does. The two lists have the same order.
/// uow.counts_named: See number.
pub(crate) const WIFI_STATE_SCRIPT: &str = r#"grep -qsF 'idx[mode]++' /lib/netifd/wireless/mac80211.sh && echo uow.counts_named=1
uci show wireless && echo "=== ids" && uci -X show wireless | sed -n 's/^wireless\.\([^.]*\)=wifi-iface$/\1/p' && echo "=== status" && ubus call network.wireless status || exit 1
printf '\n=== netdevs\n'
for dev in /sys/class/net/*; do
  [ -e "$dev/phy80211" ] || continue
  printf '%s\n' "${dev##*/}"
done"#;

/// A radio in netifd's status.
#[derive(Default)]
struct RadioStatus {
    pending: bool,
    interfaces: Vec<InterfaceStatus>,
}

#[derive(Default)]
struct InterfaceStatus {
    section: String,
    ifname: String,
    mode: String,
    ssid: String,
}

impl FromJson for RadioStatus {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        for f in f.object()? {
            if f.is("pending") {
                f.set(&mut self.pending)?;
            } else if f.is("interfaces") {
                f.set(&mut self.interfaces)?;
            }
        }
        Ok(())
    }
}

impl FromJson for InterfaceStatus {
    fn read(&mut self, f: &Field<'_>) -> Result<()> {
        for f in f.object()? {
            if f.is("section") {
                f.set(&mut self.section)?;
            } else if f.is("ifname") {
                f.set(&mut self.ifname)?;
            } else if f.is("config") {
                for f in f.object()? {
                    if f.is("mode") {
                        f.set(&mut self.mode)?;
                    } else if f.is("ssid") {
                        f.set(&mut self.ssid)?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Client {
    /// Reads both. It is much less than collect, so it can be read often.
    pub fn wifi_state(&self) -> Result<WifiState> {
        let out = self.run(WIFI_STATE_SCRIPT).map_err(|e| Error::from(e).context("wireless state"))?;
        WifiState::parse(&json::repair_text(&out))
    }

    /// Changes the interfaces of the loaded guest rules and nothing else, in one
    /// transaction. It fails when there are no rules. `forget` empties the
    /// learned sets too: A guest WLAN was on the air without rules, and its
    /// guests could have put something in them. set_guest has to follow, it adds
    /// the servers that are known without learning again.
    pub fn set_guest_ifs(&self, ifnames: &[String], forget: bool) -> Result<()> {
        let mut rules = String::from("flush set bridge unifi_guest guest_ifs\n");
        if forget {
            for set in ["guest_leases", "guest_lease_caps", "guest_servers", "vlan_hosts"] {
                _ = writeln!(rules, "flush set bridge unifi_guest {set}");
            }
        }
        for n in ifnames {
            if !ifname_ok(n) {
                bail!("bad interface name {}", quote(n));
            }
            _ = writeln!(rules, "add element bridge unifi_guest guest_ifs {{ \"{n}\" }}");
        }
        self.run_stdin("nft -f -", rules.as_bytes())?;
        Ok(())
    }
}

impl WifiState {
    /// Reads the output of the script.
    pub fn parse(out: &str) -> Result<WifiState> {
        let (uci, rest, _) = cut(out, "=== ids\n");
        let Some((ids, js)) = rest.split_once("=== status\n") else {
            bail!("wireless state: No status");
        };
        let mut w = WifiState { uci: translate::parse_uci(uci), ..WifiState::default() };
        for line in uci.split('\n') {
            if let Some(sec) = line.strip_suffix("=wifi-iface") {
                w.order.push(sec.strip_prefix("wireless.").unwrap_or(sec).to_string());
            }
        }
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if ids.len() != w.order.len() {
            bail!("wireless state: UCI changed while it was read");
        }
        let (js, netdevs, _) = cut(js, "\n=== netdevs\n");
        w.lingering = netdevs.split_whitespace().map(String::from).collect();
        w.read_status(js, &ids).map_err(|e| e.context("wireless state"))?;
        Ok(w)
    }

    /// `ids` are the names that netifd has for the sections of `order`.
    fn read_status(&mut self, js: &str, ids: &[&str]) -> Result<()> {
        let text = json::repair(js.as_bytes());
        let radios = json::object(&text, "map[string]struct")?;
        self.empty = radios.is_empty();
        for radio in radios {
            let mut r = RadioStatus::default();
            radio.set(&mut r)?;
            for i in r.interfaces {
                let known = ids.iter().zip(&self.order).find(|(id, _)| **id == i.section);
                if !r.pending {
                    self.lingering.retain(|n| *n != i.ifname);
                }
                if i.mode == "ap" {
                    let sec = known.map_or(&i.section, |(_, sec)| sec).clone();
                    let up = WifiIface { name: i.ifname, ssid: i.ssid, device: radio.name.clone() };
                    self.up.insert(sec, up);
                } else if i.mode == "sta" && i.section == "unifi_mesh" {
                    self.station = i.ifname;
                }
            }
        }
        Ok(())
    }

    /// The interface of the wireless uplink, "" when there is none.
    pub fn station(&self) -> &str {
        &self.station
    }

    /// Netifd is restarting and says nothing about the interfaces.
    pub fn no_radios(&self) -> bool {
        self.empty
    }

    fn get(&self, sec: &str, opt: &str) -> &str {
        self.uci.s(&format!("wireless.{sec}.{opt}"))
    }

    /// The interface that a section has, none while it has no name.
    fn named(&self, sec: &str) -> Option<&WifiIface> {
        self.up.get(sec).filter(|i| !i.name.is_empty())
    }

    fn name_of(&self, sec: &str) -> &str {
        self.up.get(sec).map_or("", |i| &i.name)
    }

    /// Undoes what parse_uci leaves of a value with a quote in it.
    fn ssid(&self, sec: &str) -> String {
        let v = self.get(sec, "ssid");
        if !v.contains(r"'\''") {
            return v.to_string();
        }
        let v = v.strip_prefix('\'').unwrap_or(v);
        v.strip_suffix('\'').unwrap_or(v).replace(r"'\''", "'")
    }

    /// The section's radio. For an interface that is there netifd knows it,
    /// whatever UCI says since.
    fn device(&self, sec: &str) -> &str {
        self.named(sec).map_or_else(|| self.get(sec, "device"), |i| &i.device)
    }

    /// An AP section that OpenWrt brings up.
    fn on(&self, sec: &str) -> bool {
        self.ap(sec)
            && self.get(sec, "disabled") != "1"
            && self.get(self.get(sec, "device"), "disabled") != "1"
    }

    fn has_section(&self, sec: &str) -> bool {
        self.order.iter().any(|s| s == sec)
    }

    fn ap(&self, sec: &str) -> bool {
        self.has_section(sec) && matches!(self.get(sec, "mode"), "ap" | "")
    }

    /// The guest WLAN of a section. The SSID and the radio decide, as netifd has
    /// them for its interface, or else in UCI. A section without a name gets
    /// another number when one before it is deleted, so for its interface UCI
    /// says nothing.
    fn guest<'a>(&self, guests: &'a [VAP], sec: &str) -> Option<&'a VAP> {
        let up = self.named(sec);
        let by_uci =
            (up.is_none() || !sec.starts_with('@')).then(|| (self.ssid(sec), self.get(sec, "device")));
        guests.iter().find(|g| {
            up.is_some_and(|up| g.ssid == up.ssid && g.device == up.device)
                || by_uci.as_ref().is_some_and(|(ssid, device)| g.ssid == *ssid && g.device == *device)
        })
    }

    /// Those WLANs that have one of these interfaces, as guest WLANs.
    pub fn wlans(&self, ifnames: &[String]) -> Vec<VAP> {
        let of = self.up.values().filter(|i| ifnames.contains(&i.name));
        of.map(|i| VAP { ssid: i.ssid.clone(), device: i.device.clone(), guest: true, scheduled: false })
            .collect()
    }

    /// Whether a WLAN is on in UCI or has an interface.
    pub fn has(&self, v: &VAP) -> bool {
        self.sections().iter().any(|sec| {
            self.guest(std::slice::from_ref(v), sec).is_some() && (self.on(sec) || self.named(sec).is_some())
        })
    }

    /// Those in UCI and those that only netifd still has.
    fn sections(&self) -> Vec<&str> {
        let gone = self.up.keys().filter(|sec| !self.has_section(sec));
        self.order.iter().chain(gone).map(String::as_str).collect()
    }

    /// The names that WLANs other than guests' hold now, without those that
    /// `next` switches off or makes guests'. An interface whose section is gone
    /// can be one without a section name that got another number, so it counts.
    /// Not one of the daemon's own sections: plan deleted that with its WLAN.
    fn ordinary(&self, next: &WifiState, guests: &[VAP]) -> BTreeSet<&str> {
        let holds = |sec: &str| {
            self.guest(guests, sec).is_none()
                && next.guest(guests, sec).is_none()
                && (next.on(sec) || !self.has_section(sec) && !sec.starts_with("unifi_"))
        };
        let up = self.up.iter().filter(|(sec, i)| !i.name.is_empty() && holds(sec));
        up.map(|(_, i)| i.name.as_str()).collect()
    }

    /// Returns the interfaces of the guest WLANs (live) and, for one that has
    /// none (it is starting, or off by its schedule) or gets another one, the
    /// names it can get that no ordinary WLAN holds (foreseen). settled is false
    /// while netifd has yet to catch up with UCI. `phys` has the wiphy of each
    /// wifi-device.
    pub fn guest_ifnames(&self, guests: &[VAP], phys: &BTreeMap<String, String>) -> GuestNames {
        let mut numbers = BTreeMap::new();
        for dev in phys.keys() {
            numbers.extend(self.number(dev, &self.prefix(dev, phys), &|sec| self.on(sec)));
        }
        let mut names = GuestNames { settled: true, ..GuestNames::default() };
        let (mut waiting, mut moving) = (false, false);
        for sec in self.sections() {
            let i = self.named(sec);
            let g = self.guest(guests, sec);
            let moves = i.is_some_and(|i| numbers.get(sec).is_some_and(|n| *n != i.name));
            if self.on(sec) != i.is_some() || i.is_some_and(|i| i.ssid != self.ssid(sec)) || moves {
                names.settled = false;
            }
            let Some(g) = g else { continue };
            names.live.extend(i.map(|i| i.name.clone()));
            moving |= moves;
            waiting |= i.is_none() && (self.on(sec) || g.scheduled);
        }
        if waiting || moving {
            let held = self.ordinary(self, guests);
            names.foreseen = self.expect(self, guests, phys, waiting);
            names.foreseen.retain(|n| !held.contains(n.as_str()));
        }
        names.live = uniq(names.live);
        names.foreseen = uniq(names.foreseen);
        names
    }

    /// Returns only names already covered by the rules. The kernel may keep an
    /// interface through the end of a reload.
    pub fn retained_guest_ifnames(&self, covered: &[String]) -> Vec<String> {
        covered.iter().filter(|n| self.lingering.contains(n)).cloned().collect()
    }

    /// Returns the guest WLAN (SSID and device only) of each interface that one
    /// has now, as netifd reports it, and those that are on in UCI and have no
    /// interface name yet (starting). Unlike guest_ifnames it leaves out an
    /// interface that still has an ordinary WLAN's SSID.
    pub fn guest_bss(&self, guests: &[VAP]) -> (BTreeMap<String, VAP>, Vec<VAP>) {
        let bare = |ssid: &str, device: &str| VAP {
            ssid: ssid.into(),
            device: device.into(),
            guest: false,
            scheduled: false,
        };
        let mut bss = BTreeMap::new();
        for up in self.up.values().filter(|up| !up.name.is_empty()) {
            if guests.iter().any(|g| g.ssid == up.ssid && g.device == up.device) {
                bss.insert(up.name.clone(), bare(&up.ssid, &up.device));
            }
        }
        let starts = self.order.iter().filter(|sec| self.on(sec) && self.named(sec).is_none());
        let starting = starts.filter_map(|sec| self.guest(guests, sec)).map(|g| bare(&g.ssid, &g.device));
        (bss, starting.collect())
    }

    /// The state with `ops` in UCI and nothing on the air.
    fn after(&self, ops: &[Op]) -> WifiState {
        let mut next = WifiState { uci: self.uci.clone(), order: self.order.clone(), ..WifiState::default() };
        for op in ops {
            let sec = op.key.strip_prefix("wireless.");
            if op.value() == "wifi-iface" {
                next.order.push(sec.unwrap_or(&op.key).to_string());
            }
            if op.is_del() {
                next.order.retain(|s| Some(s.as_str()) != sec);
            }
            next.uci.insert(op.key.clone(), op.value().to_string()); // "" for an option that goes
        }
        next
    }

    /// Returns the names that guest WLANs get by `ops`.
    pub fn guest_ifnames_after(
        &self,
        ops: &[Op],
        guests: &[VAP],
        phys: &BTreeMap<String, String>,
    ) -> Vec<String> {
        let next = self.after(ops);
        let mut names = self.expect(&next, guests, phys, true);
        // When a section gets a name of its own, include both its names
        // from the start, even while netifd still has its previous SSID.
        for (sec, i) in self.up.iter().filter(|(_, i)| !i.name.is_empty()) {
            let own = !next.get(sec, "ifname").is_empty();
            if own && next.guest(guests, sec).is_some() && next.possible(guests, sec) {
                names.push(i.name.clone());
            }
        }
        uniq(names)
    }

    /// Returns the sections of guest WLANs that `ops`, or a schedule, bring on
    /// the air under a name that is not in `covered`. Those that are on the air
    /// and keep their name are left out. Every one that stays off can change the
    /// names of the others.
    pub fn uncovered(
        &self,
        ops: &[Op],
        guests: &[VAP],
        phys: &BTreeMap<String, String>,
        covered: &[String],
    ) -> Vec<String> {
        let mut next = self.after(ops);
        let mut secs = Vec::new();
        let exposed = |next: &WifiState, sec: &str| {
            let (dev, now) = (next.device(sec), self.name_of(sec));
            let names = next.number(dev, &self.prefix(dev, phys), &|s| next.possible(guests, s));
            let Some(name) = names.get(sec) else { return false };
            let stays = !now.is_empty()
                && self.guest(guests, sec).is_some()
                && (now == name || next.get(sec, "ifname").is_empty() && !self.numbered(dev, phys));
            next.guest(guests, sec).is_some() && !stays && !covered.contains(name)
        };
        // One that is found is no AP any more, so this ends
        while let Some(sec) = next.order.iter().find(|sec| exposed(&next, sec)).cloned() {
            next.uci.insert(format!("wireless.{sec}.mode"), "none".into());
            secs.push(sec);
        }
        secs
    }

    /// Whether a section is switched off in UCI.
    pub fn off(&self, sec: &str) -> bool {
        self.get(sec, "disabled") == "1"
    }

    /// The sections that are on, and the guest WLANs that a schedule can switch
    /// on.
    fn possible(&self, guests: &[VAP], sec: &str) -> bool {
        self.on(sec) || self.ap(sec) && self.guest(guests, sec).is_some_and(|g| g.scheduled)
    }

    /// The names a radio has now are those that number gives.
    fn numbered(&self, dev: &str, phys: &BTreeMap<String, String>) -> bool {
        let now = self.number(dev, &self.prefix(dev, phys), &|sec| self.on(sec));
        let mut up = self.up.iter().filter(|(sec, i)| !i.name.is_empty() && self.device(sec) == dev);
        up.all(|(sec, i)| now.get(sec) == Some(&i.name))
    }

    /// Works out the names of the guest WLANs under `next` as OpenWrt does, with
    /// the schedule's WLANs off and on. With `all`, where that does not give the
    /// names a radio has now, it adds all names that no ordinary WLAN holds.
    fn expect(
        &self,
        next: &WifiState,
        guests: &[VAP],
        phys: &BTreeMap<String, String>,
        all: bool,
    ) -> Vec<String> {
        let mut out = Vec::new();
        // An explicit name is known even before the wiphy is reported.
        for sec in &next.order {
            if phys.s(next.device(sec)).is_empty()
                && next.possible(guests, sec)
                && next.guest(guests, sec).is_some()
                && ifname_ok(next.get(sec, "ifname"))
            {
                out.push(next.get(sec, "ifname").to_string());
            }
        }
        for dev in phys.iter().filter(|(_, phy)| !phy.is_empty()).map(|(dev, _)| dev) {
            let prefix = self.prefix(dev, phys);
            let mut found = false;
            let mut names = next.number(dev, &prefix, &|sec| next.on(sec)).into_iter().collect::<Vec<_>>();
            names.extend(next.number(dev, &prefix, &|sec| next.possible(guests, sec)));
            for (sec, name) in names {
                if next.guest(guests, &sec).is_some() && ifname_ok(&name) {
                    out.push(name);
                    found = true;
                }
            }
            if !all || !found || self.numbered(dev, phys) {
                continue;
            }
            let held = self.ordinary(next, guests);
            out.extend((0..MAX_APS).map(|i| format!("{prefix}{i}")).filter(|n| !held.contains(n.as_str())));
        }
        out
    }

    /// Gives each AP section of `dev` that is on the name OpenWrt gives it. An
    /// interface with a name of its own (option ifname) takes a number all the
    /// same from OpenWrt 25.12 on (uow.counts_named), and none before.
    fn number(&self, dev: &str, prefix: &str, on: &dyn Fn(&str) -> bool) -> BTreeMap<String, String> {
        let counts_named = !self.uci.s("uow.counts_named").is_empty();
        let (mut out, mut n) = (BTreeMap::new(), 0u32);
        for sec in self.order.iter().filter(|sec| self.get(sec, "device") == dev && on(sec)) {
            let extra = self.get(sec, "encryption") == "owe"
                && self.get(sec, "owe_transition") == "1"
                && counts_named;
            let own = self.get(sec, "ifname");
            if own.is_empty() {
                out.insert(sec.clone(), format!("{prefix}{n}"));
                n = n.saturating_add(1);
            } else {
                out.insert(sec.clone(), own.to_string());
                n = n.saturating_add(u32::from(counts_named));
            }
            n = n.saturating_add(u32::from(extra));
        }
        out
    }

    /// What the names of dev's AP interfaces start with.
    fn prefix(&self, dev: &str, phys: &BTreeMap<String, String>) -> String {
        match self.get(dev, "radio") {
            "" => format!("{}-ap", phys.s(dev)),
            n => format!("{}.{n}-ap", phys.s(dev)), // one of several radios on the wiphy
        }
    }
}

/// More AP interfaces than a UniFi controller puts on a radio.
const MAX_APS: u32 = 16;

fn uniq(mut v: Vec<String>) -> Vec<String> {
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(test)]
#[path = "guestifs_tests.rs"]
mod tests;
