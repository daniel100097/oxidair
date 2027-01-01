// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use crate::guest::tests::{
    guest_station, guest_vlan_config, new_guest_runtime, no_ap, strings, Rig, GUEST_CONFIG, GUEST_IP,
    GUEST_MAC,
};
use crate::guest::{GUEST_BOOT_RETRY, GUEST_CALM, GUEST_GATEWAY_RETRY, GUEST_RETRY, GUEST_WATCH};
use crate::portal::tests::request;
use base::clock::MINUTE;
use base::log::capture;
use base::{err, Dur};
use device::{Action, State};
use openwrt::{GuestStation, GuestVLAN, Prefix, ERR_GUEST_GATEWAY, ERR_GUEST_RULES};

const OTHER_MAC: &str = "02:00:00:00:00:04";

impl Rig {
    pub(crate) fn guest_auth(&mut self, mac: &str) {
        self.d.run_action(&no_ap(), &Action::GuestAuth(mac.into()));
    }
    fn guest_unauth(&mut self, mac: &str) {
        self.d.run_action(&no_ap(), &Action::GuestUnauth(mac.into()));
    }
    /// A callback of the browser, seconds from now.
    fn login(&mut self, peer: Ipv4Addr, sender: Option<&str>, expire: i64) -> bool {
        let (req, answer) = request(GUEST_MAC, expire, peer, sender);
        self.d.guests.authorize(&mut self.d.core, req);
        answer.recv().unwrap()
    }
    fn s(&mut self) -> &mut State {
        &mut self.d.core.x.s
    }
    fn stored(&self) -> State {
        State::load(self.d.core.state_path()).unwrap().unwrap()
    }
    /// A login that is there already.
    fn logged_in(&mut self, mac: &str, end: i64, st: &GuestStation) {
        self.s().guests.insert(mac.into(), end);
        self.s().guest_bindings.insert(mac.into(), st.id());
    }
    fn log_out(&mut self, mac: &str) {
        self.s().guests.remove(mac);
        self.s().guest_bindings.remove(mac);
    }
    fn station(&self, mac: &str, st: GuestStation) {
        self.ap.f().stations.insert(mac.into(), st);
    }
    fn installed(&self) -> Vec<String> {
        self.ap.f().installed.keys().cloned().collect()
    }
}

fn next(ip: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) + 1)
}

fn vlan(problem: &str, addr: &str) -> Vec<GuestVLAN> {
    vec![GuestVLAN { id: "77".into(), addr: Prefix::parse(addr), problem: problem.into() }]
}

#[test]
fn binding() {
    for change in ["disconnect", "boot", "iface", "since", "ip", "legacy", "controller revoke"] {
        let mut x = new_guest_runtime(true);
        x.config(GUEST_CONFIG);
        let end = clock::now().as_unix() + 600;
        assert!(x.login(GUEST_IP, None, end) && x.installed().len() == 1, "missing login");
        x.s().guest_bindings.clear();
        let st = x.stored();
        assert_eq!(st.guest_bindings.get(GUEST_MAC), Some(&guest_station().id()), "binding not saved");
        *x.s() = st;
        x.sync();
        assert_eq!(x.installed().len(), 1, "unchanged association lost");
        let mut st = guest_station();
        match change {
            "boot" => st.boot = "boot2".into(),
            "iface" => {
                st.iface = "phy1-ap0".into();
                x.ifaces.push(st.iface.clone());
            }
            "since" => st.since = "13.001s".into(),
            "ip" => st.ip = Some(next(GUEST_IP)),
            "legacy" => x.s().guest_bindings.clear(),
            "controller revoke" => x.log_out(GUEST_MAC),
            _ => {}
        }
        x.station(GUEST_MAC, st);
        if change == "disconnect" {
            x.ap.f().stations.clear();
        }
        x.refresh_grants(true);
        let s = x.s();
        assert!(s.guests.is_empty() && s.guest_bindings.is_empty(), "{change}: stale guest retained");
        assert!(x.installed().is_empty(), "{change}: stale grant");
    }
}

#[test]
fn binding_peer() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    assert!(!x.login(next(GUEST_IP), None, end) && x.ap.f().grants == 0, "accepted wrong peer");
    x.s().guests.insert(GUEST_MAC.into(), end);
    x.guest_auth(GUEST_MAC);
    assert_eq!(x.installed().len(), 1, "missing controller grant");
    x.log_out(GUEST_MAC);
    x.guest_unauth(GUEST_MAC);
    assert!(x.installed().is_empty(), "stale controller grant");
}

/// A failed read or nft run costs nobody the login.
#[test]
fn refresh_failure() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.save_bindings(&x.d.core);
    fn stored(x: &mut Rig, end: i64) -> bool {
        let id = guest_station().id();
        let ok =
            |s: &State| s.guests.get(GUEST_MAC) == Some(&end) && s.guest_bindings.get(GUEST_MAC) == Some(&id);
        ok(&x.stored()) && ok(x.s())
    }
    for (read, grant) in [(Some(err!("ubus: not found")), None), (None, Some(err!("nft: busy")))] {
        let name = format!("{read:?} {grant:?}");
        {
            let mut f = x.ap.f();
            f.installed.clear();
            f.cleared = 0;
            (f.read_err, f.grant_err) = (read, grant);
        }
        let ((), log) = capture(|| (0..3).for_each(|_| x.tick()));
        assert!(stored(&mut x, end), "{name} dropped the guest");
        assert_eq!(log.matches("refreshing guest grants").count(), 1, "{log}");
        // The grants on the AP lapse by themselves
        assert_eq!(x.ap.f().cleared, 0, "{name} took the grants away");
        // The browser comes again: No grant is live, so no "connected"
        assert!(!x.login(GUEST_IP, None, end), "{name}: a lapsed login was called connected");
        // The controller authorizes a guest that is logged in already
        x.guest_auth(GUEST_MAC);
        assert!(stored(&mut x, end), "{name}: a repeated authorization dropped the guest");
        {
            let mut f = x.ap.f();
            (f.read_err, f.grant_err) = (None, None);
        }
        x.tick();
        assert!(x.installed().len() == 1 && stored(&mut x, end), "{name}: access not restored");
    }
    // A removed guest loses access at once, also when the read fails
    x.ap.f().read_err = Some(err!("ubus: not found"));
    x.log_out(GUEST_MAC);
    x.guest_unauth(GUEST_MAC);
    assert!(x.installed().is_empty(), "removed guest kept its grant");
}

/// A new login that is about to expire is refused, not reported as granted.
#[test]
fn bind_short() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let now = clock::now().as_unix();
    assert!(x.d.guests.bind(&mut x.d.core, GUEST_MAC, now).is_err() && x.ap.f().grants == 0);
}

/// A guest whose interface is down keeps the login, the others keep access.
#[test]
fn interface_down() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    x.ifaces = strings(&["phy0-ap0", "phy1-ap0"]);
    let st = GuestStation {
        iface: "phy1-ap0".into(),
        since: "20.001s".into(),
        ip: Some(next(GUEST_IP)),
        ..guest_station()
    };
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.logged_in(OTHER_MAC, end, &st);
    x.ap.f().stations = [(OTHER_MAC.to_string(), st)].into();
    x.ap.f().up = Some(strings(&["phy1-ap0"]));
    x.tick();
    assert_eq!(x.installed(), [OTHER_MAC], "one interface down");
    assert!(x.s().guests.len() == 2 && x.s().guest_bindings.len() == 2);
    x.guest_auth(GUEST_MAC);
    assert_eq!(x.s().guests.len(), 2, "authorization while the interface is down ended the login");
    // Back with the same association, then back without it
    x.station(GUEST_MAC, guest_station());
    x.ap.f().up = None;
    x.tick();
    assert_eq!(x.installed().len(), 2, "access not restored");
    x.ap.f().stations.remove(GUEST_MAC);
    x.tick();
    assert!(x.installed().len() == 1 && x.s().guests.len() == 1, "guest without an association kept");
    // Moved to the other interface while the first is down
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.station(GUEST_MAC, GuestStation { iface: "phy1-ap0".into(), ..guest_station() });
    x.ap.f().up = Some(strings(&["phy1-ap0"]));
    x.tick();
    assert!(x.installed().len() == 1 && x.s().guests.len() == 1, "guest with another association kept");
}

/// What a failed authorization by the controller leaves behind.
#[test]
fn auth_failure() {
    for (name, bound, gone, cleared) in [
        ("unbound, read failed", false, false, false),
        ("bound, association gone", true, true, true),
        ("unbound, association gone", false, true, true),
    ] {
        let mut x = new_guest_runtime(true);
        x.config(GUEST_CONFIG);
        let end = clock::now().as_unix() + 600;
        x.s().guests.insert(GUEST_MAC.into(), end);
        if bound {
            x.logged_in(GUEST_MAC, end, &guest_station());
        }
        {
            let mut f = x.ap.f();
            if gone {
                // The refresh that follows fails, so it cannot clean up
                f.stations.clear();
                f.grant_err = Some(err!("nft: busy"));
            } else {
                f.read_err = Some(err!("ubus: not found"));
            }
            f.cleared = 0;
        }
        x.guest_auth(GUEST_MAC);
        assert!(x.s().guests.is_empty() && x.s().guest_bindings.is_empty(), "{name}: guest kept");
        // The old grant goes at once, also when nobody else is logged in
        assert_eq!(x.ap.f().cleared > 0, cleared, "{name}: grants replaced");
    }
}

/// Without the gateway the guests stay cut off. The log says so once per
/// configuration and the daemon looks again, less and less often, without
/// touching the rules or the portal of guests on other bridges.
#[test]
fn gateway_retry() {
    let mut x = new_guest_runtime(true);
    x.ap.f().guest_err = Some(Error::mark(ERR_GUEST_GATEWAY));
    let (_, mut log) = capture(|| x.config(GUEST_CONFIG));
    let counts = |x: &Rig| {
        let f = x.ap.f();
        (f.looks, f.rules)
    };
    assert!(counts(&x) == (0, 1) && !x.gateway_retry.is_zero() && x.ifaces.len() == 1, "no retry scheduled");
    x.tick();
    assert_eq!(counts(&x).0, 0, "retried at once");
    fn due(x: &mut Rig) -> String {
        x.gateway_retry = clock::now() - SECOND;
        capture(|| x.tick()).1
    }
    for want in [1, 2, 4, 8, 10, 10] {
        log += &due(&mut x);
        assert_eq!(x.gateway_retry.since(clock::now()), MINUTE * want);
    }
    assert_eq!(counts(&x), (6, 1));
    assert!(log.matches("cut off").count() == 1 && !log.contains("restrictions on"), "{log}");
    // The controller sends a configuration: Say it again, look sooner
    log += &capture(|| x.sync()).1;
    assert_eq!(log.matches("cut off").count(), 2, "a new sync is not reported");
    assert!(x.gateway_retry.since(clock::now()) <= GUEST_GATEWAY_RETRY);
    // The gateway is there but the AP cannot be read: The portal goes on
    x.ap.f().guest_err = None;
    x.ap.f().collect_err = Some(err!("ubus: not found"));
    let addr = x.portal.as_ref().unwrap().test_addr();
    log += &due(&mut x);
    log += &due(&mut x);
    let running = x.portal.as_ref().unwrap().test_addr();
    assert!(x.ifaces.len() == 1 && addr.is_some() && running == addr && !x.gateway_retry.is_zero());
    assert_eq!(counts(&x).1, 2, "a failed retry stopped the portal or the retries");
    assert_eq!(log.matches("guest: ubus: not found").count(), 1);
    x.ap.f().collect_err = None;
    log += &due(&mut x);
    assert!(counts(&x).1 == 3 && x.gateway_retry.is_zero() && log.contains("restrictions on"), "{log}");
    let looks = counts(&x).0;
    x.tick();
    assert_eq!(counts(&x).0, looks, "still retrying");
    // Removal ends the retries
    x.ap.f().guest_err = Some(Error::mark(ERR_GUEST_GATEWAY));
    x.sync();
    x.reply(&base::json::json!({"_type": "setdefault"}));
    assert!(x.gateway_retry.is_zero(), "retries go on after removal");
}

/// The AP loses its cable and meshes, and later the cable is back: The gateway is
/// on another port each time, and the rules name that port. The daemon looks soon,
/// and loads them once the gateway answers there.
#[test]
fn gateway_moves() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    for wifi in [&["g Guests phy0-ap0", "unifi_mesh vwire phy1-sta0"][..], &["g Guests phy0-ap0"]] {
        let counts = |x: &Rig| {
            let f = x.ap.f();
            (f.looks, f.rules)
        };
        let (looks, rules) = counts(&x);
        x.wifi(wifi);
        x.ap.f().guest_err = Some(Error::mark(ERR_GUEST_GATEWAY));
        x.next_look = Time::ZERO;
        x.tick(); // sees the change
        assert!(!x.gateway_retry.is_zero(), "{wifi:?}: no look for the gateway");
        x.tick(); // the uplink is not up yet
        assert_eq!(counts(&x), (looks + 1, rules), "{wifi:?}");
        assert!(x.gateway_retry.since(clock::now()) <= SECOND * 5, "{wifi:?}");
        x.ap.f().guest_err = None;
        x.gateway_retry = clock::now() - SECOND;
        x.tick();
        assert!(counts(&x).1 == rules + 1 && x.gateway_retry.is_zero(), "{wifi:?}: {:?}", counts(&x));
        x.next_look = Time::ZERO;
        x.tick();
        assert_eq!(counts(&x).1, rules + 1, "{wifi:?}: loaded again without a change");
    }
}

/// The same failure is logged again for a new configuration.
#[test]
fn failure_logged_per_sync() {
    let mut x = new_guest_runtime(true);
    x.ap.f().guest_err = Some(err!("nft: busy"));
    let ((), log) = capture(|| {
        x.config(GUEST_CONFIG);
        x.sync();
    });
    assert_eq!(log.matches("GUEST FAILED: nft: busy").count(), 2, "{log}");
}

/// The look for the gateway can take half the life of a grant.
#[test]
fn grants_around_look() {
    let mut x = new_guest_runtime(true);
    x.ap.f().guest_err = Some(Error::mark(ERR_GUEST_GATEWAY));
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.ap.f().steps.clear();
    x.gateway_retry = clock::now() - SECOND;
    x.tick();
    assert_eq!(x.ap.f().steps, ["grant", "look", "grant"]);
}

/// A stored guest whose time is over loses the grant although the association
/// is still there. The others keep theirs.
#[test]
fn expired_stored() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let st = GuestStation { ip: Some(next(GUEST_IP)), ..guest_station() };
    x.station(OTHER_MAC, st.clone());
    let now = clock::now().as_unix();
    x.logged_in(GUEST_MAC, now - 1, &guest_station());
    x.logged_in(OTHER_MAC, now + 600, &st);
    x.tick();
    assert_eq!(x.installed(), [OTHER_MAC]);
    assert!(x.s().guests.len() == 1 && x.s().guest_bindings.len() == 1);
}

/// Guests of an interface that is down still count towards the limit.
#[test]
fn limit_with_interface_down() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    x.ifaces = strings(&["phy0-ap0", "phy1-ap0"]);
    x.ap.f().up = Some(strings(&["phy0-ap0"]));
    let end = clock::now().as_unix() + 600;
    for i in 0..PORTAL_GUESTS {
        let m = format!("02:00:00:01:{:02x}:{:02x}", i / 256, i % 256);
        x.s().guests.insert(m.clone(), end);
        x.s().guest_bindings.insert(m, "phy1-ap0/boot1/1.001s/198.51.100.9".into());
    }
    let done = x.d.guests.bind(&mut x.d.core, GUEST_MAC, end);
    assert!(done.is_err() && x.s().guests.len() == PORTAL_GUESTS, "grant beyond the limit");
}

/// Only a retry leaves the portal open when the AP cannot be read. An
/// ordinary sync closes it, the new policy may be another one.
#[test]
fn sync_read_failure() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    assert!(x.portal.as_ref().unwrap().running());
    x.ap.f().collect_err = Some(err!("ubus: not found"));
    x.sync();
    assert!(!x.portal.as_ref().unwrap().running() && x.ifaces.is_empty(), "the portal stayed open");
}

/// A guest VLAN is brought in line after each load of the rules and from tick.
/// The log has a line for each change. While a VLAN waits, the portal and the
/// guests of br-lan go on.
#[test]
fn vlans_followed() {
    let mut x = new_guest_runtime(true);
    // The line about VLAN 77, and how often the AP was asked (0: Does not matter)
    #[track_caller]
    fn want(x: &Rig, what: &str, log: &str, line: &str, calls: usize) {
        if line.is_empty() {
            assert!(!log.contains("VLAN"), "{what}: {log}");
        } else {
            assert_eq!(log.matches(line).count(), 1, "{what}: {log}");
        }
        assert_eq!(log.contains("FAILED"), line.contains("FAILED"), "{what}: {log}");
        let asked = std::mem::take(&mut x.ap.f().vlan_calls);
        assert!(calls == 0 || asked.len() == calls, "{what}: {asked:?}, want {calls} calls");
        assert!(asked.iter().all(|c| c == "77 192.0.2.1"), "{what}: {asked:?}");
        assert!(x.ifaces.len() == 1 && x.loaded && !x.failing, "{what}: the portal stopped");
    }
    fn ticks(x: &mut Rig, n: usize) -> String {
        let run = || {
            for _ in 0..n {
                clock::sleep(SECOND * 2);
                x.tick();
            }
        };
        capture(run).1
    }
    let waits = "GUEST: Guests on VLAN 77 are cut off: No address yet\n";
    x.ap.f().vlans = vlan("No address yet", "");
    let (_, log) = capture(|| x.config(&guest_vlan_config()));
    want(&x, "start", &log, waits, 1);
    let log = ticks(&mut x, 10);
    want(&x, "waiting", &log, "", 10);
    clock::sleep(GUEST_WATCH);
    let log = ticks(&mut x, 10);
    want(&x, "waiting for long", &log, "", 2);
    x.ap.f().vlans = vlan("", "198.51.100.9/24");
    let log = ticks(&mut x, 5);
    let ready = "GUEST: Guests on VLAN 77 can use the portal, the AP has the address 198.51.100.9/24 there\n";
    want(&x, "ready", &log, ready, 1);
    let log = ticks(&mut x, 10);
    want(&x, "steady", &log, "", 2);
    x.ap.f().vlans = vlan("No address yet", "");
    let log = ticks(&mut x, 5);
    want(&x, "lost", &log, waits, 0);
    x.ap.f().vlans_err = Some(err!("nft: busy"));
    let log = ticks(&mut x, 1);
    want(&x, "error", &log, "GUEST FAILED: nft: busy\n", 1);
    let log = ticks(&mut x, 1);
    want(&x, "same error", &log, "", 1);
    x.ap.f().vlans_err = None;
    x.ap.f().vlans = vlan("", "198.51.100.10/24");
    let log = ticks(&mut x, 1);
    want(&x, "another address", &log, "the AP has the address 198.51.100.10/24 there\n", 1);

    // The guests who are logged in are renewed before the VLANs, which can
    // take seconds, and after them
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.ap.f().steps.clear();
    x.sync();
    assert_eq!(x.ap.f().steps, ["grant", "vlans"], "sync");
    x.ap.f().steps.clear();
    ticks(&mut x, 5);
    assert!(x.ap.f().steps.ends_with(&["grant", "vlans", "grant"]), "tick: {:?}", x.ap.f().steps);
}

/// Without the portal, or without a guest WLAN on a VLAN, the AP is asked once to
/// remove what an earlier run can have left, and then left alone.
#[test]
fn no_vlans() {
    let on = guest_vlan_config();
    let off = on.replacen("redirector.status=enabled", "redirector.status=disabled", 1);
    for (name, cfg) in [("portal off", off.as_str()), ("on br-lan", GUEST_CONFIG)] {
        let mut x = new_guest_runtime(true);
        x.config(cfg);
        x.sync();
        x.tick();
        assert_eq!(x.ap.f().vlan_calls, [" 192.0.2.1"], "{name}");
    }
    // It is tried again when that fails
    let mut x = new_guest_runtime(true);
    x.ap.f().vlans_err = Some(err!("nft: busy"));
    x.config(&off);
    x.sync();
    assert_eq!(x.ap.f().vlan_calls.len(), 2, "after an error");
    // The portal is switched off, and the last guest WLAN goes. Its rules stay
    // until netifd has settled, and so does the VLAN
    let gone = on.replacen("is_guest=true", "is_guest=false", 1);
    for (name, cfg) in [("off", &off), ("gone", &gone)] {
        let mut x = new_guest_runtime(true);
        x.versioned(&on, "one");
        if name == "gone" {
            x.wifi(&[""; 0]);
        }
        x.versioned(cfg, "two");
        for _ in 0..300 {
            clock::sleep(SECOND * 2);
            x.tick();
        }
        let calls = x.ap.f().vlan_calls.clone();
        let i = calls.iter().position(|c| c == " 192.0.2.1");
        assert!(i == Some(calls.len() - 1) && (name != "off" || i == Some(1)), "{name}: {calls:?}");
    }
    // Log-only mode, and rules that did not load
    let mut x = new_guest_runtime(false);
    x.config(&on);
    x.tick();
    assert!(x.ap.f().vlan_calls.is_empty() && x.ap.f().calls.is_empty(), "log-only");
    let mut x = new_guest_runtime(true);
    x.ap.f().set_err = Some(err!("nft: busy"));
    x.config(&on);
    x.tick();
    assert!(x.ap.f().vlan_calls.is_empty(), "without rules");
}

/// On a VLAN the neighbour table says nothing about a login: The kernel forgets a
/// guest, and any host there can write another address into it.
#[test]
fn vlan_login() {
    let mut x = new_guest_runtime(true);
    x.config(&guest_vlan_config());
    let end = clock::now().as_unix() + 600;
    let other = Ipv4Addr::new(192, 0, 2, 77);
    let here = GuestStation { vlan: true, ..guest_station() };
    let forgotten = GuestStation { ip: None, ..here.clone() };
    let forged = GuestStation { ip: Some(other), ..here.clone() };
    fn login(x: &mut Rig, peer: Ipv4Addr, sender: Option<&str>, end: i64) -> bool {
        clock::sleep(Dur::millis(200)); // the pace of new logins
        x.login(peer, sender, end)
    }
    #[track_caller]
    fn want(x: &mut Rig, what: &str, ip: Option<Ipv4Addr>, end: i64) {
        let g = x.ap.f().installed.get(GUEST_MAC).cloned();
        assert_eq!(
            g.as_ref().map(|g| (g.station.ip, g.end.as_unix())),
            ip.map(|ip| (Some(ip), end)),
            "{what}"
        );
        assert_eq!(x.s().guests.get(GUEST_MAC).copied().unwrap_or(0), end, "{what}");
        if let Some(ip) = ip {
            assert!(bound_to(&x.s().guest_bindings[GUEST_MAC], ip), "{what}");
        }
    }
    // A login has the address of its connection
    for st in [&forgotten, &forged] {
        x.station(GUEST_MAC, st.clone());
        x.log_out(GUEST_MAC);
        assert!(login(&mut x, GUEST_IP, Some(GUEST_MAC), end), "no login");
        want(&mut x, "login", Some(GUEST_IP), end);
        x.refresh_grants(false);
        want(&mut x, "refresh", Some(GUEST_IP), end);
        // The controller extends it
        x.s().guests.insert(GUEST_MAC.into(), end + 600);
        x.guest_auth(GUEST_MAC);
        want(&mut x, "extended", Some(GUEST_IP), end + 600);
    }
    // The guest has another address now, and logs in again with the same end
    assert!(!login(&mut x, other, None, end + 600), "another address, and nobody knows who sent it");
    want(&mut x, "not moved", Some(GUEST_IP), end + 600);
    assert!(login(&mut x, other, Some(GUEST_MAC), end + 600), "the guest cannot log in with its new address");
    want(&mut x, "moved", Some(other), end + 600);
    // Another association ends it
    x.station(GUEST_MAC, GuestStation { since: "999.001s".into(), ..here.clone() });
    x.refresh_grants(false);
    want(&mut x, "another association", None, 0);
    // The controller lets in a guest that has no login here: Only with an address
    x.station(GUEST_MAC, forgotten);
    x.s().guests.insert(GUEST_MAC.into(), end);
    x.guest_auth(GUEST_MAC);
    want(&mut x, "no address", None, 0);
    x.station(GUEST_MAC, here);
    x.s().guests.insert(GUEST_MAC.into(), end);
    x.guest_auth(GUEST_MAC);
    want(&mut x, "let in", Some(GUEST_IP), end);
}

/// When the AP does not have the guest rules that the VLANs need, the guests are
/// cut off at once, and the rules loaded after that, which takes longer.
#[test]
fn vlan_rules_missing() {
    let mut x = new_guest_runtime(true);
    x.config(&guest_vlan_config());
    #[track_caller]
    fn missing(x: &mut Rig, what: &str, want: &[&str]) {
        x.ap.f().calls.clear();
        x.ap.f().vlans_err = Some(Error::mark(ERR_GUEST_RULES));
        x.sync_vlans();
        x.ap.f().vlans_err = None;
        x.tick();
        assert_eq!(x.ap.f().calls, want, "{what}");
    }
    clock::sleep(MINUTE);
    x.ap.f().table = None;
    missing(&mut x, "gone", &["close phy0-ap0", "load phy0-ap0"]);
    assert!(x.loaded && x.ifaces.len() == 1);
    // Again and again: Cut off at once, and loaded every 30 seconds
    clock::sleep(SECOND * 2);
    x.ap.f().table = None;
    missing(&mut x, "gone again", &["close phy0-ap0"]);
    clock::sleep(GUEST_RETRY);
    x.tick();
    assert_eq!(x.ap.f().calls, ["close phy0-ap0", "load phy0-ap0"]);
    // Only a reading has failed: The rules keep the bindings and logins of br-lan
    clock::sleep(MINUTE);
    x.ap.f().table = Some(false);
    missing(&mut x, "a table is there", &["load phy0-ap0"]);
    clock::sleep(MINUTE);
    x.ap.f().table_err = Some(err!("nft: Cannot allocate memory"));
    missing(&mut x, "nobody knows", &["load phy0-ap0"]);
}

/// Guests of a VLAN that had to wait got no address, for example at the start of
/// the AP. They are disconnected once when it opens. When the daemon starts and
/// finds it open they are left alone, and later too: They have logins by then.
#[test]
fn vlan_rejoin() {
    let (waits, open) = (vlan("No address yet", ""), vlan("", "198.51.100.9/24"));
    let once: &[&str] = &["phy0-ap0 Guests 77"];
    for (name, states, want) in [
        ("start of the AP", vec![&waits, &waits, &open, &open], once),
        ("start of the daemon", vec![&open, &open], &[]),
        ("the lease ends later", vec![&open, &waits, &open], &[]),
        ("twice", vec![&waits, &open, &waits, &open], once),
    ] {
        let mut x = new_guest_runtime(true);
        x.ap.f().vlans = states[0].clone();
        x.config(&guest_vlan_config());
        for s in &states[1..] {
            x.ap.f().vlans = (*s).clone();
            x.sync_vlans();
        }
        x.ap.want_kicks(name, want);
    }
}

/// The rules for the next start of the AP name the guest interfaces as they are
/// when nothing moves any more. They are written once, and go with the last guest
/// WLAN.
#[test]
fn boot_saved() {
    fn ticks(x: &mut Rig) {
        for _ in 0..300 {
            clock::sleep(SECOND * 2);
            x.tick();
        }
    }
    #[track_caller]
    fn want(x: &Rig, what: &str, want: &[&str]) {
        assert_eq!(std::mem::take(&mut x.ap.f().boots), want, "{what}");
    }
    let mut x = new_guest_runtime(true);
    x.versioned(GUEST_CONFIG, "one");
    want(&x, "before the names have settled", &[]);
    x.ap.f().boot_err = Some(err!("no space left on device"));
    clock::sleep(GUEST_CALM);
    x.next_look = Time::ZERO;
    x.tick();
    want(&x, "no space", &["phy0-ap0"]);
    x.ap.f().boot_err = None;
    clock::sleep(GUEST_BOOT_RETRY);
    ticks(&mut x);
    want(&x, "tried again, once", &["phy0-ap0"]);
    x.wifi(&["o Home phy0-ap0", "g Guests phy0-ap1"]);
    ticks(&mut x);
    want(&x, "another name", &["phy0-ap1"]);
    x.wifi(&["g Guests phy0-ap7"]);
    ticks(&mut x);
    want(&x, "a name that nobody can foresee", &["phy0-ap0 phy0-ap7"]);
    x.wifi(&[""; 0]);
    x.versioned(&GUEST_CONFIG.replacen("is_guest=true", "is_guest=false", 1), "two");
    ticks(&mut x);
    want(&x, "no guest WLAN", &[""]);
    let mut x = new_guest_runtime(false);
    x.config(GUEST_CONFIG);
    ticks(&mut x);
    want(&x, "log-only", &[]);
    let mut x = new_guest_runtime(true);
    x.ap.f().set_err = Some(err!("nft: busy"));
    x.config(GUEST_CONFIG);
    ticks(&mut x);
    want(&x, "rules that do not load", &[]);
    // The VLANs count too, and a full flash is not tried all the time
    let mut x = new_guest_runtime(true);
    x.ap.f().boot_err = Some(err!("no space left on device"));
    x.versioned(&guest_vlan_config(), "one");
    ticks(&mut x);
    want(&x, "ten minutes with a full flash", &["phy0-ap0 vlan 77"]);
    x.ap.f().boot_err = None;
    for _ in 0..6 {
        ticks(&mut x);
    }
    want(&x, "an hour later", &["phy0-ap0 vlan 77"]);
    x.versioned(&guest_vlan_config().replace("0.77", "0.78"), "two");
    ticks(&mut x);
    want(&x, "another VLAN", &["phy0-ap0 vlan 78"]);
    // While the names move nothing is written
    x.boot = None;
    x.unsettled = clock::now();
    x.d.guests.save_boot();
    want(&x, "names that move", &[]);
}

/// The AP loses its address on br-lan for a moment, and with it its neighbour
/// table. A guest that stays associated keeps the login, without access until the
/// address is known again and is the same.
#[test]
fn lan_no_neighbour() {
    let gone = GuestStation { ip: None, missing: true, ..guest_station() };
    for (name, after, keeps) in [
        ("back", guest_station(), true),
        ("another address", GuestStation { ip: Some(next(GUEST_IP)), ..guest_station() }, false),
        ("another association", GuestStation { since: "99.000s".into(), ..guest_station() }, false),
    ] {
        let mut x = new_guest_runtime(true);
        x.config(GUEST_CONFIG);
        let end = clock::now().as_unix() + 600;
        x.logged_in(GUEST_MAC, end, &guest_station());
        x.station(GUEST_MAC, gone.clone());
        x.refresh_grants(false);
        assert!(x.installed().is_empty() && x.s().guests.get(GUEST_MAC) == Some(&end), "{name}");
        // the controller extends the login meanwhile
        let e = x.d.guests.bind(&mut x.d.core, GUEST_MAC, end).unwrap_err();
        assert!(!e.is(ERR_NO_GUEST) && x.installed().is_empty(), "{name}: {e}");
        // a login from its old address, by a sender that is not known
        let new = Login { mac: GUEST_MAC, end, peer: Some(GUEST_IP), sender: None };
        let e = x.d.guests.bind_login(&mut x.d.core, Some(&new)).unwrap_err();
        assert!(!e.is(ERR_NO_GUEST) && x.installed().is_empty(), "{name}: {e}");
        assert_eq!(x.s().guests.get(GUEST_MAC), Some(&end), "{name}");
        x.station(GUEST_MAC, after);
        x.refresh_grants(false);
        assert_eq!(x.s().guests.contains_key(GUEST_MAC), keeps, "{name}: login");
        assert_eq!(x.installed().len() == 1, keeps, "{name}: access");
    }
    // It left while its address was not known
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    x.station(GUEST_MAC, GuestStation { since: "99.000s".into(), ..gone });
    x.refresh_grants(false);
    assert!(x.s().guests.is_empty(), "the login of an earlier association is kept");
}

#[test]
fn lan_new_address() {
    let mut x = new_guest_runtime(true);
    x.config(GUEST_CONFIG);
    x.station(GUEST_MAC, GuestStation { ip: None, ..guest_station() });
    let end = clock::now().as_unix() + 600;
    x.logged_in(GUEST_MAC, end, &guest_station());
    let peer = next(GUEST_IP);
    assert!(!x.login(peer, None, end), "moved without sender");
    assert!(x.login(peer, Some(GUEST_MAC), end), "no login");
    x.refresh_grants(false);
    assert_eq!(x.ap.f().installed[GUEST_MAC].station.ip, Some(peer));
}

#[test]
fn expire() {
    for cfg in [GUEST_CONFIG, &guest_vlan_config()] {
        for event in ["expiry", "revoke", "renew", "other WLAN", "rejoined"] {
            let mut x = new_guest_runtime(true);
            x.config(cfg);
            let mut st = GuestStation { vlan: cfg != GUEST_CONFIG, ..guest_station() };
            let now = clock::now().as_unix();
            x.logged_in(GUEST_MAC, now - 10, &st);
            match event {
                "rejoined" => st.since = "999.000s".into(),
                "other WLAN" => st.iface = "phy1-ap7".into(),
                _ => {}
            }
            x.station(GUEST_MAC, st);
            match event {
                "revoke" | "other WLAN" => {
                    x.log_out(GUEST_MAC);
                    x.guest_unauth(GUEST_MAC);
                }
                "renew" => {
                    x.s().guests.insert(GUEST_MAC.into(), now + 600);
                    x.guest_auth(GUEST_MAC);
                }
                _ => x.refresh_grants(false),
            }
            x.refresh_grants(false);
            x.ap.want_kicks(event, if matches!(event, "expiry" | "revoke") { &[GUEST_MAC] } else { &[] });
            assert_eq!(!x.installed().is_empty(), event == "renew", "{event}");
        }
    }
}
