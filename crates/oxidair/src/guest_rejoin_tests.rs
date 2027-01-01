// SPDX-License-Identifier: GPL-2.0-or-later

use super::tests::{guest_test, set_op, strings, Rig};
use super::*;
use base::err;

/// A rig whose log is read, too. `follow` and `wait` move its clock.
struct Rejoin {
    x: Rig,
    log: String,
}

const ONE_GONE: &str = "1 guests disconnected to ask for a lease again";

fn new_rejoin_test<S: ToString>(wifi: &[S]) -> Rejoin {
    let x = guest_test(wifi);
    x.ap.f().kicked = 1;
    Rejoin { x, log: String::new() }
}

impl Rejoin {
    fn run<T>(&mut self, f: impl FnOnce(&mut Rig) -> T) -> T {
        let (t, log) = log::capture(|| f(&mut self.x));
        self.log += &log;
        t
    }
    fn sync(&mut self) {
        self.run(Rig::sync);
    }
    fn track(&mut self) {
        self.run(Rig::track);
    }
    fn follow(&mut self, d: Dur) {
        self.run(|x| x.follow(d));
    }
    fn before(&mut self, ops: &[Op]) {
        self.run(|x| x.before(ops));
    }
    /// The main loop.
    fn wait(&mut self, d: Dur) {
        let end = clock::now() + d;
        while clock::now().before(end) {
            clock::sleep(SECOND);
            self.run(Rig::tick);
        }
    }
    /// A sync that clears the bindings.
    fn clearing(&mut self) {
        self.x.ap.f().clears = true;
        self.sync();
        self.x.ap.f().clears = false;
    }
    #[track_caller]
    fn logged(&mut self, what: &str, want: &[&str]) {
        let log = std::mem::take(&mut self.log);
        let got: Vec<&str> =
            log.lines().filter_map(|l| Some(l.split_once("The DHCP bindings were cleared, ")?.1)).collect();
        assert_eq!(got, want, "{what}: logged");
    }
    #[track_caller]
    fn want_kicks(&self, what: &str, want: &[&str]) {
        self.x.ap.want_kicks(what, want);
    }
    fn wifi<S: ToString>(&self, wifi: &[S]) {
        self.x.wifi(wifi);
    }
    fn hostapd(&self, kicked: usize, e: Option<Error>) {
        let mut f = self.x.ap.f();
        f.kicked = kicked;
        f.kick_err = e;
    }
}

/// Guests are disconnected when their bindings were cleared and netifd has
/// had the same names for a while, and only then.
#[test]
fn rejoin() {
    let mut x = new_rejoin_test(&["a Home phy0-ap0", "g Guests phy0-ap1"]);
    x.clearing();
    x.wait(GUEST_CALM - SECOND);
    x.want_kicks("the first rules, too soon", &[]);
    x.wait(SECOND * 3);
    x.want_kicks("the first rules", &["phy0-ap1 Guests"]);
    x.logged("the first rules", &[ONE_GONE]);
    x.sync();
    x.wait(MINUTE * 5);
    x.want_kicks("an identical sync", &[]);
    x.logged("an identical sync", &[]);
    assert!(x.x.rejoin.is_empty());
    x.hostapd(1, Some(err!("no ubus")));
    x.clearing();
    x.wait(MINUTE * 5);
    x.want_kicks("a failure is not tried again", &["phy0-ap1 Guests"]);
    x.logged("a failure", &[&format!("{ONE_GONE} (phy0-ap1: no ubus)")]);
}

/// The order of events that was seen on hardware: The ordinary WLAN ahead of the
/// guest WLAN is paused. Its interface is there without rules when both names
/// get them, so the bindings are cleared before the apply.
#[test]
fn rename() {
    let mut x = new_rejoin_test(&["a Home phy0-ap0", "b Office phy0-ap1", "g Guests phy0-ap2"]);
    x.sync();
    x.wait(MINUTE);
    x.x.ap.f().calls.clear();
    x.x.ap.f().clears = true;
    x.log.clear();
    x.before(&[set_op("b.disabled", "1")]);
    x.x.ap.f().clears = false;
    x.x.ap.want("before the apply", &["load phy0-ap1 phy0-ap2"]);
    x.wifi(&["a Home phy0-ap0", "b Office off:phy0-ap1", "g Guests phy0-ap2"]);
    x.follow(SECOND * 3);
    x.want_kicks("before the reload", &[]);
    // netifd has the new name. The kernel can still have the old one
    x.wifi(&["a Home phy0-ap0", "b Office off", "g Guests phy0-ap1"]);
    x.follow(GUEST_CALM);
    x.x.ap.want("the old name is kept", &[]);
    assert!(x.x.guests.contains(&"phy0-ap2".into()), "rules on {:?}", x.x.guests);
    x.follow(SECOND);
    x.x.ap.want("5 s after netifd settled", &["names phy0-ap1"]);
    x.follow(SECOND * 11);
    x.want_kicks("while the apply is checked", &[]);
    x.x.applied();
    x.sync();
    x.want_kicks("after the apply", &["phy0-ap1 Guests"]);
    x.sync();
    x.wait(MINUTE * 5);
    x.want_kicks("later", &[]);
    let names = x.log.matches("GUEST: The rules name [phy0-ap1] now, before [phy0-ap1 phy0-ap2]").count();
    assert_eq!(names, 1, "the change of names in the log:\n{}", x.log);
    x.logged("rename", &[ONE_GONE]);

    // The other direction clears nothing
    x.before(&[set_op("b.disabled", "0")]);
    x.wifi(&["a Home phy0-ap0", "b Office phy0-ap1", "g Guests phy0-ap2"]);
    x.follow(SECOND * 20);
    x.x.applied();
    x.sync();
    x.wait(MINUTE * 5);
    x.want_kicks("the other direction", &[]);
    x.logged("the other direction", &[]);
}

/// A name that nobody foresaw had no rules: set_guest_ifs empties the learned
/// sets. Two clearings before the guests are disconnected are one.
#[test]
fn merged() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.wait(MINUTE);
    x.x.ap.f().calls.clear();
    x.clearing();
    x.want_kicks("names that are old", &["phy0-ap0 Guests"]);
    x.wifi(&["g Guests guest0"]);
    x.x.next_look = Time::ZERO;
    x.wait(SECOND * 3);
    x.clearing();
    let load = "load guest0 phy0-ap0";
    x.x.ap.want("a new name", &["load phy0-ap0", "forget, names guest0 phy0-ap0", load, load, load]);
    x.wait(MINUTE * 5);
    x.want_kicks("a name that nobody foresaw", &["guest0 Guests"]);
}

/// netifd never gets to what UCI says: The guests are disconnected at the end
/// of the wait.
#[test]
fn never_settled() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0", "b Home -"]);
    x.clearing();
    x.wait(GUEST_SETTLE - SECOND * 2);
    x.want_kicks("before the bound", &[]);
    x.wait(SECOND * 4);
    x.want_kicks("at the bound", &["phy0-ap0 Guests"]);
    x.wait(MINUTE * 5);
    x.want_kicks("later", &[]);
}

/// netifd goes back and forth: The time without a change starts over.
#[test]
fn interrupted() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
    x.clearing();
    clock::sleep(SECOND * 3);
    x.wifi(&["g Guests -"]);
    x.track();
    clock::sleep(SECOND);
    x.wifi(&["g Guests phy0-ap0"]);
    x.track();
    clock::sleep(GUEST_CALM - SECOND);
    x.track();
    x.want_kicks("4 s without a change", &[]);
    clock::sleep(SECOND);
    x.track();
    x.want_kicks("5 s without a change", &["phy0-ap0 Guests"]);
}

/// netifd reports another name, or a WLAN that starts, long after all was
/// settled and without an apply. The wait begins then.
#[test]
fn later() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
    x.sync();
    x.wait(MINUTE);
    x.wifi(&["b Home phy0-ap0", "g Guests phy0-ap1"]);
    x.clearing();
    clock::sleep(GUEST_CALM - SECOND);
    x.track();
    x.want_kicks("4 s after another name", &[]);
    assert!(x.x.guests.contains(&"phy0-ap0".into()), "the old name is gone: {:?}", x.x.guests);
    x.wait(SECOND * 3);
    x.want_kicks("5 s after another name", &["phy0-ap1 Guests"]);
    x.wait(MINUTE);
    x.wifi(&["b Home phy0-ap0", "g Guests phy0-ap1", "c Office -"]);
    x.clearing();
    x.wait(GUEST_SETTLE - SECOND * 2);
    x.want_kicks("a WLAN starts", &[]);
    x.wait(SECOND * 4);
    x.want_kicks("it never comes up", &["phy0-ap1 Guests"]);
}

/// The bound counts from the reload, whatever netifd reports after it.
#[test]
fn settle_bound() {
    let mut x = new_rejoin_test(&["b Home phy0-ap0", "g Guests phy0-ap1"]);
    x.sync();
    x.x.reloading();
    let by = x.x.settle_by;
    x.wifi(&["b Home -", "g Guests phy0-ap0"]);
    x.follow(SECOND * 20);
    assert_eq!(x.x.settle_by, by);
}

/// What bounds the memory, and what a clearing keeps of an earlier one.
#[test]
fn owed() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0", "b Home -"]);
    x.clearing();
    let until = x.x.rejoin[0].until;
    clock::sleep(SECOND);
    x.x.applied();
    assert_eq!(x.x.rejoin[0].until, until, "a sync without an apply gives more time");
    x.x.on_air.clear();
    x.x.starting.clear();
    x.x.owe();
    let o = &x.x.rejoin;
    assert!(
        o.len() == 1 && o[0].vap.ssid == "Guests" && o[0].until.after(until),
        "a guest WLAN that is gone for a moment is forgotten"
    );
    // Without the gateway there is nothing to hurry for
    x.x.ap.f().set_err = Some(Error::mark(ERR_GUEST_GATEWAY));
    x.wifi(&["g Guests phy0-ap0"]);
    x.sync();
    x.wait(MINUTE);
    assert_eq!(x.x.every(), GUEST_EVERY, "without the gateway");
    assert!(!x.x.rejoin.is_empty());
}

/// The apply fails and is rolled back. The guests are disconnected once, on the
/// name that they have in the end.
#[test]
fn rolled_back() {
    let old = ["b Office phy0-ap0", "g Guests phy0-ap1"];
    let mut x = new_rejoin_test(&old);
    x.sync();
    x.wait(MINUTE);
    let names = x.x.guests.clone();
    x.x.ap.f().clears = true;
    x.before(&[set_op("b.disabled", "1")]);
    x.x.ap.f().clears = false;
    let names = union(&names, &x.x.guests);
    x.wifi(&["b Office off", "g Guests phy0-ap0"]);
    x.follow(SECOND * 50);
    x.run(|x| x.restore(&names));
    x.wifi(&old);
    x.x.reloading();
    x.follow(SECOND * 3);
    x.x.applied();
    x.sync();
    x.want_kicks("the names are not settled", &[]);
    x.wait(MINUTE * 5);
    x.want_kicks("rolled back", &["phy0-ap1 Guests"]);
    assert_eq!(x.x.guests, ["phy0-ap1"]);
}

/// A radar check takes longer than GUEST_REJOIN. That counts from the end of the
/// apply.
#[test]
fn after_radar_check() {
    let mut x = new_rejoin_test(&["b Office phy0-ap0", "g Guests phy0-ap1"]);
    x.sync();
    x.wait(MINUTE);
    x.x.ap.f().clears = true;
    x.before(&[set_op("b.disabled", "1")]);
    x.x.ap.f().clears = false;
    x.wifi(&["b Office off", "g Guests phy0-ap0"]);
    x.hostapd(0, Some(Error::mark(ERR_GUEST_NOT_SERVED)));
    x.follow(GUEST_REJOIN + SECOND * 30);
    x.want_kicks("during the apply", &[]);
    x.x.applied();
    x.sync();
    x.wait(GUEST_REJOIN - SECOND * 10);
    x.x.ap.f().kicks.clear();
    x.logged("hostapd is not ready", &[]);
    x.hostapd(1, None);
    x.wait(SECOND * 3);
    x.want_kicks("hostapd is ready", &["phy0-ap0 Guests"]);
    x.logged("hostapd is ready", &[ONE_GONE]);
}

/// hostapd registers later than netifd reports the name, or still has the
/// ordinary WLAN there. That is no answer until GUEST_REJOIN, then one line.
#[test]
fn hostapd_late() {
    for why in [ERR_GUEST_NOT_SERVED, ERR_GUEST_OTHER_SSID] {
        let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
        x.hostapd(0, Some(Error::mark(why)));
        x.clearing();
        x.wait(SECOND * 20);
        assert!(x.x.ap.f().kicks.len() >= 5, "{why}: tried {} times", x.x.ap.f().kicks.len());
        x.x.ap.f().kicks.clear();
        x.hostapd(1, None);
        x.wait(MINUTE);
        x.want_kicks("ready", &["phy0-ap0 Guests"]);
        x.logged("ready", &[ONE_GONE]);

        x.hostapd(0, Some(Error::mark(why)));
        x.clearing();
        x.wait(GUEST_REJOIN + SECOND * 10);
        x.logged("never ready", &[&format!("nobody was disconnected (phy0-ap0: {why})")]);
        x.x.ap.f().kicks.clear();
        x.wait(MINUTE);
        x.want_kicks("given up", &[]);
    }
}

/// When nobody was disconnected the log says why.
#[test]
fn nobody() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
    x.hostapd(0, Some(Error::mark(openwrt::ERR_GUEST_NONE)));
    x.clearing();
    x.wait(MINUTE);
    x.want_kicks("no stations", &["phy0-ap0 Guests"]);
    x.logged("no stations", &["nobody was disconnected (phy0-ap0: no stations)"]);
}

/// Without the gateway guests get no lease, so they are disconnected when it is
/// there. When the rules did not load it is the next load that does.
#[test]
fn waits() {
    for fail in [Error::mark(ERR_GUEST_GATEWAY), err!("nft: busy"), Error::mark(ERR_GUEST_OPEN)] {
        let what = fail.to_string();
        let mut x = new_rejoin_test(&["g Guests phy0-ap0"]);
        x.clearing();
        x.x.ap.f().set_err = Some(fail);
        x.sync();
        x.wait(GUEST_REJOIN + MINUTE);
        x.want_kicks(&what, &[]);
        x.logged(&what, &[]);
        x.x.ap.f().set_err = None;
        x.sync();
        x.wait(MINUTE);
        x.want_kicks(&format!("loaded after: {what}"), &["phy0-ap0 Guests"]);
    }
}

/// A guest WLAN that has no interface name when the bindings are cleared has its
/// guests disconnected when it gets one, once and not much later.
#[test]
fn starting() {
    const NAMED: &str = "g Guests phy0-ap0";
    let gone = r#"nobody was disconnected ("Guests": off or gone)"#;
    let late = r#"nobody was disconnected ("Guests": no interface name in time)"#;
    for (name, wait, wifi, kick, log) in [
        ("named soon", SECOND * 10, NAMED, true, ONE_GONE),
        ("named just in time", GUEST_REJOIN - SECOND * 10, NAMED, true, ONE_GONE),
        ("named too late", GUEST_REJOIN + SECOND * 4, NAMED, false, late),
        ("switched off meanwhile", SECOND, "g Guests off", false, gone),
        ("gone meanwhile", SECOND, "g Home -", false, gone),
        ("an ordinary WLAN gets the name", SECOND, "g Home phy0-ap0", false, gone),
    ] {
        let mut x = new_rejoin_test(&["g Guests -"]);
        x.clearing();
        x.wait(wait);
        x.want_kicks(&format!("{name}: no name yet"), &[]);
        x.wifi(&[wifi]);
        x.wait(MINUTE);
        x.want_kicks(name, if kick { &["phy0-ap0 Guests"] } else { &[] });
        x.logged(name, &[log]);
    }
}

/// Of two guest WLANs one has no name yet. Each is disconnected once.
#[test]
fn each() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0", "h Visitors -"]);
    x.x.known = vec![VAP { ssid: "Visitors".into(), device: "radio0".into(), guest: true, scheduled: false }];
    x.clearing();
    x.wait(GUEST_SETTLE + SECOND * 5);
    x.want_kicks("the one with a name", &["phy0-ap0 Guests"]);
    x.wifi(&["g Guests phy0-ap0", "h Visitors phy0-ap1"]);
    x.wait(MINUTE);
    x.want_kicks("the other one", &["phy0-ap1 Visitors"]);
}

/// Two interfaces of one WLAN, and hostapd has one of them late. The first is
/// not disconnected again.
#[test]
fn two_interfaces() {
    let mut x = new_rejoin_test(&["g Guests phy0-ap0", "h Guests phy0-ap1"]);
    x.clearing();
    for o in &mut x.x.rejoin {
        o.done = strings(&["phy0-ap0"]);
    }
    x.wait(MINUTE);
    x.want_kicks("the late one", &["phy0-ap1 Guests"]);
}

/// Without guest WLANs nothing of an earlier reading is left.
#[test]
fn none() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    let v = VAP { ssid: "Guests".into(), device: "radio0".into(), ..VAP::default() };
    x.on_air.insert("phy0-ap0".into(), v.clone());
    x.starting = vec![v];
    let Rig { d, .. } = &mut x;
    d.guests.names(&d.core, &Cfg::new()).unwrap();
    assert!(x.on_air.is_empty() && x.starting.is_empty());
}

/// Every way out of sync_ap ends the apply, also the first ones.
#[test]
fn applied_always() {
    let mut x = guest_test(&["g Guests phy0-ap0"]);
    x.before(&[]);
    assert!(x.applying, "before does not begin an apply");
    std::fs::remove_file(x.d.core.cfg_path()).unwrap();
    let ap = openwrt::Client::func(|_, _| Err(base::exec::Failed::new(err!("no AP"))));
    x.d.sync_ap(&ap);
    assert!(!x.applying, "sync_ap failed and the apply goes on");
}
