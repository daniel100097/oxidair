// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::actions::{acl_action, block_action, UNBLOCK_ACTION};
use crate::testing::{run, sh, TempDir};
use std::os::unix::net::UnixListener;
use std::process::Command;
use translate::Features;

fn strings(l: &[&str]) -> Vec<String> {
    l.iter().map(ToString::to_string).collect()
}
fn acl(section: &str, policy: Policy, macs: &[&str]) -> ACL {
    ACL { section: section.into(), policy, macs: strings(macs) }
}

#[test]
fn which_plans_are_live() {
    const M1: &str = "02:00:00:00:00:01";
    const M3: &str = "02:00:00:00:00:03";
    let acls =
        [acl("s1", Policy::Deny, &[M1]), acl("s2", Policy::None, &[]), acl("s3", Policy::Allow, &[M3])];
    let set = |sec: &str, opt: &str, v: &str, old: &str| Op::set(format!("wireless.{sec}.{opt}"), v, old);
    let del = |sec: &str, opt: &str, old: &str| Op::del(format!("wireless.{sec}.{opt}"), old);
    let list = |sec: &str, mac: &str| Op::list(format!("wireless.{sec}.maclist"), strings(&[mac]), "");
    let check = |name: &str, ops: &[Op], acls: &[ACL], want: Option<&[&str]>| {
        let got = live_acl(ops, acls).map(|l| l.into_iter().map(|a| a.section).collect::<Vec<_>>());
        assert_eq!(got, want.map(strings), "{name}");
    };
    let live = |name: &str, ops: &[Op], want: &[&str]| check(name, ops, &acls, Some(want));
    let not = |name: &str, ops: &[Op]| check(name, ops, &acls, None);
    live("lock added (none to deny)", &[set("s1", "macfilter", "deny", ""), list("s1", M1)], &["s1"]);
    live("lock removed (deny to none)", &[del("s2", "macfilter", "deny"), del("s2", "maclist", M1)], &["s2"]);
    live("deny list edited", &[list("s1", M1)], &["s1"]);
    live("allow list edited", &[list("s3", M3)], &["s3"]);
    live("two sections, in acls order", &[list("s3", M3), list("s1", M1)], &["s1", "s3"]);
    not("deny to allow", &[set("s3", "macfilter", "allow", "deny"), list("s3", M3)]);
    not("none to allow", &[set("s3", "macfilter", "allow", ""), list("s3", M3)]);
    not("allow to deny", &[set("s1", "macfilter", "deny", "allow")]);
    not("plus another option", &[list("s1", M1), set("s1", "disabled", "1", "0")]);
    not("plus transmit power", &[list("s1", M1), set("radio0", "txpower", "17", "18")]);
    not("unknown section", &[list("s9", M1)]);
    not("section created", &[Op::set("wireless.s1", "wifi-iface", "")]);
    not("other package", &[Op::set("network.lan.proto", "dhcp", "")]);
    not("empty plan", &[]);
    // s3 wants no filter: for the switch from allow to none
    let ops = [del("s3", "macfilter", "allow"), del("s3", "maclist", M3)];
    check("allow to none", &ops, &[acl("s3", Policy::None, &[])], None);
}

// Anything that could reach the shell unchecked is refused. (An unknown policy
// is no value of the type.)
#[test]
fn refuses() {
    let good = acl("s1", Policy::Deny, &["02:00:00:00:00:01"]);
    let block = |a: &ACL, keep: &[&str], run: &str| {
        live_block(std::slice::from_ref(a), &strings(keep), run, "wifi reload")
    };
    assert!(block(&good, &[], "/var/run").is_ok());
    assert!(block(&acl("s1", Policy::Deny, &["02:00:00:00:00:01;reboot"]), &[], "/var/run").is_err());
    assert!(block(&good, &["$(reboot)"], "/var/run").is_err());
    assert!(block(&acl("s1;reboot", Policy::Deny, &[]), &[], "/var/run").is_err());
    for run in ["/var/run'x", "/var/run\nx"] {
        assert!(block(&good, &[], run).is_err(), "run {run:?} accepted");
    }
    // upper case is fine: hostapd and the controller agree on lower case
    let b =
        block(&acl("s1", Policy::Deny, &["02:00:00:00:00:0A"]), &["02:00:00:00:00:0B"], "/var/run").unwrap();
    assert!(b.contains("02:00:00:00:00:0a") && b.contains("02:00:00:00:00:0b"), "{b}");
}

#[test]
fn outcome() {
    let no_socket = "no hostapd control socket for phy0-ap0";
    assert_eq!(live_outcome("UOW-LIVE ok\napplied\n"), "live");
    assert_eq!(
        live_outcome(&format!("UOW-LIVE reload {no_socket}\napplied\n")),
        format!("reload: {no_socket}")
    );
    assert_eq!(live_outcome("applied\n"), "reload: no report from the live update");
}

#[test]
fn sync_result() {
    assert!(sync_outcome("UOW-LIVE ok\n").is_ok());
    assert_eq!(sync_outcome("UOW-LIVE reload x y\n").unwrap_err().to_string(), "x y");
    assert!(sync_outcome("").is_err());
}

// The translator's ops and ACLs must agree with live_acl about what is live.
#[test]
fn from_plan() {
    let base = "wireless.1.devname=wifi0ap0
wireless.1.id=x
wireless.1.status=enabled
wireless.1.ssid=t
wireless.1.parent=wifi0
wireless.1.usage=user
wireless.1.security=none
radio.1.phyname=wifi0
radio.1.mode=ng
macacl.status=enabled
macacl.1.status=enabled
macacl.1.devname=wifi0ap0
macacl.1.acl.status=enabled
";
    // with the rest of the WLAN config, so that only MAC filter ops remain
    let cur = "wireless.radio0=wifi-device
wireless.radio0.band='2g'
wireless.radio0.legacy_rates='1'
wireless.ap0=wifi-iface
wireless.ap0.device='radio0'
wireless.ap0.mode='ap'
wireless.ap0.ssid='t'
wireless.ap0.encryption='none'
wireless.ap0.network='lan'
wireless.ap0.uapsd='0'
";
    let phys = [("wifi0".to_string(), "2g".to_string())].into();
    let f = Features { phys: Some(phys), ..Features::default() };
    let one = "macacl.1.acl.1.status=enabled\nmacacl.1.acl.1.mac=02:00:00:00:00:09\n";
    let filter =
        |p: &str| format!("wireless.ap0.macfilter='{p}'\nwireless.ap0.maclist='02:00:00:00:00:09'\n");
    for (name, policy, macs, had, live) in [
        ("lock added", "deny", one, String::new(), true),
        ("lock removed", "deny", "", filter("deny"), true),
        ("none to allow", "allow", one, String::new(), false),
        ("allow to none", "deny", "", filter("allow"), false),
    ] {
        let cfg = translate::parse_cfg(&format!("{base}macacl.1.acl.policy={policy}\n{macs}"));
        let r = translate::plan(&cfg, &translate::parse_uci(&format!("{cur}{had}")), &f);
        assert!(!r.ops.is_empty(), "{name}: no change");
        assert_eq!(live_acl(&r.ops, &r.acls).is_some(), live, "{name}: ops {:?}", r.ops);
    }
}

/// Runs live_block's shell against stand-ins for ubus, jsonfilter, hostapd_cli,
/// iw and wifi, with a PATH that holds nothing else but the few tools the shell
/// needs. `run` in it stands in for /var/run, `state` holds the stand-ins'
/// state: sections, lists, calls.
struct LiveEnv {
    dir: TempDir,
    _sockets: Vec<UnixListener>,
}

/// jsonfilter: the interfaces of the section in the expression, from
/// $STATE/sections/<section>; none = exit 1 (as jsonfilter does).
const STUB_JSONFILTER: &str = r#"case "$2" in *ifname=*)
	for f in "$STATE/sections/"*; do
		case "$2" in *"ifname='$(cat "$f")'"*) echo "${f##*/}"; exit ;; esac
	done
	exit 1 ;;
esac
sec=${2#*section=\'}
sec=${sec%%\'*}
f="$STATE/sections/$sec"
[ -s "$f" ] || exit 1
cat "$f"
"#;

/// hostapd_cli -p <dir> -i <ifname> <acl> SHOW|ADD_MAC|DEL_MAC [mac], with the
/// lists in $STATE/lists/<ifname>.<acl>. With $STATE/broken-add, ADD_MAC
/// answers OK and adds nothing; with $STATE/broken-show, SHOW exits 255 without
/// output.
const STUB_HOSTAPD_CLI: &str = r#"echo "hostapd_cli $*" >> "$STATE/calls"
while [ $# -gt 0 ]; do
	case "$1" in
	-p) shift 2 ;;
	-i) ifn=$2; shift 2 ;;
	*) break ;;
	esac
done
if [ "$1" = get_config ]; then cat "$STATE/$ifn.bssid"; exit; fi
acl=$1 cmd=$2 mac=$3
f="$STATE/lists/$ifn.$acl"
touch "$f"
case "$cmd" in
SHOW) [ -e "$STATE/broken-show" ] && exit 255
	while read -r m; do [ -n "$m" ] && echo "$m VLAN_ID=0"; done < "$f" ;;
ADD_MAC) [ -e "$STATE/broken-add" ] || grep -qx "$mac" "$f" || echo "$mac" >> "$f"; echo OK ;;
DEL_MAC) grep -vx "$mac" "$f" > "$f.new"; mv "$f.new" "$f"; echo OK ;;
*) echo FAIL ;;
esac
"#;

impl LiveEnv {
    /// `running`: a UCI section and its interface (which gets a control
    /// socket), `lists`: hostapd's lists by "<ifname>.<acl>".
    fn new(with_cli: bool, running: &[(&str, &str)], lists: &[(&str, &[&str])]) -> LiveEnv {
        let dir = TempDir::new();
        for d in ["bin", "tools", "run/hostapd", "state/sections", "state/lists"] {
            dir.mkdir(d);
        }
        for tool in ["cut", "tr", "grep", "cat", "rm", "mv", "touch"] {
            let (ok, p) = run(&mut sh(&format!("command -v {tool}")), b"");
            assert!(ok, "no {tool}");
            std::os::unix::fs::symlink(p.trim(), dir.path(&format!("tools/{tool}"))).unwrap();
        }
        let stub =
            |name: &str, body: &str| dir.program(&format!("bin/{name}"), &format!("#!/bin/sh\n{body}"));
        stub("ubus", r#"if [ "$1" = list ]; then cat "$STATE/objects"; else echo '{}'; fi"#);
        stub("jsonfilter", STUB_JSONFILTER);
        stub(
            "uci",
            r#"case "$3" in
wireless.a.macfilter|wireless.a.maclist) cat "$STATE/$3" ;;
wireless.a|wireless.b) echo wifi-iface ;;
*) exit 1 ;;
esac"#,
        );
        stub("iw", "exit 0\n");
        stub("wifi", "echo \"wifi $*\" >> \"$STATE/calls\"\n");
        if with_cli {
            stub("hostapd_cli", STUB_HOSTAPD_CLI);
        }
        let mut sockets = Vec::new();
        for (n, (sec, i)) in (1..).zip(running) {
            dir.write(&format!("state/sections/{sec}"), &format!("{i}\n"));
            let addr = format!("02:00:00:00:00:{n:02x}\n");
            dir.write(&format!("state/{i}/address"), &addr);
            dir.write(&format!("state/{i}.bssid"), &format!("bssid={addr}"));
            sockets.push(UnixListener::bind(dir.path(&format!("run/hostapd/{i}"))).unwrap());
        }
        let objects: Vec<String> = running.iter().map(|(_, i)| format!("hostapd.{i}")).collect();
        dir.write("state/objects", &objects.join("\n"));
        for (k, macs) in lists {
            dir.write(&format!("state/lists/{k}"), &(macs.join("\n") + "\n"));
        }
        LiveEnv { dir, _sockets: sockets }
    }
    fn run_dir(&self) -> String {
        self.dir.path("run")
    }
    fn block(&self, acls: &[ACL], keep: &[&str]) -> (String, String) {
        self.exec(&live_block(acls, &strings(keep), &self.run_dir(), "wifi reload").unwrap())
    }
    /// Runs the block under set -e and returns its output and the calls the
    /// stand-ins recorded.
    #[track_caller]
    fn exec(&self, block: &str) -> (String, String) {
        let state = self.dir.path("state");
        let block = block
            .replace("/sys/class/net", &state)
            .replace("UOW_RUN=/var/run", &format!("UOW_RUN={}", self.run_dir()));
        let path = format!("{}:{}", self.dir.path("bin"), self.dir.path("tools"));
        // The shell itself is not on that PATH.
        let mut c = Command::new("/bin/sh");
        c.args(["-c", &format!("set -e\n{block}")]).env_clear().env("PATH", path).env("STATE", state);
        let (ok, out) = run(&mut c, b"");
        assert!(ok, "sh: {out}");
        (out, self.dir.read("state/calls").unwrap_or_default())
    }
    /// hostapd's list "<ifname>.<acl>" after the run.
    fn list(&self, key: &str) -> Vec<String> {
        let text = self.dir.read(&format!("state/lists/{key}")).unwrap_or_default();
        text.lines().filter(|l| !l.is_empty()).map(Into::into).collect()
    }
    fn policy(&self, policy: &str, macs: &[&str]) {
        self.dir.write("state/wireless.a.macfilter", &format!("{policy}\n"));
        self.dir.write("state/wireless.a.maclist", &format!("{}\n", macs.join(" ")));
        self.dir.remove("run/hostapd-ap0.maclist");
    }
}

const KEEP: &str = "02:00:00:00:00:0b"; // a blocked client
const OLD: &str = "02:00:00:00:00:0c";
const NEW: &str = "02:00:00:00:00:0d";

#[test]
fn block_deny() {
    let e = LiveEnv::new(true, &[("unifi_radio0_4", "phy0-ap2")], &[("phy0-ap2.deny_acl", &[KEEP, OLD])]);
    let (out, calls) = e.block(&[acl("unifi_radio0_4", Policy::Deny, &[NEW])], &[KEEP]);
    assert!(out.contains("UOW-LIVE ok"), "output:\n{out}\ncalls:\n{calls}");
    assert_eq!(e.list("phy0-ap2.deny_acl"), [KEEP, NEW]);
    assert!(calls.contains(&format!("deny_acl ADD_MAC {NEW}")), "{calls}");
    assert!(calls.contains(&format!("deny_acl DEL_MAC {OLD}")), "{calls}");
    assert!(!calls.contains(&format!("DEL_MAC {KEEP}")) && !calls.contains("wifi"), "{calls}");
    assert_eq!(e.dir.read("run/hostapd-phy0-ap2.maclist"), Some(format!("{NEW}\n")));
}

#[test]
fn block_allow_and_none() {
    let (a, b, c, x) = ("02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:09");
    let e = LiveEnv::new(
        true,
        &[("s1", "phy0-ap0"), ("s2", "phy1-ap0")],
        &[("phy0-ap0.accept_acl", &[a, b]), ("phy1-ap0.deny_acl", &[x])],
    );
    e.dir.write("run/hostapd-phy1-ap0.maclist", &format!("{x}\n"));
    let (out, calls) = e.block(&[acl("s1", Policy::Allow, &[b, c]), acl("s2", Policy::None, &[])], &[]);
    assert!(out.contains("UOW-LIVE ok"), "output:\n{out}\ncalls:\n{calls}");
    assert_eq!(e.list("phy0-ap0.accept_acl"), [b, c]);
    assert_eq!(e.list("phy1-ap0.deny_acl"), [""; 0]);
    assert_eq!(e.dir.read("run/hostapd-phy0-ap0.maclist"), Some(format!("{b}\n{c}\n")));
    assert!(!e.dir.exists("run/hostapd-phy1-ap0.maclist"), "maclist file of the unfiltered WLAN still there");
}

// A WLAN that is not running is left to hostapd's next start.
#[test]
fn block_not_running() {
    let e = LiveEnv::new(true, &[], &[]);
    let (out, calls) = e.block(&[acl("s1", Policy::Deny, &[NEW])], &[]);
    assert!(out.contains("UOW-LIVE ok") && calls.is_empty(), "output:\n{out}\ncalls:\n{calls}");
}

#[test]
fn block_fallback() {
    let check = |name: &str, with_cli: bool, ifname: &str, prepare: &dyn Fn(&LiveEnv), reason: &str| {
        let e = LiveEnv::new(with_cli, &[("s1", ifname)], &[]);
        prepare(&e);
        let (out, calls) = e.block(&[acl("s1", Policy::Deny, &[NEW])], &[]);
        assert!(
            out.contains(&format!("UOW-LIVE reload {reason}")),
            "{name}: output:\n{out}\ncalls:\n{calls}"
        );
        assert!(calls.contains("wifi reload"), "{name}: calls:\n{calls}");
    };
    let nothing = |_: &LiveEnv| {};
    check("no hostapd_cli", false, "phy0-ap0", &nothing, "hostapd_cli is not installed");
    let no_socket = |e: &LiveEnv| e.dir.remove("run/hostapd/phy0-ap0");
    check("no control socket", true, "phy0-ap0", &no_socket, "no hostapd control socket for phy0-ap0");
    let broken = |e: &LiveEnv| e.dir.write("state/broken-add", "");
    check("adds nothing", true, "phy0-ap0", &broken, &format!("{NEW} missing from deny_acl on phy0-ap0"));
    check("bad interface name", true, "phy0;ap0", &nothing, "bad interface name for s1");
    check("name too long", true, "phy0-ap0-toolong", &nothing, "bad interface name for s1");
    check("glob in name", true, "phy*", &nothing, "bad interface name for s1");
    let no_write = |e: &LiveEnv| e.dir.mkdir("run/hostapd-phy0-ap0.maclist");
    check("cannot write maclist", true, "phy0-ap0", &no_write, "cannot write");
}

#[test]
fn block_show_fails() {
    let e = LiveEnv::new(true, &[("s1", "phy0-ap0")], &[("phy0-ap0.deny_acl", &[OLD])]);
    e.dir.write("state/broken-show", "");
    let (out, calls) = e.block(&[acl("s1", Policy::None, &[])], &[]);
    assert!(out.contains("UOW-LIVE reload deny_acl SHOW failed on phy0-ap0"), "{out}");
    assert!(calls.contains("wifi reload"), "{calls}");
}

// hostapd's control replies hold 4096 bytes: a longer list cannot be read
// back whole, so it is not changed live.
#[test]
fn block_long_list() {
    let macs: Vec<String> = (0..150).map(|i| format!("02:00:00:00:00:{i:02x}")).collect();
    let macs: Vec<&str> = macs.iter().map(String::as_str).collect();
    let e = LiveEnv::new(true, &[("s1", "phy0-ap0")], &[("phy0-ap0.deny_acl", &macs)]);
    let (out, calls) = e.block(&[acl("s1", Policy::Deny, &macs)], &[]);
    let why = "UOW-LIVE reload deny_acl list too long for hostapd_cli SHOW on phy0-ap0";
    assert!(out.contains(why) && calls.contains("wifi reload"), "output:\n{out}\ncalls:\n{calls}");
}

#[test]
fn block_no_jsonfilter() {
    let e = LiveEnv::new(true, &[("s1", "phy0-ap0")], &[]);
    e.dir.remove("bin/jsonfilter");
    let (out, calls) = e.block(&[acl("s1", Policy::Deny, &[NEW])], &[]);
    assert!(out.contains("UOW-LIVE reload jsonfilter is not installed"), "{out}");
    assert!(calls.contains("wifi reload"), "{calls}");
}

// sync_script brings the lists in line without any reload.
#[test]
fn sync() {
    let acls = [acl("s1", Policy::Deny, &[NEW])];
    let e = LiveEnv::new(true, &[("s1", "phy0-ap0")], &[("phy0-ap0.deny_acl", &[KEEP, OLD])]);
    let (out, calls) = e.exec(&sync_script(&acls, &strings(&[KEEP]), &e.run_dir()).unwrap());
    assert!(out.contains("UOW-LIVE ok") && !calls.contains("wifi"), "output:\n{out}\ncalls:\n{calls}");
    let mut got = e.list("phy0-ap0.deny_acl");
    got.sort();
    assert_eq!(got, [KEEP, NEW]);

    let e = LiveEnv::new(false, &[("s1", "phy0-ap0")], &[]);
    let (out, calls) = e.exec(&sync_script(&acls, &[], &e.run_dir()).unwrap());
    assert!(out.contains("UOW-LIVE reload hostapd_cli is not installed"), "{out}");
    assert!(!calls.contains("wifi"), "{calls}");
}

#[test]
fn renamed_bss() {
    let e = LiveEnv::new(true, &[("a", "ap0"), ("b", "ap1")], &[]);
    for (i, other) in [("ap0", "ap1"), ("ap1", "ap0")] {
        let addr = e.dir.read(&format!("state/{other}/address")).unwrap();
        e.dir.write(&format!("state/{i}.bssid"), &format!("bssid={addr}"));
    }
    let s = sync_script(&[acl("a", Policy::Deny, &[NEW])], &[], &e.run_dir()).unwrap();
    sync_outcome(&e.exec(&s).0).unwrap();
    let check = |first: &[&str], second: &[&str]| {
        assert_eq!((e.list("ap0.deny_acl"), e.list("ap1.deny_acl")), (strings(first), strings(second)));
    };
    check(&[], &[NEW]);
    e.policy("deny", &[NEW]);
    for action in [block_action().as_str(), UNBLOCK_ACTION] {
        assert!(acl_action(&strings(&["$(reboot)"]), action).is_err(), "bad MAC");
    }
    e.exec(&acl_action(&strings(&[NEW]), &block_action()).unwrap());
    check(&[NEW], &[NEW]);
    e.exec(&acl_action(&strings(&[NEW]), UNBLOCK_ACTION).unwrap());
    check(&[], &[NEW]);
}

#[test]
fn block_allow() {
    let e = LiveEnv::new(true, &[("a", "ap0")], &[("ap0.accept_acl", &[KEEP, OLD])]);
    let check = |accept: &[&str], deny: &[&str]| {
        assert_eq!((e.list("ap0.accept_acl"), e.list("ap0.deny_acl")), (strings(accept), strings(deny)));
    };
    e.exec(&acl_action(&strings(&[KEEP]), &block_action()).unwrap());
    check(&[OLD], &[KEEP]);
    let acls = [acl("a", Policy::Allow, &[NEW, KEEP])];
    e.exec(&sync_script(&acls, &strings(&[KEEP]), &e.run_dir()).unwrap());
    check(&[NEW], &[KEEP]);
    e.policy("allow", &[NEW, KEEP]);
    e.exec(&acl_action(&strings(&[KEEP, OLD]), UNBLOCK_ACTION).unwrap());
    check(&[NEW, KEEP], &[]);
}

/// An apply runs with `umask 077`. hostapd is not root: It could not read its
/// list at its next start, and the radio would stay off.
#[test]
fn hostapd_can_read_its_list() {
    use std::os::unix::fs::PermissionsExt;
    const LIST: &str = "run/hostapd-phy0-ap0.maclist";
    for before in [None, Some(0o600), Some(0o644)] {
        let e = LiveEnv::new(true, &[("s1", "phy0-ap0")], &[("phy0-ap0.deny_acl", &[OLD])]);
        if let Some(mode) = before {
            e.dir.write(LIST, OLD);
            std::fs::set_permissions(e.dir.path(LIST), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let b = live_block(&[acl("s1", Policy::Deny, &[NEW])], &[], &e.run_dir(), "wifi reload").unwrap();
        let (out, calls) = e.exec(&format!("umask 077\n{b}"));
        assert!(out.contains("UOW-LIVE ok"), "output:\n{out}\ncalls:\n{calls}");
        assert_eq!(e.dir.read(LIST), Some(format!("{NEW}\n")));
        let mode = std::fs::metadata(e.dir.path(LIST)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "before {before:?}");
    }
}
