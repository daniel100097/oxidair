// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::collect::Radio;
use crate::testing::{run, sh, syntax, TempDir};
use std::os::unix::net::UnixDatagram;
use std::sync::mpsc;

const MINUTE: Dur = Dur::secs(60);

fn set(key: &str, value: &str) -> Op {
    Op::set(key, value, "")
}
fn script(ops: &[Op], id: &str) -> String {
    apply_script(ops, MINUTE, id).unwrap().1
}
/// The rollback in an apply script, and what comes after it.
fn split_timer(sc: &str) -> (&str, &str) {
    let (_, rest) = sc.split_once("<<'RB'\n").unwrap();
    rest.split_once("\nRB\n").unwrap()
}
fn wifi_health(out: &str) -> Health {
    wifi_health_with_fallback(out.as_bytes(), None, &BTreeMap::new(), &[])
}
#[track_caller]
fn judged(name: &str, h: &Health, state: HealthState, why: &str) {
    assert!(h.state == state && h.why.contains(why), "{name}: {h:?}, want {state:?} with {why:?}");
}

#[test]
fn batch_quoting() {
    let b = uci_batch(&[
        set("wireless.ap0.dtim_period", "1"),
        set("wireless.ap0.key", "it's \"x\"\\y").secret(),
        Op::del("wireless.radio0.txpower", ""),
    ])
    .unwrap();
    let want = "set wireless.ap0.dtim_period='1'\nset wireless.ap0.key=\"it's \\\"x\\\"\\\\y\"\ndelete wireless.radio0.txpower\n";
    assert_eq!(b, want);
    assert!(uci_batch(&[set("k", "a\nb")]).is_err(), "newline accepted");
}

#[test]
fn batch_list() {
    let list = |v: &[&str]| Op::list("system.ntp.server", v.iter().map(ToString::to_string).collect(), "");
    assert_eq!(
        uci_batch(&[list(&["a.pool", "b.pool"])]).unwrap(),
        "delete system.ntp.server\nadd_list system.ntp.server='a.pool'\nadd_list system.ntp.server='b.pool'\n"
    );
    assert!(uci_batch(&[list(&["a", "b\0"])]).is_err());
}

#[test]
fn status_ok() {
    let h = wifi_health(
        r#"{"radio0":{"up":true,"disabled":false,"interfaces":[{}]},"radio2":{"up":false,"disabled":true,"interfaces":[]}}"#,
    );
    judged("healthy", &h, HealthState::Ok, "2 radios ok");
    let h = wifi_health(r#"{"radio0":{"up":false,"disabled":false,"interfaces":[{}]}}"#);
    judged("down radio", &h, HealthState::Broken, "radio0");
    // a disabled device: radios without networks
    let h = wifi_health(r#"{"radio0":{"up":false,"disabled":false,"interfaces":[]}}"#);
    judged("radio without networks", &h, HealthState::Ok, "");
    // null is nothing
    judged(
        "null",
        &wifi_health(r#"{"radio0":{"up":null,"interfaces":null}}"#),
        HealthState::Ok,
        "1 radios ok",
    );
    // an SSID that is no text, and half of an escaped character
    let odd = [
        br#"{"radio0":{"up":true,"interfaces":[{"ifname":"a","config":{"mode":"ap","ssid":""#.as_slice(),
        b"\xff",
        br#"\ud800"}}]}}"#,
    ]
    .concat();
    judged(
        "odd SSID",
        &wifi_health_with_fallback(&odd, None, &BTreeMap::new(), &[]),
        HealthState::Ok,
        "1 radios",
    );
    judged("nothing", &wifi_health(""), HealthState::Broken, "wireless status: unexpected end of JSON input");
    judged("no JSON", &wifi_health("x"), HealthState::Broken, "wireless status: ");
    // netifd of OpenWrt 24.10
    let twice = r#"{"radio0":{"up":true,"interfaces":[{"section":"ap0","ifname":"phy0-ap0","config":{"mode":"ap","ssid":"Example","uapsd":false,"mode":"ap"}}]}}"#;
    judged("mode twice", &wifi_health(twice), HealthState::Ok, "1 radios");
}

#[test]
fn script_rollback() {
    let (_, sc) = apply_script(&[set("wireless.radio0.txpower", "20")], MINUTE * 5, "ID1").unwrap();
    let (rb, _) = split_timer(&sc);
    let moved = rb.find("mv \"$pending\" \"$active\"").unwrap();
    let restored = rb.find("replace_file /etc/config/$p.pre-unifi-$id \"$dest\"").unwrap();
    assert!(moved < restored && rb.matches("rm -f /etc/config/*.pre-unifi-ID1").count() == 1, "{rb}");
    assert!(sc.contains("\nsleep 300\n"), "{sc}");
    assert!(!sc.contains("%!"), "format error:\n{sc}");
    // the timer starts with or without setsid (BusyBox may lack the applet)
    let without =
        r#"(trap "" HUP; exec sh /var/run/oxidair/rollback-ID1.sh) 9>&- </dev/null >/dev/null 2>&1 &"#;
    assert!(sc.contains("command -v setsid") && sc.contains(without), "{sc}");
}

// With no scan interface, iw fails (ENODEV, exit 237); under set -e that
// must not end the apply before the Wi-Fi reload.
#[test]
fn script_no_scan_iface() {
    let sc = script(&[set("wireless.radio0.channel", "36")], "ID3");
    let del = format!("iw dev {SCAN_IFACE} del");
    let line = sc.lines().rfind(|l| l.contains(&del) && l.contains("wifi reload")).expect("no reload line");
    let (ok, out) =
        run(&mut sh(&format!("set -e; iw() {{ return 237; }}; wifi() {{ echo reloaded; }}; {line}")), b"");
    assert!(ok && out.trim() == "reloaded", "{line:?}: {out}");
}

// A wpad built without WNM still holds strings like "bss_transition_request";
// only a config key of its own means hostapd takes bss_transition.
#[test]
fn feature_11v() {
    for (body, want) in [
        ("#!/bin/sh\nexit 1\n# bss_transition_request\n", false),
        ("#!/bin/sh\nexit 1\nbss_transition\n", true),
    ] {
        let dir = TempDir::new();
        dir.program("hostapd", body);
        let path = format!("{}:{}", dir.path(""), std::env::var("PATH").unwrap());
        let (ok, out) = run(sh(&feature_script()).env("PATH", path), b"");
        assert!(ok, "{out}");
        assert_eq!(out.contains("11v"), want, "{body:?}");
    }
}

/// Each name that is asked for is looked up in the one reading of hostapd, and
/// none is found when it is not there.
#[test]
fn features_of_one_reading() {
    let script = feature_script();
    let asked: BTreeSet<&str> =
        script.split("has ").skip(1).filter_map(|s| s.split_whitespace().next()).collect();
    assert_eq!(asked.len(), 9, "{asked:?}");
    let print = |body: &str| {
        let dir = TempDir::new();
        dir.program("hostapd", body);
        let path = format!("{}:{}", dir.path(""), std::env::var("PATH").unwrap());
        let (ok, out) = run(sh(&feature_script()).env("PATH", path), b"");
        assert!(ok, "{out}");
        out
    };
    let all = asked.iter().fold("#!/bin/sh\nexit 1\n".to_string(), |s, n| format!("{s}x{n}=%d\0"));
    let out = print(&all);
    for feature in ["radius", "tdls", "pmksa", "dynamic-vlan", "11k"] {
        assert!(out.lines().any(|l| l == feature), "{feature}: {out}");
    }
    let out = print("#!/bin/sh\nexit 1\n");
    assert!(!["radius", "tdls", "pmksa", "dynamic-vlan", "11k"].iter().any(|f| out.contains(f)), "{out}");
}

#[test]
fn script_syntax() {
    let sc = script(
        &[
            set("wireless.radio0.txpower", "20"),
            set("network.lan.proto", "dhcp"),
            set("system.@system[0].timezone", "EST5EDT,M3.2.0,M11.1.0"),
        ],
        "ID2",
    );
    syntax(&sc);
    syntax(split_timer(&sc).0);
    syntax(&rollback_now_script("ID2", false));
    syntax(&rollback_now_script("ID2", true));
}

#[test]
fn script_network_reloads_wifi_after_netifd() {
    // Network-only change (e.g. br-lan -> br-lan.1 vlan_filtering transition):
    // wifi reload must run inside the detached subshell after /etc/init.d/network reload
    // settles so default-network AP interfaces re-attach to br-lan.
    let device = || set("network.lan.device", "br-lan.1");
    let sc = script(&[set("network.d.vlan_filtering", "1"), device()], "NET1");
    let (rb, main) = split_timer(&sc);
    let detached = |wifi: &str| {
        format!("(trap \"\" HUP; set +e; sleep 1; /etc/init.d/network reload; sleep 3; {wifi}) </dev/null >/dev/null 2>&1 &")
    };
    assert!(main.contains(&detached(&wifi_reload())), "{main}");
    let restart = format!("iw dev {SCAN_IFACE} del 2>/dev/null || true; wifi");
    assert!(rb.contains(&detached(&restart)), "{rb}");

    // Both wireless and network changed: must NOT run wifi reload before network reload.
    let sc = script(&[set("wireless.ap0.ssid", "home"), device()], "NET2");
    let (rb, main) = split_timer(&sc);
    let after = |text: &str, wifi: &str| {
        text.matches(wifi).count() == 1 && text.find(wifi) > text.find("/etc/init.d/network reload")
    };
    assert!(after(main, "wifi reload"), "{main}");
    assert!(after(rb, "; wifi)"), "{rb}");

    // Plain network-only change (e.g. IP address or DNS): must NOT reload Wi-Fi.
    let dns = Op::list("network.lan.dns", vec!["192.0.2.1".into()], "");
    let sc = script(&[set("network.lan.ipaddr", "192.0.2.20"), dns], "NET0");
    let (rb, main) = split_timer(&sc);
    assert!(!main.contains("wifi") && !rb.replace("wifi-iface", "").contains("wifi"), "{sc}");
    assert!(main.contains("(sleep 1; /etc/init.d/network reload) </dev/null >/dev/null 2>&1 &"), "{main}");

    // rollback_now must also wait for network reload before restarting wifi when network was backed up.
    let now = rollback_now_script("NET3", false);
    assert!(now.replace(WIFI_OUT_OF_MANAGEMENT, "").contains(&detached("wifi")), "{now}");
}

// network.lan moves to another bridge: The Wi-Fi leaves the old one before the
// network reload and comes back after it, on each way.
#[test]
fn wifi_out_of_a_moving_bridge() {
    let to = || [set("network.lan.device", translate::MGMT_BRIDGE), set("wireless.ap0.network", "uowlan")];
    let add = || Op::add(translate::MGMT_DEVICE, "device");
    let port = || Op::list(format!("{}.ports", translate::MGMT_DEVICE), vec!["eth0.30".into()], "eth0.20");
    let gone = || Op::del(translate::MGMT_DEVICE, "device");
    let order = |text: &str| {
        let steps = ["wifi down; sleep 2; ", "/etc/init.d/network reload; sleep 3; ", "|| true; wifi)"];
        let at: Vec<_> = steps.iter().map(|s| text.find(s)).collect();
        assert!(at.iter().all(Option::is_some) && at.is_sorted(), "{at:?}: {text}");
        assert!(!text.contains("wifi reload"), "{text}");
    };
    let [a, b] = to();
    for ops in [vec![a, b, add()], vec![port()], vec![gone()]] {
        let sc = script(&ops, "MOVE");
        let (timer, main) = split_timer(&sc);
        order(main);
        order(timer);
    }
    let sc = script(&[port()], "MOVE");
    assert!(sc.contains("addr show dev br-uow30 ") && sc.contains("ip rule del from $a pref 990"), "{sc}");
    let bad = |v: &str| Op::list(format!("{}.ports", translate::MGMT_DEVICE), vec![v.into()], "");
    for v in ["eth0.30;reboot", "eth0.$(reboot)", "eth0", "eth0.", "eth0.99999"] {
        assert!(!script(&[bad(v)], "MOVE").contains("ip rule del"), "{v}");
    }
    for text in [rollback_now_script("MOVE", false), crate::restore::recover_live()] {
        let at = [text.find("wifi down; sleep 2; fi; /etc/init.d/network reload"), text.find("sleep 3")];
        assert!(at.iter().all(Option::is_some) && at.is_sorted(), "{text}");
    }
    assert!(!rollback_now_script("MOVE", true).contains("wifi down"), "a wired AP");
}

// A live plan gets today's script with only the Wi-Fi reload swapped for
// live_block; the rollback still restores and reloads.
#[test]
fn live_script() {
    let mac = || vec!["02:00:00:00:00:01".to_string()];
    let ops = [Op::list("wireless.s1.maclist", mac(), "")];
    let changed = [ACL { section: "s1".into(), policy: translate::Policy::Deny, macs: mac() }];
    let keep = ["02:00:00:00:00:02".to_string()];
    let normal = script(&ops, "ID4");
    let reload = wifi_reload() + "\n";
    assert_eq!(normal.matches(&reload).count(), 1, "{normal}");
    let (_, live) = live_apply_script(&ops, &changed, &keep, MINUTE, "ID4").unwrap();
    let block = live_block(&changed, &keep, "/var/run", &wifi_reload()).unwrap();
    assert_eq!(live, normal.replacen(&reload, &block, 1));
    let (rb, _) = split_timer(&live);
    assert!(
        rb.contains("replace_file /etc/config/$p.pre-unifi-$id \"$dest\"") && rb.contains("|| true; wifi\n")
    );
    syntax(&live);
    syntax(rb);
}

fn probe(status: &str, hostapd: &str, iw: &str) -> String {
    format!("{status}\n=== hostapd\n{hostapd}=== iw\n{iw}")
}

// WIFI_PROBE output: the radio is "up" for netifd in every case, what differs
// is hostapd's state of the BSSes.
#[test]
fn health_bss() {
    use HealthState::*;
    let status = concat!(
        r#"{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}},{"ifname":"phy0-sta0","config":{"mode":"sta"}}]},"#,
        r#""radio1":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy1-ap0","config":{"mode":"ap"}}]}}"#
    );
    let iw = "phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\nphy#0\n\tInterface phy0-sta0\n\t\ttype managed\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n";
    let no_chan = "phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\ttxpower 20.00 dBm\nphy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n";
    let unnamed = status.replacen(r#""ifname":"phy1-ap0","#, "", 1);
    let down = status.replacen(r#""radio1":{"up":true"#, r#""radio1":{"up":false"#, 1);
    let both = |a: &str, b: &str| format!("hostapd.phy0-ap0 {a}\nhostapd.phy1-ap0 {b}\n");
    let one = "hostapd.phy0-ap0 ENABLED\n";
    for (name, out, state, why) in [
        ("all on the air", probe(status, &both("ENABLED", "ENABLED"), iw), Ok, "2 radios ok"),
        ("radar check", probe(status, &both("ENABLED", "DFS"), no_chan), Ok, "2 radios ok"),
        (
            "channel selection running",
            probe(status, &both("ENABLED", "ACS"), no_chan),
            Starting,
            "phy1-ap0 (ACS)",
        ),
        (
            "channel selection failed",
            probe(status, &both("ENABLED", "DISABLED"), no_chan),
            Broken,
            "phy1-ap0 (DISABLED)",
        ),
        ("hostapd gone, no channel", probe(status, one, no_chan), Broken, "phy1-ap0 (no channel)"),
        ("no hostapd objects, on a channel", probe(status, "", iw), Ok, "2 radios ok"),
        ("no state from hostapd, on a channel", probe(status, &both("", ""), iw), Ok, "2 radios ok"),
        ("name not known yet", probe(&unnamed, one, iw), Starting, "radio1"),
        (
            "broken wins over starting",
            probe(status, &both("ACS", "DISABLED"), no_chan),
            Broken,
            "phy1-ap0 (DISABLED)",
        ),
        ("radio down", probe(&down, one, iw), Broken, "radios not up: [radio1]"),
    ] {
        judged(name, &wifi_health(&out), state, why);
    }
}

#[test]
fn health_multi_bss() {
    use HealthState::*;
    let status = concat!(
        r#"{"radio0":{"up":true,"disabled":false,"interfaces":["#,
        r#"{"ifname":"phy0-ap0","config":{"mode":"ap"}},{"ifname":"phy0-ap1","config":{"mode":"ap"}}]},"#,
        r#""radio1":{"up":true,"disabled":false,"interfaces":["#,
        r#"{"ifname":"phy1-ap0","config":{"mode":"ap"}},{"ifname":"phy1-ap1","config":{"mode":"ap"}},"#,
        r#"{"ifname":"phy1-ap2","config":{"mode":"ap"}}]}}"#
    );
    let iw = "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n\tInterface phy0-ap1\n\t\ttype AP\n\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\nphy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\ttxpower 20.00 dBm\n";
    let up = "hostapd.phy0-ap0 ENABLED\nhostapd.phy0-ap1 ENABLED\n";
    for (name, hostapd, iw, state, why) in [
        (
            "primary in DFS with unstarted sibling BSSes waits for CAC",
            format!("{up}hostapd.phy1-ap0 DFS\n"),
            iw,
            WaitingOnDfs,
            "WLANs waiting on DFS: [phy1-ap1 (waiting on DFS) phy1-ap2 (waiting on DFS)]",
        ),
        (
            "ACS on radio0 with DFS sibling wait on radio1 is not DFS-only",
            "hostapd.phy0-ap0 ACS\nhostapd.phy1-ap0 DFS\n".into(),
            "",
            Starting,
            "WLANs still starting: [phy0-ap0 (ACS) phy0-ap1 (waiting on ACS) phy1-ap1 (waiting on DFS) phy1-ap2 (waiting on DFS)]",
        ),
        (
            "primary in ACS with unstarted sibling BSSes",
            format!("{up}hostapd.phy1-ap0 ACS\n"),
            iw,
            Starting,
            "phy1-ap1 (waiting on ACS)",
        ),
        (
            "primary in HT_SCAN with unstarted sibling BSSes",
            format!("{up}hostapd.phy1-ap0 HT_SCAN\n"),
            iw,
            Starting,
            "phy1-ap1 (waiting on HT_SCAN)",
        ),
        (
            "primary in COUNTRY_UPDATE with unstarted sibling BSSes",
            format!("{up}hostapd.phy1-ap0 COUNTRY_UPDATE\n"),
            iw,
            Starting,
            "phy1-ap1 (waiting on COUNTRY_UPDATE)",
        ),
        (
            "primary ENABLED with missing sibling BSS still fails",
            format!("{up}hostapd.phy1-ap0 ENABLED\n"),
            iw,
            Broken,
            "phy1-ap1 (no channel)",
        ),
        (
            "primary in DFS with sibling explicitly DISABLED still fails",
            format!("{up}hostapd.phy1-ap0 DFS\nhostapd.phy1-ap1 DISABLED\n"),
            iw,
            Broken,
            "phy1-ap1 (DISABLED)",
        ),
        (
            "primary in ACS with sibling explicitly UNINITIALIZED still fails",
            format!("{up}hostapd.phy1-ap0 ACS\nhostapd.phy1-ap1 UNINITIALIZED\n"),
            iw,
            Broken,
            "phy1-ap1 (UNINITIALIZED)",
        ),
        (
            "DFS on radio1 does not mask broken sibling on radio0",
            "hostapd.phy0-ap0 ENABLED\nhostapd.phy1-ap0 DFS\n".into(),
            "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\n",
            Broken,
            "phy0-ap1 (no channel)",
        ),
    ] {
        judged(name, &wifi_health(&probe(status, &hostapd, iw)), state, why);
    }
}

#[test]
fn probe_hostapd_cli() {
    syntax(WIFI_PROBE);
    let dir = TempDir::new();
    dir.mkdir("ctrl");
    // Real UNIX sockets (matching `[ -S "$s" ]`) for global + 3 BSSes.
    let sockets = ["global", "phy0-ap0", "phy1-ap0", "phy1-ap1"];
    let _open = sockets.map(|s| UnixDatagram::bind(dir.path(&format!("ctrl/{s}"))).unwrap());
    let status = concat!(
        r#"{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]},"#,
        r#""radio1":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy1-ap0","config":{"mode":"ap"}},{"ifname":"phy1-ap1","config":{"mode":"ap"}}]}}"#
    );
    let stub = |name: &str, body: &str| dir.program(&format!("bin/{name}"), &format!("#!/bin/sh\n{body}\n"));
    stub(
        "ubus",
        r#"case "$1 $2" in
  "call network.wireless") printf '%s\n' "$STUB_WIRELESS_STATUS" ;;
  "list hostapd.*") printf '%s\n' "$STUB_UBUS_LIST" ;;
  "call hostapd."*) printf '%s\n' "ENABLED" ;;
esac"#,
    );
    stub("jsonfilter", "cat");
    stub(
        "iw",
        r"printf 'phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\nphy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 52 (5260 MHz)\n'",
    );
    stub(
        "hostapd_cli",
        r#"printf '%s\n' "$*" >> "$STUB_CLI_CALLS"
printf 'state=%s\ncac_time_seconds=60\nchannel=52\n' "$STUB_CLI_STATE""#,
    );
    let sc = WIFI_PROBE.replace("/var/run/hostapd", &dir.path("ctrl"));
    let path = format!("{}:{}", dir.path("bin"), std::env::var("PATH").unwrap());
    let ask = |list: &str, state: &str| {
        std::fs::remove_file(dir.path("calls")).ok();
        let mut c = sh(&sc);
        c.env("PATH", &path).env("STUB_WIRELESS_STATUS", status).env("STUB_UBUS_LIST", list);
        c.env("STUB_CLI_STATE", state).env("STUB_CLI_CALLS", dir.path("calls"));
        let (ok, out) = run(&mut c, b"");
        assert!(ok, "{out}");
        (wifi_health(&out), dir.read("calls").unwrap_or_default())
    };
    // 1. OpenWrt 25.12 DFS CAC: ubus omits all phy1-* objects; hostapd_cli reports DFS.
    let (h, calls) = ask("hostapd.phy0-ap0", "DFS");
    judged("DFS via hostapd_cli", &h, HealthState::Ok, "");
    assert!(!calls.contains("global") && !calls.contains("phy0-ap0"), "already answered: {calls}");
    assert!(calls.contains("-i phy1-ap0 status") && calls.contains("-i phy1-ap1 status"), "{calls}");
    // 2. OpenWrt 25.12 ACS: ubus omits all phy1-* objects; hostapd_cli reports ACS.
    judged("ACS via hostapd_cli", &ask("hostapd.phy0-ap0", "ACS").0, HealthState::Starting, "ACS");
    // 3. Steady state: ubus already answers for every BSS -> zero hostapd_cli invocations.
    let (h, calls) = ask("hostapd.phy0-ap0\nhostapd.phy1-ap0\nhostapd.phy1-ap1", "ENABLED");
    judged("steady state", &h, HealthState::Ok, "");
    assert_eq!(calls, "");
}

/// A hostapd control socket that answers STATUS. It tells the mode and path of
/// the socket that asked.
fn fake_socket(dir: &TempDir, name: &str, reply: &'static str) -> mpsc::Receiver<(u32, PathBuf)> {
    let s = UnixDatagram::bind(dir.path(name)).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 256];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            if &buf[..n] != b"STATUS" {
                break;
            }
            let path = from.as_pathname().unwrap().to_path_buf();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            tx.send((mode, path.clone())).ok();
            s.send_to(reply.as_bytes(), path).ok();
        }
    });
    rx
}

#[test]
fn ctrl_socket() {
    let dir = TempDir::new();
    let ctrl = dir.path("");
    let asked = fake_socket(
        &dir,
        "phy1-ap0",
        "state=DFS\ncac_time_seconds=60\ncac_time_left_seconds=58\nchannel=52\n",
    );
    let _acs = fake_socket(&dir, "phy1-acs0", "state=ACS\nchannel=0\n");
    let _dis = fake_socket(&dir, "phy1-dis", "state=DISABLED\n");
    assert_eq!(hostapd_ctrl_state(&ctrl, "phy1-ap0"), "DFS");
    let (mode, path) = asked.recv().unwrap();
    assert_eq!(mode, 0o660, "required for ujail hostapd replies");
    assert!(!path.exists(), "ephemeral client socket {path:?} was not cleaned up");
    assert_eq!(hostapd_ctrl_state(&ctrl, "phy1-acs0"), "ACS");
    assert_eq!(hostapd_ctrl_state(&ctrl, "phy1-dis"), "DISABLED");
    for bad in ["nonexistent", "", "global", ".", "..", "../phy1-ap0", "a/b"] {
        assert_eq!(hostapd_ctrl_state(&ctrl, bad), "", "{bad}");
    }

    // Exact OpenWrt 25.12 4-BSS DFS CAC scenario:
    // ubus omits ALL phy1-* objects, iw dev lists ONLY phy1-ap0 on ch 52 (no phy1-ap1..ap3).
    let status = concat!(
        r#"{"radio0":{"up":true,"disabled":false,"interfaces":[{"ifname":"phy0-ap0","config":{"mode":"ap"}}]},"#,
        r#""radio1":{"up":true,"disabled":false,"interfaces":["#,
        r#"{"ifname":"phy1-ap0","config":{"mode":"ap"}},{"ifname":"phy1-ap1","config":{"mode":"ap"}},"#,
        r#"{"ifname":"phy1-ap2","config":{"mode":"ap"}},{"ifname":"phy1-ap3","config":{"mode":"ap"}}]}}"#
    );
    let up = "hostapd.phy0-ap0 ENABLED\n";
    let iw0 = "phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n\t\tchannel 6 (2437 MHz)\n";
    let iw = format!("{iw0}phy#1\n\tInterface phy1-ap0\n\t\ttype AP\n\t\tchannel 52 (5260 MHz)\n");
    let no_ubus = probe(status, up, &iw);
    // Without fallback, reproduces the exact OpenWrt 25.12 false failure.
    judged("no fallback", &wifi_health(&no_ubus), HealthState::Broken, "phy1-ap1 (no channel)");

    // With unixgram socket fallback when only phy1-ap0 has a socket: siblings wait on DFS
    // (so the retry loop rides out a 60s CAC and judges them instead of confirming immediately).
    let ask = |i: &str| hostapd_ctrl_state(&ctrl, i);
    let health = |out: &str| wifi_health_with_fallback(out.as_bytes(), Some(&ask), &BTreeMap::new(), &[]);
    judged("sibling sockets absent", &health(&no_ubus), HealthState::WaitingOnDfs, "");
    // When every BSS socket on the radio reports DFS (OpenWrt 25.12 control sockets),
    // each BSS has an explicit DFS state.
    let _more = ["phy1-ap1", "phy1-ap2", "phy1-ap3"]
        .map(|i| fake_socket(&dir, i, "state=DFS\ncac_time_seconds=60\nchannel=52\n"));
    judged("all sockets report DFS", &health(&no_ubus), HealthState::Ok, "");
    // With unixgram socket fallback reporting ACS on primary BSS -> starting:
    let acs = probe(&status.replacen("phy1-ap0", "phy1-acs0", 1), up, iw0);
    judged("ACS", &health(&acs), HealthState::Starting, "ACS");
    // Broken sibling socket explicitly reporting DISABLED still fails even while primary is DFS:
    let broken = probe(&status.replacen("phy1-ap1", "phy1-dis", 1), up, &iw);
    judged("DISABLED sibling", &health(&broken), HealthState::Broken, "phy1-dis (DISABLED)");
}

#[test]
fn ap_vlan_probe() {
    let sc = "iw() { printf '%s\\n' 'Wiphy phy0' ' * AP' ' * AP/VLAN-other' ' Supported Ciphers:' ' * CCMP-128 (00-0f-ac:4)' 'Wiphy wl1' ' * CMAC (00-0f-ac:6)' ' * AP/VLAN' 'Wiphy phy2' ' * managed'; }\n";
    let (ok, out) = run(&mut sh(&[sc, AP_VLAN_PROBE].concat()), b"");
    assert!(ok && out == "ciphers:phy0\nccmp:phy0\ncmac:wl1\nap-vlan:wl1\n", "{out}");
}

// Nothing the daemon writes and then runs or trusts as root may sit in
// /tmp: A local user could put a file of that name there first. The check
// reads the crate's own source, so that a new script is covered too.
#[test]
fn no_shared_temp_files() {
    let mut files = 0;
    for f in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let path = f.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.extension().is_none_or(|e| e != "rs") || name.ends_with("_tests.rs") || name == "testing.rs" {
            continue;
        }
        files += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        for (n, l) in (1..).zip(text.lines()) {
            if l == "mod tests {" {
                break;
            }
            let l = l.replace("/tmp/resolv.conf.d/", ""); // read only, written by netifd
            let l = l.replace("/tmp/unifi-portal", ""); // an older version's directory: named and removed, never written
            let l = l.trim();
            assert!(
                l.starts_with("//") || l.starts_with('#') || !l.contains("/tmp/"),
                "{name}:{n} uses /tmp: {l}"
            );
        }
    }
    assert!(files > 20);
    let sc = script(&[set("wireless.ap0.ssid", "x")], "ID1");
    assert!(sc.starts_with(&format!("set -e\n{RUN_DIR_SCRIPT}\n")), "the runtime directory comes first");
}

#[test]
fn features_failed_collect() {
    let cl = Client::func(|cmd, _| base::exec::shell(&format!("PATH=/nowhere\n{cmd}"), None));
    let f = cl.features();
    assert!(f.enterprise_unknown, "missing ubus should leave Enterprise support unknown");
    assert!(f.probe_error.contains("collecting radio features: "), "lost the cause: {:?}", f.probe_error);
}

#[test]
fn probe_errors() {
    let (a, b) = (Error::new("exit status 1: one\ntwo"), Error::new("no answer"));
    assert_eq!(probe_error(None, None), "");
    assert_eq!(probe_error(Some(&a), None), "reading hostapd features: exit status 1: one two");
    assert_eq!(probe_error(None, Some(&b)), "collecting radio features: no answer");
    assert_eq!(
        probe_error(Some(&a), Some(&b)),
        "reading hostapd features: exit status 1: one two, collecting radio features: no answer"
    );
}

fn snapshot(radios: &[(&str, &str)]) -> Snapshot {
    let radio = |(phy, band): &(&str, &str)| Radio {
        phy: phy.to_string(),
        band: band.to_string(),
        ..Radio::default()
    };
    Snapshot { radios: radios.iter().map(radio).collect(), ..Snapshot::default() }
}

#[test]
fn partial_features() {
    let f = radio_features(Some(b"11k radius bridge-multicast"), None);
    assert!(f.enterprise_unknown && f.k && f.bridge_multicast && f.apvlan.is_none());
    let snap = snapshot(&[("phy0", "ng")]);
    let f = radio_features(None, Some(&snap));
    assert!(f.enterprise_unknown && !f.radius && !f.bridge_multicast && f.apvlan.is_none());
    assert_eq!(f.phys.unwrap().len(), 1, "lost radio mapping");
    let f = radio_features(Some(b""), Some(&snap));
    assert!(!f.enterprise_unknown, "successful probe without RADIUS is conclusive");
    assert!(f.apvlan.is_some_and(|a| a.is_empty()));
}

#[test]
fn radio_cipher_list() {
    let snap = snapshot(&[("phy0", ""), ("phy1", ""), ("phy2", "")]);
    let f = radio_features(Some(b"ciphers:phy1 ccmp:phy1 ciphers:phy2"), Some(&snap));
    assert_eq!(f.ccmp.get("wifi0"), None, "stock iw omitted the cipher list");
    assert_eq!((f.ccmp.get("wifi1"), f.cmac.get("wifi1")), (Some(&true), Some(&false)));
    assert_eq!(f.ccmp.get("wifi2"), Some(&false), "reported list without CCMP");
}

#[test]
fn channel_probe() {
    let sc = "iw() { printf '%s\\n' 'Wiphy phy0' ' * 2412 MHz [1]' ' * 5180.0 MHz [36] (20 dBm)' ' * 5200 MHz [40] (disabled)' ' * 5220 MHz [44] (no IR)' ' * 5260 MHz [52] (radar detection)' 'Wiphy phy1' ' * 5240 MHz [48]'; }\n";
    let (ok, out) = run(&mut sh(&[sc, AP_VLAN_PROBE].concat()), b"");
    assert!(ok, "{out}");
    let f = radio_features(Some(out.as_bytes()), Some(&snapshot(&[("phy0", "na")])));
    assert_eq!(f.channels["wifi0"], BTreeMap::from([(36, false), (52, true)]), "{out}");
}

#[test]
fn script_remote_log() {
    const RELOAD: &str = "/etc/init.d/log reload";
    for (op, want) in [
        (set("system.@system[0].log_ip", "192.0.2.1"), 2), // commit and timed rollback
        (Op::del("system.@system[0].log_port", ""), 2),
        (set("system.@system[0].timezone", "UTC"), 0),
    ] {
        let sc = script(std::slice::from_ref(&op), "ID");
        assert_eq!(sc.matches(RELOAD).count(), want, "{}: {sc}", op.key);
    }
    assert!(rollback_now_script("ID", false).contains(RELOAD), "immediate rollback skips log");
}

#[test]
fn bridge_isolation() {
    const KEY: &str = "wireless.ap0.bridge_isolate";
    for op in [set(KEY, "1"), Op::del(KEY, "1")] {
        for ops in [vec![op.clone()], vec![op.clone(), set("network.lan.device", "br-lan")]] {
            let sc = script(&ops, "ISO");
            assert!(!sc.contains("wifi reload") && sc.matches("; wifi").count() == 2, "{sc}");
        }
    }
}

#[test]
fn neighbor_reports() {
    let k = |v: &str| set("wireless.ap0.ieee80211k", v);
    let isolate = || set("wireless.ap0.bridge_isolate", "1");
    let shell = ". /lib/netifd/hostapd.sh";
    for (name, loader, want, ops) in [
        ("shell", shell, "wifi", vec![k("1")]),
        ("ucode", "", "wifi reload", vec![k("1")]),
        ("disable", shell, "wifi reload", vec![k("0")]),
        ("isolate first", "", "wifi", vec![isolate(), k("1")]),
        ("isolate last", "", "wifi", vec![k("1"), isolate()]),
    ] {
        let sc = script(&ops, "RRM");
        // Run only the Wi-Fi command after the commit.
        let start = sc.rfind(&remove_scan_iface()).expect("no Wi-Fi command");
        let reload = sc.split_at(start).1.lines().next().unwrap();
        let dir = TempDir::new();
        dir.write("mac80211.sh", loader);
        let reload = reload.replace("/lib/netifd/wireless/mac80211.sh", "mac80211.sh");
        let mut c = sh(&format!("set -e\niw() {{ return 1; }}; wifi() {{ echo \"wifi $*\"; }}; {reload}"));
        let (ok, out) = run(c.current_dir(dir.path("")), b"");
        assert!(ok && out.trim() == want, "{name}: {reload}: got {out:?}, want {want:?}");
    }
}

fn planned(section: &str, ssid: &str) -> BTreeMap<String, VAP> {
    BTreeMap::from([(
        section.to_string(),
        VAP { device: "radio0".into(), ssid: ssid.into(), ..VAP::default() },
    )])
}

// The name of the section stays when a WLAN gets another SSID.
#[test]
fn health_old_ssid() {
    let status = r#"{"radio0":{"up":true,"interfaces":[{"section":"home","ifname":"ap0","config":{"mode":"ap","ssid":"Before"}}]}}"#;
    let out = probe(status, "hostapd.ap0 ENABLED\n", "");
    for (ssid, want) in [("Before", HealthState::Ok), ("After", HealthState::Starting)] {
        let h =
            wifi_health_with_fallback(out.as_bytes(), None, &planned("home", ssid), &["radio0".to_string()]);
        judged(ssid, &h, want, "");
    }
}

#[test]
fn health_planned_aps() {
    use HealthState::*;
    let primary = r#"{"section":"home","ifname":"ap0","config":{"mode":"ap","ssid":"Example"}}"#;
    let sibling = r#",{"section":"extra","ifname":"ap1","config":{"mode":"ap"}}"#;
    let mesh = r#",{"section":"unifi_mesh","ifname":"sta0","config":{"mode":"sta"}},{"section":"unifi_meshdown","ifname":"uowmesh0","config":{"mode":"ap"}}"#;
    for (name, section, extra, state, want) in [
        ("empty by design", "", "", "ENABLED", Ok),
        ("anonymous", "@wifi-iface[0]", "", "ENABLED", Ok),
        ("wrong section", "extra", "", "ENABLED", Starting),
        ("DFS", "home", "", "DFS", Ok),
        ("sibling in CAC", "extra", sibling, "DFS", WaitingOnDfs),
        ("missing even in CAC", "extra", "", "DFS", Starting),
        ("sibling in ACS", "extra", sibling, "ACS", Starting),
        ("mesh roles", "home", mesh, "ENABLED", Ok),
        ("mesh cannot replace AP", "extra", mesh, "ENABLED", Starting),
        ("hostapd refused", "home", "", "DISABLED", Broken),
    ] {
        let status = format!(
            r#"{{"radio0":{{"up":true,"interfaces":[{primary}{extra}]}},"radio1":{{"up":false,"interfaces":[]}}}}"#
        );
        let out = probe(&status, &format!("hostapd.ap0 {state}\nhostapd.uowmesh0 ENABLED\n"), "");
        let required = if section.is_empty() { BTreeMap::new() } else { planned(section, "Example") };
        let enabled = ["radio0".to_string(), "radio1".to_string()];
        judged(name, &wifi_health_with_fallback(out.as_bytes(), None, &required, &enabled), want, "");
    }
}

#[test]
fn apply_results() {
    let cl = |out: &'static str| {
        Client::func(move |cmd, stdin| {
            assert!(cmd.starts_with("sh -c 'set -e\n"));
            assert_eq!(stdin, Some(&b"set wireless.a.ssid='x'\n"[..]));
            match out {
                "" => Err(base::exec::Failed { out: b" part \n".to_vec(), err: err!("exit status 1: no") }),
                _ => Ok(out.as_bytes().to_vec()),
            }
        })
    };
    let ops = [set("wireless.a.ssid", "x")];
    let apply = |out| cl(out).apply(&ops, &LiveLists::default(), None, MINUTE);
    let done = apply("applied\n").unwrap();
    assert!(done.how == "reload" && done.id.len() == 16 && done.id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(apply("uow-stale-apply\n"), Err(ApplyError::Stale));
    for (out, want) in
        [("other", "apply: unexpected output \"other\""), ("", "apply: exit status 1: no (part)")]
    {
        match apply(out).unwrap_err() {
            ApplyError::Failed { id: Some(_), err } => assert_eq!(err.to_string(), want),
            e => panic!("{e:?}"),
        }
    }
    // Refused before anything reached the AP: nothing to roll back
    let bad =
        Client::func(|_, _| panic!()).apply(&[set("dhcp.lan.x", "1")], &LiveLists::default(), None, MINUTE);
    let Err(ApplyError::Failed { id: None, err }) = bad else { panic!("{bad:?}") };
    assert_eq!(err.to_string(), "refusing ops on packages map[dhcp:true]");
}

#[test]
fn health_expected_radios() {
    let off = r#"{"radio0":{"disabled":true},"radio1":{"disabled":true}}"#;
    for status in [off, "{}"] {
        let h = wifi_health_with_fallback(status.as_bytes(), None, &BTreeMap::new(), &["radio1".to_string()]);
        judged(status, &h, HealthState::Broken, "expected radio missing or disabled: radio1");
    }
    judged("switched off", &wifi_health(off), HealthState::Ok, "");
}

#[test]
fn runtime_directory() {
    assert!(RUN_DIR_SCRIPT.contains("chmod 700 /var/run/oxidair"), "not made root-only: {RUN_DIR_SCRIPT}");
    assert!(rollback_now_script("ID1", false).starts_with(&format!("{RUN_DIR_SCRIPT}\n")));
}

// A value from the controller with a control character never reaches uci:
// A newline ends the batch line, a NUL the string that uci reads.
#[test]
fn batch_control_characters() {
    for v in ["a\nb", "a\rb", "a\0b", "a\tb", "a\x1bb", "a\x7fb"] {
        assert!(uci_batch(&[set("wireless.ap0.ssid", v)]).is_err(), "{v:?} was taken as a value");
        let list = Op::list("wireless.ap0.list", vec!["ok".into(), v.into()], "");
        assert!(uci_batch(&[list]).is_err(), "{v:?} was taken as a list entry");
    }
    uci_batch(&[set("wireless.ap0.ssid", "Café d'Or \"5G\" $x `y`")]).unwrap();
}
