// SPDX-License-Identifier: GPL-2.0-or-later

//! The scripts of an apply with a real shell: staging, rollback, boot, recovery.

use super::{apply_script, confirm_script, rollback_now_script, scheduled_apply_script};
use crate::client::Client;
use crate::restore::{archive_rollback, boot_restore, recover_live, Rollback};
use crate::testing::{run, sh, TempDir};
use base::text::hex;
use base::{Dur, Time};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Arc;
use translate::Op;

const FIVE_MINUTES: Dur = Dur::secs(300);

#[derive(Clone)]
struct Tx {
    dir: Arc<TempDir>,
    timer: String,
}

fn set(key: &str, value: &str) -> Op {
    Op::set(key, value, "")
}

/// A manifest: pairs of the texts before and after.
fn record(id: &str, list: &str, pairs: &[(&str, &str)]) -> String {
    let sum = |s: &str| hex(&Sha256::digest(s.as_bytes()));
    let lines: Vec<String> = pairs.iter().map(|(a, b)| format!("{} {}\n", sum(a), sum(b))).collect();
    format!("{list}\n{}end {id}\n", lines.concat())
}

/// The files of a change ID1 that is live and not confirmed.
fn transaction() -> Tx {
    let dir = TempDir::new();
    for p in ["config", "run", "state", "proc/42"] {
        dir.mkdir(p);
    }
    let (_, sc) = apply_script(&[set("wireless.ap.ssid", "new")], FIVE_MINUTES, "ID1").unwrap();
    let (_, rest) = sc.split_once("<<'RB'\n").unwrap();
    let (timer, _) = rest.split_once("\nRB\n").expect("no timer");
    let x = Tx { dir: Arc::new(dir), timer: timer.to_string() };
    x.write("state/pending-ID1", &record("ID1", "wireless", &[("old", "new")]));
    x.write("config/wireless", "new");
    x.write("config/wireless.pre-unifi-ID1", "old");
    x
}

impl Tx {
    fn write(&self, path: &str, data: &str) {
        self.dir.write(path, data);
    }
    #[track_caller]
    fn check(&self, path: &str, want: &str) {
        assert_eq!(self.dir.read(path).as_deref(), Some(want), "{path}");
    }
    /// The script with all paths of the router below our directory.
    fn here(&self, script: &str) -> String {
        let mut script = script.to_string();
        for (path, here) in [
            ("/proc/", "proc/"),
            ("/var/run/oxidair", "run"),
            ("/var/run/hostapd-", "run/hostapd-"),
            ("/etc/config/", "config/"),
            ("/etc/oxidair", "state"),
            ("/etc/init.d/", "init/"),
        ] {
            script = script.replace(path, &self.dir.path(here));
        }
        script
    }
    fn command(&self, script: &str) -> Command {
        let script = self.here(script);
        sh(&format!(
            "wifi() {{ :; }}; logger() {{ :; }}; sleep() {{ :; }}; iw() {{ :; }}; sync() {{ :; }};\n{script}"
        ))
    }
    fn shell(&self, script: &str) -> (bool, String) {
        run(&mut self.command(script), b"")
    }
    #[track_caller]
    fn run(&self, script: &str, success: bool) {
        let (ok, out) = self.shell(script);
        assert_eq!(ok, success, "shell: {out}\n{script}");
    }
    /// A stand-in AP with `edit` done to each command.
    fn client(&self, edit: impl Fn(&str) -> String + Send + Sync + 'static) -> Client {
        let x = self.clone();
        Client::func(move |cmd, _| crate::testing::answer(&mut x.command(&edit(cmd)), None))
    }
}

/// The apply script without the start of the timer: up to it, and from the
/// installation of the files on.
fn without_timer(sc: &str) -> (String, String) {
    let (before, _) = sc.split_once("cat > /var/run/oxidair/rollback-").expect("missing timer");
    let (_, install) = sc.split_once("\nfi\nfor p in $packages; do").expect("missing install");
    (before.to_string(), format!("for p in $packages; do{install}"))
}

fn before<'a>(s: &'a str, sep: &str) -> &'a str {
    s.split_once(sep).map_or(s, |(a, _)| a)
}

fn with_batch(script: &str, batch: &str) -> String {
    script.replacen("\nuci batch\n", &format!("\nuci batch <<'CONFIG'\n{batch}CONFIG\n"), 1)
}

/// Some tests need an OpenWrt rootfs with real uci and the shipped applets.
fn on_openwrt() -> bool {
    std::env::var("OXIDAIR_TX_OPENWRT").is_ok_and(|v| v == "1")
}

#[test]
fn restore() {
    let x = transaction();
    const FAIL: &str = "cp() { : > \"$3\"; return 1; };\n";
    x.run(&(FAIL.to_string() + &rollback_now_script("ID1", false)), false);
    x.run(&(FAIL.to_string() + &x.timer), false);
    x.check("config/wireless.pre-unifi-ID1", "old");
    x.check("config/wireless", "new");
    x.run(&x.timer, true);
    x.check("config/wireless", "old");
}

#[test]
fn late() {
    let x = transaction();
    x.run(&x.timer, true);
    x.run(&confirm_script("ID1"), false);
    x.check("config/wireless", "old");
    let x = transaction();
    x.run(&confirm_script("ID1"), true);
    x.run(&x.timer, true);
    x.check("config/wireless", "new");
    x.run(&confirm_script("ID1"), false);
    x.run(&rollback_now_script("ID1", false), false);
}

#[test]
fn invalid_id() {
    let c = Client::func(|_, _| panic!("invalid id reached shell"));
    for id in ["", "../network", ";false", "*", "x\ny"] {
        assert!(c.confirm(id).is_err() && c.rollback_now(id, false).is_err(), "{id}");
    }
}

#[test]
fn power() {
    let init = base::golden::root().join("packaging/files/etc/init.d/oxidair-early");
    let init = std::fs::read_to_string(init).unwrap();
    let early = init.replacen("/usr/bin/oxidair restore-pending", &format!("(\n{}\n)", boot_restore()), 1);
    assert_ne!(early, init);
    const ID: &str = "0123456789abcdef";
    for (name, state, list, network, ok) in [
        ("before commit", "pending-", "wireless network", "old net", true),
        ("during restore", "restoring-", "wireless network", "old net", true),
        ("empty", "pending-", "wireless network", "", false),
        ("missing", "pending-", "wireless network", "missing", false),
        ("unexpected package", "pending-", "wireless ../system", "old net", false),
    ] {
        eprintln!("{name}");
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        x.write(
            &format!("state/{state}{ID}"),
            &record(ID, list, &[("saved", "new"), ("old net", "new net")]),
        );
        x.write(&format!("config/wireless.pre-unifi-{ID}"), "saved");
        x.write("config/network", "new net");
        if network != "missing" {
            x.write(&format!("config/network.pre-unifi-{ID}"), network);
        }
        if !ok {
            x.run(&format!("{early}\nrestore_pending"), false);
            x.check("config/wireless", "new");
            x.check("config/network", "new net");
            continue;
        }
        let boot = early.clone()
            + "
mesh_uplink_off() { cat /etc/config/wireless; }
mesh_children_off() { echo children; }
guests_off() { echo guests; }
boot > /etc/oxidair/order";
        x.run(&boot, true);
        x.check("state/order", "savedchildren\nguests\n");
        x.check("config/network", "old net");
        x.write("config/wireless", "later");
        x.run(&boot, true);
        x.check("config/wireless", "later");
        x.check("config/wireless.pre-unifi-ID1", "old");
    }
}

#[test]
fn schedule() {
    for old in ["", "ap off - 0 0\n"] {
        let x = transaction();
        x.write("state/schedule.conf", old);
        x.write("config/wireless", "enabled");
        let conf = "ap on - 0 0\n";
        let (_, sc) = scheduled_apply_script(&[], FIVE_MINUTES, "ID1", Some(conf)).unwrap();
        let (before, install) = without_timer(&sc);
        x.dir.program(
            "state/schedule.sh",
            "#!/bin/sh\n[ \"$1\" = apply ] || exit 1\necho disabled > \"$2/wireless\"\n",
        );
        x.dir.program("run/uci", "#!/bin/sh\nexit 0\n");
        x.run(&format!("PATH={}:$PATH\n{before}{install}", x.dir.path("run")), true);
        x.check("config/wireless", "disabled\n");
        x.check("state/schedule.conf", conf);
        x.run(&rollback_now_script("ID1", false), true);
        x.check("config/wireless", "enabled");
        x.check("state/schedule.conf", &format!("{}\n", old.trim_end_matches('\n')));
    }
}

#[test]
fn stale() {
    let x = transaction();
    x.write("config/wireless", "weeks later");
    const ID: &str = "0123456789abcdef";
    x.dir.remove("state/pending-ID1");
    x.write(&format!("state/pending-{ID}"), &record(ID, "wireless", &[("old", "new")]));
    x.write(&format!("config/wireless.pre-unifi-{ID}"), "old");
    x.run(&boot_restore(), false);
    x.check("config/wireless", "weeks later");
}

#[test]
fn partial_restore() {
    let x = transaction();
    x.write(
        "state/pending-ID1",
        &record("ID1", "wireless network", &[("old", "new"), ("original", "trial")]),
    );
    x.write("config/network", "trial");
    x.write("config/network.pre-unifi-ID1", "original");
    let full = r#"cp() { case "$3" in */network.uow-new) : > "$3"; return 1 ;; *) command cp "$@" ;; esac; }
"#;
    x.run(&(full.to_string() + &x.timer), false);
    x.check("config/wireless", "old");
    x.check("config/network", "trial");
    x.check("config/network.pre-unifi-ID1", "original");
    x.run(&x.timer, true);
    x.check("config/network", "original");
}

// Run inside an OpenWrt rootfs with real uci and the shipped shell applets.
#[test]
fn uci() {
    if !on_openwrt() {
        eprintln!("skipped: needs OpenWrt");
        return;
    }
    let x = transaction();
    const OLD: &str = "config interface 'lan'\n option proto 'dhcp'\n";
    x.write("config/network", OLD);
    let (batch, sc) = apply_script(&[set("network.lan.proto", "static")], FIVE_MINUTES, "ID1").unwrap();
    let (first, install) = without_timer(&sc);
    let script = with_batch(&(first + before(&install, "\n(sleep 1;")), &batch);
    let full = r#"cp() { case "$3" in *.pre-unifi-ID1.uow-new) : > "$3"; return 1 ;; *) command cp "$@" ;; esac; }
"#;
    x.run(&(full.to_string() + &script), false);
    x.check("config/network", OLD);
    x.run(&script, true);
    x.run("grep -q static /etc/config/network", true);
    x.run(&("cp() { : > \"$3\"; return 1; };\n".to_string() + &x.timer), false);
    x.run("grep -q static /etc/config/network", true);
    x.check("config/network.pre-unifi-ID1", OLD);
    x.write("config/network", "later");
    x.run(&x.timer, true);
    x.check("config/network", OLD);
}

#[test]
fn retry() {
    const ID: &str = "abcd0123456789ef";
    for broken in [false, true] {
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        x.write(&format!("state/pending-{ID}"), &record(ID, "wireless", &[("old", "new")]));
        x.write(&format!("config/wireless.pre-unifi-{ID}"), "old");
        x.write(&format!("run/timer-{ID}"), "42 10\n");
        x.write("proc/uptime", "370.00 0\n");
        x.write("proc/42/cmdline", &format!("sh\0{}\0", x.dir.path(&format!("run/rollback-{ID}.sh"))));
        let attempts = Arc::new(AtomicU32::new(0));
        let count = attempts.clone();
        let c = x.client(move |cmd| {
            if cmd == recover_live() && (count.fetch_add(1, Relaxed) == 0 || broken) {
                return format!("cp() {{ return 1; }};\n{cmd}");
            }
            cmd.to_string()
        });
        let step = |sec: i64, tries: u32, want: Rollback| {
            let got = c.check_rollback(Time::unix(1_800_000_000 + sec)).unwrap();
            assert_eq!((got, attempts.load(Relaxed)), (want, tries), "at {sec}, broken {broken}");
        };
        step(0, 0, Rollback::Waiting);
        x.write("proc/uptime", "371.01 0\n");
        step(1, 1, Rollback::Waiting);
        step(30, 1, Rollback::Waiting);
        step(31, 2, Rollback::Waiting);
        if broken {
            step(90, 2, Rollback::Waiting);
            step(91, 3, Rollback::Check { archived: true });
            step(92, 3, Rollback::Check { archived: false });
            x.check("config/wireless", "new");
            x.check("state/failed-rollback/wireless", "old");
            c.begin_recovery_check().unwrap();
            step(93, 3, Rollback::None);
        } else {
            step(32, 2, Rollback::None);
            x.check("config/wireless", "old");
        }
    }
}

#[test]
fn archive() {
    const ID: &str = "0123456789abcdef";
    let x = transaction();
    x.write(&format!("state/pending-{ID}"), "wireless\n");
    x.write(&format!("config/wireless.pre-unifi-{ID}"), "saved");
    let older = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    std::fs::File::open(x.dir.path("state/pending-ID1")).unwrap().set_modified(older).unwrap();
    x.run(&boot_restore(), false);
    x.check("config/wireless", "new");
    x.run(&archive_rollback(), true);
    x.check("state/failed-rollback/wireless", "saved");
    x.check("state/failed-rollback/check", "wireless\n");
    x.run("cd /etc/oxidair/failed-rollback && mv check marker", true);
    x.write("state/pending-;exit 0", "invalid");
    x.run(&archive_rollback(), true);
    x.check("state/failed-rollback/check", "invalid");
    let left = std::fs::read_dir(x.dir.path("state/failed-rollback")).unwrap().count();
    assert_eq!(left, 1, "old archive survived");
}

#[test]
fn boot_once() {
    const ID: &str = "0123456789abcdef";
    let x = transaction();
    x.dir.remove("state/pending-ID1");
    x.write(&format!("state/pending-{ID}"), &record(ID, "wireless", &[("old", "new")]));
    x.write(&format!("config/wireless.pre-unifi-{ID}"), "old");
    x.run(&("cp() { return 1; };\n".to_string() + &boot_restore()), false);
    x.run(&boot_restore(), false);
    x.check("config/wireless", "new");
    x.run(&recover_live(), true);
    x.check("config/wireless", "old");
}

#[test]
fn locks() {
    let x = transaction();
    let (_, sc) = apply_script(&[set("network.lan.proto", "dhcp")], FIVE_MINUTES, "ID2").unwrap();
    let (before, _) = sc.split_once("\numask 077").expect("no staging boundary");
    x.run(&format!("flock() {{ return 1; }};\n{before}"), false);
    // A restarted service must not inherit the lock on the next attempt.
    let wifi = "wifi() { flock -n /var/run/oxidair/restore.lock true || exit 1; };\n";
    x.run(&(wifi.to_string() + &x.timer), true);
}

#[test]
fn concurrent_edit() {
    const ID: &str = "0123456789abcdef";
    for mode in ["immediate", "timer", "boot", "orphan"] {
        eprintln!("{mode}");
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        let pairs = [("old", "new"), ("dhcp", "static"), ("original", "trial"), ("on", "off")];
        x.write(&format!("state/pending-{ID}"), &record(ID, "wireless network system schedule", &pairs));
        x.write("config/wireless", "local edit");
        x.write("config/network", "static");
        x.write("config/system", "trial");
        x.write("state/schedule.conf", "off");
        for (p, (old, _)) in ["wireless", "network", "system", "schedule"].iter().zip(pairs) {
            x.write(&format!("config/{p}.pre-unifi-{ID}"), old);
        }
        const LOG: &str = "logger() { echo \"$*\" >> /etc/oxidair/log; };\n";
        match mode {
            "immediate" => x.run(&(LOG.to_string() + &rollback_now_script(ID, false)), true),
            "timer" => x.run(&(LOG.to_string() + &x.timer.replace("ID1", ID)), true),
            "boot" => x.run(&boot_restore(), false),
            _ => {
                let c = x.client(|cmd| {
                    if cmd == recover_live() {
                        return cmd.replacen(
                            "/etc/init.d/network reload",
                            "echo reload > /etc/oxidair/network",
                            1,
                        );
                    }
                    cmd.to_string()
                });
                assert_eq!(c.check_rollback(base::clock::now()).unwrap(), Rollback::Check { archived: true });
                x.check("state/failed-rollback/wireless", "old");
                x.check("state/network", "reload\n");
            }
        }
        x.check("config/network", "dhcp");
        x.check("config/system", "original");
        x.check("state/schedule.conf", "on");
        if mode == "boot" || mode == "orphan" {
            x.check("config/wireless", "local edit");
        } else {
            x.check("config/wireless", "old");
            x.run("grep -q 'wireless changed' /etc/oxidair/log", true);
        }
    }
}

#[test]
fn mesh() {
    if !on_openwrt() {
        eprintln!("skipped: needs OpenWrt UCI");
        return;
    }
    const ID: &str = "0123456789abcdef";
    const OLD: &str = "config wifi-iface 'ap'\n option ssid 'old'\n";
    const STA: &str = "config wifi-iface 'unifi_mesh'\n option uow_mesh 'uplink'\n option mode 'sta'\n";
    for mode in ["immediate", "timer", "boot", "orphan", "drop", "address", "foreign", "mixed"] {
        eprintln!("{mode}");
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        let initial = if mode == "drop" || mode == "address" { [OLD, STA].concat() } else { OLD.into() };
        x.write("config/wireless", &initial);
        x.write("config/network", "config interface 'lan'\n option proto 'dhcp'\n");
        let ops = [set("wireless.ap.ssid", "new"), set("network.lan.proto", "static")];
        let (batch, sc) = apply_script(&ops, FIVE_MINUTES, ID).unwrap();
        let (first, install) = without_timer(&sc);
        x.run(&with_batch(&(first + before(&install, "\n(sleep 1;")), &batch), true);
        const UCI: &str = r#"set -e
uci() { command uci -c "$(dirname /etc/config/wireless)" -t /var/run/oxidair "$@"; }
"#;
        const ADD: &str = "uci set wireless.unifi_mesh=wifi-iface
uci set wireless.unifi_mesh.uow_mesh=uplink
uci set wireless.unifi_mesh.mode=sta";
        let edit = match mode {
            "drop" => "uci delete wireless.unifi_mesh".to_string(),
            "address" => "uci set wireless.unifi_mesh.macaddr=02:00:00:00:00:01".into(),
            "mixed" => format!("{ADD}\nuci set wireless.ap.ssid=local"),
            "foreign" => "uci set wireless.unifi_mesh=wifi-iface".into(),
            _ => ADD.into(),
        };
        let uci = |script: &str, ok: bool| x.run(&format!("{UCI}{script}"), ok);
        uci(&format!("{edit}\nuci commit wireless"), true);
        match mode {
            "immediate" => uci(&rollback_now_script(ID, false), true),
            "timer" => x.run(&x.timer.replace("ID1", ID), true),
            "orphan" => x.run(&recover_live(), true),
            _ => uci(&boot_restore(), mode != "mixed" && mode != "foreign"),
        }
        uci(r#"test "$(uci get network.lan.proto)" = dhcp"#, true);
        match mode {
            "mixed" | "foreign" => {
                uci(r#"test "$(uci get wireless.ap.ssid)" != old && uci get wireless.unifi_mesh"#, true);
            }
            "drop" => {
                uci(r#"test "$(uci get wireless.ap.ssid)" = old && ! uci -q get wireless.unifi_mesh"#, true);
            }
            _ => x.check("config/wireless", &initial),
        }
    }
}

#[test]
fn staging() {
    const ID: &str = "abcd0123456789ef";
    for edit in [false, true] {
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        x.write("config/wireless", "old\nmesh station\n");
        x.write("config/network", "dhcp");
        let ops = [set("wireless.ap.ssid", "new"), set("network.lan.proto", "static")];
        let (_, sc) = apply_script(&ops, FIVE_MINUTES, ID).unwrap();
        let (first, install) = without_timer(&sc);
        x.dir.program("run/uci", "#!/bin/sh\nexit 0\n");
        let barrier = format!(
            r#"echo new > "$stage/wireless"
if (exec 9>&-
{}
); then exit 1; fi
test -f /etc/oxidair/pending-$id
{}"#,
            recover_live(),
            if edit { "echo old > /etc/config/wireless\n" } else { "" }
        );
        let path = x.dir.path("run");
        let install = before(&install, "\niw dev ");
        let (ok, out) = x.shell(&format!("PATH={path}:$PATH\n{first}{barrier}{install}"));
        assert!(ok, "{out}");
        if edit {
            assert!(out.contains("uow-stale-apply"), "{out}");
            x.check("config/wireless", "old\n");
            x.run(&format!("test ! -f /etc/oxidair/pending-{ID}"), true);
        } else {
            x.check("config/wireless", "new\n");
            x.run(&format!("test -f /etc/oxidair/pending-{ID}"), true);
        }
        x.check("config/network", "dhcp");
    }
}

#[test]
fn recover_network() {
    const ID: &str = "0123456789abcdef";
    const OLD: &str = "config interface 'lan'\n option device 'br-lan'\n option proto 'dhcp'\n";
    for (option, value, order) in
        [("device", "br-lan.1", "network\nwifi\n"), ("proto", "static", "network\n")]
    {
        eprintln!("{option}");
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        x.write("config/network", OLD);
        let ops = [set(&format!("network.lan.{option}"), value)];
        let (batch, sc) = apply_script(&ops, Dur::secs(60), ID).unwrap();
        // Install the files but lose the timer. Exercise real UCI when available.
        let (first, install) = without_timer(&sc);
        let script = first + before(&install, "\nexec 9>&-");
        let script = if on_openwrt() {
            with_batch(&script, &batch)
        } else {
            let uci = r#"command uci -c "$stage" -t "$stage/delta" "$@""#;
            assert!(script.contains(uci));
            script.replacen(uci, &format!("echo {value} > \"$stage/network\""), 1)
        };
        x.run(&script, true);
        x.run(&format!("grep -q {value} /etc/config/network"), true);
        let recover =
            recover_live().replacen("/etc/init.d/network reload", "echo network >> /etc/oxidair/order", 1);
        x.run(&format!("wifi() {{ echo wifi >> /etc/oxidair/order; }};\n{recover}"), true);
        x.check("config/network", OLD);
        x.check("state/order", order);
    }
}

/// A Wi-Fi restart that hangs: The command is ended, and everything it was
/// waiting for, but not the timer that takes the change back. On a system
/// without `setsid` that one is in the same process group.
#[test]
fn a_reload_without_end() {
    for setsid in [true, false] {
        // A busy machine may not get to the reload in time
        let reached = [(2, 4), (10, 20), (60, 120)]
            .into_iter()
            .any(|(limit, timer)| hanging_reload(setsid, limit, timer));
        assert!(reached, "the reload did not run");
    }
}

/// False: The time ran out before the script got to the reload.
fn hanging_reload(setsid: bool, limit: i64, timer: i64) -> bool {
    let old = "option ssid 'old'\n";
    let x = transaction();
    x.dir.remove("state/pending-ID1");
    x.dir.remove("config/wireless.pre-unifi-ID1");
    x.write("config/wireless", old);
    x.write("proc/uptime", "5.00 1.00\n");
    x.dir.program("bin/uci", "#!/bin/sh\n[ \"$5\" = commit ] || exec cat >/dev/null\necho new > \"$2/$6\"\n");
    x.dir.program("bin/logger", "#!/bin/sh\n:\n");
    x.dir.program("bin/iw", "#!/bin/sh\n:\n");
    // The first one hangs, in a child of the script
    x.dir.program(
        "bin/wifi",
        &x.here("#!/bin/sh\ncd /etc/oxidair\necho x >> reloads\n[ ! -e hangs ] || exit 0\necho $$ > hangs\nsleep 1000; :\n"),
    );
    let on_path = |sc: &str| {
        let sc = if setsid { sc.to_string() } else { sc.replace("command -v setsid", "false") };
        format!("PATH={}:$PATH; export PATH\n{}", x.dir.path("bin"), x.here(&sc))
    };
    let (batch, sc) = apply_script(&[set("wireless.ap.ssid", "new")], Dur::secs(timer), "ID1").unwrap();
    let sc = format!("printf '%s' '{}' | {{\n{}\n}}", batch.replace('\'', r"'\''"), on_path(&sc));
    let gone = || {
        let pid = x.dir.read("state/hangs").expect("the reload did not run");
        !std::fs::read(format!("/proc/{}/cmdline", pid.trim())).is_ok_and(|b| !b.is_empty())
    };
    let (e, _) = base::log::capture(|| base::exec::shell_within(Dur::secs(limit), &sc).unwrap_err());
    assert_eq!(e.err.kind, base::error::Kind::Timeout, "{e}: {}", String::from_utf8_lossy(&e.out));
    if !x.dir.exists("state/hangs") {
        return false;
    }
    x.check("config/wireless", "new\n");
    assert!(x.dir.exists("state/pending-ID1"), "setsid {setsid}: nothing to roll back");
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(gone(), "setsid {setsid}: the reload still hangs");
    // The timer
    let start = std::time::Instant::now();
    while x.dir.exists("config/wireless.pre-unifi-ID1") && start.elapsed().as_secs() < 150 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    x.check("config/wireless", old);
    x.check("state/reloads", "x\nx\n");
    assert!(!x.dir.exists("state/pending-ID1") && !x.dir.exists("state/restoring-ID1"), "setsid {setsid}");

    // The same in a rollback of the daemon: The files are back before it
    let id = "ID2";
    x.write("state/pending-ID2", &record(id, "wireless", &[(old, "new\n")]));
    x.write("config/wireless", "new\n");
    x.write("config/wireless.pre-unifi-ID2", old);
    x.dir.remove("state/hangs");
    let sc = on_path(&rollback_now_script(id, false));
    let (r, _) = base::log::capture(|| base::exec::shell_within(Dur::secs(limit), &sc));
    if !x.dir.exists("state/hangs") {
        return false;
    }
    assert!(r.is_err() && !x.dir.exists("state/pending-ID2") && !x.dir.exists("state/restoring-ID2"));
    x.check("config/wireless", old);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(gone(), "setsid {setsid}: the second reload still hangs");
    true
}

const OTHER: &str = "0123456789abcdef";

/// What changes that were cut off can leave, all with names of ours.
const LEFT: [&str; 11] = [
    "config/wireless.pre-unifi-0123456789abcdef",
    "config/system.pre-unifi-0123456789abcdef",
    "config/network.pre-unifi-0123456789abcdef",
    "config/network.pre-unifi-0123456789abcdef.uow-new",
    "config/schedule.pre-unifi-0123456789abcdef",
    "config/network.uow-new",
    "config/wireless.uow-new",
    "state/schedule.conf.uow-new",
    "state/.pending-0123456789abcdef",
    "state/.pending-0123456789abcdef.uow-new",
    "run/stage-0123456789abcdef/wireless",
];

/// Files that only look a little like them, or are somebody else's.
const FOREIGN: [&str; 16] = [
    "config/network",
    "config/dhcp",
    "config/wireless.bak",
    "config/wireless.pre-unifi-",
    "config/wireless.pre-unifi-0123456789abcde",
    "config/wireless.pre-unifi-0123456789abcdef0",
    "config/wireless.pre-unifi-0123456789ABCDEF",
    "config/wireless.pre-unifi-0123456789abcdef.bak",
    "config/wireless.my.pre-unifi-0123456789abcdef",
    "config/wireless.pre-unifi-my notes",
    "config/dhcp.pre-unifi-0123456789abcdef",
    "config/dhcp.uow-new",
    "state/mesh.conf",
    "state/state/state.json",
    "state/.pending-notes",
    "run/stage-notes/wireless",
];

/// The start of an apply, up to its first file, in a directory with `LEFT` and
/// `FOREIGN` and without any marker.
fn start_beside_leftovers() -> (Tx, String) {
    let x = transaction();
    x.dir.remove("state/pending-ID1");
    for f in LEFT.iter().chain(&FOREIGN) {
        x.write(f, f);
    }
    let (_, sc) =
        apply_script(&[set("wireless.ap.ssid", "newer")], FIVE_MINUTES, "fedcba9876543210").unwrap();
    let (start, _) = sc.split_once("\numask 077").expect("no staging boundary");
    (x, start.to_string())
}
#[track_caller]
fn there(x: &Tx, left: bool, why: &str) {
    for f in LEFT {
        assert_eq!(x.dir.exists(f), left, "{why}: {f}");
    }
    for f in FOREIGN {
        x.check(f, f);
    }
    x.check("config/wireless", "new");
}

/// A power cut while a change is staged leaves copies of the settings beside
/// them. The next change removes those, and nothing else.
#[test]
fn leftovers_go() {
    let (x, start) = start_beside_leftovers();
    let link = format!("config/system.pre-unifi-{OTHER}.uow-new");
    std::os::unix::fs::symlink(x.dir.path("config/network"), x.dir.path(&link)).unwrap();
    x.run(&start, true);
    there(&x, false, "nothing under way");
    assert!(!x.dir.exists(&link), "the link");
    x.run(&start, true);
    there(&x, false, "a second time");
}

/// A change that is not decided, or that somebody works on, is never touched.
#[test]
fn leftovers_of_a_change_stay() {
    for marker in ["pending", "restoring"] {
        // of this change, of another one, and one that is damaged
        for id in [OTHER, "00112233445566aa", ";x"] {
            let (x, start) = start_beside_leftovers();
            x.write(&format!("state/{marker}-{id}"), "");
            x.run(&start, true);
            there(&x, true, &format!("{marker}-{id}"));
        }
        let (x, start) = start_beside_leftovers();
        std::os::unix::fs::symlink("nowhere", x.dir.path(&format!("state/{marker}-{OTHER}"))).unwrap();
        x.run(&start, true);
        there(&x, true, "a marker that leads nowhere");
    }
    // Another one has the lock: It stages now, before its marker.
    let (x, start) = start_beside_leftovers();
    let lock = x.dir.path("run/restore.lock");
    x.run(&format!("exec 8>{lock}\nflock -n 8 || exit 0\n{start}"), false);
    there(&x, true, "locked");
}

/// A rollback has removed its marker and given the lock back, and is about to
/// look at its backups, to see what to reload. Its daemon has been killed, and
/// the next one starts a change.
#[test]
fn a_rollback_that_still_reloads_keeps_its_backups() {
    let (_, next) = start_beside_leftovers();
    for lost in [false, true] {
        let x = transaction();
        x.dir.remove("state/pending-ID1");
        let pairs = [("old", "new"), ("dhcp", "static")];
        x.write(&format!("state/pending-{OTHER}"), &record(OTHER, "wireless network", &pairs));
        x.write(&format!("config/wireless.pre-unifi-{OTHER}"), "old");
        x.write(&format!("config/network.pre-unifi-{OTHER}"), "dhcp");
        x.write("config/network", "static");
        let sc = if lost { recover_live() } else { rollback_now_script(OTHER, false) };
        let (restore, reload) = sc.rsplit_once("\nexec 9>&-").expect("the lock is never given back");
        // The reloads are only noted, and not in the background.
        let note = "reloaded() { echo \"$1\" >> /etc/oxidair/log; }\nwifi() { reloaded wifi; }\n";
        let reload = reload
            .replace("/etc/init.d/network reload", "reloaded network")
            .replace(">/dev/null 2>&1 &\n", "\n");
        x.run(&format!("{note}{restore}\nexec 9>&-\n(\n{next}\n) || exit 8{reload}"), true);
        x.check("config/wireless", "old");
        x.check("config/network", "dhcp");
        let log = x.dir.read("state/log").unwrap_or_default();
        assert!(log.contains("network\n") && log.contains("wifi\n"), "lost {lost}: reloaded only {log:?}");
        // Now it is through, and has taken its files along.
        for f in [format!("config/network.pre-unifi-{OTHER}"), format!("run/rollback-{OTHER}.sh")] {
            assert!(!x.dir.exists(&f), "lost {lost}: {f}");
        }
    }
}

/// The limit of a command (`base::exec`) can end an apply at any point. What is
/// there then is enough for the daemon to take it back, and no mixture stays.
#[test]
fn an_apply_cut_off_at_any_point() {
    // The `sync` that hangs: those of the backups, of the record, of the marker
    // and of the installed files.
    let markers: Vec<bool> = std::thread::scope(|s| {
        let all: Vec<_> = (1..=11)
            .map(|hangs| {
                // A busy machine may not get to the point in time
                let cut = move |(limit, timer)| apply_cut_off(hangs, limit, timer);
                s.spawn(move || [(2, 6), (10, 30), (60, 180)].into_iter().find_map(cut))
            })
            .collect();
        all.into_iter().map(|t| t.join().unwrap().expect("a point was not reached")).collect()
    });
    // Both kinds were met, and never a marker before one without.
    assert!(
        markers.is_sorted() && markers.first() == Some(&false) && markers.last() == Some(&true),
        "{markers:?}"
    );
}

/// true: The change had its marker already. None: The time ran out before the
/// script got to the point.
fn apply_cut_off(hangs: usize, limit: i64, timer: i64) -> Option<bool> {
    const ID: &str = "00112233445566aa";
    let old = "config interface 'lan'\n";
    let x = transaction();
    x.dir.remove("state/pending-ID1");
    x.dir.remove("config/wireless.pre-unifi-ID1");
    x.write("config/wireless", "old");
    x.write("config/network", old);
    x.write("proc/uptime", "5.00 1.00\n");
    x.dir.program("bin/uci", "#!/bin/sh\n[ \"$5\" = commit ] || exec cat >/dev/null\necho new > \"$2/$6\"\n");
    for idle in ["logger", "iw", "wifi"] {
        x.dir.program(&format!("bin/{idle}"), "#!/bin/sh\n:\n");
    }
    let count = x.dir.path("syncs");
    let hang =
        format!("#!/bin/sh\necho x >> {count}\n[ $(grep -c . {count}) != {hangs} ] || exec sleep 1000\n");
    x.dir.program("bin/sync", &hang);
    let here = |sc: &str| format!("PATH={}:$PATH; export PATH\n{}", x.dir.path("bin"), x.here(sc));
    let ops = [set("wireless.ap.ssid", "new"), set("network.lan.proto", "static")];
    let (batch, sc) = apply_script(&ops, Dur::secs(timer), ID).unwrap();
    let sc = format!("printf '%s' '{}' | {{\n{}\n}}", batch.replace('\'', r"'\''"), here(&sc));
    let (e, _) = base::log::capture(|| base::exec::shell_within(Dur::secs(limit), &sc).unwrap_err());
    assert_eq!(e.err.kind, base::error::Kind::Timeout, "{hangs}: {e}");
    if x.dir.read("syncs").unwrap_or_default().lines().count() < hangs {
        return None;
    }
    let marker = x.dir.exists(&format!("state/pending-{ID}"));
    let untouched = || {
        x.dir.read("config/wireless").as_deref() == Some("old")
            && x.dir.read("config/network").as_deref() == Some(old)
    };
    assert!(marker || untouched(), "{hangs}: installed without a marker");
    // What the daemon does next. Without a marker there is nothing to take back.
    x.dir.program("bin/sync", "#!/bin/sh\n:\n");
    let (back, out) = run(&mut sh(&here(&rollback_now_script(ID, true))), b"");
    assert_eq!(back, marker, "{hangs}: {out}");
    assert!(untouched(), "{hangs}: {:?}", x.dir.read("config/wireless"));
    for m in ["pending", "restoring"] {
        assert!(!x.dir.exists(&format!("state/{m}-{ID}")), "{hangs}: {m}");
    }
    // The timer comes later, finds no marker and ends without a change.
    x.write("config/wireless", "later");
    let start = std::time::Instant::now();
    let timer = x.dir.path("run/rollback-");
    while start.elapsed().as_secs() < 200
        && std::fs::read_dir("/proc").unwrap().flatten().any(|p| {
            std::fs::read(p.path().join("cmdline"))
                .is_ok_and(|c| String::from_utf8_lossy(&c).contains(&format!("{timer}{ID}")))
        })
    {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    x.check("config/wireless", "later");
    // And the next change finds nothing of it.
    let (_, next) = apply_script(&ops, FIVE_MINUTES, "fedcba9876543210").unwrap();
    let (start, _) = next.split_once("\numask 077").unwrap_or_default();
    let (ok, out) = run(&mut sh(&here(start)), b"");
    assert!(ok && !start.is_empty(), "{out}");
    for dir in ["config", "state", "run"] {
        for f in std::fs::read_dir(x.dir.path(dir)).unwrap() {
            let f = f.unwrap().file_name().into_string().unwrap();
            let ours = f.contains(ID) || f.ends_with(".uow-new");
            assert!(!ours || f.starts_with("timer-"), "{hangs}: {dir}/{f} is left");
        }
    }
    Some(marker)
}

/// Staged files and backups are for root alone, but not what the reloads write.
/// hostapd, which is not root, has to read its files.
#[test]
fn reloads_write_readable_files() {
    use std::os::unix::fs::PermissionsExt;
    const LIST: &str = "run/hostapd-phy0-ap0.maclist";
    let x = transaction();
    let (_, sc) = apply_script(&[set("wireless.ap.ssid", "new")], FIVE_MINUTES, "ID1").unwrap();
    let (first, install) = without_timer(&sc);
    x.dir.remove("state/pending-ID1");
    // An older version has made this one.
    x.write(LIST, "");
    std::fs::set_permissions(x.dir.path(LIST), std::fs::Permissions::from_mode(0o600)).unwrap();
    x.dir.program("run/uci", "#!/bin/sh\necho new > \"$2/wireless\"\n");
    x.write("config/wireless", "old");
    let note = |to: &str| format!("wifi() {{ umask > /etc/oxidair/{to}; }}\n");
    x.run(&format!("PATH={}:$PATH\n{}{first}{install}", x.dir.path("run"), note("apply")), true);
    x.check("config/wireless", "new\n");
    x.check("state/apply", "0022\n");
    let mode = std::fs::metadata(x.dir.path(LIST)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "still for root alone");
    // The timer is a child of the apply and begins with its umask.
    x.run(&format!("umask 077\n{}{}", note("rollback"), x.timer), true);
    x.check("config/wireless", "old");
    x.check("state/rollback", "0022\n");
}
