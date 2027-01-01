// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::options::Options;
use crate::tool_tests::TempDir;
use base::log::capture;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::Arc;

/// Answers every call and shows one 2.4 GHz radio.
const UBUS_RADIO: &str =
    r#"[ "$2" = network.wireless ] && echo '{"radio0":{"config":{"band":"2g"}}}' || echo '{}'"#;
const SETTINGS: &str = "radio.1.phyname=wifi0
radio.1.ieee_mode=11nght20
wireless.1.ssid=example
wireless.1.parent=wifi0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-EAP
aaa.1.wpa.1.pairwise=CCMP
aaa.1.radius.auth.1.ip=192.0.2.1
aaa.1.radius.auth.1.port=1812
aaa.1.radius.auth.1.secret=example-auth
";

/// A router made of stand-in commands, the only ones in its PATH, and a daemon
/// that only logs, with one new Enterprise WLAN in its settings.
struct Router {
    bin: TempDir,
    _state: TempDir,
    ap: Arc<Client>,
    d: Daemon,
}

impl Router {
    fn new() -> Router {
        let (bin, state) = (TempDir::new(), TempDir::new());
        for name in ["awk", "grep", "readlink", "tr"] {
            let path = std::env::var_os("PATH").unwrap();
            let found = std::env::split_paths(&path).map(|p| p.join(name)).find(|p| p.exists());
            symlink(found.expect(name), bin.join(name)).unwrap();
        }
        let path = bin.to_str().unwrap().to_string();
        let ap = Arc::new(Client::func(move |cmd, stdin| {
            base::exec::shell(&format!("export PATH={path}\n{cmd}"), stdin)
        }));
        std::fs::write(state.join("system_cfg.txt"), SETTINGS).unwrap();
        let mut d = Daemon::test(&ap, &state);
        d.core.apply = false;
        let r = Router { bin, _state: state, ap, d };
        r.command("cat", r#"case "$1" in */br-lan/address) echo 02:00:00:00:00:01;; esac"#);
        r.command("hostapd", "# auth_server_shared_secret acct_server_shared_secret");
        r.command(
            "uci",
            "[ \"$2\" = wireless ] && echo wireless.radio0=wifi-device && echo \"wireless.radio0.band='2g'\"\nexit 0",
        );
        r
    }

    fn command(&self, name: &str, script: &str) {
        // Not in place: The file may be running (ETXTBSY)
        let tmp = self.bin.join("new");
        std::fs::write(&tmp, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, self.bin.join(name)).unwrap();
    }

    /// What a sync logs.
    fn sync(&mut self) -> String {
        capture(|| self.d.sync_ap(&self.ap)).1
    }

    /// The retry, now.
    fn retry(&mut self) -> bool {
        self.d.core.wait.enterprise_next = clock::now();
        self.d.check_enterprise(&self.ap)
    }
}

// A new Enterprise WLAN that stayed off because a read failed is planned
// again by itself.
#[test]
fn enterprise_retry() {
    const SECTION: &str = "wireless.unifi_radio0_1";
    let _c = clock::freeze(Time::unix(1_000_000));
    let mut r = Router::new();
    r.command("ubus", "echo 'ubus: no answer' >&2; exit 1");
    assert!(!r.d.check_enterprise(&r.ap), "retry without a waiting WLAN");
    let s = r.sync();
    assert_eq!(s.matches("ENTERPRISE:").count(), 1, "failed read:\n{s}");
    assert!(s.contains("collecting radio features: ") && !s.contains(SECTION), "failed read:\n{s}");
    assert!(!s.contains("example-auth"), "secret in the log");
    let until = |r: &Router| r.d.core.wait.enterprise_next.since(clock::now());
    assert_eq!(until(&r), ENTERPRISE_WAIT_MIN);
    let s = r.sync();
    assert!(!s.contains("ENTERPRISE:"), "logged the same wait twice:\n{s}");

    // Still failing: Quiet, and further and further apart.
    let ((), logged) = capture(|| {
        for want in [60, 120, 240, 300, 300] {
            assert!(!r.retry(), "planned again after another failed read");
            assert_eq!(until(&r), Dur::secs(want));
        }
        // The AP answers but shows no radio: netifd is restarting.
        r.command("ubus", "echo '{}'");
        assert!(!r.retry(), "planned again from a read without a radio");
        let wait = r.d.core.wait.enterprise_wait;
        assert_eq!(
            (wait, until(&r)),
            (ENTERPRISE_WAIT_MAX, ENTERPRISE_WAIT_MAX),
            "the wait ended without a radio"
        );
    });
    assert_eq!(logged, "", "a retry logged");

    // A radio that is switched off is a radio.
    r.command("ubus", &UBUS_RADIO.replacen(r#"{"config""#, r#"{"disabled":true,"config""#, 1));
    assert!(r.retry(), "a radio that is off does not count as one");
    r.command("ubus", UBUS_RADIO);
    assert!(!r.d.check_enterprise(&r.ap), "retry before it is due");
    assert!(r.retry(), "no new plan after a good read");
    let s = r.sync();
    assert_eq!(s.matches("ENTERPRISE:").count(), 1, "good read:\n{s}");
    assert!(s.contains("any more") && s.contains(&format!("{SECTION}.auth_server")), "good read:\n{s}");
    let s = r.sync();
    assert!(!s.contains("ENTERPRISE:"), "logged the end of the wait twice:\n{s}");
    assert!(!r.retry(), "retry after the good read");
    // Reading the uci fails: No plan, so no answer either.
    r.d.core.wait.note_enterprise(Some("example cause"));
    r.command("uci", "exit 1");
    assert!(!r.retry(), "planned again without the AP's uci");
}

// netifd can return an empty radio list on the first sync or between a
// successful retry probe and the sync that follows it.
#[test]
fn no_radios() {
    let _c = clock::freeze(Time::unix(1_000_000));
    let mut r = Router::new();
    let wait = |r: &Router| r.d.core.wait.enterprise_wait;
    r.command("ubus", "echo '{}'");
    let s = r.sync();
    assert!(wait(&r) == ENTERPRISE_WAIT_MIN && !s.contains("PLAN ("), "did not defer the first sync:\n{s}");
    assert!(!r.retry() && wait(&r) == ENTERPRISE_WAIT_MIN * 2, "empty retry did not back off");

    r.command("ubus", UBUS_RADIO);
    assert!(r.retry(), "no retry after the radio appeared");
    r.command("ubus", "echo '{}'");
    let s = r.sync();
    assert!(wait(&r) == ENTERPRISE_WAIT_MIN * 4 && !s.contains("PLAN ("), "lost the wait:\n{s}");

    r.command("ubus", "exit 1");
    assert!(!r.retry(), "treated a failed read as the return of the radios");
    r.command("ubus", UBUS_RADIO);
    assert!(r.retry(), "no retry after the radio returned");
    let s = r.sync();
    assert!(wait(&r) == Dur::ZERO && s.contains(".auth_server"), "did not resume planning:\n{s}");
}

#[test]
fn wired_only_retry() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let mut r = Router::new();
    r.command("uci", "echo 'system.@system[0]=system'");
    r.command("ubus", "echo '{}'");
    r.sync();
    assert!(r.d.core.wait.waiting_for_radios && !r.retry(), "did not wait for radio discovery");
    clock.advance(RADIO_WAIT_MAX);
    assert!(r.retry(), "no wired plan after timeout");
    r.sync();
    let wait = &r.d.core.wait;
    assert!(wait.wired_planned && wait.waiting_for_radios);
    assert!(!r.retry(), "wired plan repeated");
    r.command("ubus", UBUS_RADIO);
    assert!(r.retry(), "did not resume wireless planning");
}

#[test]
fn post_apply_radio_retry() {
    let _c = clock::freeze(Time::unix(1_000_000));
    let mut r = Router::new();
    for i in 1..=3 {
        r.d.core.wait.wait_for_radios();
        r.d.core.wait.after_apply_wait = true;
        r.d.core.replan.at = Time::ZERO;
        r.command("ubus", "echo '{}'");
        assert!(!r.retry() && r.d.core.wait.after_apply_wait, "attempt {i}");
        assert!(r.d.core.replan.at.is_zero(), "empty read consumed a try");
        r.command("ubus", UBUS_RADIO);
        assert!(!r.retry() && !r.d.core.wait.waiting_for_radios, "attempt {i}");
        let replan = &r.d.core.replan;
        assert_eq!((replan.tries, replan.at.is_zero()), (i.min(2), i > 2), "attempt {i}");
    }
}

// The main loop retries by itself. The daemon starts in log-only mode with
// stand-in commands and a controller that never answers.
#[test]
fn enterprise_loop() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let r = Router::new();
    // The first reading is the start of the daemon, the second its first plan.
    let count = r.bin.join("count");
    let count = count.to_str().unwrap();
    r.command(
        "ubus",
        &format!(
            "if [ \"$3\" = board ]; then\n\techo x >> {count}\n\tn=0; while read -r _; do n=$((n+1)); done < {count}\n\t[ $n = 2 ] && exit 1\nfi\n{UBUS_RADIO}"
        ),
    );
    let o = Options {
        ap_addr: "local".into(),
        inform_url: "http://127.0.0.1:1/inform".into(),
        ssh_listen: String::new(),
        health_every: Dur::ZERO,
        ft_on: false,
        state_dir: r.d.core.state_dir.to_str().unwrap().into(),
        ..Options::default()
    };
    let (done, logged) =
        capture(|| crate::start::tests::one_round(o, &r.ap, || clock.advance(ENTERPRISE_WAIT_MIN)));
    done.unwrap();
    assert_eq!(logged.matches("ENTERPRISE: No WLAN is waiting").count(), 1, "not planned again:\n{logged}");
    assert_eq!(logged.matches("PLAN (log-only").count(), 2, "{logged}");
    assert!(logged.contains(".auth_server") && logged.ends_with("stopped by signal\n"), "{logged}");
}
