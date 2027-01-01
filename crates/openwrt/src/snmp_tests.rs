// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testing::{answer, run, sh, TempDir};
use std::sync::Arc;

fn cfg(kv: &[(&str, &str)]) -> Cfg {
    kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn config() {
    assert_eq!(snmp_config(&Cfg::new()).unwrap(), "");
    let c = snmp_config(&cfg(&[
        ("snmp.status", "enabled"),
        ("snmp.version", "all"),
        ("snmp.community", "s3cret"),
        ("snmp.location", "hall\nway"),
        ("snmp.contact", "me"),
        ("snmp.user.1.name", "mon"),
        ("snmp.user.1.password", "longenough"),
    ]))
    .unwrap();
    for want in [
        "rocommunity s3cret default",
        "sysLocation hall way",
        "sysContact me",
        "createUser mon SHA \"longenough\" AES \"longenough\"",
        "rouser mon priv",
    ] {
        assert!(c.contains(want), "missing {want:?} in\n{c}");
    }
    let on = |version, more: &[(&str, &str)]| {
        snmp_config(&cfg(&[&[("snmp.status", "enabled"), ("snmp.version", version)], more].concat()))
    };
    assert!(on("3", &[]).is_err(), "v3 without a user must be off");
    assert!(on("1_2c", &[("snmp.community", "bad\"q")]).is_err(), "a quote in the community must be refused");
    assert!(on("1_2c", &[("snmp.community", "a\nrwcommunity b")]).is_err());
    assert!(on("2", &[("snmp.community", "a")]).is_err());
    let user = |p| on("3", &[("snmp.user.1.name", "mon"), ("snmp.user.1.password", p)]);
    assert!(user("1234567").is_err() && user("12345678").is_ok() && user(&"x".repeat(65)).is_err());
}

#[test]
fn upgrade() {
    let init = base::golden::root().join("packaging/files/etc/init.d/oxidair");
    let mut script = std::fs::read_to_string(init).unwrap();
    let dir = TempDir::new();
    dir.program("snmpd", "#!/bin/sh\nexit 1\n");
    let kv = [("snmp.status", "enabled"), ("snmp.version", "1_2c"), ("snmp.community", "test-only")];
    let conf = snmp_config(&cfg(&kv)).unwrap();
    // Run just the SNMP part of the packaged init script with a stand-in procd.
    for (path, here) in [
        (SNMP_CONF, "./snmpd.conf"),
        ("/usr/sbin/snmpd", "./snmpd"),
        ("/etc/init.d/snmpd", "./absent"),
        ("/var/lib/snmp", "./var"),
    ] {
        script = script.replace(path, here);
    }
    script.push_str(
        r#"
procd_open_instance() { echo "$1"; }
procd_set_param() { :; }
procd_close_instance() { :; }
start_snmp
"#,
    );
    let legacy = "# written by unifi-openwrt from the UniFi's snmp settings\nrocommunity public default\n";
    for (name, config, want) in [
        ("empty", "", ""),
        ("legacy", legacy, ""),
        ("old header first", &format!("# legacy\n{conf}"), ""),
        ("validated", &conf, "snmp"),
    ] {
        dir.write("snmpd.conf", config);
        let (ok, out) = run(sh(&script).current_dir(dir.path("")), b"");
        assert!(ok && out.trim() == want, "{name}: instance {out:?}");
    }
}

#[test]
fn removal_retry() {
    let dir = Arc::new(TempDir::new());
    dir.write("conf", "old");
    dir.program(
        "reload",
        "#!/bin/sh\nif [ ! -e attempted ]; then touch attempted; exit 1; fi\ntouch stopped\n",
    );
    dir.program("ubus", "#!/bin/sh\n[ ! -e stopped ] && echo true\n");
    dir.program("jsonfilter", "#!/bin/sh\ncat\n");
    let d = dir.clone();
    let ap = Client::func(move |cmd, stdin| {
        let script = cmd.replace(SNMP_CONF, "./conf").replace("/etc/init.d/oxidair", "./reload");
        let path = format!("{}:/usr/bin:/bin", d.path(""));
        answer(sh(&script).current_dir(d.path("")).env_clear().env("PATH", path), stdin)
    });
    let e = ap.sync_snmp("").1.expect_err("expected reload failure");
    assert!(!dir.exists("conf"), "old file still present: {e}");
    let (changed, r) = ap.sync_snmp("");
    assert!(changed && r.is_ok(), "reload not retried: {r:?}");
    assert!(dir.exists("stopped"), "managed service still running");
    // A stale temporary file can be removed, but disabling SNMP should
    // never open it for writing.
    std::os::unix::fs::symlink("scratch", dir.path("conf.new")).unwrap();
    let (changed, r) = ap.sync_snmp("");
    assert!(!changed && r.is_ok(), "reloaded a stopped service: {r:?}");
    assert!(!dir.exists("scratch"), "wrote a temporary config with SNMP off");
}

#[test]
fn not_installed() {
    let ap = Client::func(|_, stdin| {
        assert_eq!(stdin, Some(&b"x"[..]));
        Ok(b"nosnmpd\n".to_vec())
    });
    let (changed, r) = ap.sync_snmp("x");
    assert!(changed && r.unwrap_err().to_string().contains("snmpd is not installed"));
}
