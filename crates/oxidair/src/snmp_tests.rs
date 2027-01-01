// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use base::err;
use base::exec::Failed;
use device::Reply;
use std::sync::{Arc, Mutex};

/// An AP that takes every snmpd configuration, and the last one.
fn agent() -> (Arc<Client>, Arc<Mutex<String>>) {
    let config = Arc::new(Mutex::new(String::new()));
    let c = config.clone();
    let ap = Client::func(move |_, stdin| {
        *c.lock().unwrap() = String::from_utf8(stdin.unwrap_or_default().to_vec()).unwrap();
        Ok(b"changed".to_vec())
    });
    (Arc::new(ap), config)
}

#[test]
fn fail_closed() {
    const COMMUNITY: &str = "snmp.community=test-only\n";
    const USER: &str = "snmp.user.1.name=monitor\nsnmp.user.1.password=test-only\n";
    let (ap, config) = agent();
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    let mut apply = |settings: &str| {
        std::fs::write(d.core.cfg_path(), format!("snmp.status=enabled\n{settings}")).unwrap();
        d.sync_snmp(&ap);
        config.lock().unwrap().clone()
    };
    for bad in [
        "",
        COMMUNITY,
        &format!("snmp.version=unknown\n{COMMUNITY}"),
        "snmp.version=1_2c\n",
        "snmp.version=1_2c\nsnmp.community=bad value\n",
        "snmp.version=3\nsnmp.user.1.name=monitor\n",
        "snmp.version=3\nsnmp.user.1.password=test-only\n",
        &format!("snmp.version=all\n{USER}"),
        &format!("snmp.version=all\n{COMMUNITY}"),
    ] {
        let good = apply(&format!("snmp.version=1_2c\n{COMMUNITY}"));
        assert!(good.starts_with("# unifi-openwrt: explicit SNMP settings\n"), "{good}");
        assert!(
            good.contains("rocommunity test-only default") && good.contains("rocommunity6 test-only default")
        );
        assert_eq!(apply(bad), "", "incomplete settings left SNMP active: {bad:?}");
    }
    let v3 = apply(&format!("snmp.version=3\n{USER}"));
    assert!(v3.contains("rouser monitor priv") && !v3.contains("rocommunity"), "{v3}");
}

#[test]
fn same_version() {
    let (ap, config) = agent();
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    let mut apply = |cfg_version: &str, mgmt_cfg: &str, system_cfg: &str| {
        let r = Reply {
            kind: "setparam".into(),
            cfg_version: cfg_version.into(),
            mgmt_cfg: mgmt_cfg.into(),
            system_cfg: system_cfg.into(),
            ..Reply::default()
        };
        let o = d.core.x.handle(&serde_json::to_vec(&r).unwrap(), clock::now()).unwrap();
        d.check_snmp(&ap, o.system_cfg_saved);
        (d.core.x.s.cfg_version.clone(), !config.lock().unwrap().is_empty())
    };
    const ON: &str = "snmp.status=enabled\nsnmp.version=1_2c\n";
    apply("one", "", &format!("{ON}snmp.community=test-only\n"));
    let after = apply("", "cfgversion=two\n", "");
    assert_eq!(after, ("two".into(), true), "expected existing settings after management update");
    assert!(!apply("two", "", ON).1, "kept previous credentials at the same version");
}

#[test]
fn retry_on_noop() {
    let clock = clock::freeze(Time::unix(1_000_000));
    let attempts = Arc::new(Mutex::new(0));
    let n = attempts.clone();
    let ap = Arc::new(Client::func(move |_, _| {
        let mut n = n.lock().unwrap();
        *n += 1;
        if *n == 1 {
            return Err(Failed::new(err!("reload failed")));
        }
        Ok(b"changed".to_vec())
    }));
    let dir = TempDir::new();
    let mut d = Daemon::test(&ap, &dir);
    std::fs::write(d.core.cfg_path(), "snmp.status=disabled\n").unwrap();
    d.check_snmp(&ap, true);
    for (later, want) in [(29, 1), (1, 2), (60, 2)] {
        clock.advance(Dur::secs(later));
        d.check_snmp(&ap, false);
        assert_eq!(*attempts.lock().unwrap(), want, "after {later} s more");
    }
}

#[test]
fn no_radios() {
    let mut s = crate::sim::Sim::new(1);
    s.s().no_radios = true;
    s.write_cfg("snmp.status=enabled\nsnmp.version=1_2c\n");
    let removed = Arc::new(Mutex::new(false));
    let (r, air) = (removed.clone(), s.ap.clone());
    let ap = Arc::new(Client::func(move |cmd, stdin| {
        if cmd.contains(openwrt::SNMP_CONF) {
            *r.lock().unwrap() = stdin.is_none_or(<[u8]>::is_empty);
            return Ok(b"changed".to_vec());
        }
        match stdin {
            Some(b) => air.run_stdin(cmd, b),
            None => air.run(cmd),
        }
    }));
    s.d.core.apply = false;
    s.run(|s| s.d.sync_ap(&ap));
    assert!(!*removed.lock().unwrap(), "changed SNMP in log-only mode");
    s.d.core.apply = true;
    s.run(|s| s.d.sync_ap(&ap));
    assert!(*removed.lock().unwrap(), "kept the previous credentials while waiting for radios");
}
