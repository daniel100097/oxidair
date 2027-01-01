// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testing::{run, TempDir};
use std::process::Command;

fn net() -> Vec<(Ipv4Addr, u8)> {
    vec![(Ipv4Addr::new(192, 0, 2, 2), 24)]
}

#[test]
fn parse() {
    let got = parse_setup(concat!(
        "bridge\nhave hostapd\nhave hostapd_cli\nhave nft\nhave apk\nboot\nhave veth\nhave hostapd_runs\n",
        "free 1500\nwpad wpad-basic-mbedtls\n",
        "route br-lan 192.0.2.1\nnet 192.0.2.2/24\nnet nonsense\nwireless\n",
        r#"{"radio2":{"up":false,"retry_setup_failed":true},"radio0":{"up":false,"retry_setup_failed":true},"#,
        r#""radio1":{"up":false,"pending":true},"radio3":{"disabled":true,"retry_setup_failed":true}}"#
    ));
    let want = Setup {
        bridge: true,
        hostapd: true,
        hostapd_cli: true,
        nft: true,
        apk: true,
        boot: true,
        veth: true,
        hostapd_runs: true,
        wpad: "wpad-basic-mbedtls".into(),
        basic_wpad: "wpad-basic-mbedtls".into(),
        free_kb: 1500,
        route_dev: "br-lan".into(),
        gateway: "192.0.2.1".into(),
        failed_radios: vec!["radio0".into(), "radio2".into()],
        nets: net(),
        mgmt_port: String::new(),
        mesh_mac: String::new(),
    };
    assert_eq!(got, want);
    assert_eq!(parse_setup(""), Setup::default());
    for bad in ["192.0.2.2", "192.0.2.2/33", "192.0.2.2/+4", "192.0.2.2/024", "192.0.2/24", "192.0.2.2/"] {
        assert_eq!(prefix(bad), None, "{bad}");
    }
    let cl = Client::func(|_, _| Err(base::err!("no AP").into()));
    assert!(cl.setup().is_err(), "a failed read gave no error");
}

#[test]
fn guest_lan() {
    for (out, why) in [
        ("route br-lan 192.0.2.1\nnet 192.0.2.2/24\n", ""),
        ("route br-lan.1 192.0.2.1\nnet 198.51.100.2/24\nnet 192.0.2.2/24\n", ""),
        ("net 192.0.2.2/24\n", "no IPv4 default route"),
        ("route wan 192.0.2.1\nnet 192.0.2.2/24\n", "goes through wan"),
        ("route br-lan\nnet 192.0.2.2/24\n", "no gateway address"),
        ("route br-lan 192.0.2.1\nnet 198.51.100.2/24\n", "no IPv4 address in the subnet"),
        ("route br-lan 192.0.2.1\nnet 192.0.2.2/0\n", "no IPv4 address in the subnet"),
    ] {
        match parse_setup(out).guest_lan() {
            Ok(()) => assert_eq!(why, "", "{out}"),
            Err(e) => assert!(!why.is_empty() && e.contains(why), "{out}: {e:?}, want {why:?}"),
        }
    }
}

// The script itself, in a shell whose PATH holds stand-ins and the few text
// tools it needs, on a made-up file tree.
#[test]
fn script() {
    let (root, bin) = (TempDir::new(), TempDir::new());
    for tool in ["awk", "sed", "grep"] {
        let (ok, p) = run(Command::new("sh").args(["-c", &format!("command -v {tool}")]), b"");
        assert!(ok, "no {tool}");
        std::os::unix::fs::symlink(p.trim(), bin.path(tool)).unwrap();
    }
    let calls = root.path("calls");
    let stub = |name: &str, body: &str| bin.program(name, &format!("#!/bin/sh\n{body}"));
    stub(
        "ip",
        &format!(
            r#"echo "$*" >> {calls}
case "$*" in
"-4 route show default") echo "default via 192.0.2.1 dev br-lan  src 192.0.2.2 ";;
"-4 addr show br-lan") echo "    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan";;
*) exit 1;;
esac
"#
        ),
    );
    stub(
        "df",
        r#"[ "$2" = /overlay ] && { echo "no /overlay" >&2; exit 1; }
printf 'Filesystem 1K-blocks Used Available Use%% Mounted on\n/dev/a-device-with-a-long-name\n 60000 1000 50000 2%% /\n'
"#,
    );
    stub(
        "ubus",
        &format!(
            "echo \"ubus $*\" >> {calls}\necho '{{\"radio0\": {{\"up\": false, \"retry_setup_failed\": true}}}}'\n"
        ),
    );
    for c in ["nft", "apk"] {
        stub(c, &format!("echo {c} >> {calls}\n")); // must be looked up, not run
    }
    // a working hostapd exits with 1 after its version
    stub("hostapd", "echo hostapd v2.12-devel >&2; exit 1\n");
    let read = || {
        let mut script = SETUP_SCRIPT.to_string();
        for dir in ["/sys/", "/lib/", "/usr/lib/", "/etc/"] {
            script = script.replace(&format!(" {dir}"), &format!(" {}{dir}", root.path("")));
        }
        let mut c = Command::new("/bin/sh");
        let (ok, out) = run(c.args(["-c", &script]).env_clear().env("PATH", bin.path("")), b"");
        assert!(ok, "{out}");
        parse_setup(&out)
    };
    let mut want = Setup {
        hostapd: true,
        hostapd_runs: true,
        free_kb: 50000,
        nft: true,
        apk: true,
        route_dev: "br-lan".into(),
        gateway: "192.0.2.1".into(),
        failed_radios: vec!["radio0".into()],
        nets: net(),
        ..Setup::default()
    };
    assert_eq!(read(), want);
    // each sign of the veth driver alone
    root.write("lib/modules/6.12/modules.builtin", "kernel/drivers/net/loopback.ko\n");
    for sign in [
        "sys/module/veth/x",
        "sys/class/net/uowft0/x",
        "lib/modules/6.12/veth.ko",
        "lib/apk/packages/kmod-veth.list",
        "lib/modules/6.12/modules.builtin",
    ] {
        root.write(sign, "kernel/drivers/net/veth.ko\n");
        assert!(read().veth, "{sign}: no veth driver found");
        root.remove(sign);
        // when empty
        std::fs::remove_dir(std::path::Path::new(&root.path(sign)).parent().unwrap()).ok();
        assert!(!read().veth, "{sign}: veth is still there");
    }
    root.write("etc/rc.d/S19oxidair-early", ""); // another service
    assert!(!read().boot, "the early script taken for the service");
    for f in [
        "sys/class/net/br-lan/address",
        "lib/modules/6.12/veth.ko",
        "lib/apk/packages/wpad-basic-mbedtls.list",
        "etc/rc.d/S99oxidair",
    ] {
        root.write(f, "");
    }
    (want.boot, want.bridge, want.veth) = (true, true, true);
    want.wpad = "wpad-basic-mbedtls".into();
    want.basic_wpad = want.wpad.clone();
    assert_eq!(read(), want);
    // the wireless uplink with the address of a bridge
    stub("jsonfilter", "case $2 in *unifi_mesh*) echo phy1-sta0;; esac\n");
    root.write("sys/class/net/phy1-sta0/address", "02:00:00:00:00:05\n");
    root.write("sys/class/net/br-lan/address", "02:00:00:00:00:01\n");
    root.write("sys/class/net/br-uow30/address", "02:00:00:00:00:05\n");
    assert_eq!(read().mesh_mac, "br-uow30");
    root.write("sys/class/net/br-uow30/address", "02:00:00:00:00:01\n");
    assert_eq!(read(), want);
    // a file that a full flash cut off
    stub("hostapd", "kill -SEGV $$\n");
    root.write("lib/apk/packages/hostapd-common.list", "");
    root.write("lib/apk/packages/hostapd-utils.list", "");
    want.hostapd_runs = false;
    assert_eq!(read(), want, "broken hostapd");
    root.remove("lib/apk/packages/wpad-basic-mbedtls.list");
    let got = read();
    assert_eq!((got.wpad.as_str(), got.basic_wpad.as_str()), ("", ""));
    root.write("lib/apk/packages/wpad-mbedtls.list", "");
    let got = read();
    assert_eq!((got.wpad.as_str(), got.basic_wpad.as_str()), ("wpad-mbedtls", ""));
    for l in root.read("calls").unwrap().lines() {
        let known = ["-4 route show default", "-4 addr show br-lan", "-4 addr show br-lan.1"];
        assert!(known.contains(&l) || l == "ubus call network.wireless status", "the script ran {l:?}");
    }
}

#[test]
fn scrubber() {
    let mut scrub = crate::text_scrubber();
    let got = scrub("0a:11:22:33:44:55 at 198.51.100.7")
        + ", "
        + &scrub("192.0.2.1 and 198.51.100.7, again 0A:11:22:33:44:55");
    let want = "02:00:00:00:00:01 at 192.168.1.1, 192.168.1.2 and 192.168.1.1, again 02:00:00:00:00:01";
    assert_eq!(got, want);
}
