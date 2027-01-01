// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::guest_testutil::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command, Stdio};

const AP_MAC: &str = "02:00:00:00:00:01";

fn lan_with_mac() -> GuestLAN {
    GuestLAN { mac: AP_MAC.into(), ..GuestLAN::default() }
}

fn addrs(v: &[&str]) -> Vec<Ipv4Addr> {
    v.iter().map(|a| a.parse().unwrap()).collect()
}

/// A portal on the console, the AP's gateway.
fn console() -> Guest {
    Guest {
        portal: true,
        portal_url: "http://192.0.2.1:8880/guest/s/default/".into(),
        portal_host: "192.0.2.1".into(),
        ..Guest::default()
    }
}

#[track_caller]
fn has(rs: &str, wants: &[&str]) {
    for want in wants {
        assert!(rs.contains(want), "missing {want:?} in\n{rs}");
    }
}

#[test]
fn ruleset() {
    let g = Guest { restricted: names(&["192.168.0.0/16", "10.0.0.0/8"]), ..Guest::default() };
    let dns = addrs(&["192.0.2.53", "192.0.2.1"]);
    let rs = guest_ruleset(&names(&["phy0-ap2", "phy1-ap2"]), &g, &dns, lan_with_mac()).unwrap();
    has(
        &rs,
        &[
            r#""phy0-ap2", "phy1-ap2""#,
            "10.0.0.0/8, 192.168.0.0/16",
            "192.0.2.53, 192.0.2.1",
            "ip daddr @restricted drop",
            "ether daddr set 02:00:00:00:00:01",
        ],
    );
    let bad = guest_ruleset(&names(&["x; flush ruleset"]), &g, &[], GuestLAN::default());
    assert_eq!(bad.unwrap_err().to_string(), r#"bad interface name "x; flush ruleset""#);
    let g = Guest { restricted: names(&["1.2.3.0/24 }"]), ..Guest::default() };
    let bad = guest_ruleset(&names(&["a"]), &g, &[], GuestLAN::default());
    assert_eq!(bad.unwrap_err().to_string(), r#"bad address "1.2.3.0/24 }""#);
    let lan = GuestLAN { mac: "02:00:00:00:00:01 }".into(), ..GuestLAN::default() };
    assert!(guest_ruleset(&names(&["a"]), &Guest::default(), &[], lan).is_err());
}

#[test]
fn portal_ruleset() {
    let g = Guest { restricted: names(&["192.168.0.0/16"]), ..console() };
    let rs = guest_ruleset(&guest_ap2(), &g, &addrs(&["192.0.2.53"]), lan_with_mac()).unwrap();
    has(
        &rs,
        &[
            r#"iifname @guest_ifs meta ibrname "br-lan" ether type ip tcp dport 8882 meta mark set 0x10000001 meta pkttype set host"#,
            "ip daddr 192.0.2.1 tcp dport 8880 accept",
            "ip daddr 192.0.2.1 tcp dport 8444 accept",
            "iifname . ether saddr . ip saddr @authorized accept\n\t\tdrop",
            r#"iifname @guest_ifs meta ibrname "br-lan" iifname . ether saddr . ip saddr != @authorized ip daddr != @pre_allow tcp dport 80 meta mark set 0x10000000"#,
        ],
    );
}

// The AP's own services are closed whatever addresses it has, and a name that
// leads to the AP opens nothing there.
#[test]
fn ap_itself() {
    let dns = addrs(&["192.0.2.1"]);
    let named = Guest {
        pre_names: names(&["social.example.org"]),
        pre_ips: vec!["192.0.2.2".parse().unwrap()],
        ..portal()
    };
    for g in [Guest::default(), portal(), named] {
        let rs = guest_ruleset(&guest_ap2(), &g, &dns, lan_with_mac()).unwrap();
        let (ap, input) = (chain_of(&rs, "guest_ap"), chain_of(&rs, "input_hook"));
        assert!(
            ap.ends_with("\n\t\tmeta mark set 0x20000000 jump guest_in") && input.ends_with("jump guest_ap"),
            "{ap}\n{input}"
        );
        for open in ["@pre_allow", "@guest_web", "@authorized", "@restricted"] {
            assert!(!ap.contains(open), "{open} counts for the AP:\n{ap}");
        }
        assert_eq!(ap.contains("ip daddr 192.0.2.7 tcp dport 8880 accept"), g.portal, "{ap}");
        // Groups and EAPOL stay out of the way past the AP, ahead of all that is open
        let past = chain_of(&rs, "guest_in");
        let group = past.find("ether daddr & 01:00:00:00:00:00").unwrap();
        assert!(!past.contains("0x888e") && Some(group) < past.find("ip daddr @dns"), "{past}");
        assert_eq!(
            past.split("ether daddr &").next().unwrap().matches("accept").count(),
            1,
            "only DHCP comes before it:\n{past}"
        );
    }
}

#[test]
fn callback_mark() {
    for vlans in [false, true] {
        let rules = guest_nat(vlans, "br-lan");
        has(&rules, &["meta mark 0x10000001 tcp dport 8882 redirect to :8882"]);
        // The guests of a VLAN go to their own redirector, ahead of the rule for all
        let vlan = rules
            .find(r#"iifname "br-uow*" meta mark & 0x30000000 == 0x10000000 tcp dport 80 redirect to :8086"#);
        let all =
            rules.find("\tmeta mark & 0x30000000 == 0x10000000 tcp dport 80 redirect to :8085").unwrap();
        assert!(vlans == vlan.is_some() && vlan < Some(all), "VLANs {vlans}:\n{rules}");
        assert!(vlans || !rules.contains("br-uow"), "{rules}");
    }
}

// GUEST_NFT_OUT=file cargo test ... guest_dump: write first install and
// an identical resync for `nft -c -f` on a real AP.
#[test]
fn guest_dump() {
    let Ok(out) = std::env::var("GUEST_NFT_OUT") else { return };
    let g = Guest { restricted: names(&["192.168.0.0/16", "10.0.0.0/8"]), ..console() };
    let own: Ipv4Addr = "192.0.2.2".parse().unwrap();
    let mut lan = GuestLAN {
        ip: Some(own),
        local: Some(own),
        addrs: vec![own],
        mac: "02:00:00:00:00:02".into(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        gateway_mac: AP_MAC.into(),
        uplink: "lan1".into(),
        subnet: Prefix::parse("192.0.2.0/24"),
        vlans: names(&["br-uow77"]),
        ..GuestLAN::default()
    };
    let mut rules = String::new();
    for _ in 0..2 {
        let rs = guest_ruleset(&names(&["nosuch-ap9"]), &g, &addrs(&["192.0.2.53"]), lan.clone()).unwrap();
        rules += &[
            &guest_nat(true, "br-lan"),
            "
",
            &rs,
        ]
        .concat();
        lan.marker = marker_of(&rs).unwrap().into();
    }
    std::fs::write(out, rules.replace("unifi_guest", "unifi_guest_check")).unwrap();
}

// What the controller's guest settings may carry into the ruleset and into
// the redirect script.
#[test]
fn hostile_settings() {
    let load = |g: &Guest| guest_ruleset(&names(&["a"]), g, &[], GuestLAN::default());
    load(&console()).expect("an ordinary portal was refused");
    for u in [
        "http://192.0.2.1:8880/guest/$(reboot)/",
        "http://192.0.2.1:8880/guest/`reboot`/",
        r#"http://192.0.2.1:8880/guest/"; reboot; ""#,
        r"http://192.0.2.1:8880/guest/\",
        "http://192.0.2.1:8880/gu est/",
        "http://192.0.2.1:8880/guest/\nreboot",
        "http://192.0.2.1:8880/guest/\n",
        "ftp://192.0.2.1/",
        "",
        "http:///guest",
        "http://192.0.2.1:80:80/",
        "http://192.0.2.1/%zz",
        "http://192.0.2.1/é",
    ] {
        let e = load(&Guest { portal_url: u.into(), ..console() });
        assert!(e.is_err(), "portal URL {u:?} was taken");
    }
    let zone = "fe80::1% }; } table ip evil { chain c { type filter hook input priority 0; } }";
    for (name, g) in [
        ("portal host", Guest { portal_host: zone.into(), ..console() }),
        ("restricted", Guest { restricted: names(&[zone]), ..Guest::default() }),
        ("pre-allow", Guest { pre_allow: names(&[zone]), ..Guest::default() }),
        ("IPv6", Guest { restricted: names(&["2001:db8::/32"]), ..Guest::default() }),
    ] {
        assert!(load(&g).is_err(), "{name}: an address that is not IPv4 was taken");
    }
}

// When the guest settings cannot be applied the guests are cut off.
#[test]
fn closed() {
    let rs = guest_closed(&names(&["phy0-ap2", "phy1-ap2"]), NO_GATEWAY).unwrap();
    has(
        &rs,
        &[
            r#"elements = { "phy0-ap2", "phy1-ap2" }"#,
            "iifname @guest_ifs drop",
            "oifname @guest_ifs drop",
            "set authorized",
            "delete table bridge unifi_guest",
        ],
    );
    // both directions of forwarding and the way to the AP itself
    let n = |what| rs.matches(what).count();
    assert!(
        n("iifname @guest_ifs drop") == 2 && n("jump") == 0 && n("accept;") == 3,
        "the closed ruleset lets something through:\n{rs}"
    );
    assert!(
        guest_closed(&names(&["x; flush ruleset"]), NO_GATEWAY).is_err(),
        "a bad interface name was taken"
    );
}

// The portal scripts run under set -e, as set_guest runs them. The pid file
// may name a process that is gone, or another program by now: Neither may
// stop the script, and the other program is not ours to stop.
#[test]
fn portal_script_pid() {
    let dir = TempDir::new();
    let run = |script: &str, cmdline: &str| {
        base::error::ignore(std::fs::remove_dir_all(dir.path("proc")));
        base::error::ignore(std::fs::remove_file(dir.path("calls")));
        dir.write("pid", "4242");
        if !cmdline.is_empty() {
            dir.write("proc/4242/cmdline", cmdline);
        }
        let s = script
            .replace("/var/run/unifi-portal.pid", &format!("{dir}/pid"))
            .replace("/var/run/oxidair", &format!("{dir}/run"))
            .replace("/proc/", &format!("{dir}/proc/"));
        let pre = format!("set -e\nkill() {{ echo \"kill $*\" >> {dir}/calls; return 1; }}\nuhttpd() {{ echo stdout; echo stderr >&2; echo started >> {dir}/calls; }}\nchmod() {{ :; }}\n");
        let (ok, out) = sh(&format!("{pre}{s}\nwait\necho end"));
        // A real redirector stays up. An inherited pipe keeps Run waiting
        // for EOF and the inform loop never gets to open the listener.
        assert!(
            !out.contains("stdout") && !out.contains("stderr"),
            "redirector inherited the provisioning pipes: {out}"
        );
        (ok, out + &dir.read("calls"))
    };
    let start = portal_start("http://192.0.2.1:8880/guest/s/default/");
    assert!(start.starts_with(&format!("{RUN_DIR_SCRIPT}\n")), "the runtime directory is not made first");
    let ours = "uhttpd\0-f\0-h\0/var/run/oxidair/portal\0-x\0/cgi-bin\0";
    let before = "uhttpd\0-f\0-h\0/var/run/unifi-openwrt/portal\0-x\0/cgi-bin\0";
    let old = "uhttpd\0-f\0-h\0/tmp/unifi-portal\0-x\0/cgi-bin\0";
    let other = "dnsmasq\0--conf-file=/dev/null\0";
    for (name, script, cmdline, kill, started) in [
        ("start, our redirector runs", start.as_str(), ours, false, false),
        ("start, an older redirector runs", &start, old, true, true),
        ("start, the pid is another program", &start, other, false, true),
        ("start, the pid is gone", &start, "", false, true),
        ("stop, our redirector runs", PORTAL_STOP, ours, true, false),
        ("stop, one started as unifi-openwrt runs", PORTAL_STOP, before, true, false),
        ("stop, an older redirector runs", PORTAL_STOP, old, true, false),
        ("stop, the pid is another program", PORTAL_STOP, other, false, false),
        ("stop, the pid is gone", PORTAL_STOP, "", false, false),
    ] {
        // The runtime directory is another one here, so the process is too
        let cmdline = cmdline.replace("/var/run/oxidair", &format!("{dir}/run"));
        let script = script.replace(r"oxidair/portal \|", &format!(r"{dir}/run/portal \|"));
        let (ok, got) = run(&script, &cmdline);
        assert!(
            ok && got.contains("end")
                && got.contains("kill 4242\n") == kill
                && got.contains("started") == started,
            "{name}: want kill={kill} started={started}\n{got}"
        );
    }
}

#[test]
fn wlans() {
    let st = crate::WifiState::parse(
        r#"wireless.a=wifi-iface
=== ids
a
=== status
{"radio0":{"interfaces":[{"section":"a","ifname":"phy0-ap0","config":{"mode":"ap","ssid":"one"}},{"section":"b","ifname":"phy0-ap1","config":{"mode":"ap","ssid":"two"}}]}}"#,
    )
    .unwrap();
    let want =
        translate::VAP { ssid: "two".into(), device: "radio0".into(), guest: true, ..Default::default() };
    assert_eq!(st.wlans(&names(&["phy0-ap1", "phy1-ap0"])), [want]);
}

// The script runs in a shell with a stand-in for nft.
#[test]
fn table() {
    const OURS: &str = "case $2 in tables) echo 'table bridge other\ntable bridge unifi_guest';; ";
    let open = |ifnames: &[&str]| Some(Some(GuestTable { closed: false, ifnames: names(ifnames) }));
    for (name, nft, want) in [
        ("no table", "echo 'table bridge other'".to_string(), Some(None)),
        ("nft fails", "exit 1".into(), None),
        ("table read fails", format!("{OURS}table) exit 1;; esac"), None),
        ("other tables", "echo 'table bridge unifi_guest_vlan'".into(), Some(None)),
        ("no interfaces", format!("{OURS}table) echo 'chain guest_policy_1 {{';; set) echo 'set guest_ifs {{ type ifname }}';; esac"), open(&[])),
        ("interfaces", format!("{OURS}table) echo 'chain guest_policy_1 {{';; set) echo 'elements = {{ \"phy0-ap1\",'; echo ' \"phy1-ap0\" }}';; esac"), open(&["phy0-ap1", "phy1-ap0"])),
        ("cut off", format!("{OURS}table) echo 'chain input_hook {{';; set) echo 'elements = {{ \"phy0-ap1\" }}';; esac"), Some(Some(GuestTable { closed: true, ifnames: names(&["phy0-ap1"]) }))),
    ] {
        let cl = Client::func(move |cmd, _| {
            base::exec::shell(&format!("nft() ( [ \"$1\" = -t ] && shift\n{nft}\n)\n{cmd}"), None)
        });
        assert_eq!(cl.guest_table().ok(), want, "{name}");
    }
}

// The rules for the next start of the AP are written once, for root alone.
#[test]
fn guest_boot_file() {
    let dir = TempDir::new();
    let file = dir.path("etc/guest-boot.nft");
    let client = |pre: &str| {
        let (pre, to) = (pre.to_string(), file.display().to_string());
        Client::func(move |cmd, input| {
            base::exec::shell(&(pre.clone() + &cmd.replace(GUEST_BOOT_FILE, &to)), input)
        })
    };
    let cl = client("");
    let save = |g: &Guest, ifs: &[&str]| {
        cl.save_guest_boot(&names(ifs), g).unwrap();
        std::fs::metadata(&file).ok()
    };
    let read = || dir.read("etc/guest-boot.nft");
    let left = || std::fs::read_dir(dir.path("etc")).unwrap().count();
    let mut g = Guest::default();
    let first = save(&g, &["phy0-ap2"]).unwrap();
    assert_eq!(first.permissions().mode() & 0o777, 0o600);
    has(&read(), &[r#"elements = { "phy0-ap2" }"#, "iifname @guest_ifs drop"]);
    // A new file, whose time is another one: The clock of a file system ticks slowly
    let id = |m: &std::fs::Metadata| (m.ino(), m.mtime(), m.mtime_nsec());
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(id(&save(&g, &["phy0-ap2"]).unwrap()), id(&first), "the same rules were written again");
    assert_ne!(id(&save(&g, &["phy0-ap2", "phy1-ap2"]).unwrap()), id(&first), "other names were not written");
    // With the portal on a VLAN the AP is protected there from the start too, by
    // the rules that guest_vlans finds in place then
    g.vlans = names(&["77", "78"]);
    save(&g, &["phy0-ap2"]);
    assert!(!read().contains("br-uow"), "the portal is off:\n{}", read());
    g.portal = true;
    save(&g, &["phy0-ap2"]);
    let (vlan, marker) = guest_vlan_rules(&names(&["br-uow77", "br-uow78"]), &[]);
    let b = read();
    assert!(b.ends_with(&vlan), "the VLANs are not protected:\n{b}");
    has(&b, &[&marker, "table bridge unifi_guest {"]);
    g.vlans = names(&["77; reboot"]);
    assert!(cl.save_guest_boot(&guest_ap2(), &g).is_err(), "a bad VLAN was taken");
    let g = Guest::default();
    assert!(save(&g, &[]).is_none(), "the file is still there without a guest WLAN");
    assert_eq!(left(), 0);
    assert!(cl.save_guest_boot(&names(&["x; flush ruleset"]), &g).is_err(), "a bad name was taken");
    // A full flash leaves the old rules and no part of the new ones
    save(&g, &["phy0-ap2"]);
    for broken in ["mv() { return 1; }\n", "fsync() { return 1; }\nsync() { return 1; }\n"] {
        let full = client(broken);
        assert!(full.save_guest_boot(&names(&["phy1-ap2"]), &g).is_err(), "a failure was not reported");
        assert_eq!(left(), 1);
        has(&read(), &[r#""phy0-ap2""#]);
    }
}

// Only an AP without guest rules gets the saved ones, and no file is no error.
#[test]
fn load_guest_boot() {
    for (table, rules, nft, want, loads) in [
        (false, "x", 0, Ok(true), 1),
        (true, "x", 0, Ok(false), 0),
        (false, "", 0, Ok(false), 0),
        (false, "x", 1, Err(()), 1),
    ] {
        let dir = TempDir::new();
        if !rules.is_empty() {
            dir.write("rules", rules);
        }
        let (to, here) = (format!("{dir}/rules"), dir.to_string());
        let list = u8::from(!table);
        let cl = Client::func(move |cmd, _| {
            let pre = format!("nft() {{ [ \"$1\" = list ] && return {list}; echo \"$*\" >> {here}/calls; return {nft}; }}\n");
            base::exec::shell(&(pre + &cmd.replace(GUEST_BOOT_FILE, &to)), None)
        });
        assert_eq!(cl.load_guest_boot().map_err(|_| ()), want, "table {table}, rules {rules:?}");
        assert_eq!(dir.read("calls"), format!("-f {dir}/rules\n").repeat(loads));
    }
}

/// A file that is installed on the router.
fn packaged(name: &str) -> String {
    std::fs::read_to_string(base::golden::root().join("packaging/files").join(name)).unwrap()
}

// At boot the guests are cut off only when a daemon will come and let them in.
#[test]
fn boot_script() {
    let dir = TempDir::new();
    let script = packaged("etc/init.d/oxidair-early")
        // tools/takeover_test.sh and tools/full_wpad_test.sh run them on an OpenWrt
        .replace("/usr/lib/oxidair/takeover.sh boot", ":")
        .replace("/usr/lib/oxidair/full-wpad.sh boot", ":")
        .replace(GUEST_BOOT_FILE, &format!("{dir}/rules"))
        .replace("/etc/oxidair/state/system_cfg.txt", &format!("{dir}/cfg"))
        .replace("/usr/bin/oxidair", &format!("{dir}/oxidair"))
        .replace("/etc/init.d/oxidair enabled", "service enabled");
    const ON: &str = "main.enabled=1 main.apply=1";
    for (name, rules, cfg, service, conf, daemon, want) in [
        ("guests", "x", "x", 0, ON, 0o755, true),
        ("no guest WLAN", "", "x", 0, ON, 0o755, false),
        ("service off", "x", "x", 1, ON, 0o755, false),
        ("not enabled", "x", "x", 0, "main.enabled=0", 0o755, false),
        ("log-only", "x", "x", 0, "main.enabled=1 main.apply=0", 0o755, false),
        ("defaults: apply", "x", "x", 0, "main.enabled=1", 0o755, true),
        ("defaults: not enabled", "x", "x", 0, "main.apply=1", 0o755, false),
        ("no settings", "x", "", 0, ON, 0o755, false),
        ("no daemon", "x", "x", 0, ON, 0o644, false),
    ] {
        dir.write("rules", rules);
        dir.write("cfg", cfg);
        dir.write("oxidair", "");
        std::fs::set_permissions(dir.path("oxidair"), PermissionsExt::from_mode(daemon)).unwrap();
        // as in OpenWrt's functions.sh: variable, section, option, default
        let mut pre = format!("uci() {{ return 1; }}\nlogger() {{ :; }}\nconfig_load() {{ loaded=$1; }}\nnft() {{ echo \"nft $*\"; }}\nservice() {{ return {service}; }}\nconfig_get_bool() {{ v=$4; [ \"$loaded\" = oxidair ] || v=0; for o in {conf}; do [ \"${{o%=*}}\" = \"$2.$3\" ] && v=${{o#*=}}; done; eval \"$1=$v\"; }}\n");
        if name == "no guest WLAN" || name == "log-only" {
            pre += r#"uci() { [ "$2" = show ] && echo network.uowvlan77=device; }
nft() { if [ "$2" = - ]; then cat; else echo "nft $*"; fi; }
"#;
        }
        let (ok, out) = sh(&format!("{pre}{script}\nboot"));
        let expected = match name {
            _ if want => format!("nft -f {dir}/rules\n"),
            "no guest WLAN" => crate::guest_vlan::vlan_local_rules(&[]),
            _ => String::new(),
        };
        assert!(ok && out == expected, "{name}: {out:?}, want {expected:?}");
    }
}

#[test]
fn redirect_is_local() {
    for vlans in [false, true] {
        has(
            &guest_nat(vlans, "br-lan"),
            &[r#"chain forward { type filter hook forward priority -10; policy accept;
		iifname { "br-lan", "br-lan.1" } meta mark { 0x10000000, 0x10000001, 0x40000000 } drop
	}"#],
        );
    }
}

#[test]
fn portal_destination_rules() {
    for (raw, want) in [
        ("http://192.0.2.3/", "80"),
        ("https://192.0.2.3/", "443"),
        ("https://192.0.2.3:9443/", "9443"),
        ("https://192.0.2.3:0/", ""),
        ("http://192.0.2.3:65536/", ""),
        ("http://192.0.2.3:/", ""),
        ("https://192.0.2.3:8882/", ""),
    ] {
        // What guest_policy makes of GUESTIN rules for 8444 and 8843 on 192.0.2.1
        let g = Guest {
            portal: true,
            portal_url: raw.into(),
            portal_host: "192.0.2.3".into(),
            portal_tcp: vec!["192.0.2.1:8444".parse().unwrap(), "192.0.2.1:8843".parse().unwrap()],
            vlans: names(&["77"]),
            ..Guest::default()
        };
        let rs = guest_ruleset(&guest_ap2(), &g, &[], lan_with_mac());
        if want.is_empty() {
            assert!(rs.is_err(), "{raw}");
            continue;
        }
        let rs = rs.unwrap();
        let chain = chain_of(&rs, "guest_in");
        has(
            chain,
            &[
                &format!("ip daddr 192.0.2.3 tcp dport {want} accept"),
                "ip daddr 192.0.2.1 tcp dport 8444 accept",
                "ip daddr 192.0.2.1 tcp dport 8843 accept",
            ],
        );
        assert!(
            chain.matches("ip daddr 192.0.2.3 tcp").count() == 1 && !chain.contains("dport 22 "),
            "{raw}"
        );
        let skipped = rs.matches("ip daddr != 192.0.2.3 tcp dport 80").count() == 2;
        assert_eq!(skipped, want == "80", "{raw}\n{rs}");
    }
}

#[test]
fn portal_by_name() {
    let long = format!("a.{}", "x".repeat(64));
    for name in [
        "-host",
        "login..example.org",
        "host;echo",
        "192.0.2.999",
        "0x7f000001",
        "user@host",
        "*.example.org",
        &long,
        "host\n",
    ] {
        assert!(!translate::guest_name(name), "{name}");
    }
    for ips in [&[][..], &["192.0.2.3", "192.0.2.4"]] {
        let g = Guest {
            portal: true,
            portal_url: "https://login.example.org/".into(),
            portal_host: "login.example.org".into(),
            vlans: names(&["77"]),
            portal_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            ..Guest::default()
        };
        let rs = guest_ruleset(&guest_ap2(), &g, &[], lan_with_mac()).unwrap();
        let chain = chain_of(&rs, "guest_in");
        assert!(!rs.contains("example.org"), "{rs}");
        assert_eq!(chain.matches("tcp dport 443 accept").count(), ips.len(), "{chain}");
        has(chain, &["@authorized accept\n\t\tdrop"]);
        has(&rs, &["th dport 53 meta mark set", "th dport 53 meta ibrname"]);
    }
}

#[test]
fn web_before_the_login() {
    let mut g = Guest {
        portal_url: "http://192.0.2.1:8880/".into(),
        pre_names: names(&["login.example.org"]),
        pre_ips: vec!["192.0.2.5".parse().unwrap()],
        vlans: names(&["77"]),
        ..console()
    };
    let mut lan = lan_with_mac();
    let rs = guest_ruleset(&guest_ap2(), &g, &[], lan.clone()).unwrap();
    has(
        &rs,
        &[
            "set guest_web { type ipv4_addr; elements = { 192.0.2.5 }; }",
            "ip daddr @guest_web tcp dport { 80, 443 } accept",
        ],
    );
    assert_eq!(rs.matches("ip daddr != @guest_web tcp dport 80").count(), 2, "{rs}");
    lan.marker = marker_of(&rs).unwrap().into();
    g.pre_ips.clear();
    let rs = guest_ruleset(&guest_ap2(), &g, &[], lan.clone()).unwrap();
    has(&rs, &["delete set bridge unifi_guest guest_web"]);
    assert!(!rs.contains("192.0.2.5"), "{rs}");
    for ip in ["2001:db8::5", "0.0.0.0", "127.0.0.1"] {
        g.pre_ips = vec![ip.parse().unwrap()];
        assert!(guest_ruleset(&guest_ap2(), &g, &[], lan.clone()).is_err(), "{ip}");
    }
}

#[test]
fn web_on_the_lan() {
    let (lan, dns) = parse_guest_lan(NATIVE_GUEST_LAN, &guest_ap2());
    let g = Guest {
        portal_url: "http://192.0.2.7:8880/".into(),
        pre_names: names(&["login.example.org"]),
        pre_ips: vec!["192.0.2.5".parse().unwrap()],
        vlans: names(&["77"]),
        pre_allow: names(&["192.0.2.8"]),
        ..portal()
    };
    let rs = guest_ruleset(&guest_ap2(), &g, &dns, lan).unwrap();
    has(&rs, &["0xc0000205"]);
    assert_eq!(rs.matches("ip daddr != @pre_allow ip daddr != @guest_web tcp dport 80").count(), 2, "{rs}");
}

#[test]
fn queries() {
    for (url, want) in [
        ("http://a/", "http://a/?"),
        ("http://a/?", "http://a/?"),
        ("http://a/?x=1", "http://a/?x=1&"),
        ("http://a/?x&", "http://a/?x&"),
    ] {
        assert_eq!(portal_query(url), want);
    }
}

// The redirect script is what a shell reads, not only what a test compares.
#[test]
fn scripts_parse() {
    for s in [
        portal_start("http://192.0.2.1:8880/guest/?a=b"),
        PORTAL_STOP.into(),
        GUEST_DNS_STOP.into(),
        GUEST_LAN_SCRIPT.into(),
    ] {
        let ok = Command::new("sh").args(["-n", "-c", &s]).stdin(Stdio::null()).status().unwrap();
        assert!(ok.success(), "{s}");
    }
}

/// The forwarder follows the address of the AP. A pid that belongs to another
/// program by now is left alone.
#[test]
fn dns_forwarder() {
    let dir = crate::testing::TempDir::new();
    let d = dir.path("");
    let start = guest_dns_start(Ipv4Addr::new(192, 0, 2, 2));
    let start = start.replace("/var/run/", &format!("{d}/")).replace("/proc/", &format!("{d}/"));
    let script = format!("set -e\nkill() {{ echo kill $1; }}\ndnsmasq() {{ echo start; }}\n{start}");
    let ours = |ip: &str| format!("dnsmasq\0--port=5300\0--listen-address={ip}\0--bind-interfaces\0");
    for (cmdline, want) in [
        (None, "start\n"),
        (Some(ours("192.0.2.2")), ""),
        (Some(ours("192.0.2.20")), "kill 7\nstart\n"),
        (Some("/bin/other\0--port=1\0".into()), "start\n"),
        (Some(String::new()), "start\n"),
    ] {
        if let Some(c) = &cmdline {
            dir.write("unifi-guest-dns.pid", "7\n");
            dir.write("7/cmdline", c);
        }
        let out = base::exec::shell(&script, None).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), want, "{cmdline:?}");
    }
}
