// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use base::exec::shell;

const EARLY: &str = include_str!("../../../packaging/files/etc/init.d/oxidair-early");

#[test]
fn golden_mesh_scripts() {
    for c in base::golden::cases("openwrt/mesh_scripts.jsonl") {
        let script = match c.name.as_str() {
            "mesh_script" => MESH_SCRIPT.to_owned(),
            "sync_mesh_script" | "sync_mesh_off" => sync_mesh_script(c.input.as_bool().unwrap()),
            "mesh_down_script" | "mesh_down_rules" => continue,
            _ => panic!("{}", c.name),
        };
        // Other than the recorded script, ours waits until the data is on flash
        // before a file gets its name, and writes the settings only when they
        // change.
        let want = c.output.as_str().unwrap().replace(
            "mv /etc/oxidair/mesh.conf.new /etc/oxidair/mesh.conf\n",
            "if cmp -s /etc/oxidair/mesh.conf.new /etc/oxidair/mesh.conf; then\n\trm -f /etc/oxidair/mesh.conf.new\nelse\n\tfsync /etc/oxidair/mesh.conf.new 2>/dev/null || sync\n\tmv /etc/oxidair/mesh.conf.new /etc/oxidair/mesh.conf\nfi\n",
        );
        let want = want.replace(
            "\tmv /etc/oxidair/mesh.sh.new",
            "\tfsync /etc/oxidair/mesh.sh.new 2>/dev/null || sync\n\tmv /etc/oxidair/mesh.sh.new",
        );
        // The installing script holds the watcher too.
        let want = if want.contains("armed() {") {
            crate::guest_golden_tests::changed_script("mesh_script", &want)
        } else {
            want
        };
        base::golden::same(&c.name, &script, &want);
    }
}

fn local(cmd: &str, dir: &str) -> String {
    cmd.replace("/etc/oxidair", dir)
        .replace("/var/run/oxidair", dir)
        .replace("/etc/init.d/oxidair", &format!("{dir}/service"))
        .replace("/usr/bin/oxidair", &format!("{dir}/oxidair"))
}

#[test]
fn disarm() {
    use std::sync::{Arc, Mutex};
    let d = TestDir::new();
    let dir = &d.0;
    for f in ["mesh.conf", "mesh.sh"] {
        fs::write(format!("{dir}/{f}"), "# previous\n").unwrap();
    }
    let commands = Arc::new(Mutex::new(Vec::new()));
    let record = commands.clone();
    let cl = Client::func(move |cmd, _| {
        record.lock().unwrap().push(cmd.to_string());
        Ok(vec![])
    });
    cl.sync_mesh(false, "", "", "", &[], "").unwrap();
    let cmds = commands.lock().unwrap();
    assert_eq!(*cmds, [sync_mesh_script(false)]);
    let pre="uci() { exit 11; }\nwifi() { exit 12; }\nubus() { return 1; }\njsonfilter() { return 1; }\nkill() { exit 13; }\n";
    shell(&(pre.to_string() + &cmds[0].replace("/etc/oxidair", dir)), None).unwrap();
    assert_eq!(fs::read_to_string(format!("{dir}/mesh.conf")).unwrap(), "# previous\n");
    assert!(Path::new(&format!("{dir}/mesh.disabled")).exists());
    assert_eq!(
        fs::read_to_string(format!("{dir}/mesh.sh")).unwrap(),
        MESH_SCRIPT.replace("/etc/oxidair", dir)
    );
}

#[test]
fn script() {
    shell("sh -n", Some(MESH_SCRIPT.as_bytes())).unwrap();
    let (_, drop) = MESH_SCRIPT.split_once("drop() {").unwrap();
    assert!(drop.find(r#"ip link set "$i" down"#).unwrap() < drop.find("uci -q delete").unwrap());
    for reset in [
        "if wire; then\n\t\t\t\t\tlost=0 down=0 wait=60",
        "if reach; then\n\t\t\t\tdead=0 wait=60",
        "elif wire && [ $W != 2 ]; then\n\t\t\t\tdead=0 wait=60",
    ] {
        assert!(MESH_SCRIPT.contains(reset));
    }
    for (i, _) in MESH_SCRIPT.match_indices("join \"") {
        let (_, after) = MESH_SCRIPT.get(..i).unwrap().rsplit_once("if hold; then").unwrap();
        assert!(after.matches('\n').count() <= 2);
    }
    let (_, j) = MESH_SCRIPT.split_once("if [ $dead -ge $gwait ]; then").unwrap();
    let (probe, _) = j.split_once("elif hold; then").unwrap();
    assert!(probe.contains("if [ $W = 2 ]; then") && probe.len() < j.find("join ").unwrap());
    assert!(!MESH_SCRIPT.contains('`'));
    let cl = Client::func(|_, _| panic!("unexpected command"));
    for s in ["a'b", "a\nb"] {
        assert!(!mesh_safe(s));
        assert!(cl.sync_mesh(true, s, "test", "radio0", &[], "").is_err());
        assert!(cl.sync_mesh(true, "test", s, "radio0", &[], "").is_err());
        assert!(cl.sync_mesh(true, "test", "test", s, &[], "").is_err());
    }
    for seconds in [0, -1, 601] {
        assert!(cl.pause_mesh(seconds).is_err());
    }
}

#[test]
fn remove() {
    assert!(remove_mesh_script().contains(MESH_RELEASE));
    for (section, want) in
        [("wifi-iface", "delete wireless.unifi_mesh\ncommit wireless\nwifi reload"), ("", "")]
    {
        let d = TestDir::new();
        let dir = &d.0;
        for f in ["mesh.conf", "mesh.disabled", "mesh.sh"] {
            fs::write(format!("{dir}/{f}"), "x\n").unwrap();
        }
        let cmd = format!(
            r#"uci() {{ case "$*" in *.uow_mesh) echo uplink;; -q*) echo "{section}";; *) echo "$@";; esac; }}
wifi() {{ echo wifi "$@"; }}
{}"#,
            local(&remove_mesh_script(), dir)
        );
        assert_eq!(String::from_utf8_lossy(&shell(&cmd, None).unwrap()).trim(), want);
        for f in ["mesh.conf", "mesh.disabled"] {
            assert!(!Path::new(&format!("{dir}/{f}")).exists());
        }
    }
}

#[test]
fn restart() {
    for changed in [true, false] {
        let d = TestDir::new();
        let dir = &d.0;
        let old = if changed { "# old watcher\n".into() } else { local(MESH_SCRIPT, dir) };
        fs::write(format!("{dir}/mesh.sh"), old).unwrap();
        let mut watcher = Script(Command::new("sleep").arg("30").process_group(0).spawn().unwrap());
        let cmd = format!(
            "ubus() {{ echo {}; }}\njsonfilter() {{ cat; }}\n{}",
            watcher.0.id(),
            local(&sync_mesh_script(false), dir)
        );
        shell(&cmd, None).unwrap();
        sleep(Duration::from_millis(300));
        assert_eq!(watcher.0.try_wait().unwrap().is_some(), changed);
    }
}

#[test]
fn arm() {
    let d = TestDir::new();
    let dir = &d.0;
    for f in ["mesh.disabled", "mesh.sh"] {
        fs::write(format!("{dir}/{f}"), "# previous\n").unwrap();
    }
    let conf = b"MESH_SSID='x'\n";
    let pre = "uci() { exit 11; }\nwifi() { exit 12; }\nubus() { echo true; }\njsonfilter() { cat; }\n";
    let out = shell(&(pre.to_owned() + &local(&sync_mesh_script(true), dir)), Some(conf)).unwrap();
    assert_eq!(String::from_utf8_lossy(&out).trim(), "ok");
    let file = format!("{dir}/mesh.conf");
    assert_eq!(fs::read(&file).unwrap(), conf);
    assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!Path::new(&format!("{dir}/mesh.disabled")).exists());
}

#[test]
fn ownership() {
    let up = "wireless.unifi_mesh";
    let down = "wireless.unifi_meshdown";
    for (mark, mode, ssid, iface, want) in [
        ("", "sta", "other", "", ""),
        ("", "sta", "example", "", up),
        ("", "ap", "example", "other", ""),
        ("", "ap", "example", "uowmesh0", down),
        ("other", "ap", "example", "uowmesh0", ""),
        ("uplink", "sta", "other", "", up),
        ("downlink", "ap", "example", "", down),
    ] {
        let d = TestDir::new();
        let dir = &d.0;
        fs::write(format!("{dir}/mesh.conf"), "MESH_SSID='example'\n").unwrap();
        let stub = r###"config_load() { :; }
config_get_bool() { :; }
uci() {
	case "$*" in
		*delete*) echo "$3";;
		*commit*) ;;
		*.mode) echo "$MODE";;
		*.ssid) echo "$SSID";;
		*.ifname) echo "$IFNAME";;
		*.uow_mesh) echo "$MARK";;
		*.network) echo lan;;
		*.encryption) echo psk2+ccmp;;
		*.wds) echo 1;;
		*) echo wifi-iface;;
	esac
}
"###;
        for script in [
            format!("{EARLY}\nmesh_uplink_off\nmesh_children_off"),
            format!(
                "{MESH_UPLINK_OWNED}meshing && echo {up}\nif [ -n \"$(\n{}\n)\" ]; then echo {down}; fi",
                crate::meshdown::MESH_DOWN_OWNED
            ),
        ] {
            let cmd =
                format!("MARK={mark} MODE={mode} SSID={ssid} IFNAME={iface}\n{stub}{}", local(&script, dir));
            assert_eq!(
                String::from_utf8_lossy(&shell(&cmd, None).unwrap()).trim(),
                want,
                "{mark} {mode} {ssid} {iface}"
            );
        }
    }
}

#[test]
fn init_scripts() {
    let a = MeshAP::new(MESH_SCRIPT, &[]);
    let dir = &a.dir.0;
    let run = |script: &str| {
        let cmd = format!("cd {dir}\nPATH={dir}/tools\n{}\nwait\n", local(script, dir));
        shell(&cmd, None).unwrap();
    };
    let init = include_str!("../../../packaging/files/etc/init.d/oxidair");
    assert!(MESH_SCRIPT.contains(r#""$1" = release ]"#));
    for script in [&format!("{init}\nservice_stopped"), MESH_RELEASE] {
        for (new, list, guard, want) in [
            (true, "lan1\n", false, true),
            (false, "lan1\n", false, false),
            (true, "", false, false),
            (true, "", true, true),
        ] {
            let mesh =
                if new { r#"if [ "$1" = release ]; then echo ran > ran; fi"# } else { "echo ran > ran" };
            a.write("mesh.sh", &format!("#!/bin/sh\n{mesh}\n"));
            a.write("mesh.held", list);
            a.unlink("mesh.guard");
            if guard {
                a.write("mesh.guard", "");
            }
            a.write("ran", "");
            run(&format!("{script}\ntrue"));
            assert_eq!(!a.file("ran").is_empty(), want);
        }
    }
    for (section, want) in [("wifi-iface", "-q delete wireless.unifi_mesh\ncommit wireless\n"), ("", "")] {
        a.write("calls", "");
        run(&format!(
            r#"uci() {{ case "$*" in *get*.unifi_mesh.uow_mesh) echo uplink;; *get*.unifi_mesh) echo {section};; *get*) ;; *) echo "$*" >> calls;; esac; }}
{EARLY}
boot"#
        ));
        assert_eq!(fs::read_to_string(a.path("calls")).unwrap(), want);
    }
    assert!(EARLY.contains("\nSTART=19\n"));
    for file in [
        include_str!("../../../packaging/install.sh"),
        include_str!("../../../packaging/openwrt/oxidair/Makefile"),
        include_str!("../../../tools/mkapk.sh"),
    ] {
        assert!(file.contains("init.d/oxidair-early"));
    }
}

#[test]
fn sync_mesh_config_on_stdin() {
    let cl = Client::func(|cmd, stdin| {
        assert_eq!(cmd, format!("sh -c {}", sh_quote(&sync_mesh_script(true))));
        assert!(!cmd.contains("example-psk"));
        assert_eq!(stdin,Some(b"MESH_SSID='vwire-1'\nMESH_PSK='example-psk'\nMESH_RADIO='radio1'\nMESH_PREFER='02:00:00:00:00:10 02:00:00:00:00:20'\nMESH_UOW=''\n".as_slice()));
        Ok(vec![])
    });
    let prefer = [FIRST.into(), "bad".into(), "02-00-00-00-00-20".into(), FIRST.into()];
    cl.sync_mesh(true, "vwire-1", "example-psk", "radio1", &prefer, "bad;helper").unwrap();
}
