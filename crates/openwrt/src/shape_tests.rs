// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testing::{answer, run, syntax, TempDir};
use std::process::Command;
use std::sync::Arc;

fn here(d: &TempDir, script: &str) -> String {
    script.replace("/var/run/oxidair", &d.path("")).replace("/sys/class/net", &d.path("net"))
}
fn sh_s(d: &TempDir) -> Command {
    let mut c = Command::new("sh");
    c.arg("-s").current_dir(d.path(""));
    c
}

#[test]
fn script() {
    let s = |station: &str| IfShape {
        ifname: "phy1-ap2".into(),
        if_index: 25,
        down_kbps: 5000,
        up_kbps: 2000,
        stations: vec![station.into()],
        own: BTreeMap::new(),
    };
    let sc = shape_script(&s("02:00:00:00:00:a2")).unwrap();
    for w in [
        "class add dev phy1-ap2 parent 1: classid 1:10 htb rate 5000kbit ceil 5000kbit",
        "u32 match ether dst 02:00:00:00:00:a2 classid 1:10",
        "action mirred egress redirect dev uowif25",
        "class add dev uowif25 parent 1: classid 1:10 htb rate 2000kbit",
        "u32 match ether src 02:00:00:00:00:a2 classid 1:10",
    ] {
        assert!(sc.contains(w), "missing {w:?} in\n{sc}");
    }
    syntax(&sc);
    assert!(shape_script(&s("zz; reboot")).is_err());
    assert!(shape_script(&IfShape { ifname: "x;y".into(), ..s("02:00:00:00:00:a2") }).is_err());
}

// The limit of one client replaces the WLAN's in both directions, and on a
// WLAN without a limit nobody else passes a queue.
#[test]
fn own_rates() {
    let (a, b, c) = ("02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:00:a3");
    let rate = |down_kbps, up_kbps| ClientRate { down_kbps, up_kbps };
    let own = BTreeMap::from([(a.to_string(), rate(4096, 2048)), (b.to_string(), rate(0, 0))]);
    let shape = |down_kbps, up_kbps, stations: &[&str], own: &BTreeMap<String, ClientRate>| IfShape {
        ifname: "phy0-ap0".into(),
        if_index: 9,
        down_kbps,
        up_kbps,
        stations: stations.iter().map(ToString::to_string).collect(),
        own: own.clone(),
    };
    let all = [c, a, b];
    let check = |name: &str, s: IfShape, want: &[&str], none: &[&str]| {
        let sc = shape_script(&s).unwrap();
        for w in want {
            assert!(sc.contains(w), "{name}: missing {w:?} in\n{sc}");
        }
        for w in none {
            assert!(!sc.contains(w), "{name}: {w:?} in\n{sc}");
        }
    };
    check(
        "with a WLAN limit",
        shape(1000, 500, &all, &own),
        &[
            "dev phy0-ap0 root handle 1: htb default 1\n",
            "classid 1:10 htb rate 4096kbit ceil 4096kbit",
            &format!("ether dst {a} classid 1:10"),
            "classid 1:12 htb rate 1000kbit ceil 1000kbit",
            &format!("ether dst {c} classid 1:12"),
            "dev uowif9 parent 1: classid 1:10 htb rate 2048kbit",
            "dev uowif9 parent 1: classid 1:12 htb rate 500kbit",
            "match u32 0 0 action mirred egress redirect dev uowif9",
        ],
        &[&format!("dst {b}"), &format!("src {b}")],
    );
    check(
        "without",
        shape(0, 0, &all, &own),
        &[
            "dev phy0-ap0 root handle 1: htb default 0\n",
            "dev uowif9 root handle 1: htb default 0\n",
            "classid 1:10 htb rate 4096kbit ceil 4096kbit",
            &format!("match ether src {a} action mirred egress redirect dev uowif9"),
        ],
        &["classid 1:1 ", b, c, "u32 0 0"],
    );
    check(
        "only up",
        shape(0, 0, &all, &BTreeMap::from([(a.to_string(), rate(0, 64))])),
        &["dev uowif9 parent 1: classid 1:10 htb rate 64kbit"],
        &["phy0-ap0 root", "dst", c],
    );
    check(
        "client is not here",
        shape(1000, 0, &[c], &own),
        &["classid 1:10 htb rate 1000kbit", &format!("dst {c}")],
        &[a, b, "4096"],
    );
}

#[test]
fn clear_after_rename() {
    for busy in [false, true] {
        let d = TempDir::new();
        let mut setup = r#"exec 3>&1
mkdir -p net/phy0-ap1 net/uowif27
echo 27 > net/phy0-ap1/ifindex
printf 'root\nifb\ningress\n' > shape-27
ip() {
    case "$1 $2" in
      "link show") echo '27: phy0-ap1: <UP>'; echo '28: phy0-ap2: <UP>';;
      "link del") echo "$*";;
    esac
}
tc() {
    echo "$*" >&3
    if [ "$2" = del ]; then touch deleted; fi
    if [ "$2" = show ]; then
        echo "qdisc cake 8001: root"
        if [ "$busy" = yes ] || [ ! -e deleted ]; then echo "qdisc ingress ffff:"; fi
    fi
}
"#
        .to_string();
        if busy {
            setup.push_str("busy=yes\n");
        }
        setup.push_str(&here(&d, CLEAR_SHAPING));
        let (ok, log) = run(&mut sh_s(&d), setup.as_bytes());
        assert_eq!(ok, !busy, "{log}");
        assert!(log.contains("qdisc del dev phy0-ap1 ingress"), "busy={busy} {log}");
        assert!(
            !log.contains("qdisc del dev phy0-ap1 root") && !log.contains("phy0-ap2"),
            "busy={busy} {log}"
        );
        assert_eq!(log.contains("link del uowif27"), !busy, "{log}");
    }
}

#[test]
fn same_links() {
    let ap = Client::func(|_, _| {
        Ok(b"phy#0\n Interface phy0-ap1\n ifindex 27\n type AP\n Interface phy0-sta0\n ifindex 28\n type managed\n"
            .to_vec())
    });
    let same = |name: &str, idx| ap.same_ap_links(&BTreeMap::from([(name.to_string(), idx)]));
    assert!(same("phy0-ap1", 27) && !same("phy0-ap1", 26) && !same("phy0-ap2", 27));
}

#[test]
fn existing_qdisc() {
    for existing in ["root", "ingress"] {
        let d = TempDir::new();
        let setup = r#"mkdir -p net/phy0-ap1
echo 27 > net/phy0-ap1/ifindex
ip() {
    case "$1 $2" in
      "link show") echo '27: phy0-ap1: <UP>';;
      "link add") mkdir "net/$3";;
      "link del") rmdir "net/$3";;
    esac
}
tc() {
    case "$*" in
      "qdisc add dev phy0-ap1 root"*) [ "$existing" != root ];;
      "qdisc add dev phy0-ap1 handle ffff: ingress") [ "$existing" != ingress ];;
      "qdisc del dev phy0-ap1 $existing") touch removed;;
    esac
}
"#;
        let sc = shape_script(&IfShape {
            ifname: "phy0-ap1".into(),
            if_index: 27,
            down_kbps: 2000,
            up_kbps: 1000,
            ..IfShape::default()
        })
        .unwrap();
        let test = format!(
            "{setup}existing={existing}\n(\n{CLEAR_SHAPING}{sc}\n)\n{CLEAR_SHAPING}[ ! -e removed ] && [ ! -e net/uowif27 ] && [ ! -e shape-27 ]\n"
        );
        let (ok, out) = run(&mut sh_s(&d), here(&d, &test).as_bytes());
        assert!(ok, "existing {existing}: {out}");
    }
}

#[test]
fn stale_reading() {
    let dir = Arc::new(TempDir::new());
    let d = dir.clone();
    let ap = Client::func(move |_, stdin| {
        let setup = "mkdir -p net/phy0-ap0 net/phy1-ap0
echo 12 > net/phy0-ap0/ifindex
echo 14 > net/phy1-ap0/ifindex
echo root > shape-12
ip() { touch changed; }
tc() { touch changed; }
";
        let script = std::str::from_utf8(stdin.unwrap()).unwrap();
        answer(&mut sh_s(&d), Some(format!("{setup}{}", here(&d, script)).as_bytes()))
    });
    let s = |ifname: &str, if_index, down_kbps| IfShape {
        ifname: ifname.into(),
        if_index,
        down_kbps,
        ..IfShape::default()
    };
    let r = ap.set_shaping(&[s("phy0-ap0", 12, 1000), s("phy1-ap0", 13, 2000)]);
    assert!(r.is_err(), "accepted a replacement link");
    assert!(!dir.exists("changed"), "touched existing shaping before checking all links");
    assert!(dir.exists("shape-12"));
}

#[test]
fn batch_failure() {
    let sc = shape_script(&IfShape {
        ifname: "phy0-ap1".into(),
        if_index: 27,
        down_kbps: 1000,
        up_kbps: 500,
        stations: vec!["02:00:00:00:00:a1".into()],
        own: BTreeMap::new(),
    })
    .unwrap();
    for (fail, want) in [("1", "root\n"), ("2", "root\nifb\n"), ("3", "root\nifb\ningress\n")] {
        let d = TempDir::new();
        let setup = r#"set -e
mkdir -p net/phy0-ap1
echo 27 > net/phy0-ap1/ifindex
ip() { :; }
n=0
tc() {
    case "$*" in
        "qdisc add dev "*) return 0;;
        "-batch -") n=$((n+1)); cat > "batch-$n"; [ "$n" != "$fail" ];;
        *) exit 2;;
    esac
}
"#;
        let (ok, _) = run(sh_s(&d).env("fail", fail), format!("{setup}{}", here(&d, &sc)).as_bytes());
        assert!(!ok, "ignored a failed batch");
        assert_eq!(d.read("shape-27").as_deref(), Some(want), "batch {fail}");
    }
}
