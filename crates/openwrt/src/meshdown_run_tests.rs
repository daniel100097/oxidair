// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::mesh::run::TestDir;
use std::fs;

// Each pass of the actual shell watcher counts as one second. The world
// changes at the start of each pass. Record the ACL and open ports at sleep.
fn run(passes: usize, world: &str) -> (Vec<String>, String) {
    let dir = TestDir::new();
    let w = &dir.0;
    let src = MESH_DOWN_SCRIPT
        .replace("/sys/class/net", &format!("{w}/net"))
        .replace("/proc/net/arp", &format!("{w}/arp"))
        .replace("/usr/bin/oxidair", &format!("{w}/oxidair"))
        .replace("/var/run/oxidair", &format!("{w}/run"));
    let prelude=r###"W=%DIR%; clock=0
port() { mkdir -p $W/net/$1 $W/net/$2/brif/$1; echo 1 > $W/net/$1/carrier; echo 02:00:00:00:00:0$3 > $W/net/$1/address; }
child() { mkdir -p $W/net/uowmesh0.sta$1/phy80211 $W/net/br-lan/brif/uowmesh0.sta$1; }
ip() {
	case "$*" in
	"route show default") [ ! -e $W/route ] || echo "default via 192.0.2.1 dev br-lan" ;;
	"link set uowd"*" up") ;;
	"link add link "*) mkdir -p $W/net/$6 ;;
	"link set "*" master "*) mkdir -p $W/net/$5/brif/$3 ;;
	"link del "*) rm -rf $W/net/$3 ;;
	*) echo "ip $*" >> $W/unknown ;;
	esac
}
nft() (
	[ ! -e $W/noguard ] || exit 1
	case "$*" in
	"-f -")
		x=$(cat)
		case "$x" in
		table*) : > $W/table; : > $W/own ;;
		*)
			[ -e $W/table ] || exit 1
			echo "$x" | sed -n 's/^add element bridge unifi_mesh_down open { \(.*\) }$/\1/p' | tr -d '",' > $W/table
			echo "$x" | sed -n 's/^add element bridge unifi_mesh_down own { \(.*\) }$/\1/p' > $W/own ;;
		esac ;;
	"list set bridge unifi_mesh_down open") [ -e $W/table ] ;;
	"list set bridge unifi_mesh_down looped") [ ! -e $W/around ] || echo "elements = { x }" ;;
	"flush set bridge unifi_mesh_down open") : > $W/table ;;
	*) echo "nft $*" >> $W/unknown ;;
	esac
)
hostapd_cli() {
	[ ! -e $W/deaf ] || return 1
	case "$*" in
	"-i uowmesh0 set macaddr_acl "[01]) echo $5 > $W/acl; echo OK ;;
	"-i uowmesh0 deauthenticate ff:ff:ff:ff:ff:ff") echo OK; echo part >> $W/parts ;;
	*) echo "hostapd_cli $*" >> $W/unknown ;;
	esac
}
uci() { [ ! -e $W/mesh ] || echo wifi-iface; }
ping() { [ -e $W/gw ]; }
logger() { echo "$clock: $3" >> $W/log; }
world() { :
%WORLD%
}
sleep() {
	( f=1; read f 2>/dev/null < $W/acl
	[ $f = 0 ] && l=up || l=down
	[ -d $W/net/uowmesh0 ] || l=none
	o=none; [ ! -e $W/table ] || read o < $W/table
	echo "$l:$o" >> $W/passes; [ ! -s $W/own ] || cat $W/own > $W/owned )
	clock=$((clock + 1))
	[ $clock -lt %PASSES% ] || kill -TERM $$
	world
}
mkdir -p $W/run $W/net/uowmesh0/phy80211 $W/net/br-lan/brif/uowmesh0
echo 1 > $W/acl; echo 02:00:00:00:00:01 > $W/net/br-lan/address
printf 'IP address HW type\n192.0.2.1 0x1 0x2 02:00:00:00:00:fe * br-lan\n' > $W/arp
printf '#!/bin/sh\necho "$*" >> %s/probes\n' $W > $W/oxidair; chmod 755 $W/oxidair
port eth0 br-lan 2; : > $W/gw; : > $W/route; : > $W/log
world
"###.replace("%DIR%",w).replace("%WORLD%",world).replace("%PASSES%",&passes.to_string());
    let out = base::exec::shell_within(base::Dur::secs(20), &(prelude + &src)).unwrap();
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    let read = |name: &str| fs::read_to_string(format!("{w}/{name}")).unwrap_or_default();
    assert_eq!(read("unknown"), "");
    // Once unwatched, nobody may get in.
    assert_eq!(read("acl"), "1\n");
    assert!(!read("parts").is_empty() || world.contains("deaf"));
    assert_eq!(read("table").trim(), "");
    let lines: Vec<_> = read("passes").lines().map(|s| s.replace(' ', "+")).collect();
    assert_eq!(lines.len(), passes);
    (lines, read("log") + "own " + &read("owned") + &read("probes"))
}

#[test]
fn serves() {
    let (p, log) = run(
        12,
        r#"case $clock in
    2) mkdir -p $W/net/br-uow20/brif; child 1 ;;
    5) mkdir -p $W/net/br-uow30/brif ;;
    8) rm -rf $W/net/br-uow20 ;;
    esac"#,
    );
    let a = MESH_DOWN_IFNAME;
    assert_eq!(p[0], format!("up:{a}"));
    assert_eq!(p[3], format!("up:{a}+{a}.sta1+uowd1v20"));
    assert_eq!(p[6], format!("up:{a}+{a}.sta1+uowd1v20+uowd1v30"));
    assert_eq!(p[9], format!("up:{a}+{a}.sta1+uowd1v30"));
    assert!(log.contains("wire-probe 192.0.2.1 1 eth0"));
}

#[test]
fn guard_recheck() {
    let (p, _) = run(6, r#"if [ "$clock" = 3 ]; then : >$W/table; : >$W/run/mesh-down.recheck; fi"#);
    assert_eq!(p[3], format!("up:{MESH_DOWN_IFNAME}"));
}

#[test]
fn needs_a_cable() {
    let closed = |s: &String| s == "down:" || s == "none:";
    for (world,after) in [
("rm -f $W/net/eth0/carrier",0),
("[ $clock != 5 ] || echo 0 > $W/net/eth0/carrier",6),
("[ $clock != 5 ] || : > $W/mesh",6),
("[ $clock != 5 ] || { rm -f $W/gw; : > $W/arp; }",30),
("[ $clock != 5 ] || rm -rf $W/net/br-lan/brif/eth0",6),
("mkdir -p $W/net/uowft0 $W/net/br-lan/brif/uowft0; echo 1 > $W/net/uowft0/carrier; rm -f $W/net/eth0/carrier",0),
("child 1; echo 1 > $W/net/uowmesh0.sta1/carrier; rm -f $W/net/eth0/carrier",0),
(": > $W/noguard; rm -f $W/table",0),
("[ $clock != 5 ] || { : > $W/run/mesh-down.off; : > $W/table; rm -f $W/gw; : > $W/arp; }",5),
]{
let (p,_)=run(40,world);
assert!(p[after..].iter().all(|s|closed(s)||world.contains("noguard")&&s=="down:none"),"{world}: {p:?}");
assert!(after<=5 || p[3].starts_with("up:"));
}
    for world in ["rm -f $W/gw", "rm -f $W/route $W/gw; : > $W/arp"] {
        assert!(!run(40, world).0.iter().any(closed));
    }
    let (p, _) = run(25, "child 1; [ $clock != 6 ] || rm -f $W/table");
    assert!(p.last().unwrap().contains(".sta1"));
}

#[test]
fn filter() {
    let (p, _) = run(25, "[ $clock != 8 ] || echo 1 > $W/acl");
    let up = |s: &String| s.starts_with("up:");
    assert!(!up(&p[8]) && up(&p[14]));
    let (p, log) = run(25, "[ $clock != 0 ] || : > $W/deaf; [ $clock != 12 ] || rm -f $W/deaf");
    assert!(!p[..12].iter().any(up) && up(&p[14]));
    assert!(log.contains("other APs can uplink") && !log.starts_with("0: other"));
    assert!(!MESH_DOWN_SCRIPT.contains("ip link set $A"));
}

#[test]
fn loop_detection() {
    let (_, log) = run(40, "child 1; port eth0.20 br-uow20 4; [ $clock != 10 ] || : > $W/around");
    assert!(log.contains("wire-probe 192.0.2.1 1 eth0.20\n"));
    assert_eq!(log.matches("another path to this network").count(), 1);
    let (_, own) = log.split_once("own ").unwrap();
    for last in ["fe", "01", "02", "04"] {
        assert!(own.contains(&format!("02:00:00:00:00:{last}")));
    }
}
