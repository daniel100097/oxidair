// SPDX-License-Identifier: GPL-2.0-or-later

#![expect(clippy::arithmetic_side_effects, reason = "bounded simulated seconds and test fixtures")]
use super::*;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::os::unix::{
    fs::{symlink, DirBuilderExt, PermissionsExt},
    process::CommandExt,
};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub(crate) struct TestDir(pub String);

impl TestDir {
    pub(crate) fn new() -> Self {
        // Only the test can write here. The path is interpolated into shell
        // snippets so restrict its alphabet, including the parent directory.
        let parent = if let Some(path) = std::env::var_os("OXIDAIR_MESH_TEST_DIR") {
            // A private executable tmpfs on the test runner.
            let p = std::path::PathBuf::from(path);
            let meta = fs::symlink_metadata(&p).unwrap();
            assert!(p.is_absolute() && meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            p
        } else {
            std::env::current_exe().unwrap().parent().unwrap().to_path_buf()
        };
        let path = parent.join(format!("mesh-{}", base::text::hex(&base::rand::bytes::<12>().unwrap())));
        let dir = path.to_str().unwrap();
        assert!(dir.bytes().all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c)));
        DirBuilder::new().mode(0o700).create(dir).unwrap();
        Self(dir.into())
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        base::ignore(fs::remove_dir_all(&self.0));
    }
}

fn tool(name: &str) -> Option<String> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

const STAND_INS: &[&str] = &[
    "ubus",
    "jsonfilter",
    "uci",
    "wifi",
    "brif",
    "ip",
    "iw",
    "logger",
    "nft",
    "ping",
    "readlink",
    "sleep",
    "ucode",
];

// Keep each watcher and its stand-ins in their own process group. Reap
// them even on failure, before deleting the private files they use.
struct Script(Child);
impl Script {
    #[expect(unsafe_code, reason = "signal the child process group created for this test")]
    fn signal(&self, signal: i32, group: bool) {
        let pid = i32::try_from(self.0.id()).unwrap();
        assert!(pid > 1);
        // SAFETY: the target is our own child or the group we created for it.
        unsafe {
            libc::kill(if group { -pid } else { pid }, signal);
        }
    }
    fn wait(&mut self, limit: u64) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(start.elapsed() < Duration::from_secs(limit), "script did not finish in {limit}s");
            sleep(Duration::from_millis(5));
        }
    }
    #[expect(unsafe_code, reason = "probe the child process group with signal zero")]
    fn gone(&self) -> bool {
        for _ in 0..1000 {
            // SAFETY: signal zero tests for a group without changing anything.
            if unsafe { libc::kill(-i32::try_from(self.0.id()).unwrap(), 0) } < 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return true;
            }
            sleep(Duration::from_millis(5));
        }
        false
    }
}
impl Drop for Script {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() || !self.gone() {
            self.signal(libc::SIGKILL, true);
        }
        base::ignore(self.0.wait());
        let gone = self.gone();
        if !std::thread::panicking() {
            assert!(gone, "process group {} survived", self.0.id());
        }
    }
}

// Runs the watcher (MESH_SCRIPT) against stand-ins for the AP's commands. The
// files in its state directory are the world around it:
//
//	gw      the gateway is up
//	icmp    ... and answers a ping
//	cable   the cable leads to the gateway's network
//	cable2  the same for the second cable, lan2 (there once net/lan2 is)
//	parent  a parent AP of that network is in range
//	noecho  the network swallows the probe: It never comes back in
//	vlans   br-lan filters VLANs, vlans.other: br-other does
//	held    At the start: A killed watcher left lan1 in mesh.held
//	cfg     the wireless uplink is in the config
//	br.*    the bridge members, br.mesh0 while the station is up. "elsewhere"
//	        in it: The port is in another bridge, br-other
//	lan     the device of the network lan, which the station joins. Not there:
//	        br-lan
//	other   the name of br-other, when it is not that one
//	ucilan  what the config says instead
//	nolan   there is no bridge br-lan
//	members the configured ports of br-lan. Not there: Each lan* there is
//	wifi    "A B": A Wi-Fi reload takes A s when it adds the uplink and B s
//	        when it removes it, one after the other. Not there: No time
//	noroute no default route
//	nomesh  the mesh does not lead to the gateway
//	noubus  netifd does not answer
//	full    uci cannot write
//	stuck   lan1, or the port it names, does not leave the bridge
//	unread  the master of a port cannot be read
//	at      the device that the station is associated with, for the wanted parents.
//	        near: Those in range. heard: Those in range at the last scan
//	dead.*  this one has no way to the gateway
//	mac     the MAC address that the station gets by itself. Not there: Nobody
//	        looks at addresses
//	fixmac  the driver keeps that one. badmac: No station comes up with another
//	vlan20  the VLAN bridge br-uow20 with the port lan1.20
//	nonft   the kernel guard does not load
//	readd   "reload": Each Wi-Fi reload puts the wired ports back into the
//	        bridge, as a network reload does. "up": At the moment the station
//	        comes up
//
// Time is counted, not waited for: A pass of the loop is a second, and so is
// each ARP request and each ping that nothing answers.
//
//	clock   one x per second
//	loops   one x per second with a cable and the uplink bridged to one network
//	pair    one x per second with a cable that has link and the uplink bridged
//	        and one x each time the watcher puts them there
//	open    one x per second in which a cable with link and the uplink are in
//	        one bridge, also in that of a VLAN, and the kernel guard does not
//	        name the cable
//	vpair   the same for VLAN 20 alone, with the guard or without
//	out     one x per second with lan1 out of the bridge
//	asks    one x per start of the helper

struct MeshAP {
    scripts: Vec<Script>,
    dir: TestDir,
    parent: u32,
}

impl MeshAP {
    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.dir.0)
    }
    fn mkdir(&self, name: &str) {
        fs::create_dir_all(self.path(name)).unwrap();
    }
    fn unlink(&self, name: &str) {
        base::ignore(fs::remove_file(self.path(name)));
    }
    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap_or_default().trim().to_owned()
    }
    fn exists(&self, name: &str) -> bool {
        Path::new(&self.path(name)).exists()
    }
    fn write(&self, name: &str, body: &str) {
        // A stand-in never reads half of a replacement file.
        let tmp = self.path(".new");
        fs::write(&tmp, body).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(tmp, self.path(name)).unwrap();
    }
    fn prelude(&self) -> String {
        let d = &self.dir.0;
        let mut pre = format!("PATH={d}/bin:{d}/tools; S={d}/s; G=$$; export PATH S G\n");
        // Even BusyBox must use our replacements instead of its builtins.
        // Source the current replacement in a subshell on every invocation.
        for c in STAND_INS {
            writeln!(pre, "{c}() ( . {d}/bin/{c} )").unwrap();
        }
        pre
    }
    fn new(source: &str, state: &[&str]) -> Self {
        let a = Self { scripts: vec![], dir: TestDir::new(), parent: std::process::id() };
        for d in ["tools", "bin", "s", "net/lan1", "net/mesh0", "net/br-lan/bridge", "net/br-other/bridge"] {
            a.mkdir(d);
        }
        for c in ["cat", "chmod", "grep", "mkdir", "mv", "rm", "sort", "touch", "tr"] {
            symlink(tool(c).unwrap(), a.path(&format!("tools/{c}"))).unwrap();
        }
        for (br, f) in [("br-lan", "vlans"), ("br-other", "vlans.other")] {
            symlink(a.path(&format!("s/{f}")), a.path(&format!("net/{br}/bridge/vlan_filtering"))).unwrap();
        }
        let sleep_path = tool("sleep").unwrap();
        let sleep = sleep_path.as_str();
        let linked = r###"[ -f $S/br.mesh0 ] && [ -f $S/parent ]"###;
        let name = r###"name() { o=br-other; [ -f $S/other ] && read o < $S/other; }
"###;
        let up=[name, r###"lanbr() { l=br-lan; [ -f $S/lan ] && read l < $S/lan; name; case "$l" in $o|$o.[0-9]*|br-other|br-other.[0-9]*) echo elsewhere;; *) echo in;; esac; }
isin() { [ -f $S/br.$1 ] || return 1; w=; read w < $S/br.$1; [ "${w:-in}" = "$2" ]; }
up() {
{ isin $1 in && isin mesh0 in; } || { isin $1 elsewhere && isin mesh0 elsewhere; } || return 1
read c < $S/../net/$1/carrier && [ "$c" = 1 ]
}
"###].concat();
        let open = r###"guarded() { [ -f $S/guard ] || return 1; q=; read q < $S/guard; case " $q " in *" $1 "*|*" mesh0 "*) return 0;; esac; return 1; }
vpair() { isin lan1.20 br-uow20 && isin uowm20 br-uow20 && [ -f $S/br.mesh0 ] && read c < $S/../net/lan1/carrier && [ "$c" = 1 ]; }
open() {
for i in lan1 lan2 lan3; do up $i && ! guarded $i && return 0; done
vpair && ! guarded lan1.20
}
"###;
        let good = r###"good() {
b=$(lanbr)
for i in "lan1 cable" "lan2 cable2" "lan3 cable3"; do
[ -f $S/${i#* } ] && isin ${i% *} $b && read c < $S/../net/${i% *}/carrier && [ "$c" = 1 ] && return 0
done
return 1
}
"###;
        let loops=[r###"{ { [ -f $S/cable ] && up lan1; } || { [ -f $S/cable2 ] && up lan2; } || { [ -f $S/cable3 ] && up lan3; }; } && "###, linked].concat();
        let pair = r###"{ up lan1 || up lan2 || up lan3; }"###;
        let turn = r###"turn() {
read n s m t < $S/setup
[ $n = 0 ] && return
n=$((n - 1))
if [ $n = 0 ]; then $S/../bin/wifi done $s; echo "$m $t 0 0" > $S/setup
else echo "$n $s $m $t" > $S/setup; fi
}
"###;
        let sec = [
            &up,
            open,
            turn,
            r###"sec() {
turn
open && echo x >> $S/open
vpair && echo x >> $S/vpair
"###,
            &loops,
            r###" && echo x >> $S/loops
"###,
            pair,
            r###" && echo x >> $S/pair
[ -f $S/br.lan1 ] || echo x >> $S/out
echo x >> $S/clock
if [ -f $S/tick ]; then ( . $S/tick )
else "###,
            sleep,
            r###" 0.002; fi
}
"###,
        ]
        .concat();
        for (name,body) in [
("ubus",r###"[ -f $S/noubus ] && exit 1; echo "{} $*""###.to_owned()),
("jsonfilter",r###"[ -f $S/noubus ] && exit 0
case "$*" in
'-e @["bridge-members"][*]') read l; l=${l##*:\"}; l=${l%%\"*}; [ -f $S/members.$l ] && cat $S/members.$l;;
*bridge-members*) if [ -f $S/members ]; then cat $S/members; else for p in lan1 lan2 lan3; do [ -d $S/../net/$p ] && echo $p; done; fi;;
*config.network*) [ -f $S/br.phy0-ap0 ] && echo phy0-ap0;;
*pending*) read n s < $S/setup; [ $n = 0 ] && echo false || echo true;;
*) if [ -f $S/wifi ]; then [ -f $S/br.mesh0 ]; else [ -f $S/cfg ]; fi && echo mesh0;;
esac
exit 0"###.to_owned()),
("uci",[name, r###"[ -f $S/full ] && case "$*" in *delete*|*commit*) exit 1;; esac
case "$*" in
*"get wireless.unifi_mesh.uow_mesh") [ -f $S/cfg ] && echo uplink;;
*"get wireless.unifi_mesh.macaddr") [ -f $S/cfgmac ] && cat $S/cfgmac;;
"set wireless.unifi_mesh.macaddr="*) echo "${2#*=}" > $S/cfgmac;;
*"get network.lan.device") name
if [ -f $S/ucilan ]; then l=$(cat $S/ucilan); elif [ -f $S/lan ]; then l=$(cat $S/lan); else l=br-lan; fi
for l in $l; do case $l in br-other*) echo "$o${l#br-other}";; *) echo $l;; esac; done;;
*get*) [ -f $S/cfg ] && echo wifi-iface;;
*delete*) rm -f $S/cfg $S/cfgmac;;
batch) cat > /dev/null; rm -f $S/cfgmac; : > $S/cfg; echo x >> $S/joins;;
esac
exit 0"###].concat()),
("brif",[name, r###"name; cd $S && for i in br.*; do [ -f $i ] && read w < $i; case "$w" in elsewhere) b=$o;; br-uow*) b=$w;; *) b=br-lan;; esac; [ -f $i ] && [ $b = $1 ] && echo ${i#br.}; done; exit 0"###].concat()),
("wifi",[&up, r###"back() {
[ -f $S/readd ] && read w < $S/readd && [ "$w" = $1 ] || return 0
for p in lan1 lan2 lan3; do
[ -d $S/../net/$p ] || continue
h=br-lan; [ -f $S/conf.$p ] && read h < $S/conf.$p
case $h in br-lan) echo in > $S/br.$p;; br-other) echo elsewhere > $S/br.$p;; esac
done
[ -d $S/../net/lan1.20 ] && echo br-uow20 > $S/br.lan1.20
}
c=0; [ -f $S/cfg ] && c=1
[ "$1" = done ] || { echo x >> $S/reloads; back reload; }
if [ "$1" = done ]; then c=$2
elif [ -f $S/wifi ]; then
	read a b < $S/wifi; [ $c = 1 ] || a=$b
	read n s m t < $S/setup
	if [ $n = 0 ]; then echo "$a $c 0 0" > $S/setup; else echo "$n $s $a $c" > $S/setup; fi
	exit 0
fi
# the VLANs of the station go with it, and a new station has none
rm -rf $S/br.uowm* $S/../net/uowm*
if [ $c = 1 ] && [ -f $S/badmac ] && [ -f $S/cfgmac ]; then c=0; rm -f $S/../net/mesh0/address; fi
if [ $c = 1 ] && [ -f $S/mac ]; then
	n=0; [ -f $S/stations ] && read n < $S/stations; echo $((n + 1)) > $S/stations
	{ [ -f $S/cfgmac ] && [ ! -f $S/fixmac ] && cat $S/cfgmac || cat $S/mac; } > $S/../net/mesh0/address
	echo $((n + 1)) > $S/../net/mesh0/ifindex
fi
if [ $c = 1 ]; then lanbr > $S/br.mesh0; back up; else rm -f $S/br.mesh0 $S/../net/mesh0/address $S/../net/mesh0/ifindex; fi"###].concat()),
("ucode",r###"for i in "$@"; do case $i in id=*) i=${i#id=}; [ -f $S/gen.$i ] && cat $S/gen.$i || printf '06:00:00:00:00:%02x\n' $i;; esac; done"###.to_owned()),
("ip",[&up, r###"case "$*" in
"route show default") [ -f $S/noroute ] || echo "default via 192.0.2.1 dev br-lan";;
*nomaster) if [ -f $S/stuck ]; then s=; read s < $S/stuck; [ $3 = "${s:-lan1}" ] && exit 1; fi; rm -f $S/br.$3;;
*down) rm -f $S/br.$3;;
"link add link mesh0 name uowm"*" type vlan id "*) [ -f $S/br.mesh0 ] && mkdir $S/../net/$6;;
"link del uowm"*) rm -rf $S/br.$3 $S/../net/$3;;
"link set "*" master br-uow"*) [ -d $S/../net/$5 ] && [ -d $S/../net/$3 ] || exit 1; echo $5 > $S/br.$3;;
"link set mesh0 up") lanbr > $S/br.mesh0; "###, pair, r###" && echo x >> $S/pair;;
*"master br-lan") [ -f $S/nolan ] && exit 1; echo in > $S/br.$3; "###, pair, r###" && echo x >> $S/pair;;
*"master $(name; echo $o)") echo elsewhere > $S/br.$3; "###, pair, r###" && echo x >> $S/pair;;
*" master "*) exit 1;;
esac
exit 0"###].concat()),
("readlink",[name, r###"name; [ -f $S/unread ] && exit 1
[ -f "$1" ] && read w < "$1" || exit 1
case "$w" in elsewhere) w=$o;; br-uow*) ;; *) w=br-lan;; esac; echo ../../../virtual/net/$w"###].concat()),
("nft",r###"[ -f $S/nonft ] && exit 1
case "$1" in
-f) [ -f $S/badnft ] && exit 1; grep "set blocked" | tr -d '",{};' > $S/guard;;
delete) [ -f $S/guard ] && rm $S/guard;;
list) [ -f $S/guard ];;
esac"###.to_owned()),
("iw",[linked, r###" && echo "Connected to 02:00:00:00:00:01""###].concat()),
("logger",r###"echo "$*" >> $S/log"###.to_owned()),
("ping",[good, &sec, r###"if [ -f $S/at ] && read q < $S/at && [ -f $S/dead.$q ]; then
echo "192.0.2.1 0x1 0x0 02:00:00:00:00:09 * br-lan" > $S/arp
sec
exit 1
fi
if [ -f $S/gw ] && [ -f $S/icmp ]; then
good && exit 0
"###, linked, r###" && [ ! -f $S/nomesh ] && exit 0
fi
f=0x0
[ -f $S/gw ] && "###, linked, r###" && [ ! -f $S/nomesh ] && f=0x2
echo "192.0.2.1 0x1 $f 02:00:00:00:00:09 * br-lan" > $S/arp
sec
exit 1"###].concat()),
("helper",[&sec, r###"if [ "$1" = mesh-parent ]; then
	shift 2; read at < $S/at; echo "$1 from $at" >> $S/asked
	case $1 in
	scan) cat $S/near > $S/heard;;
	to) echo $2 > $S/at;;
	other)
		while read s; do
			[ -n "$s" ] && [ "$s" != "$at" ] && { echo $at; echo $s > $S/at; exit 3; }
		done < $S/heard
		exit 1;;
	pick|look) how=$1; shift 2; first=$1
		for s in "$@"; do
			[ $s = $at ] && { [ $s = $first ]; exit; }
			[ $how = pick ] && grep -q $s $S/heard && { echo $at; echo $s > $S/at; exit 3; }
		done
		exit 1;;
	esac
	exit 0
fi
echo x >> $S/asks
to=
for p in "$@"; do case $p in
lan1) [ -f $S/cable ] && to=1;;
lan2) [ -f $S/cable2 ] && to=1;;
lan3) [ -f $S/cable3 ] && to=1;;
uowft*) exit 3;;
esac; done
[ -n "$to" ] && [ -f $S/gw ] && exit 0
sec
[ -n "$to" ] && [ ! -f $S/noecho ] && "###, linked, r###" && exit 3
exit 1"###].concat()),
("sleep",[r###"kill -0 $PARENT 2>/dev/null || kill -9 -$G
"###, &sec, r###"k=0; while [ $k -lt $1 ]; do sec; k=$((k + 1)); done"###].concat()),
]{a.write(&format!("bin/{name}"),&format!("#!/bin/sh\n{body}\n"));}
        a.write("net/lan1/carrier", "1\n");
        a.write("net/mesh0/phy80211", "");
        a.write("s/arp", "");
        a.write("s/setup", "0 0 0 0\n");
        a.write(
            "mesh.conf",
            &format!("MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW={}/bin/helper\n", a.dir.0),
        );
        a.write("s/br.lan1", "in\n");
        for &file in state {
            a.write(&format!("s/{file}"), "");
            match file {
                "vlan20" => {
                    a.mkdir("net/br-uow20/bridge");
                    a.mkdir("net/lan1.20");
                    a.write("s/members.br-uow20", "lan1.20\n");
                    a.write("s/br.lan1.20", "br-uow20\n");
                }
                "held" => {
                    a.remove("br.lan1");
                    a.mkdir("run");
                    a.write("run/mesh.held", "lan1\n");
                }
                _ => {}
            }
        }
        let script = source
            .replace("#!/bin/sh\n", &a.prelude())
            .replace("ls /sys/class/net/$v/brif", "brif $v")
            .replace("/sys/class/net/$v/brif/$p", &a.path("s/br.$p"))
            .replace("/sys/class/net/$v/brif/$d", &a.path("s/br.$d"))
            .replace("ls /sys/class/net/br-lan/brif", "brif br-lan")
            .replace("/proc/net/arp", &a.path("s/arp"))
            .replace("/proc/uptime", &a.path("s/uptime"))
            .replace("/etc/oxidair/mesh.conf", &a.path("mesh.conf"))
            .replace("/etc/oxidair/mesh.disabled", &a.path("mesh.disabled"))
            .replace("/etc/oxidair/mesh.mac", &a.path("mesh.mac"))
            .replace("/etc/oxidair/mesh-down.sh", &a.path("mesh-down.sh"))
            .replace("/sys/class/ieee80211", &a.path("phy"))
            .replace("/var/run/oxidair", &a.path("run"))
            .replace("/sys/class/net/$p/master", &a.path("s/br.$p"))
            .replace("/sys/class/net/$1/master", &a.path("s/br.$1"))
            .replace("/sys/class/net/br-lan/bridge/vlan_filtering", &a.path("s/vlans"))
            .replace("/sys/class/net", &a.path("net"));
        a.write("mesh.sh", &script);
        a
    }
    fn watching(state: &[&str]) -> Self {
        let mut a = Self::new(MESH_SCRIPT, state);
        a.start();
        a
    }
    fn spawn(&self, name: &str, args: &[&str]) -> Script {
        Script(
            Command::new("sh")
                .arg(self.path(name))
                .args(args)
                .env("PARENT", self.parent.to_string())
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    fn start(&mut self) {
        self.scripts.push(self.spawn("mesh.sh", &[]));
    }
    fn release_wait(&self) {
        self.spawn("mesh.sh", &["release"]).wait(45);
    }
    fn release(&mut self) {
        self.scripts.push(self.spawn("mesh.sh", &["release"]));
    }
    fn current(&mut self) -> &mut Script {
        self.scripts.last_mut().unwrap()
    }
    fn wait(&mut self) {
        self.current().wait(45);
    }
    fn kill(&mut self) {
        self.current().signal(libc::SIGKILL, false);
    }
    fn stop(&mut self) {
        self.current().signal(libc::SIGTERM, false);
    }
    fn kill_group(&mut self) {
        self.current().signal(libc::SIGKILL, true);
    }
    fn run(&self, script: &str) {
        self.write("run.sh", &format!("{}{script}\n", self.prelude()));
        assert!(self.spawn("run.sh", &[]).wait(60).success(), "{script}");
    }
    fn idle(&self, n: usize) {
        self.run(&format!("n=0; while [ $n -lt {n} ]; do sleep 1; n=$((n + 1)); done"));
    }
    fn reload(&self) {
        for p in ["lan1", "lan2", "lan3"] {
            if self.exists(&format!("net/{p}")) {
                self.write(&format!("s/br.{p}"), "in\n");
            }
        }
        if self.has("vlan20") {
            self.write("s/br.lan1.20", "br-uow20\n");
        }
    }
    fn fail_command(&self, name: &str, fault: &str) {
        let file = format!("bin/{name}");
        let old = fs::read_to_string(self.path(&file)).unwrap();
        self.write(&file, &format!("#!/bin/sh\n{fault}\n{}", old.strip_prefix("#!/bin/sh\n").unwrap()));
    }
    fn remove(&self, name: &str) {
        self.unlink(&format!("s/{name}"));
    }
    fn has(&self, name: &str) -> bool {
        self.exists(&format!("s/{name}"))
    }
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(&format!("s/{name}"))).unwrap_or_default()
    }
    fn count(&self, name: &str) -> usize {
        self.read(name).matches('x').count()
    }
    fn until(&self, what: &str, ok: impl Fn() -> bool) {
        // Even a fourth join fits in 20 simulated minutes. Put a wall-clock
        // limit on a stopped clock only, so slow machines get the same tests.
        let start = self.count("clock");
        let (mut last, mut progress) = (start, Instant::now());
        let mut polls = 0;
        while !ok() {
            sleep(Duration::from_millis(2));
            if polls == 0 {
                let now = self.count("clock");
                assert!(
                    now - start < 1200,
                    "never happened in {} simulated seconds: {what}\n{}",
                    now - start,
                    self.read("log")
                );
                if now == last {
                    assert!(
                        progress.elapsed() < Duration::from_secs(15),
                        "clock stopped at {now} waiting for {what}\n{}",
                        self.read("log")
                    );
                } else {
                    (last, progress) = (now, Instant::now());
                }
            }
            polls = (polls + 1) % 100;
        }
    }
    fn seconds(&self, n: usize) {
        let end = self.count("clock") + n;
        self.until("the loop turning", || self.count("clock") >= end);
    }
    fn never(&self) {
        assert_eq!(
            (self.count("pair"), self.count("loops")),
            (0, 0),
            "both bridged or loop\n{}",
            self.read("log")
        );
        self.guarded();
    }
    fn guarded(&self) {
        assert_eq!(self.count("open"), 0, "bridged without guard\n{}", self.read("log"));
    }
    fn cable_alone(&self) -> bool {
        self.has("br.lan1") && !self.has("br.mesh0") && !self.has("cfg")
    }
    fn uplink_alone(&self) -> bool {
        !self.has("br.lan1") && self.has("br.mesh0") && self.has("cfg")
    }
    fn held_file(&self) -> bool {
        self.exists("run/mesh.held")
    }
    fn link(&self, port: &str, up: bool) {
        self.write(&format!("net/{port}/carrier"), if up { "1\n" } else { "0\n" });
    }
    fn vlan_meshed(&self) -> bool {
        self.uplink_alone() && !self.has("br.lan1.20") && self.read("br.uowm20") == "br-uow20\n"
    }
    fn vlan_wired(&self) -> bool {
        self.cable_alone()
            && self.read("br.lan1.20") == "br-uow20\n"
            && !self.exists("net/uowm20")
            && !self.exists("run/mesh.guard")
            && !self.has("guard")
    }
    fn no_vlan_loop(&self, n: usize) {
        self.guarded();
        assert!(self.count("vpair") <= n, "both in the VLAN bridge too long\n{}", self.read("log"));
    }
}

#[test]
fn harness_ends_alone() {
    let mut parent = Command::new("sleep").arg("60").spawn().unwrap();
    let mut a = MeshAP::watching(&["gw", "icmp", "cable"]);
    a.parent = parent.id();
    a.start();
    a.seconds(5);
    parent.kill().unwrap();
    parent.wait().unwrap();
    a.current().wait(10);
    assert!(a.current().gone());
}

#[test]
fn harness_sleep() {
    let mut a = MeshAP::watching(&[]);
    a.kill();
    a.wait();
    for setup in ["0 0 0 0\n", "2 1 2 0\n"] {
        a.write("s/setup", setup);
        let from = a.count("clock");
        a.write("mesh.sh", &(a.prelude() + "sleep 4\n"));
        a.start();
        assert!(a.current().wait(10).success());
        assert_eq!(a.count("clock") - from, 4);
    }
}

#[test]
fn harness_command() {
    let a = MeshAP::new(MESH_SCRIPT, &[]);
    a.fail_command(
        "iw",
        r###"[ "$#" = 2 ] && [ "$2" = "two words" ] || exit 1
port=other
exit 3"###,
    );
    a.run(
        r#"port=lan1
iw dev "two words"
[ "$?" = 3 ] && [ "$port" = lan1 ]"#,
    );
}

#[test]
fn harness_isolated() {
    let a = MeshAP::watching(&["gw", "icmp", "cable"]);
    for (sh, args) in [("sh", &[][..]), ("dash", &[][..]), ("busybox", &["ash"][..])] {
        if tool(sh).is_none() {
            continue;
        }
        for c in STAND_INS {
            let cmd = format!(
                "{}type {c}; unset -f {c}; echo; [ -x {}/bin/{c} ] && echo \"$PATH\"",
                a.prelude(),
                a.dir.0
            );
            let out = Command::new(sh).args(args).args(["-c", &cmd]).output().unwrap();
            assert!(out.status.success());
            let text = String::from_utf8(out.stdout).unwrap();
            let (kind, path) = text.split_once("\n\n").unwrap();
            assert!(kind.contains("function"), "{sh}: {kind}");
            assert_eq!(path.trim(), format!("{0}/bin:{0}/tools", a.dir.0));
            assert!(fs::symlink_metadata(a.path(&format!("tools/{c}"))).is_err());
        }
    }
}

fn respawn() -> usize {
    let init = include_str!("../../../packaging/files/etc/init.d/oxidair");
    let (_, mesh) = init.split_once("procd_open_instance mesh\n").unwrap();
    let (_, time) = mesh.split_once("respawn 3600 ").unwrap();
    time.split_once(" 0\n").unwrap().0.parse().unwrap()
}

#[path = "mesh_cable_tests.rs"]
mod cable;
#[path = "mesh_failure_tests.rs"]
mod failure;
#[path = "mesh_mac_tests.rs"]
mod mac;
#[path = "mesh_move_tests.rs"]
mod moved;
#[path = "mesh_policy_tests.rs"]
mod policy;
#[path = "mesh_prefer_tests.rs"]
mod prefer;
#[path = "mesh_rollback_tests.rs"]
mod rollback;
#[path = "mesh_vlan_tests.rs"]
mod vlan;
#[path = "mesh_window_tests.rs"]
mod window;

const FIRST: &str = "02:00:00:00:00:10";
const SECOND: &str = "02:00:00:00:00:20";
const OTHER: &str = "02:00:00:00:00:30";
// Stand in for 20 minutes between scans.
const LOOK: usize = 100;
impl MeshAP {
    fn prefer(prefer: &str, at: &str, near: &[&str]) -> Self {
        assert_eq!(MESH_SCRIPT.matches("\nLOOK=1200\n").count(), 1);
        let source = MESH_SCRIPT.replace("\nLOOK=1200\n", &format!("\nLOOK={LOOK}\n"));
        let mut a = Self::new(&source, &["gw", "icmp", "parent"]);
        a.link("lan1", false);
        a.write("mesh.conf",&format!("MESH_SSID=x\nMESH_PSK=x\nMESH_RADIO=radio1\nMESH_UOW={}/bin/helper\nMESH_PREFER='{prefer}'\n",a.dir.0));
        a.write("s/at", &format!("{at}\n"));
        a.near(near);
        a.write("s/heard", &(near.join("\n") + "\n"));
        a.start();
        a.until("the uplink", || a.uplink_alone());
        a
    }
    fn near(&self, macs: &[&str]) {
        self.write("s/near", &(macs.join("\n") + "\n"));
    }
    fn at(&self, mac: &str) -> bool {
        self.read("at").trim() == mac
    }
    fn pause(&self, n: i64) {
        let (tx, rx) = std::sync::mpsc::channel();
        Client::func(move |cmd, _| {
            tx.send(cmd.to_owned()).unwrap();
            Ok(vec![])
        })
        .pause_mesh(n)
        .unwrap();
        self.run(
            &rx.recv()
                .unwrap()
                .replace("/var/run/oxidair", &self.path("run"))
                .replace("/etc/oxidair", &self.dir.0)
                .replace("/proc/uptime", &self.path("s/uptime")),
        );
    }
}

#[path = "mesh_events_tests.rs"]
mod events;

#[path = "mesh_install_tests.rs"]
mod install;
