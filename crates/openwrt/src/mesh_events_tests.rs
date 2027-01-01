// SPDX-License-Identifier: GPL-2.0-or-later

//! Run sequences of events at exact simulated seconds, including the
//! respawn and release normally performed by procd and the init script.

use super::*;

const END: usize = 360;
#[derive(Debug, Default)]
struct Case {
    ports: usize,
    state: Vec<&'static str>,
    down: Vec<usize>,
    wifi: &'static str,
    extra: bool, // member of br-lan that isn't a cable and doesn't follow lan
    events: Vec<(usize, String)>,
}
#[derive(Default, Debug)]
struct Outcome {
    pair: usize,
    offline: usize,
    borrowed: usize,
    misplaced: usize,
    trace: String,
    log: String,
}

impl Case {
    fn run(&self, source: &str) -> Outcome {
        let a = MeshAP::new(source, &self.state);
        let mut members = String::new();
        for n in 1..=self.ports {
            let p = format!("lan{n}");
            a.mkdir(&format!("net/{p}"));
            a.link(&p, !self.down.contains(&n));
            a.write(&format!("s/br.{p}"), "in\n");
            a.write(&format!("s/conf.{p}"), "br-lan\n");
            writeln!(members, "{p}").unwrap();
        }
        for f in ["vlans", "vlans.other"] {
            if a.has(f) {
                a.write(&format!("s/{f}"), "1\n");
            }
        }
        if !self.wifi.is_empty() {
            a.write("s/wifi", &format!("{}\n", self.wifi));
        }
        a.write("s/br.phy0-ap0", "in\n");
        members += "phy0-ap0\n";
        if self.extra {
            a.write("s/br.phy1-ap0", "in\n");
            members += "phy1-ap0\n";
        }
        a.write("s/members", &members);
        if a.has("other") {
            a.write("s/other", "br.x\n");
            fs::rename(a.path("net/br-other"), a.path("net/br.x")).unwrap();
        }
        a.fail_command("wifi", r#"[ "$1" != done ] && [ -f $S/lost ] && { rm $S/lost; exit 0; }"#);
        for (at, ev) in &self.events {
            let cmd = if ev.contains("$S/action") {
                format!("if [ -f $S/watching ]; then {ev}; fi")
            } else {
                ev.clone()
            };
            a.write(&format!("s/ev.{at}"), &(cmd + "\n"));
        }
        a.write("s/now", "0\n");
        a.write("s/tick", &format!("END={END}\n{LIB}{TICK}"));
        a.write("idle.sh", &(a.prelude() + "while [ ! -f $S/go ]; do sleep 1; done\n"));
        a.write("wait.sh", &(a.prelude() + "sleep 1\n"));
        let run = |script: &str, args: &[&str]| {
            let mut child = a.spawn(script, args);
            child.wait(300);
            assert!(child.gone(), "{self:?}");
        };
        let start = Instant::now();
        while !a.has("end") {
            assert!(start.elapsed() < Duration::from_secs(300), "stuck: {self:?}");
            a.remove("action");
            a.remove("go");
            a.write("s/watching", "");
            run("mesh.sh", &[]);
            a.remove("watching");
            if a.has("end") {
                break;
            }
            if a.read("action") == "respawn\n" {
                run("wait.sh", &[]);
                continue;
            }
            run("mesh.sh", &["release"]);
            if !a.has("end") {
                run("idle.sh", &[]);
            }
        }
        let trace = a.read("trace");
        let count = |i: usize| trace.lines().filter(|l| l.as_bytes().get(i) == Some(&b'1')).count();
        assert_eq!(trace.lines().count(), END);
        Outcome {
            pair: count(0),
            offline: count(2),
            borrowed: count(4),
            misplaced: count(6),
            trace,
            log: a.read("log"),
        }
    }
}

// These bounds record the behaviour with lan moved away from br-lan.
// The watcher assumes lan is on br-lan, so some sequences bridge both paths
// for a long time. Keep every failure sequence and its own bounds.
// Let the test runner schedule groups of five. This keeps --test-threads
// in charge of concurrency even for the longest simulation.
fn sequences(group: usize) {
    for (name, c, (pair, offline, misplaced)) in directed().into_iter().skip(group).step_by(8) {
        let r = c.run(MESH_SCRIPT);
        assert!(
            r.pair <= pair && r.offline <= offline && r.misplaced <= misplaced,
            "{name}: expected at most {pair}, {offline}, {misplaced}\n{r:?}"
        );
    }
}
#[test]
fn directed_sequences() {
    sequences(0);
}
#[test]
fn directed_sequences_2() {
    sequences(1);
}
#[test]
fn directed_sequences_3() {
    sequences(2);
}
#[test]
fn directed_sequences_4() {
    sequences(3);
}
#[test]
fn directed_sequences_5() {
    sequences(4);
}
#[test]
fn directed_sequences_6() {
    sequences(5);
}
#[test]
fn directed_sequences_7() {
    sequences(6);
}
#[test]
fn directed_sequences_8() {
    sequences(7);
}

const LIB: &str = r###"
reload() { # a network reload: Every port goes where the config has it
	: > $S/members.new
	for p in lan1 lan2 lan3; do
		[ -d $S/../net/$p ] || continue
		c=; read c < $S/conf.$p
		case $c in
		br-lan) echo in > $S/br.$p; echo $p >> $S/members.new ;;
		br-other) echo elsewhere > $S/br.$p ;;
		*) rm -f $S/br.$p ;;
		esac
	done
	b=$(lanbr)
	[ -f $S/br.mesh0 ] && echo $b > $S/br.mesh0
	echo $b > $S/br.phy0-ap0
	[ $b = in ] && echo phy0-ap0 >> $S/members.new
	[ -f $S/br.phy1-ap0 ] && echo phy1-ap0 >> $S/members.new
	mv $S/members.new $S/members
}
all() { # every port of the bridge $1 moves to $2 in the config
	for p in lan1 lan2 lan3; do
		[ -d $S/../net/$p ] || continue
		c=; read c < $S/conf.$p
		[ "$c" = $1 ] && echo $2 > $S/conf.$p
	done
}
word() { w=-; [ -f $S/br.$1 ] && { w=; read w < $S/br.$1; w=${w:-in}; }; }
"###;
const TICK: &str = r###"n=0; read n < $S/now; n=$((n + 1)); echo $n > $S/now
b=$(lanbr)
P=0; O=1; X=0; M=0
word mesh0; m=$w; t=$n
[ $m = $b ] && [ -f $S/parent ] && O=0
for i in "lan1 cable" "lan2 cable2" "lan3 cable3"; do
	p=${i% *}
	[ -d $S/../net/$p ] || continue
	word $p; read c < $S/../net/$p/carrier
	t="$t $p=$w/$c"
	read h < $S/conf.$p
	case $h in br-lan) h=in ;; br-other) h=elsewhere ;; *) h=- ;; esac
	[ $w = - ] || [ $w = $h ] || M=1
	[ $c = 1 ] || continue
	[ $w = $m ] && [ $m != - ] && P=1
	[ $w = $b ] && [ -f $S/${i#* } ] || continue
	[ $h = $b ] && O=0 || X=1
done
[ $O = 0 ] && X=0
[ $X = 1 ] && O=0
c=0; [ -f $S/cfg ] && c=1
u=-; [ -f $S/ucilan ] && case "$(cat $S/ucilan)" in *br-other*) u=elsewhere ;; esac
echo "$P $O $X $M $t mesh0=$m cfg=$c names=$u lan=$b" >> $S/trace
[ $n -ge $END ] && { : > $S/end; kill -9 -$G; }
[ -f $S/ev.$n ] && . $S/ev.$n
"###;
type Directed = (&'static str, Case, (usize, usize, usize));
fn directed() -> [Directed; 40] {
    [
        (
            "forgotten, joined again",
            Case {
                ports: 3,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, "echo br-other > $S/conf.lan3; reload".into()),
                    (70, "rm -f $S/cfg; $S/../bin/wifi reload".into()),
                    (120, "echo br-other > $S/lan; reload".into()),
                ],
            },
            (242, 88, 0),
        ),
        (
            "forgotten, respawned",
            Case {
                ports: 2,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, "echo br-other > $S/conf.lan2; reload".into()),
                    (70, "echo respawn > $S/action; kill -TERM $G".into()),
                    (150, "echo br-other > $S/lan; reload".into()),
                ],
            },
            (212, 89, 0),
        ),
        (
            "br-lan renamed",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: false,
                events: vec![
                    (70, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                ],
            },
            (33, 34, 0),
        ),
        (
            "br-lan renamed, gateway back",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: false,
                events: vec![
                    (60, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                    (62, ": > $S/gw".into()),
                ],
            },
            (4, 24, 0),
        ),
        (
            "br-lan renamed, respawned",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: false,
                events: vec![
                    (70, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                    (75, "echo respawn > $S/action; kill -TERM $G".into()),
                ],
            },
            (7, 34, 0),
        ),
        (
            "br-lan emptied",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (70, "all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                ],
            },
            (33, 34, 0),
        ),
        (
            "config names br-lan",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "12 6",
                extra: true,
                events: vec![
                    (46, "echo br-lan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (3, 57, 0),
        ),
        (
            "config names a VLAN",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "12 6",
                extra: true,
                events: vec![
                    (46, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (3, 57, 0),
        ),
        (
            "config names two",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "12 6",
                extra: true,
                events: vec![
                    (46, "echo eth9 br-other > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (3, 57, 0),
        ),
        (
            "config does not answer",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "12 6",
                extra: true,
                events: vec![
                    (46, ": > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (3, 57, 0),
        ),
        (
            "unreadable, stuck, full",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (70, ": > $S/unread; : > $S/stuck; : > $S/full; echo br-other > $S/conf.lan1; reload".into()),
                    (80, "rm -f $S/../mesh.conf".into()),
                ],
            },
            (2, 46, 0),
        ),
        (
            "stuck, full, lan moves",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (55, ": > $S/stuck; : > $S/full; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (307, 46, 0),
        ),
        (
            "lan moves, cable does not",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, "echo br-other > $S/lan; reload".into()),
                ],
            },
            (2, 324, 0),
        ),
        (
            "no bridge in the config",
            Case {
                ports: 1,
                state: vec!["icmp", "cable"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, ": > $S/members; echo lan_vlan > $S/ucilan".into()),
                ],
            },
            (2, 129, 0),
        ),
        (
            "lan and a good cable move",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, "all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (283, 5, 0),
        ),
        (
            "br-lan renamed, station leaves",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "1 10",
                extra: false,
                events: vec![
                    (70, "rm -f $S/cfg; $S/../bin/wifi reload".into()),
                    (73, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                ],
            },
            (8, 327, 0),
        ),
        (
            "br-lan renamed, first cable",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: false,
                events: vec![
                    (5, "echo none > $S/conf.lan1; reload".into()),
                    (60, "echo br-lan > $S/conf.lan1; : > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                ],
            },
            (302, 30, 0),
        ),
        (
            "renamed, filters VLANs, stopped",
            Case {
                ports: 1,
                state: vec!["vlans.other", "gw", "icmp", "parent", "noecho"],
                down: vec![1],
                wifi: "",
                extra: false,
                events: vec![
                    (2, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                    (60, "echo stop > $S/action; kill -TERM $G".into()),
                    (90, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 365, 0),
        ),
        (
            "renamed, filters VLANs, link during a join",
            Case {
                ports: 1,
                state: vec!["vlans.other", "gw", "icmp", "parent", "noecho"],
                down: vec![1],
                wifi: "12 6",
                extra: false,
                events: vec![
                    (2, ": > $S/nolan; all br-lan br-other; rm -f $S/br.phy1-ap0; echo br-other > $S/lan; reload".into()),
                    (27, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 365, 0),
        ),
        (
            "named VLAN device",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "named VLAN device, reloads",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (100, "reload".into()),
                    (200, "reload".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "named VLAN device, respawned",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (60, "echo respawn > $S/action; kill -9 -$G".into()),
                    (120, "echo respawn > $S/action; kill -TERM $G".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "named VLAN device, killed settling",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "1 8",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (32, "echo respawn > $S/action; kill -9 -$G".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "named VLAN device, filters VLANs",
            Case {
                ports: 1,
                state: vec!["vlans.other", "cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "dotted bridge",
            Case {
                ports: 1,
                state: vec!["other", "cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "all br-lan br-other; echo br.x > $S/lan; reload".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "dotted bridge, VLAN",
            Case {
                ports: 1,
                state: vec!["other", "cable", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "all br-lan br-other; echo br.x.10 > $S/lan; reload".into()),
                ],
            },
            (338, 5, 0),
        ),
        (
            "uci silent",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (30, ": > $S/ucilan".into()),
                    (60, "echo 1 > $S/../net/lan1/carrier".into()),
                    (100, "rm $S/ucilan".into()),
                ],
            },
            (302, 24, 0),
        ),
        (
            "uci silent, reloads",
            Case {
                ports: 1,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (30, ": > $S/ucilan".into()),
                    (60, "echo 1 > $S/../net/lan1/carrier".into()),
                    (80, "reload".into()),
                    (100, "rm $S/ucilan".into()),
                    (150, "reload".into()),
                ],
            },
            (302, 24, 0),
        ),
        (
            "named VLAN device, station lost",
            Case {
                ports: 1,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (60, "rm -f $S/br.mesh0".into()),
                    (70, "rm -f $S/cfg; : > $S/cable; $S/../bin/wifi reload".into()),
                ],
            },
            (327, 40, 0),
        ),
        (
            "stuck, netifd silent",
            Case {
                ports: 2,
                state: vec!["icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo br-other > $S/conf.lan1; echo br-other > $S/lan; reload".into()),
                    (10, ": > $S/noubus; : > $S/stuck".into()),
                ],
            },
            (62, 305, 0),
        ),
        (
            "stuck, netifd silent, both of lan",
            Case {
                ports: 2,
                state: vec!["icmp"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (120, "all br-lan br-other; echo br-other > $S/lan; reload".into()),
                    (125, ": > $S/noubus; echo lan2 > $S/stuck".into()),
                ],
            },
            (183, 365, 0),
        ),
        (
            "lan comes back",
            Case {
                ports: 2,
                state: vec!["gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo br-other > $S/conf.lan2; reload".into()),
                    (40, "echo br-other > $S/lan; reload".into()),
                    (80, "rm -f $S/cfg $S/br.mesh0 $S/lan; reload".into()),
                    (200, "rm -f $S/cfg; $S/../bin/wifi reload".into()),
                ],
            },
            (41, 131, 0),
        ),
        (
            "E1",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (60, "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (150, "echo stop > $S/action; kill -TERM $G".into()),
                    (170, "echo 1 > $S/../net/lan2/carrier".into()),
                ],
            },
            (2, 25, 0),
        ),
        (
            "E2",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (50, "echo br-other > $S/conf.lan1; reload".into()),
                    (55, "echo 1 > $S/../net/lan1/carrier".into()),
                    (100, "echo br-lan > $S/conf.lan1; rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (130, "echo 0 > $S/../net/lan1/carrier".into()),
                    (200, "echo stop > $S/action; kill -TERM $G".into()),
                    (220, "echo 1 > $S/../net/lan2/carrier".into()),
                ],
            },
            (2, 88, 45),
        ),
        (
            "E3",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (50, "echo br-other > $S/conf.lan1; reload".into()),
                    (55, "echo 1 > $S/../net/lan1/carrier".into()),
                    (100, "echo br-lan > $S/conf.lan1; rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (130, "echo 0 > $S/../net/lan1/carrier".into()),
                    (200, "echo stop > $S/action; kill -9 -$G".into()),
                    (220, "echo 1 > $S/../net/lan2/carrier".into()),
                ],
            },
            (2, 88, 45),
        ),
        (
            "A1",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (60, "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (62, "echo 1 > $S/../net/lan2/carrier".into()),
                    (250, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 27, 0),
        ),
        (
            "A4",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (50, "echo stop > $S/action; kill -TERM $G".into()),
                    (60, "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (62, "echo 1 > $S/../net/lan2/carrier".into()),
                    (70, ": > $S/go".into()),
                    (250, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 55, 0),
        ),
        (
            "A7",
            Case {
                ports: 2,
                state: vec!["cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (50, "mv $S/../mesh.conf $S/../mesh.off; rm -f $S/cfg; $S/../bin/wifi reload".into()),
                    (60, "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (70, "mv $S/../mesh.off $S/../mesh.conf".into()),
                    (72, "echo 1 > $S/../net/lan2/carrier".into()),
                    (280, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 66, 0),
        ),
        (
            "E6",
            Case {
                ports: 2,
                state: vec!["vlans.other", "cable", "gw", "icmp", "parent", "noecho"],
                down: vec![1, 2],
                wifi: "12 6",
                extra: true,
                events: vec![
                    (5, "echo lan_vlan > $S/ucilan; echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                    (50, "echo stop > $S/action; kill -TERM $G".into()),
                    (60, "rm -f $S/lan $S/cfg; $S/../bin/wifi reload; reload".into()),
                    (62, ": > $S/go".into()),
                    (90, "echo 1 > $S/../net/lan1/carrier".into()),
                ],
            },
            (2, 64, 0),
        ),
        (
            "lan moves alone",
            Case {
                ports: 2,
                state: vec!["cable2", "gw", "icmp", "parent", "noecho"],
                down: vec![],
                wifi: "",
                extra: true,
                events: vec![
                    (60, "echo br-other > $S/conf.lan2; echo br-other > $S/lan; reload".into()),
                ],
            },
            (2, 5, 0),
        ),
    ]
}

#[path = "mesh_diff_tests.rs"]
mod diff;
