// SPDX-License-Identifier: GPL-2.0-or-later

//! `packaging/files/usr/lib/oxidair/full-wpad.sh` with a stand-in for each package
//! manager. tools/full_wpad_test.sh runs it with the real ones.

use super::FULL_WPAD;
use crate::tool_tests::TempDir;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

const SCRIPT: &str = include_str!("../../../packaging/files/usr/lib/oxidair/full-wpad.sh");

/// What both stand-ins do. An installed package is its list, and hostapd a program
/// that knows its package. `$FAIL` names what cannot be downloaded, `$DEAD` the
/// packages that do not start, `$NEED` what the full one depends on.
const COMMON: &str = r#"
call() { echo "$*" >> "$ROOT/calls"; }
load() { # NAME FILE
    [ "$(cat "$2" 2>/dev/null)" = "whole $1" ] && return 0
    call "download $1"; echo "Downloading http://192.0.2.1/$1"
    [ "$FAIL" != "$1" ] || { : > "$2"; echo "$1: Connection aborted" >&2; return 1; }
    echo "whole $1" > "$2"
}
gone() {
    [ -e "$LISTS/$1.list" ] || return 0
    [ -s "$BACK/names" ] || call "TOO EARLY"
    call "remove $1"; rm -f "${LISTS:?}/${1:?}.list" "${ROOT:?}/bin/hostapd"
}
here() { # NAME FILE
    [ "$(cat "$2" 2>/dev/null)" = "whole $1" ] || { echo "$1 is not here" >&2; return 1; }
    call "install $1"; : > "$LISTS/$1.list"
    case $1 in hostapd-common|lib*) return ;; esac
    case " $DEAD " in *" $1 "*) echo 'exit 139' ;; *) echo "echo 'hostapd v2.12-devel' >&2; exit 1" ;; esac > "$ROOT/bin/hostapd"
    chmod 755 "$ROOT/bin/hostapd"
}
"#;

const OPKG: &str = r#"
LISTS=$ROOT/usr/lib/opkg/info cache= only=
while :; do case $1 in
    --cache) cache=$2; shift 2 ;;
    --tmp-dir) [ -d "$2" ] || exit 1; shift 2 ;;
    --force-reinstall|--force-depends) shift ;;
    --download-only) only=1; shift ;;
    *) break ;;
esac; done
cmd=$1; shift
[ "$1" != --force-depends ] || shift
# Another opkg has the lock
if [ -s "$BACK/names" ] && [ "$(wc -l < "$ROOT/locked")" -lt "$LOCKED" ]; then
    echo >> "$ROOT/locked"; echo ' * opkg_conf_load: Could not lock /var/lock/opkg.lock: Resource temporarily unavailable.'; exit 255
fi
case $cmd in
    update) call update; [ "$FAIL" != lists ] ;;
    download) for p; do load $p $cache/${p}_1-r1_x.ipk || exit 1; done ;;
    remove) gone "$1" ;;
    install) for p; do
        case $p in /*) f=$p p=${p##*/} p=${p%%_*} ;; *) f=$cache/${p}_1-r1_x.ipk ;; esac
        if [ -n "$only" ]; then for n in $NEED $p; do load $n $cache/${n}_1-r1_x.ipk || exit 1; done
        else case $p in *-basic-*|hostapd-common) ;; *) for n in $NEED; do here $n $cache/${n}_1-r1_x.ipk || exit 1; done ;; esac; here $p $f || exit 1; fi
    done ;;
    *) call "unknown $cmd"; exit 1 ;;
esac
"#;

const APK: &str = r#"
LISTS=$ROOT/lib/apk/packages cache= off= dry= out= names= not=
while [ $# -gt 0 ]; do case $1 in
    --cache-dir) cache=$2; shift ;;
    --wait) shift ;;
    --pkgname-spec) [ "$2" = '${name}-${version}.${hash:8}.apk' ] || exit 1; shift ;;
    -o) out=$2; shift ;;
    --no-network) off=1 ;;
    --simulate) dry=1 ;;
    --allow-untrusted|--force-reinstall) ;;
    !*) not=${1#!} ;;
    *) names="$names $1" ;;
esac; shift; done
set -- $names; cmd=$1; shift
file() { case $1 in /*) echo "$1" ;; *) echo "$cache/$1-1-r1.00000000.apk" ;; esac; }
case $cmd in
    update) call update; [ "$FAIL" != lists ] ;;
    fetch) for p; do load $p $out/$p-1-r1.00000000.apk || r=1; done; exit ${r:-0} ;;
    verify) grep -q ^whole "$1" ;;
    del) ;;
    extract) exit 1 ;;
    add)
        all=; for p; do case $p in *-basic-*|*hostapd-common*) ;; *) all="$all $NEED" ;; esac; all="$all $p"; done
        for p in $all; do [ -z "$off" ] || [ -s "$(file $p)" ] || { echo "$p: masked in: --no-network" >&2; exit 1; }; done
        if [ -n "$dry" ]; then echo "(1/9) Purging $not (1-r1)"; for p in $all; do echo "( 2/19) Installing $p (1-r1)"; done; exit; fi
        [ -n "$off" ] || call "WITH THE NETWORK"
        [ -z "$not" ] || gone $not
        for p in $all; do f=$(file $p); p=${p##*/}; here ${p%-1-r1*} $f || exit 1; done ;;
    *) call "unknown $cmd"; exit 1 ;;
esac
"#;

struct Router {
    root: TempDir,
    apk: bool,
    fail: &'static str,
    dead: &'static str,
    need: &'static str,
    /// so many calls of opkg fail
    locked: u8,
    /// Of /overlay, and in /proc/meminfo
    free: i64,
    memory: i64,
}

impl Router {
    /// `installed` can be "": There is no wpad.
    fn new(apk: bool, installed: &str) -> Self {
        let r = Self {
            root: TempDir::new(),
            apk,
            fail: "",
            dead: "",
            need: "",
            locked: 0,
            free: 50000,
            memory: 60000,
        };
        for dir in [
            "bin",
            "etc/init.d",
            "etc/oxidair",
            "etc/apk",
            "lib/apk/packages",
            "proc",
            "usr/lib/opkg/info",
            "usr/lib/oxidair",
            "var/run/oxidair-wpad",
        ] {
            fs::create_dir_all(r.root.join(dir)).unwrap();
        }
        for name in ["hostapd-common", "hostapd-utils", installed] {
            if !name.is_empty() {
                r.write(&format!("{}/{name}.list", r.lists()), "");
            }
        }
        r.write("usr/lib/opkg/status", "Package: hostapd-common\n");
        r.write("etc/apk/world", "hostapd-common\n");
        r.write("radios", "false\nfalse\n");
        r.write("locked", "");
        let (name, body) = if apk { ("bin/apk", APK) } else { ("bin/opkg", OPKG) };
        r.program(name, &format!("{COMMON}{body}"));
        for (name, body) in [
            ("bin/hostapd", "echo 'hostapd v2.12-devel' >&2; exit 1"),
            ("bin/logger", r#"echo "$*" >> "$ROOT/log""#),
            ("bin/sleep", "exec /bin/sleep 0.05"),
            ("bin/sync", ""),
            ("bin/wifi", r#"echo "wifi $*" >> "$ROOT/calls""#),
            ("bin/pidof", "echo 7"),
            ("bin/ubus", r#"cat "$ROOT/radios""#),
            ("bin/jsonfilter", "cat"),
            (
                "bin/start-stop-daemon",
                r#"while [ "$1" != -- ]; do shift; done; shift; setsid /bin/sh "$@" &"#,
            ),
            ("etc/init.d/wpad", r#"echo "wpad $*" >> "$ROOT/calls""#),
            ("etc/init.d/oxidair", r#"echo "oxidair $*" >> "$ROOT/calls""#),
        ] {
            r.program(name, body);
        }
        r
    }

    fn lists(&self) -> &str {
        if self.apk {
            "lib/apk/packages"
        } else {
            "usr/lib/opkg/info"
        }
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.root.join(name), text).unwrap();
    }

    fn program(&self, name: &str, body: &str) {
        self.write(name, &format!("#!/bin/sh\n{body}\n"));
        fs::set_permissions(self.root.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.root.join(name)).unwrap_or_default()
    }

    fn run(&self, how: &str) -> Output {
        let root = self.root.to_str().unwrap();
        let mut script = SCRIPT.to_string();
        for dir in ["/usr/lib/o", "/var/", "/lib/apk/", "/etc/", "/proc/meminfo"] {
            // not the second half of a longer path
            for before in [" ", "="] {
                script = script.replace(&format!("{before}{dir}"), &format!("{before}{root}{dir}"));
            }
        }
        self.write("usr/lib/oxidair/full-wpad.sh", &script);
        self.write("proc/meminfo", &format!("MemFree: 1 kB\nMemAvailable: {} kB\n", self.memory));
        // df puts a long device name on its own line
        self.program(
            "bin/df",
            &format!(
                "echo 'Filesystem 1K-blocks Used Available Use% Mounted on'\n[ \"$2\" = /overlay ] || \
                 {{ echo 'tmpfs 60000 1000 50000 2% /tmp'; exit; }}\necho /dev/a-device-with-a-long-name\n\
                 echo ' 60000 1000 {} 2% /overlay'",
                self.free
            ),
        );
        Command::new("/bin/sh")
            .env_clear()
            .env("PATH", format!("{root}/bin:/usr/bin:/bin"))
            .env("ROOT", root)
            .env("BACK", format!("{root}/usr/lib/oxidair/wpad-back"))
            .env("FAIL", self.fail)
            .env("DEAD", self.dead)
            .env("NEED", self.need)
            .env("LOCKED", self.locked.to_string())
            .arg(self.root.join("usr/lib/oxidair/full-wpad.sh"))
            .args(how.split_whitespace())
            .output()
            .unwrap()
    }

    /// The exit code of the swap, what it said and the calls that changed something.
    fn swap(&self) -> (String, String, String) {
        let state = self.root.join("var/run/oxidair-wpad");
        fs::remove_dir_all(&state).unwrap();
        fs::create_dir_all(&state).unwrap();
        self.write("calls", "");
        let out = self.run("run");
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        let calls = self.read("calls");
        for never in ["TOO EARLY", "WITH THE NETWORK", "unknown"] {
            assert!(!calls.contains(never), "{calls}");
        }
        let calls: Vec<_> = calls.lines().filter(|l| !l.starts_with("download") && *l != "update").collect();
        let code = self.read("var/run/oxidair-wpad/end");
        (code.trim().into(), self.read("var/run/oxidair-wpad/log"), calls.join(","))
    }

    fn installed(&self) -> String {
        let mut names: Vec<_> = fs::read_dir(self.root.join(self.lists()))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().trim_end_matches(".list").to_string())
            .filter(|n| n.starts_with("wpad"))
            .collect();
        names.sort();
        names.join(" ")
    }

    fn copies(&self) -> bool {
        let dir = self.root.join("usr/lib/oxidair");
        dir.join("wpad-back").exists() || dir.join("wpad-back.new").exists()
    }
}

const STARTED: &str = "wpad enable,wpad restart,wifi up";
const BASIC: &str = "wpad-basic-mbedtls";

/// The recorded cases name the basic package and the full one that takes its place.
#[test]
fn golden_swap_wpad() {
    for c in base::golden::cases("uow/swap_wpad.jsonl") {
        let (basic, full) = (c.input["basic"].as_str().unwrap(), c.input["full"].as_str().unwrap());
        for (need, lib) in [("", ""), ("libssl", "install libssl,")] {
            let mut r = Router::new(c.input["apk"].as_bool().unwrap(), basic);
            r.need = need;
            let (code, said, calls) = r.swap();
            let want =
                format!("remove {basic},{lib}install {full},{STARTED},oxidair running,oxidair restart");
            assert_eq!(calls, want, "{}: {said}", c.name);
            assert_eq!((code.as_str(), r.installed().as_str(), r.copies()), ("0", full, false), "{said}");
            // the same again
            let (code, said, calls) = r.swap();
            assert!(code == "0" && calls.is_empty() && said.contains("nothing to do"), "{said}");
        }
    }
}

#[test]
fn nothing_changes_before_all_files_are_there() {
    for apk in [true, false] {
        for fail in ["wpad-mbedtls", BASIC, "hostapd-common", "libssl"] {
            let mut r = Router::new(apk, BASIC);
            (r.fail, r.need) = (fail, "libssl");
            let (code, said, calls) = r.swap();
            assert_eq!((code.as_str(), calls.as_str()), ("1", ""), "apk {apk}, {fail}: {said}");
            assert!(said.contains("Nothing was changed"), "{said}");
            assert_eq!((r.installed().as_str(), r.copies()), (BASIC, false));
            r.fail = "";
            assert_eq!((r.swap().0.as_str(), r.installed().as_str()), ("0", "wpad-mbedtls"));
        }
    }
}

#[test]
fn the_basic_one_comes_back() {
    for apk in [true, false] {
        let mut r = Router::new(apk, BASIC);
        r.dead = "wpad-mbedtls";
        let (code, said, calls) = r.swap();
        let want =
            format!("remove {BASIC},install wpad-mbedtls,remove wpad-mbedtls,install {BASIC},{STARTED}");
        assert_eq!(calls, want, "{said}");
        assert_eq!((code.as_str(), r.installed().as_str(), r.copies()), ("1", BASIC, false), "{said}");
        // It runs, and one of two radios does not start with it
        let r = Router::new(apk, BASIC);
        let list = format!("{}/{BASIC}.list", r.lists());
        r.program(
            "bin/wifi",
            &format!("echo false > $ROOT/radios; [ ! -e $ROOT/{list} ] || echo false >> $ROOT/radios"),
        );
        let (code, said, _) = r.swap();
        assert_eq!((code.as_str(), r.installed().as_str(), r.copies()), ("1", BASIC, false), "{said}");
    }
}

/// A feed that does not answer, and the lists of the others are there.
#[test]
fn a_list_is_missing() {
    for apk in [true, false] {
        let mut r = Router::new(apk, BASIC);
        r.fail = "lists";
        let (code, said, _) = r.swap();
        assert!(said.contains("It goes on with the others"), "{said}");
        assert_eq!((code.as_str(), r.installed().as_str()), ("0", "wpad-mbedtls"), "{said}");
    }
}

/// Between removing and installing, opkg does not wait for the lock.
#[test]
fn another_opkg_runs() {
    let mut r = Router::new(false, BASIC);
    r.locked = 7;
    let (code, said, calls) = r.swap();
    assert!(calls.contains(STARTED), "{calls}");
    assert_eq!((code.as_str(), r.installed().as_str(), r.copies()), ("0", "wpad-mbedtls", false), "{said}");
    // It never ends: Nothing was removed, and the script does not say that it worked
    r = Router::new(false, BASIC);
    r.locked = 255;
    let (code, said, _) = r.swap();
    assert_eq!((code.as_str(), r.installed().as_str(), r.copies()), ("1", BASIC, false), "{said}");
}

/// Neither starts, for example on a full flash. The copies stay for the next boot.
#[test]
fn the_next_boot_puts_it_back() {
    for apk in [true, false] {
        let mut r = Router::new(apk, BASIC);
        r.dead = "wpad-mbedtls wpad-basic-mbedtls";
        let (code, said, _) = r.swap();
        assert!(code == "2" && r.copies() && said.contains("There is no Wi-Fi"), "{code} {said}");
        // A second try finds the copies and leaves them
        r.fail = "wpad-basic-mbedtls";
        assert!(r.swap().0 == "1" && r.copies());
        (r.dead, r.fail) = ("", "");
        r.write("log", "");
        assert!(r.run("boot").status.success());
        assert_eq!((r.installed().as_str(), r.copies()), (BASIC, false), "{}", r.read("calls"));
        assert!(r.read("log").contains("was interrupted. wpad-basic-mbedtls is back"), "{}", r.read("log"));
        // Nothing waits any more, and nothing happens
        r.write("calls", "");
        r.write("log", "");
        assert!(r.run("boot").status.success());
        assert_eq!(r.read("calls") + &r.read("log"), "");
    }
}

/// Copies that are not complete yet, or no longer: They have another name then.
#[test]
fn boot_leaves_a_good_one_alone() {
    for apk in [true, false] {
        let r = Router::new(apk, "wpad-mbedtls");
        fs::create_dir_all(r.root.join("usr/lib/oxidair/wpad-back.new")).unwrap();
        r.write("usr/lib/oxidair/wpad-back.new/names", "wpad-mbedtls wpad-basic-mbedtls\n");
        assert!(r.run("boot").status.success());
        assert_eq!((r.installed().as_str(), r.copies()), ("wpad-mbedtls", false));
        assert_eq!(r.read("calls"), "");
    }
    // The end is one step for the flash
    assert!(SCRIPT.contains("{ mv $BACK $BACK.new; sync; rm -rf $BACK.new; }"));
    assert_eq!(SCRIPT.matches("rm -rf $BACK\n").count() + SCRIPT.matches("rm -rf $BACK;").count(), 0);
}

#[test]
fn a_broken_or_missing_one() {
    for apk in [true, false] {
        for (installed, free, want) in [
            ("wpad-mbedtls", 50000, "wpad-mbedtls"),
            (BASIC, 50000, "wpad-mbedtls"),
            (BASIC, 1500, BASIC),
            ("", 50000, "wpad-mbedtls"),
            ("", 1500, BASIC),
        ] {
            let mut r = Router::new(apk, installed);
            r.program("bin/hostapd", "exit 139");
            r.free = free;
            let (code, said, _) = r.swap();
            assert_eq!(
                (code.as_str(), r.installed().as_str(), r.copies()),
                ("0", want, false),
                "{apk} {installed} {free}: {said}"
            );
        }
    }
}

#[test]
fn it_does_not_start() {
    for apk in [true, false] {
        for (free, memory, marker, starts, want) in [
            (3072, 16384, "", true, ""),
            (3071, 60000, "", false, "needs 3072 kB of free flash space, and 3071 kB are free"),
            (0, 60000, "", false, "and 0 kB are free"),
            (50000, 16383, "", false, "needs 16 MB of free memory, and 15 MB are free"),
            (50000, 60000, "etc/oxidair/pending-0123456789abcdef", false, "being tried out"),
        ] {
            let mut r = Router::new(apk, BASIC);
            (r.free, r.memory) = (free, memory);
            if !marker.is_empty() {
                r.write(marker, "");
            }
            let (code, said, calls) = r.swap();
            assert_eq!((code == "0", !calls.is_empty()), (starts, starts), "{said}");
            assert!(starts || said.contains("Nothing was changed"), "{said}");
            assert!(said.contains(want), "{said}");
        }
    }
}

/// As typed: in the background, and shown until the end.
#[test]
fn it_shows_what_it_does() {
    for apk in [true, false] {
        let r = Router::new(apk, BASIC);
        fs::remove_file(r.root.join("bin/sleep")).unwrap();
        let out = r.run("");
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{text}");
        for want in ["It goes on when this window", "1. Download", "2. Exchange", "wpad-mbedtls is installed"]
        {
            assert_eq!(text.matches(want).count(), 1, "{want}: {text}");
        }
        assert!(r.read("log").contains("wpad-mbedtls is installed"));
        assert_eq!(r.run("now").status.code(), Some(2));
    }
}

/// Everybody who tells how to do it names the script.
#[test]
fn the_same_command_everywhere() {
    for name in [
        "packaging/openwrt/oxidair/Makefile",
        "packaging/install.sh",
        "docs/setup.md",
        "docs/guide.md",
        "docs/packaging.md",
    ] {
        let text = fs::read_to_string(base::golden::root().join(name)).unwrap();
        assert!(text.contains(FULL_WPAD), "{name}");
        assert!(!text.contains("del wpad-basic") && !text.contains("remove wpad-basic"), "{name}");
    }
    assert!(SCRIPT.contains(&format!("\nSPACE={}\n", super::SWAP_SPACE)));
}
