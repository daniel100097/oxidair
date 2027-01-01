// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testing::{answer, sh, TempDir};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

#[test]
fn conf() {
    let windows =
        BTreeMap::from([("mon", vec!["0800-0900".to_string()]), ("sun", vec!["2200-0200".to_string()])]);
    let c =
        schedule_conf(&[Schedule { section: "unifi_radio0_12".into(), on_during: true, windows }]).unwrap();
    let want =
        "unifi_radio0_12 on - 0 0\nunifi_radio0_12 on mon 0800 0900\nunifi_radio0_12 on sun 2200 0200\n";
    assert_eq!(c, want);
    assert!(schedule_conf(&[Schedule { section: "x; reboot".into(), ..Schedule::default() }]).is_err());
    assert_eq!(schedule_conf(&[]).unwrap(), "");
    assert!(SCHEDULE_SCRIPT.contains("wifi reload"));
}

#[test]
fn unchanged() {
    let dir = Arc::new(TempDir::new());
    let d = dir.clone();
    let cl = Client::func(move |cmd, _| {
        let cmd = cmd
            .replace("/etc/oxidair", &d.path(""))
            .replace("/etc/crontabs/root", &d.path("root"))
            .replace("/etc/init.d/cron restart", ":");
        answer(&mut sh(&format!("pgrep() {{ :; }};\n{cmd}")), None)
    });
    let ss = [Schedule { section: "ap".into(), on_during: true, ..Schedule::default() }];
    let conf = cl.prepare_schedules(&ss).unwrap().expect("a new timetable");
    dir.write("schedule.conf", &conf);
    let inode = |f: &str| std::fs::metadata(dir.path(f)).unwrap().ino();
    let files = ["schedule.sh", "schedule.conf", "root"];
    // the second name keeps the inode from being used again
    for f in files {
        std::fs::hard_link(dir.path(f), dir.path(&format!("{f}.old"))).unwrap();
    }
    assert_eq!(cl.prepare_schedules(&ss).unwrap(), None);
    for f in files {
        assert_eq!(inode(f), inode(&format!("{f}.old")), "replaced {f}");
    }
}

// The jobs of the owner stay when the flash is full or the sync fails.
#[test]
fn crontab_on_a_full_flash() {
    let dir = Arc::new(TempDir::new());
    let own = "5 4 * * * /root/backup.sh\n";
    dir.write("root", own);
    let client = |pre: &'static str| {
        let d = dir.clone();
        Client::func(move |cmd, _| {
            let cmd = cmd
                .replace("/etc/oxidair", &d.path(""))
                .replace("/etc/crontabs/root", &d.path("root"))
                .replace("/etc/init.d/cron restart", ":");
            answer(&mut sh(&format!("pgrep() {{ :; }};\n{pre}\n{cmd}")), None)
        })
    };
    let ss = [Schedule { section: "ap".into(), on_during: true, ..Schedule::default() }];
    client("").prepare_schedules(&ss).unwrap();
    let with = dir.read("root").unwrap();
    assert!(with.starts_with(own) && with.contains("schedule.sh"), "{with}");
    dir.write("schedule.conf", "");
    for broken in [
        "cat() { [ $# = 0 ] || { command cat \"$@\"; return; }; head -c 3; return 1; }",
        "fsync() { return 1; }; sync() { return 1; }",
    ] {
        assert!(client(broken).prepare_schedules(&[]).is_err(), "{broken}");
        assert_eq!(dir.read("root").as_ref(), Some(&with), "{broken}");
        assert!(!dir.exists("root.oxidair"), "{broken}");
    }
    client("").prepare_schedules(&[]).unwrap();
    assert_eq!(dir.read("root").unwrap(), own);
}
