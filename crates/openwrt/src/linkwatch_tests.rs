// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::testing::TempDir;

const STATUS: &str = r#"{
    "br-lan": {"up": true, "carrier": false, "present": true},
    "br-uow20": {"up": true, "carrier": true},
    "br-uow30": {"up": true, "carrier": false},
    "eth0": {"up": true, "carrier": true},
    "eth1": {"up": true, "carrier": false},
    "lan3": {"up": false, "carrier": false},
    "lan4": {"up": true, "carrier": false},
    "../lan5": {"up": true, "carrier": false},
    "wl0": {"up": true}
}"#;

fn device(dir: &TempDir, name: &str, carrier: &str, alias: &str) {
    let d = std::path::PathBuf::from(dir.path(name));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("carrier"), carrier).unwrap();
    std::fs::write(d.join("ifalias"), alias).unwrap();
}

// Only the links that the kernel has and netifd misses are reported again.
// What stands in the alias stays there.
#[test]
fn missed_links_are_reported_again() {
    let dir = TempDir::new();
    device(&dir, "br-lan", "1\n", "");
    device(&dir, "br-uow20", "1\n", "");
    device(&dir, "br-uow30", "1\n", "Guests\n");
    device(&dir, "eth0", "1\n", "");
    device(&dir, "eth1", "0\n", ""); // no cable: netifd is right
    device(&dir, "lan3", "1\n", "");
    let ap = Client::func(|cmd, _| {
        assert_eq!(cmd, "ubus call network.device status");
        Ok(STATUS.into())
    });
    let missed = ap.repeat_missed_links(Path::new(&dir.path(""))).unwrap();
    assert_eq!(missed.into_iter().collect::<Vec<_>>(), ["br-lan", "br-uow30"]);
    let alias = |name: &str| std::fs::read_to_string(dir.path(&format!("{name}/ifalias"))).unwrap();
    assert_eq!(alias("br-lan"), "\n"); // written: that is what the kernel reports
    assert_eq!(alias("br-uow30"), "Guests\n");
    for name in ["br-uow20", "eth0", "eth1", "lan3"] {
        assert_eq!(alias(name), "", "{name}");
    }
}

#[test]
fn an_answer_that_is_none_changes_nothing() {
    let dir = TempDir::new();
    device(&dir, "br-lan", "1\n", "");
    for answer in ["", "{", "[]", "null", r#"{"br-lan": 1}"#, r#"{"br-lan": {"up": 1, "carrier": 0}}"#] {
        let ap = Client::func(move |_, _| Ok(answer.into()));
        assert!(ap.repeat_missed_links(Path::new(&dir.path(""))).unwrap_or_default().is_empty(), "{answer}");
    }
    assert_eq!(std::fs::read(dir.path("br-lan/ifalias")).unwrap(), b"");
}

#[test]
fn looks_are_close_together_at_the_start_only() {
    assert_eq!([pause(0), pause(17)], [Dur::secs(10); 2]);
    assert_eq!([pause(18), pause(u32::MAX)], [Dur::secs(60); 2]);
}
