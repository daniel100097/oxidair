// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use crate::tool_tests::TempDir;
use std::sync::{Arc, Mutex};

struct Fake {
    status: &'static str,
    scan: &'static str,
    list: Vec<String>,
    asked: Vec<String>,
}

const WANTED: &str = "02:00:00:00:00:10";
const OTHER: &str = "02:00:00:00:00:66";
const MOVE: &str = "ROAM 02:00:00:00:77:77";

impl Fake {
    fn answer(&mut self, command: &str) -> String {
        self.asked.push(command.into());
        let next = match command {
            "STATUS" => {
                return format!("bssid={OTHER}\nfreq=5180\nssid=vwire-1\nwpa_state={}\n", self.status)
            }
            "BSS FIRST MASK=0x1e83" => 0,
            "BSS NEXT-0 MASK=0x1e83" => 1,
            c if c.starts_with("BSS ") => usize::MAX,
            c if c == "SCAN" || c == "SCAN ssid 780a79" || c.starts_with("ROAM ") => return self.scan.into(),
            _ => return "UNKNOWN COMMAND\n".into(),
        };
        self.list.get(next).cloned().unwrap_or_default() // "" at the end of the list
    }
}

#[test]
fn mesh_parent_helper() {
    let bss = [
        format!("id=0\nbssid={OTHER}\nlevel=-50\nage=1\nie=00\nssid=vwire-1\n"),
        format!(
            "id=4\nbssid=02:00:00:00:77:77\nlevel=-60\nflags=[WPA2-PSK-CCMP][ESS]\nage=1\nie={}\nssid=vwire-1\n",
            translate::mesh_element(WANTED, 0)
        ),
    ];
    let f =
        Arc::new(Mutex::new(Fake { status: "COMPLETED", scan: "OK\n", list: bss.into(), asked: Vec::new() }));
    let dir = TempDir::new();
    let socket = UnixDatagram::bind(dir.join("phy1-sta0")).unwrap();
    let fake = f.clone();
    std::thread::spawn(move || {
        let mut b = [0; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut b) {
            let answer = fake.lock().unwrap().answer(std::str::from_utf8(&b[..n]).unwrap());
            ignore(socket.send_to_addr(answer.as_bytes(), &from));
        }
    });
    let run = |args: &[&str]| {
        let (mut out, mut errs) = (Vec::new(), Vec::new());
        let code = mesh_parent_at(dir.to_str().unwrap(), args, &mut out, &mut errs);
        assert_eq!(code == 2, !errs.is_empty(), "{args:?}: {code} with {errs:?}");
        (code, String::from_utf8(out).unwrap())
    };
    let sta = |args: &[&str]| run(&[&["phy1-sta0"], args].concat());
    let asked = |c: &str| f.lock().unwrap().asked.iter().any(|a| a == c);
    let moved = (3, format!("{OTHER}\n"));

    assert_eq!(sta(&["look", "vwire-1", WANTED]), (1, String::new()));
    assert!(!asked(MOVE), "look moved");
    assert_eq!(sta(&["other", "vwire-1"]), moved, "fallback on Auto");
    assert!(asked(MOVE));
    f.lock().unwrap().asked.clear();
    assert_eq!(sta(&["pick", "vwire-1", WANTED]), moved, "wanted parent");
    assert!(asked(MOVE));
    assert_eq!(sta(&["pick", "vwire-1", "02:00:00:00:99:99"]), (1, String::new()), "none in range");
    assert_eq!(sta(&["pick", "vwire-1", OTHER, WANTED]).0, 0, "on the first one");
    assert_eq!(sta(&["scan"]).0, 0);
    assert_eq!(sta(&["to", WANTED]).0, 0);
    assert!(asked(&format!("ROAM {WANTED}")));
    assert_eq!(sta(&["scan", "x\ny"]).0, 0);
    assert!(asked("SCAN ssid 780a79"));
    assert_eq!(sta(&["scan", &"x".repeat(33)]).0, 2);
    // Only a validated BSSID or hex SSID enters a command. No path leaves the directory.
    f.lock().unwrap().asked.clear();
    for args in [
        &["phy1-sta0", "other"][..],
        &["phy1-sta0", "to", "any"],
        &["phy1-sta0", "to", &format!("{WANTED}\nTERMINATE")],
        &["phy1-sta0", "to", "02-00-00-00-00-10"],
        &["phy1-sta0", "to"],
        &["../phy1-sta0", "scan"],
        &["phy9-sta0", "scan"],
        &["", "scan"],
        &["phy1-sta0"],
        &["phy1-sta0", "terminate"],
        &["phy1-sta0", "pick", "vwire-1"],
    ] {
        assert_eq!(run(args).0, 2, "{args:?}");
    }
    assert_eq!(f.lock().unwrap().asked, [""; 0]);
    f.lock().unwrap().scan = "FAIL-BUSY\n";
    assert_eq!(sta(&["scan"]).0, 2, "busy");
    assert_eq!(sta(&["pick", "vwire-1", WANTED]), (2, String::new()), "a refused move");
    assert_eq!(sta(&["pick", "vwire-2", WANTED]).0, 2, "another network");
    f.lock().unwrap().status = "SCANNING";
    assert_eq!(sta(&["pick", "vwire-1", WANTED]).0, 2, "not associated");
    // a list without an end
    let same = "id=0\nbssid=02:00:00:00:00:01\nssid=x\n".to_string();
    *f.lock().unwrap() =
        Fake { status: "COMPLETED", scan: "OK\n", list: vec![same.clone(), same], asked: Vec::new() };
    assert_eq!(sta(&["pick", "vwire-1", WANTED]).0, 1, "endless list");
}
