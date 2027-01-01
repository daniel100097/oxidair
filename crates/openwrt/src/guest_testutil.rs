// SPDX-License-Identifier: GPL-2.0-or-later

//! Stand-ins for the AP that the tests of the guest rules share.

use crate::guest::GUEST_PORT_RULES;
use crate::guest_arp::GUEST_LAN_SCRIPT;
use crate::Client;
use base::exec::Output;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use translate::Guest;

pub(crate) const NATIVE_GUEST_LAN: &str = "ip 192.0.2.2
net 192.0.2.2/24
net 198.51.100.2/24
mac 02:00:00:00:00:02
dns 192.0.2.53
dns 192.0.2.53
gateway 192.0.2.1 02:00:00:00:00:01
port lan1 0x0003
port phy0-ap2 0x0004
020000000001 3 0 12 0
vlan br-uow77 lan1.77 phy0-ap3
";

pub(crate) fn names(v: &[&str]) -> Vec<String> {
    v.iter().copied().map(String::from).collect()
}

pub(crate) fn guest_ap2() -> Vec<String> {
    names(&["phy0-ap2"])
}

/// A portal on a host of the LAN.
pub(crate) fn portal() -> Guest {
    Guest {
        portal: true,
        portal_url: "http://192.0.2.7:8880/guest/s/default/".into(),
        portal_host: "192.0.2.7".into(),
        ..Guest::default()
    }
}

/// The body of one chain.
#[track_caller]
pub(crate) fn chain_of<'a>(rs: &'a str, name: &str) -> &'a str {
    let Some((_, body)) = rs.split_once(&format!("chain {name} {{")) else { panic!("no chain {name}") };
    body.split("\n\t}\n").next().unwrap()
}

/// The marker chain's name.
pub(crate) fn marker_of(rs: &str) -> Option<&str> {
    let (_, rest) = rs.split_once("	chain ")?;
    rest.split(' ').next().filter(|m| m.starts_with("guest_policy_"))
}

/// What the scripts got. It answers the LAN script and keeps the scripts and the
/// ruleset it is given.
#[derive(Default)]
pub(crate) struct Kept {
    pub lan: String,
    pub rules: String,
    pub scripts: String,
}

/// May answer a command in place of the AP.
pub(crate) type Hook = fn(&Kept, &str) -> Option<Output>;

pub(crate) struct FakeAp {
    kept: Arc<Mutex<Kept>>,
    pub client: Client,
}

impl FakeAp {
    pub(crate) fn new(lan: &str) -> FakeAp {
        FakeAp::with(lan, |_, _| None)
    }

    pub(crate) fn with(lan: &str, hook: Hook) -> FakeAp {
        let kept = Arc::new(Mutex::new(Kept { lan: lan.into(), ..Kept::default() }));
        let on = kept.clone();
        let client = Client::func(move |cmd, input| {
            let mut k = on.lock().unwrap();
            if let Some(input) = input {
                let rules = String::from_utf8(input.to_vec()).unwrap();
                // Every set of rules for guests comes with these
                let own = rules.strip_suffix(GUEST_PORT_RULES);
                assert_eq!(own.is_some(), rules.contains("table bridge unifi_guest {"), "{rules}");
                k.rules = own.unwrap_or(&rules).into();
                return Ok(Vec::new());
            }
            if let Some(out) = hook(&k, cmd) {
                return out;
            }
            if cmd == GUEST_LAN_SCRIPT {
                return Ok(k.lan.clone().into_bytes());
            }
            k.scripts.push_str(cmd);
            Ok(Vec::new())
        });
        FakeAp { kept, client }
    }

    /// An AP that has the marker of the rules loaded last.
    pub(crate) fn with_marker(lan: &str) -> FakeAp {
        FakeAp::with(lan, |k, cmd| {
            let marker = marker_of(&k.rules).filter(|_| cmd == GUEST_LAN_SCRIPT)?;
            Some(Ok(format!("{}marker {marker}\n", k.lan).into_bytes()))
        })
    }

    pub(crate) fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap()
    }

    pub(crate) fn rules(&self) -> String {
        self.kept().rules.clone()
    }
}

/// Runs a script like the AP does, with `pre` ahead of it. Both outputs.
pub(crate) fn sh(script: &str) -> (bool, String) {
    let c = Command::new("sh").args(["-c", script]).stdin(Stdio::null()).output().unwrap();
    (c.status.success(), String::from_utf8_lossy(&[c.stdout, c.stderr].concat()).into_owned())
}

/// An empty directory that goes with the test.
pub(crate) struct TempDir(std::path::PathBuf);

impl TempDir {
    pub(crate) fn new() -> TempDir {
        let name = base::text::hex(&base::rand::bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("oxidair-test-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
    pub(crate) fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
    pub(crate) fn write(&self, name: &str, text: &str) {
        let p = self.path(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    /// "" for a file that is not there.
    pub(crate) fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }
}
impl std::fmt::Display for TempDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        base::error::ignore(std::fs::remove_dir_all(&self.0));
    }
}

/// Repeatable random numbers.
pub(crate) struct Random(u64);

impl Random {
    pub(crate) fn new() -> Random {
        Random(0x9e37_79b9_7f4a_7c15)
    }
    pub(crate) fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u32
    }
    /// 0 to n-1
    pub(crate) fn below(&mut self, n: u32) -> u32 {
        self.next().checked_rem(n).unwrap()
    }
    pub(crate) fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len().try_into().unwrap()) as usize]
    }
}
