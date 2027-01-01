// SPDX-License-Identifier: GPL-2.0-or-later

//! Recorded results for regression tests. Each line of
//! `testdata/golden/<crate>/<what>.jsonl` is a JSON object
//! `{"name": ..., "in": ..., "out": ...}`. A test runs the function on the
//! input and compares the output.
//!
//! They were recorded with unifi-openwrt, the project that Oxidair comes from.
//! Its program was called `uow`. The files stay as they were recorded, and
//! [`cases`] puts our names in.

use serde_json::Value;
use std::path::PathBuf;

pub struct Case {
    pub name: String,
    pub input: Value,
    pub output: Value,
}

/// What is called differently here. Everything else must be equal.
const NAMES: [(&str, &str); 10] = [
    ("/usr/bin/uow", "/usr/bin/oxidair"),
    ("cmd/uow/wireprobe_linux.go", "crates/oxidair/src/wireprobe_linux.rs"),
    ("Usage of uow:", "Usage of oxidair:"),
    ("uow-state", "oxidair-state"),
    ("logread -e uow", "logread -e oxidair"),
    ("uow -", "oxidair -"),
    // the first word of a command line in /proc, in JSON
    (r"uow\u0000", r"oxidair\u0000"),
    (r#"["uow""#, r#"["oxidair""#),
    ("uow wire-probe", "oxidair wire-probe"),
    ("unifi-openwrt", "oxidair"),
];
/// What Oxidair also takes for its own since the package has this name, in JSON.
const ADDED: [(&str, &str); 2] = [
    (
        r#"grep -Fxq \"/var/run/oxidair/rollback-$id.sh\""#,
        r#"grep -Fxq -e \"/var/run/oxidair/rollback-$id.sh\" -e \"/var/run/unifi-openwrt/rollback-$id.sh\""#,
    ),
    (r#"\"oxidair/portal \\|/tmp"#, r#"\"oxidair/portal \\|unifi-openwrt/portal \\|/tmp"#),
];
/// Defaults that Oxidair has chosen differently. The checks of the clients are on.
const CHOSEN: [(&str, &str); 1] = [(
    "Wi-Fi experience score: Listens only (daemon on the AP)",
    "Wi-Fi experience score: Listens only (daemon on the AP) (default true)",
)];
/// Flags that Oxidair has and the Go version does not, in the text that lists
/// them all: the one that they come before, and their lines. In JSON
const FLAGS: [(&str, &str); 2] = [
    (
        r"  -ssh-listen string\n",
        r"  -quick\n    \twith -status: Only what the daemon has written down, without a look at the radios and the controller\n",
    ),
    (
        r"  -stop-on-reset\n",
        r"  -status\n    \tprint the state of the AP this runs on as JSON, for the page in LuCI, and exit: Reads only, sends no inform\n",
    ),
];
/// Marks in the files of an AP. They keep the old name.
const MARKS: [&str; 2] = [" schedule", ": explicit SNMP settings"];

fn renamed(recorded: &str) -> String {
    let mut text = NAMES.iter().fold(recorded.to_owned(), |t, (old, new)| t.replace(old, new));
    for mark in MARKS {
        text = text.replace(&format!("# oxidair{mark}"), &format!("# unifi-openwrt{mark}"));
    }
    for (before, flag) in FLAGS {
        text = text.replace(before, &format!("{flag}{before}"));
    }
    ADDED.iter().chain(&CHOSEN).fold(text, |t, (a, b)| t.replace(a, b))
}

/// The text with the recorded names, for a recorded hash.
pub fn as_recorded(ours: &str) -> String {
    NAMES.iter().fold(ours.to_owned(), |t, (old, new)| t.replace(new, old))
}

/// The cases of a file. It panics when the file is missing: That must not look
/// like a passed test.
#[expect(clippy::panic, clippy::expect_used, reason = "runs in tests only")]
pub fn cases(file: &str) -> Vec<Case> {
    let path = root().join("testdata/golden").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let cases: Vec<Case> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut v: Value = serde_json::from_str(&renamed(l)).expect("a line of JSON");
            let mut take = |k: &str| v.get_mut(k).map_or(Value::Null, Value::take);
            Case {
                name: take("name").as_str().unwrap_or_default().into(),
                input: take("in"),
                output: take("out"),
            }
        })
        .collect();
    assert!(!cases.is_empty(), "{}: no cases", path.display());
    cases
}

/// The top of the source tree.
pub fn root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Compares two texts and shows the first line that differs.
#[expect(clippy::panic, reason = "runs in tests only")]
#[track_caller]
pub fn same(name: &str, got: &str, want: &str) {
    if got == want {
        return;
    }
    let mut lines = (1..).zip(got.lines().zip(want.lines()));
    match lines.find(|(_, (g, w))| g != w) {
        Some((i, (g, w))) => panic!("{name}: line {i}\n got: {g}\nwant: {w}"),
        None => panic!("{name}: {} lines, want {}", got.lines().count(), want.lines().count()),
    }
}
