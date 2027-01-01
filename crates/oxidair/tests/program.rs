// SPDX-License-Identifier: GPL-2.0-or-later

//! The program as the init script and the router's scripts start it.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// The program, through an emulator when it is built for another processor
/// (`tools/cross.sh` sets the variable, for example "qemu-mips -cpu 4Kc").
fn program() -> Command {
    let runner = std::env::var("OXIDAIR_TEST_RUNNER").unwrap_or_default();
    let mut words = runner.split_whitespace();
    let Some(first) = words.next() else { return Command::new(env!("CARGO_BIN_EXE_oxidair")) };
    let mut c = Command::new(first);
    c.args(words).arg(env!("CARGO_BIN_EXE_oxidair"));
    c
}

fn oxidair(args: &[&str]) -> (Option<i32>, String, String) {
    let out = program().args(args).stdin(Stdio::null()).output().unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

#[test]
fn exit_codes() {
    let (code, out, err) = oxidair(&["-models"]);
    assert!(code == Some(0) && out.contains("U7PG2") && err.is_empty(), "{out}{err}");
    let (code, out, err) = oxidair(&["-no-such-flag"]);
    assert!(
        code == Some(2)
            && out.is_empty()
            && err.starts_with("flag provided but not defined: -no-such-flag\n")
    );
    let (code, _, err) = oxidair(&["-h"]);
    assert!(code == Some(0) && err.starts_with("Usage of "), "{err}");
    let (code, _, err) = oxidair(&["-model", "nothing"]);
    assert!(code == Some(1) && err.ends_with(" unknown UniFi model \"nothing\" (see -models)\n"), "{err}");
    let (code, _, err) = oxidair(&["-mac", "00:11:22:33:44:55"]);
    assert!(code == Some(1) && err.contains("refusing MAC 00:11:22:33:44:55: without -ap"), "{err}");
    assert_eq!(oxidair(&["wire-probe"]).0, Some(2));
    assert_eq!(oxidair(&["mesh-parent", "no-such-device", "scan"]).0, Some(2));
    assert_eq!(oxidair(&["-anon"]).0, Some(2));
}

// `oxidair -models | head -1`
#[test]
fn a_reader_that_goes() {
    let mut c = program().arg("-models").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    drop(c.stdout.take());
    let out = c.wait_with_output().unwrap();
    assert_eq!((out.status.code(), out.stderr.len()), (Some(0), 0));
}

// Every file of the state directory damaged: The daemon runs all the same.
#[test]
fn damaged_files() {
    const FILES: [&str; 9] = [
        "state.json",
        "state.json.spare",
        "system_cfg.txt",
        "system_cfg.confirmed",
        "unhandled.json",
        "auto_channel.json",
        "network-refused.txt",
        "ssh_host_ed25519.pem",
        "ssh_host_ed25519_rsa.pem",
    ];
    for bad in [
        &b""[..],
        &[0; 4096],
        b"{\"adopted\":tr",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl",
        b"\xff\xfe\x00[",
    ] {
        let dir = std::env::temp_dir().join(format!("oxidair-damaged-{}-{}", std::process::id(), bad.len()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in FILES {
            std::fs::write(dir.join(f), bad).unwrap();
        }
        let mut daemon = program()
            .args([
                "-url",
                "http://127.0.0.1:9/inform",
                "-ssh-listen",
                "127.0.0.1:0",
                "-health-every",
                "0",
                "-state",
            ])
            .arg(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It runs when it has tried its first inform
        let (tx, rx) = mpsc::channel();
        let lines = BufReader::new(daemon.stderr.take().unwrap()).lines();
        std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|l| tx.send(l)));
        let mut log = Vec::new();
        while let Ok(l) = rx.recv_timeout(Duration::from_secs(60)) {
            log.push(l);
            if log.last().unwrap().contains("connection refused") {
                break;
            }
        }
        let ended = daemon.try_wait().unwrap();
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        let log = log.join("\n");
        assert!(
            ended.is_none() && log.contains("connection refused") && log.contains("ssh-adopt listening"),
            "{bad:?}: {log}"
        );
        assert!(log.contains("state.json is damaged"), "{log}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
