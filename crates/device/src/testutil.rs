// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{Outcome, Session, State};
use base::{clock, ignore};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub(crate) const NEW_KEY: &str = "a066a066a066a066a066a066a066a066";
pub(crate) const OTHER_KEY: &str = "b177b177b177b177b177b177b177b177";

/// A directory that is gone at the end of the test.
pub(crate) struct TempDir(PathBuf);
impl TempDir {
    pub(crate) fn new() -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("oxidair-device-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        ignore(std::fs::remove_dir_all(&self.0));
    }
}

pub(crate) fn new_session(dir: &TempDir) -> Session {
    let dev = inform::Device {
        mac: vec![2, 0x6f, 0x77, 0x72, 0x74, 1],
        ip: "192.168.1.50".into(),
        netmask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        hostname: "t".into(),
        ..Default::default()
    };
    Session::new(State::new("http://192.168.1.1:8080/inform"), dev, dir.to_path_buf())
}

#[track_caller]
pub(crate) fn handle(x: &mut Session, reply: &str) -> Outcome {
    x.handle(reply.as_bytes(), clock::now()).unwrap()
}

/// The next regular inform of a session without an AP.
#[track_caller]
pub(crate) fn payload(x: &mut Session) -> Value {
    serde_json::from_slice(&x.payload(clock::now(), None).unwrap()).unwrap()
}

pub(crate) fn actions(o: &Outcome) -> Vec<String> {
    o.actions.iter().map(ToString::to_string).collect()
}
