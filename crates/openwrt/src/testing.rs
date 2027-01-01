// SPDX-License-Identifier: GPL-2.0-or-later

//! For tests that run the generated scripts with a real shell.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

/// A directory of its own that goes with the value. Its path is short: The path
/// of a unix socket holds 108 bytes.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> TempDir {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("uowt{}-{n}", std::process::id()));
        std::fs::DirBuilder::new().create(&dir).unwrap();
        TempDir(dir)
    }
    /// The path of a file in it, "" = its own.
    pub(crate) fn path(&self, name: &str) -> String {
        let p = if name.is_empty() { self.0.clone() } else { self.0.join(name) };
        p.to_str().unwrap().to_string()
    }
    pub(crate) fn mkdir(&self, name: &str) {
        std::fs::create_dir_all(self.path(name)).unwrap();
    }
    /// Writes a file, with the directories above it.
    #[track_caller]
    pub(crate) fn write(&self, name: &str, text: &str) {
        let p = self.path(name);
        std::fs::create_dir_all(Path::new(&p).parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    /// Writes a program. Another process does it: A file that this one still
    /// has open for writing, or has passed to a child of another test, cannot
    /// be run ("Text file busy").
    #[track_caller]
    pub(crate) fn program(&self, name: &str, body: &str) {
        let p = self.path(name);
        std::fs::create_dir_all(Path::new(&p).parent().unwrap()).unwrap();
        let mut c = Command::new("sh");
        let (ok, out) = run(c.args(["-c", "cat > \"$0\" && chmod 755 \"$0\"", &p]), body.as_bytes());
        assert!(ok, "{p}: {out}");
    }
    pub(crate) fn exists(&self, name: &str) -> bool {
        std::fs::symlink_metadata(self.path(name)).is_ok()
    }
    /// The text of a file, None = it is not there.
    pub(crate) fn read(&self, name: &str) -> Option<String> {
        let b = std::fs::read(self.path(name)).ok()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }
    pub(crate) fn remove(&self, name: &str) {
        std::fs::remove_file(self.path(name)).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// `sh -c script`
pub(crate) fn sh(script: &str) -> Command {
    let mut c = Command::new("sh");
    c.args(["-c", script]);
    c
}

/// Runs a command to its end: whether it succeeded, and what it wrote to
/// stdout and stderr, in its order.
pub(crate) fn run(c: &mut Command, stdin: &[u8]) -> (bool, String) {
    let (mut from, to) = std::io::pipe().unwrap();
    let mut child = c.stdin(Stdio::piped()).stdout(to.try_clone().unwrap()).stderr(to).spawn().unwrap();
    // The command holds its ends of the pipe until it gets others.
    c.stdout(Stdio::null()).stderr(Stdio::null());
    let mut pipe = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let writer = std::thread::spawn(move || drop(pipe.write_all(&data)));
    let mut out = Vec::new();
    from.read_to_end(&mut out).unwrap();
    writer.join().unwrap();
    (child.wait().unwrap().success(), String::from_utf8_lossy(&out).into_owned())
}

/// The same as the answer of a stand-in AP.
pub(crate) fn answer(c: &mut Command, stdin: Option<&[u8]>) -> base::exec::Output {
    let (ok, out) = run(c, stdin.unwrap_or_default());
    if ok {
        return Ok(out.into_bytes());
    }
    Err(base::exec::Failed { out: out.into_bytes(), err: base::err!("exit status") })
}

/// Fails when the shell does not take the text.
#[track_caller]
pub(crate) fn syntax(script: &str) {
    let (ok, out) = run(Command::new("sh").arg("-n"), script.as_bytes());
    assert!(ok, "sh -n: {out}\n{script}");
}
