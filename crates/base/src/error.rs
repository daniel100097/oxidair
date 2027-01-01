// SPDX-License-Identifier: GPL-2.0-or-later

use std::fmt;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// One error type for the whole program. The text is what the log shows. Code
/// that must tell errors apart uses `kind`, or a `mark` of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    msg: String,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    Other,
    NotExist,
    Timeout,
    /// A command ended with this status.
    Exit(i32),
    Mark(&'static str),
}

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error { msg: msg.into(), kind: Kind::Other }
    }
    /// A sentinel: `const UNSETTLED: &str = "..."; Error::mark(UNSETTLED)`.
    pub fn mark(text: &'static str) -> Self {
        Error { msg: text.into(), kind: Kind::Mark(text) }
    }
    pub fn is(&self, mark: &'static str) -> bool {
        self.kind == Kind::Mark(mark)
    }
    pub fn not_exist(&self) -> bool {
        self.kind == Kind::NotExist
    }
    /// Puts `context` before the text. The kind stays.
    pub fn context(self, context: impl fmt::Display) -> Self {
        Error { msg: format!("{context}: {}", self.msg), kind: self.kind }
    }
    pub fn with_kind(mut self, kind: Kind) -> Self {
        self.kind = kind;
        self
    }
    /// An error of the operating system: `open /x: no such file or directory`.
    pub fn io(op: &str, path: impl AsRef<std::path::Path>, e: &std::io::Error) -> Self {
        Error::from_io(e).context(format!("{op} {}", path.as_ref().display()))
    }
    fn from_io(e: &std::io::Error) -> Self {
        let kind = match e.kind() {
            std::io::ErrorKind::NotFound => Kind::NotExist,
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Kind::Timeout,
            _ => Kind::Other,
        };
        let mut msg = e.to_string();
        if let Some(words) = e.raw_os_error().and_then(words) {
            msg = words.into();
        } else if let Some(i) = msg.find(" (os error ") {
            msg.truncate(i);
            if let Some(c) = msg.get(..1).map(str::to_ascii_lowercase) {
                msg.replace_range(..1, &c);
            }
        }
        Error { msg, kind }
    }
}

/// The same words for an error of the system with every C library: musl, which
/// the routers have, uses others. They stand in logs, and the doctor goes by them.
fn words(errno: i32) -> Option<&'static str> {
    Some(match errno {
        libc::EADDRINUSE => "address already in use",
        libc::EADDRNOTAVAIL => "cannot assign requested address",
        libc::EBUSY => "device or resource busy",
        libc::ECHILD => "no child processes",
        libc::ECONNABORTED => "software caused connection abort",
        libc::EDQUOT => "disk quota exceeded",
        libc::EHOSTUNREACH => "no route to host",
        libc::EINPROGRESS => "operation now in progress",
        libc::EIO => "input/output error",
        libc::EISCONN => "transport endpoint is already connected",
        libc::ELOOP => "too many levels of symbolic links",
        libc::EMFILE => "too many open files",
        libc::EMSGSIZE => "message too long",
        libc::ENAMETOOLONG => "file name too long",
        libc::ENETRESET => "network dropped connection on reset",
        libc::ENETUNREACH => "network is unreachable",
        libc::ENOMEM => "cannot allocate memory",
        libc::ENOTCONN => "transport endpoint is not connected",
        libc::ENOTTY => "inappropriate ioctl for device",
        libc::EOPNOTSUPP => "operation not supported",
        libc::EOVERFLOW => "value too large for defined data type",
        libc::ESPIPE => "illegal seek",
        libc::ETIMEDOUT => "connection timed out",
        libc::EXDEV => "invalid cross-device link",
        _ => return None,
    })
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::from_io(&e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::new(e.to_string())
    }
}

/// For a result that does not matter: `ignore(fs::remove_file(tmp))`. A plain
/// `let _ =` would hide forgotten errors as well.
pub fn ignore<T>(_: T) {}

/// `err!("bad MAC {}", quote(m))` is an `Error`, `bail!(...)` returns it.
#[macro_export]
macro_rules! err {
    ($($t:tt)*) => { $crate::Error::new(format!($($t)*)) };
}
#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => { return Err($crate::err!($($t)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_of_the_system() {
        let e = std::fs::read("/does/not/exist")
            .map_err(|e| Error::io("open", "/does/not/exist", &e))
            .unwrap_err();
        assert_eq!(e.to_string(), "open /does/not/exist: no such file or directory");
        assert!(e.not_exist());
        for (errno, words) in [
            (libc::EHOSTUNREACH, "no route to host"),
            (libc::ENETUNREACH, "network is unreachable"),
            (libc::EADDRINUSE, "address already in use"),
            (libc::ECONNREFUSED, "connection refused"),
            (libc::EACCES, "permission denied"),
        ] {
            assert_eq!(Error::from(std::io::Error::from_raw_os_error(errno)).to_string(), words);
        }
        assert!(e.context("state").not_exist());
        const GONE: &str = "gone";
        assert!(Error::mark(GONE).context("x").is(GONE));
        assert!(!err!("gone").is(GONE));
    }
}
