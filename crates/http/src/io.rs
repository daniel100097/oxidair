// SPDX-License-Identifier: GPL-2.0-or-later

//! Reads and writes with one point in time as their end, however many steps
//! the other side makes of them.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(crate) struct Timed<'a> {
    pub sock: &'a TcpStream,
    pub until: Instant,
}

impl Timed<'_> {
    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        // The system knows no time-out below a microsecond, zero means none
        if left < Duration::from_micros(1) {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
    fn again<T>(
        &mut self,
        mut step: impl FnMut(&mut &TcpStream) -> io::Result<T>,
        write: bool,
    ) -> io::Result<T> {
        loop {
            let left = Some(self.left()?);
            if write {
                self.sock.set_write_timeout(left)?;
            } else {
                self.sock.set_read_timeout(left)?;
            }
            match step(&mut self.sock) {
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                r => return r,
            }
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.again(|s| s.read(buf), false)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.again(|s| s.write(buf), true)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn until(limit: base::Dur) -> Instant {
    let now = Instant::now();
    now.checked_add(limit.std()).unwrap_or(now)
}

#[derive(Debug, PartialEq)]
pub(crate) enum Waiting {
    Nothing,
    Data,
    Closed,
}

/// What a read would find now. It takes nothing and does not wait.
#[expect(unsafe_code, reason = "the standard library has no peek that does not wait for one call only")]
pub(crate) fn waiting(sock: &TcpStream) -> Waiting {
    use std::os::fd::AsRawFd;
    let mut b = 0u8;
    // SAFETY: b is valid for a write of one byte, the socket is open while it is borrowed.
    let n =
        unsafe { libc::recv(sock.as_raw_fd(), (&raw mut b).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    match n {
        0 => Waiting::Closed,
        1.. => Waiting::Data,
        _ => match io::Error::last_os_error().kind() {
            ErrorKind::WouldBlock | ErrorKind::Interrupted => Waiting::Nothing,
            _ => Waiting::Closed,
        },
    }
}
