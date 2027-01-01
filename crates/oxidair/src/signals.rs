// SPDX-License-Identifier: GPL-2.0-or-later

//! SIGINT and SIGTERM as a message for the main loop. The signals are caught,
//! not blocked: A blocked signal would stay blocked in every command that the
//! daemon starts.

use base::{ignore, Error, Result};
use crossbeam_channel::{bounded, Receiver};
use std::io::Read;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicI32, Ordering};

static WAKE: AtomicI32 = AtomicI32::new(-1);

#[expect(unsafe_code, reason = "the standard library has no signals")]
extern "C" fn caught(_: libc::c_int) {
    // SAFETY: The address of this thread's errno, always valid and allowed in
    // a signal handler.
    let errno = unsafe { libc::__errno_location() };
    // SAFETY: as above. The interrupted code finds its errno again.
    let before = unsafe { errno.read() };
    let byte = 0u8;
    // SAFETY: write may be called in a signal handler. It reads the one byte,
    // and the socket is never closed.
    ignore(unsafe { libc::write(WAKE.load(Ordering::Relaxed), (&raw const byte).cast(), 1) });
    // SAFETY: as above.
    unsafe { errno.write(before) };
}

/// A command that hangs is ended with SIGHUP (base::exec). Started with `nohup`
/// this program ignores that, and every command would do so as well: They
/// inherit "ignored", but never a handler.
#[expect(unsafe_code, reason = "the standard library has no signals")]
pub(crate) fn hang_up_reaches_commands() -> Result<()> {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: sigaction is plain data, for which zero bytes are valid.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: It only reads what is set now, into old.
    if unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), &raw mut old) } != 0 {
        return Err(Error::from(std::io::Error::last_os_error()).context("sigaction"));
    }
    if old.sa_sigaction == libc::SIG_IGN {
        handle(libc::SIGHUP, nothing)?;
    }
    Ok(())
}

/// From now on SIGINT and SIGTERM do not end the program but arrive here.
pub(crate) fn notify() -> Result<Receiver<()>> {
    let (mut wait, wake) = UnixStream::pair()?;
    // A full socket holds more than enough signals: Never block in the handler.
    wake.set_nonblocking(true)?;
    debug_assert!(wake.as_raw_fd() >= 0);
    WAKE.store(wake.into_raw_fd(), Ordering::Relaxed);
    let (tx, rx) = bounded(1);
    std::thread::Builder::new().name("signals".into()).spawn(move || {
        let mut b = [0];
        while wait.read_exact(&mut b).is_ok() {
            ignore(tx.try_send(())); // one is enough
        }
    })?;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        handle(signal, caught)?;
    }
    Ok(rx)
}

#[expect(unsafe_code, reason = "the standard library has no signals")]
fn handle(signal: libc::c_int, handler: extern "C" fn(libc::c_int)) -> Result<()> {
    // SAFETY: sigaction is plain data, for which zero bytes are valid: no
    // flags, and no signal blocked while the handler runs.
    let mut a: libc::sigaction = unsafe { std::mem::zeroed() };
    a.sa_sigaction = handler as libc::sighandler_t;
    a.sa_flags = libc::SA_RESTART;
    // SAFETY: a is complete. The handler lives as long as the program and does
    // only what a handler may do.
    if unsafe { libc::sigaction(signal, &raw const a, std::ptr::null_mut()) } != 0 {
        return Err(Error::from(std::io::Error::last_os_error()).context("sigaction"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    #[expect(unsafe_code, reason = "the test sends itself a signal")]
    fn a_signal_is_a_message() {
        let stop = notify().unwrap();
        assert!(stop.is_empty());
        for signal in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: raise has no preconditions, the handler is installed.
            unsafe { libc::raise(signal) };
            stop.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        // Children end at SIGTERM as ever
        let e = base::exec::shell("kill -TERM $$; echo no", None).unwrap_err();
        assert_eq!((e.out.as_slice(), e.to_string().as_str()), (&b""[..], "signal: terminated: "));
    }
}
