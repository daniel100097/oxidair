// SPDX-License-Identifier: GPL-2.0-or-later

//! Shell commands on the router.

use crate::clock::Dur;
use crate::error::{ignore, Error, Kind};
use crate::log;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// What a command wrote, also when it failed: Some callers read the output of
/// a failed command.
pub type Output = Result<Vec<u8>, Failed>;

#[derive(Clone, Debug)]
pub struct Failed {
    pub out: Vec<u8>,
    pub err: Error,
}
impl Failed {
    pub fn new(err: impl Into<Error>) -> Self {
        Failed { out: Vec::new(), err: err.into() }
    }
}
impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.err.fmt(f)
    }
}
impl std::error::Error for Failed {}
impl From<Failed> for Error {
    fn from(f: Failed) -> Error {
        f.err
    }
}
impl From<Error> for Failed {
    fn from(err: Error) -> Failed {
        Failed::new(err)
    }
}

/// The output whether or not the command failed.
pub fn either(o: Output) -> Vec<u8> {
    o.unwrap_or_else(|f| f.out)
}

/// The time of a command that has no limit of its own. The slowest ones take
/// about a minute on a small router: a scan of all channels, an apply that
/// restarts the Wi-Fi. What takes longer hangs, and the main loop waits for it.
const LIMIT: Dur = Dur::secs(5 * 60);

/// `/bin/sh -c cmd`, and all that it writes, also what a child of it writes
/// after its end. After `LIMIT` it is ended and counts as failed.
///
/// A script that starts something to stay has to start it with `setsid`, or
/// with `trap "" HUP` before it (see `hang_up`), and without our pipes.
pub fn shell(cmd: &str, stdin: Option<&[u8]>) -> Output {
    run(cmd, stdin, LIMIT, Until::Output)
}

/// The same with a limit, which counts for the shell alone: A child of it that
/// keeps the output open does not hold the caller longer than a second more.
pub fn shell_within(limit: Dur, cmd: &str) -> Output {
    run(cmd, None, limit, Until::Shell)
}

/// When a command is over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Until {
    /// Nobody can write to its output any more, and the shell has ended.
    Output,
    Shell,
}

fn run(cmd: &str, stdin: Option<&[u8]>, limit: Dur, until: Until) -> Output {
    let start = |e: std::io::Error| Failed::new(Error::io("fork/exec", "/bin/sh", &e));
    let mut c = Command::new("/bin/sh")
        .args(["-c", cmd])
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(start)?;
    let mut pipes = Pipes {
        stdin: c.stdin.take().map(|pipe| (pipe, stdin.unwrap_or_default())),
        stdout: c.stdout.take(),
        stderr: c.stderr.take(),
        out: Vec::new(),
        errs: Vec::new(),
    };
    let status = match until {
        Until::Output => wait_for_output(&mut c, &mut pipes, limit),
        Until::Shell => wait_for_shell(&mut c, &mut pipes, limit),
    };
    let late = matches!(status, Ok(None));
    if late {
        end(c, cmd, limit);
        pipes.rest();
    }
    let Pipes { out, errs, .. } = pipes;
    match status {
        Ok(Some(s)) if s.success() => Ok(out),
        Ok(Some(s)) => {
            let errs = String::from_utf8_lossy(&errs);
            let kind = s.code().map_or(Kind::Other, Kind::Exit);
            Err(Failed { out, err: Error::new(format!("{}: {}", describe(s), errs.trim())).with_kind(kind) })
        }
        Ok(None) => {
            Err(Failed { out, err: Error::new(format!("no end after {limit}")).with_kind(Kind::Timeout) })
        }
        Err(e) => Err(Failed { out, err: e.into() }),
    }
}

/// How often a command is asked whether it has ended.
const LOOK: Duration = Duration::from_millis(10);

/// What is left of a limit, None when it is over.
fn left(start: Instant, limit: Dur) -> Option<Duration> {
    limit.std().checked_sub(start.elapsed()).filter(|d| !d.is_zero())
}

/// None: The time is over.
fn wait_for_output(c: &mut Child, pipes: &mut Pipes<'_>, limit: Dur) -> std::io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    // Without an end to its input it may wait for more.
    while pipes.open() || pipes.stdin.is_some() {
        let Some(left) = left(start, limit) else { return Ok(None) };
        // At least a millisecond, as 0 would not wait at all
        let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);
        if let Err(e) = pipes.step(ms) {
            // Without its output the command is of no use, and nobody would
            // empty its pipes.
            hang_up(c);
            reap(c);
            return Err(e);
        }
    }
    loop {
        if let Some(s) = c.try_wait()? {
            return Ok(Some(s));
        }
        if left(start, limit).is_none() {
            return Ok(None);
        }
        std::thread::sleep(LOOK);
    }
}

/// None: The time is over.
fn wait_for_shell(c: &mut Child, pipes: &mut Pipes<'_>, limit: Dur) -> std::io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(s) = c.try_wait()? {
            pipes.rest();
            return Ok(Some(s));
        }
        if left(start, limit).is_none() {
            return Ok(None);
        }
        if !pipes.open() || pipes.step(10).is_err() {
            std::thread::sleep(LOOK);
        }
    }
}

/// Ends a command that hangs. When only something else still holds its output
/// (the shell has ended), that is left alone: It may be a service.
fn end(mut c: Child, cmd: &str, limit: Dur) {
    let words: Vec<&str> = cmd.split_whitespace().take(30).collect();
    let words: String = words.join(" ").chars().take(120).collect();
    if matches!(c.try_wait(), Ok(Some(_))) {
        log!("COMMAND: something holds the output of a command since {limit}, no longer waiting: {words}");
        return;
    }
    log!("COMMAND: no end after {limit}, ended: {words}");
    hang_up(&c);
    if !reap(&mut c) {
        // It is stuck in the kernel, and nobody waits for that. A thread takes
        // its status should it ever end. Without one it stays as a zombie.
        log!("COMMAND: it does not end, going on without it");
        ignore(std::thread::Builder::new().name("stuck".into()).spawn(move || ignore(c.wait())));
    }
}

/// Ends the group of a command as the end of a login would: with SIGHUP. What
/// has to stay ignores that, as the rollback timer on a system without
/// `setsid`. So a group must never get a SIGKILL. Only the shell itself does.
#[expect(unsafe_code, reason = "the standard library ends single processes only")]
fn hang_up(c: &Child) {
    let Ok(pid @ 1..) = i32::try_from(c.id()) else { return };
    // SAFETY: No pointers. The group is the one made for this child, which has
    // not been waited for, so that nobody else can have its number.
    ignore(unsafe { libc::killpg(pid, libc::SIGHUP) });
}

/// Kills the shell and waits a moment for it. false: It is still there.
fn reap(c: &mut Child) -> bool {
    ignore(c.kill());
    let start = Instant::now();
    while left(start, Dur::secs(2)).is_some() {
        if !matches!(c.try_wait(), Ok(None)) {
            return true;
        }
        std::thread::sleep(LOOK);
    }
    false
}

/// The pipes of a command, all served by the caller. A thread for each would
/// cost memory, and a router that has none left for a moment cannot make one.
struct Pipes<'a> {
    /// and what is not written yet
    stdin: Option<(ChildStdin, &'a [u8])>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    out: Vec<u8>,
    errs: Vec<u8>,
}

impl Pipes<'_> {
    /// What is still on its way after the end of the shell, for a second at most.
    fn rest(&mut self) {
        let start = Instant::now();
        while self.open() && left(start, Dur::secs(1)).is_some() {
            if self.step(10).is_err() {
                break;
            }
        }
    }

    /// The command, or a child of it, can still write something.
    fn open(&self) -> bool {
        self.stdout.is_some() || self.stderr.is_some()
    }

    /// Waits until a pipe is ready, for so many milliseconds at most, and moves what can be moved without waiting.
    fn step(&mut self, timeout: i32) -> std::io::Result<()> {
        if self.stdin.as_ref().is_some_and(|(_, rest)| rest.is_empty()) {
            self.stdin = None; // the end of its input
            return Ok(());
        }
        let [to, from, errors] = ready(
            [
                self.stdin.as_ref().map(|(pipe, _)| pipe.as_raw_fd()),
                self.stdout.as_ref().map(AsRawFd::as_raw_fd),
                self.stderr.as_ref().map(AsRawFd::as_raw_fd),
            ],
            timeout,
        )?;
        if to {
            if let Some((pipe, rest)) = &mut self.stdin {
                // A pipe that is ready takes so much without waiting.
                let (now, _) = rest.split_at(rest.len().min(PIECE));
                match pipe.write(now) {
                    Ok(n) => *rest = rest.get(n..).unwrap_or_default(),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    // A command that does not read all of its input is no error.
                    Err(_) => self.stdin = None,
                }
            }
        }
        if from {
            take(&mut self.stdout, &mut self.out);
        }
        if errors {
            take(&mut self.stderr, &mut self.errs);
        }
        Ok(())
    }
}

/// PIPE_BUF
const PIECE: usize = 4096;

/// Reads once from a pipe that is ready, and closes it at its end.
fn take(pipe: &mut Option<impl Read>, into: &mut Vec<u8>) {
    let Some(p) = pipe else { return };
    let mut piece = [0; PIECE];
    match p.read(&mut piece) {
        Ok(n @ 1..) => into.extend_from_slice(piece.get(..n).unwrap_or_default()),
        Err(e) if e.kind() == ErrorKind::Interrupted => {}
        _ => *pipe = None,
    }
}

/// Which of stdin, stdout and stderr can be used now, or are closed at the
/// other side.
#[expect(unsafe_code, reason = "the standard library has no poll")]
fn ready(fds: [Option<RawFd>; 3], timeout: i32) -> std::io::Result<[bool; 3]> {
    let [to, from, errors] = fds.map(|fd| fd.unwrap_or(-1)); // -1 is left out
    let entry = |fd, events| libc::pollfd { fd, events, revents: 0 };
    let mut all = [entry(to, libc::POLLOUT), entry(from, libc::POLLIN), entry(errors, libc::POLLIN)];
    // SAFETY: all holds as many entries as told and lives through the call.
    let n = unsafe { libc::poll(all.as_mut_ptr(), 3, timeout) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == ErrorKind::Interrupted { Ok([false; 3]) } else { Err(e) };
    }
    Ok(all.map(|p| p.revents != 0))
}

/// How a process ended: `exit status 1`, `signal: killed`.
fn describe(s: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (s.code(), s.signal()) {
        (Some(c), _) => format!("exit status {c}"),
        (_, Some(libc::SIGABRT)) => "signal: aborted".into(),
        (_, Some(libc::SIGKILL)) => "signal: killed".into(),
        (_, Some(libc::SIGSEGV)) => "signal: segmentation fault".into(),
        (_, Some(libc::SIGPIPE)) => "signal: broken pipe".into(),
        (_, Some(libc::SIGTERM)) => "signal: terminated".into(),
        (_, Some(n)) => format!("signal: {n}"),
        _ => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SECOND;
    use crate::log::capture;

    #[test]
    fn shell_commands() {
        assert_eq!(shell("cat; echo b", Some(b"a")).unwrap(), b"ab\n");
        let e = shell("echo part; echo ' no ' >&2; exit 3", None).unwrap_err();
        assert_eq!((e.out.as_slice(), e.to_string().as_str()), (&b"part\n"[..], "exit status 3: no"));
        assert_eq!(e.err.kind, Kind::Exit(3));
        // More than a pipe holds, in both directions
        let big = vec![b'x'; 300_000];
        assert_eq!(shell("cat", Some(&big)).unwrap(), big);
        assert_eq!(shell("exit 0", Some(&big)).unwrap(), b"");
        assert_eq!(shell("cat; cat >&2", Some(b"")).unwrap(), b"");
        // It reads on with its output closed
        let e = shell("exec >&- 2>&-; n=$(wc -c); [ $n = 300000 ] && exit 7", Some(&big)).unwrap_err();
        assert_eq!(e.err.kind, Kind::Exit(7));
        // Errors first, and both at once
        let e = shell("head -c 200000 /dev/zero >&2; cat; exit 1", Some(&big)).unwrap_err();
        assert_eq!(e.out.len(), big.len());
        // A child that holds the output is waited for
        assert_eq!(shell("(sleep 0.3; echo late) & echo now", None).unwrap(), b"now\nlate\n");
    }

    #[test]
    fn a_command_without_end() {
        let t = Instant::now();
        let e = shell_within(Dur::millis(100), "echo a; sleep 20 & sleep 20").unwrap_err();
        assert_eq!((e.out.as_slice(), e.to_string().as_str()), (&b"a\n"[..], "no end after 100ms"));
        assert!(t.elapsed().as_secs() < 5);
        assert_eq!(shell_within(SECOND * 10, "echo a").unwrap(), b"a\n");
    }

    /// What a command that hangs started: with the signal or without it.
    #[test]
    fn what_stays_after_the_limit() {
        let dir = std::env::temp_dir().join(format!("oxidair-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = dir.display();
        // $! of the subshell is the process itself, as it ends with exec
        let script = format!(
            r#"cd {at}
(exec sleep 31) >/dev/null 2>&1 & echo $! > plain
(trap "" HUP; exec sleep 32) >/dev/null 2>&1 & echo $! > timer
(trap "" HUP; sh -c 'sleep 33; :') >/dev/null 2>&1 & echo $! > children
if command -v setsid >/dev/null; then
    setsid sh -c 'echo $$ > session; exec sleep 34' >/dev/null 2>&1 &
    while [ ! -s session ]; do sleep 0.1; done
else
    cp timer session # OpenWrt 23.05 has none
fi
echo ready; sh -c 'sleep 35; :'; echo never"#
        );
        for until in [Until::Output, Until::Shell] {
            let t = Instant::now();
            let (e, log) = capture(|| run(&script, None, Dur::millis(1500), until).unwrap_err());
            assert_eq!((e.out.as_slice(), e.err.kind), (&b"ready\n"[..], Kind::Timeout));
            assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
            assert!(
                log.starts_with("COMMAND: no end after 1.5s, ended: cd /") && log.lines().count() == 1,
                "{log}"
            );
            // A zombie that nobody waits for has no command line
            let there = |name: &str| {
                let pid = std::fs::read_to_string(dir.join(name)).unwrap();
                std::fs::read(format!("/proc/{}/cmdline", pid.trim())).is_ok_and(|b| !b.is_empty())
            };
            std::thread::sleep(Duration::from_millis(300));
            let left = ["plain", "timer", "children", "session"].map(there);
            assert_eq!(left, [false, true, true, true]);
            ignore(shell(&format!("cd {at}; kill -9 $(cat timer children session); rm -f session"), None));
        }
        ignore(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn the_end_of_a_wait() {
        let limited = |cmd: &str| {
            let t = Instant::now();
            let (r, log) = capture(|| run(cmd, Some(&vec![b'x'; 300_000]), Dur::millis(400), Until::Output));
            assert!(t.elapsed() < Duration::from_secs(5), "{cmd}: {:?}", t.elapsed());
            (r.map_err(|e| (e.out, e.err.kind)), log)
        };
        // It reads nothing, closes its output, ignores the signal
        for cmd in ["sleep 20", "exec >&- 2>&-; sleep 20", "trap '' HUP TERM; sleep 20; sleep 20"] {
            let (r, log) = limited(cmd);
            assert_eq!(r, Err((Vec::new(), Kind::Timeout)), "{cmd}");
            assert!(log.contains("ended: "), "{log}");
        }
        // Something else holds the output and stays, but the result is not whole
        let (r, log) = limited("cat >/dev/null; sleep 2 & echo done");
        assert_eq!(r, Err((b"done\n".to_vec(), Kind::Timeout)));
        assert!(log.contains("holds the output"), "{log}");
        assert_eq!(limited("cat | wc -c").0.unwrap().trim_ascii(), b"300000");
    }
}
