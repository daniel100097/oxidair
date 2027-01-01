// SPDX-License-Identifier: GPL-2.0-or-later

//! The way to the access point: this machine, a test's stand-in, or the
//! system's ssh.

use crate::restore::RollbackRetry;
use base::exec::{self, Failed, Output};
use base::{bail, err, Dur, Error};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How to reach the AP.
#[derive(Clone, Debug, Default)]
pub struct Target {
    /// host:port, e.g. 192.168.1.2:22, or "local" (run on this machine: the daemon on the AP itself)
    pub addr: String,
    pub user: String,
    /// private key (the daemon's own)
    pub key_file: String,
    /// known_hosts file with the AP's host key
    pub known_hosts: String,
    /// ends a command on this machine ("local"); 0 = no limit
    pub timeout: Dur,
}

type Func = dyn Fn(&str, Option<&[u8]>) -> Output + Send + Sync;

enum Way {
    Local(Dur),
    Remote(Remote),
    /// Each command once, the same answer after that (`Client::once`)
    Once(Box<Way>, Mutex<BTreeMap<String, Output>>),
    /// stands in for the AP in tests (`Client::func`)
    Func(Box<Func>),
}

impl Way {
    fn inner(&self) -> &Way {
        match self {
            Way::Once(way, _) => way.inner(),
            way => way,
        }
    }

    fn run(&self, cmd: &str) -> Output {
        match self {
            Way::Func(f) => f(cmd, None),
            Way::Local(limit) if *limit > Dur::ZERO => exec::shell_within(*limit, cmd),
            Way::Local(_) => exec::shell(cmd, None),
            Way::Remote(r) => r.run(cmd, None),
            Way::Once(way, done) => {
                let mut done = lock(done);
                if let Some(out) = done.get(cmd) {
                    return out.clone();
                }
                let out = way.run(cmd);
                done.insert(cmd.into(), out.clone());
                out
            }
        }
    }
}

/// Shared by all threads (`Arc<Client>`), so every method takes `&self`.
pub struct Client {
    pub stations: crate::StationSink,
    way: Way,
    /// used by the apply loop only
    pub(crate) recovery: Mutex<RollbackRetry>,
    pub(crate) mib: Mutex<crate::PortMIBs>,
}

/// A lock that a panicked test thread cannot poison for the others.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Client {
    fn with(way: Way) -> Client {
        Client {
            way,
            recovery: Mutex::default(),
            mib: Mutex::default(),
            stations: crate::StationSink::default(),
        }
    }

    pub fn new(t: Target) -> Client {
        Client::with(if t.addr == "local" {
            Way::Local(t.timeout)
        } else {
            Way::Remote(Remote { t, dir: Mutex::new(None) })
        })
    }

    /// A client whose commands go to `run`.
    pub fn func(run: impl Fn(&str, Option<&[u8]>) -> Output + Send + Sync + 'static) -> Client {
        Client::with(Way::Func(Box::new(run)))
    }

    /// For one look at the AP by several checks: A command that was run already
    /// is not run again. It must only read.
    #[must_use]
    pub fn once(self) -> Client {
        Client::with(Way::Once(Box::new(self.way), Mutex::default()))
    }

    /// Whether the commands run on this machine.
    pub fn is_local(&self) -> bool {
        matches!(self.way.inner(), Way::Local(_))
    }

    /// Whether a test's stand-in answers the commands.
    pub(crate) fn is_func(&self) -> bool {
        matches!(self.way.inner(), Way::Func(_))
    }

    /// Runs one command and returns stdout, also with an error.
    pub fn run(&self, cmd: &str) -> Output {
        self.way.run(cmd)
    }

    /// Runs a command with the given stdin (used so secrets travel in the
    /// session's input, never in a command line).
    pub fn run_stdin(&self, cmd: &str, stdin: &[u8]) -> Output {
        match self.way.inner() {
            Way::Func(f) => f(cmd, Some(stdin)),
            Way::Remote(r) => r.run(cmd, Some(stdin)),
            _ => exec::shell(cmd, Some(stdin)),
        }
    }

    pub fn close(&self) {
        if let Way::Remote(r) = self.way.inner() {
            r.close();
        }
    }
}

/// The system's ssh (OpenSSH). The first command opens a connection that the
/// next ones share, over a socket in a directory only this user can enter.
struct Remote {
    t: Target,
    dir: Mutex<Option<PathBuf>>,
}

impl Remote {
    fn run(&self, cmd: &str, stdin: Option<&[u8]>) -> Output {
        // One command at a time.
        let mut dir = lock(&self.dir);
        // The words of the system, not of ssh, for a file that is missing.
        for f in [&self.t.key_file, &self.t.known_hosts] {
            std::fs::File::open(f).map_err(|e| Error::io("open", f, &e))?;
        }
        if dir.is_none() {
            // Without the directory every command dials for itself.
            *dir = private_dir().ok();
        }
        let line = format!("{} {}", command(&self.t, dir.as_deref(), "")?, sh_quote(cmd));
        exec::shell(&line, stdin).map_err(|f| Failed {
            // Over SSH the log has other words for the end of a command.
            err: match f.err.to_string().strip_prefix("exit status ") {
                Some(rest) if f.err.kind != base::error::Kind::Exit(255) => {
                    err!("Process exited with status {rest}").with_kind(f.err.kind)
                }
                _ => f.err,
            },
            out: f.out,
        })
    }

    fn close(&self) {
        if let Some(dir) = lock(&self.dir).take() {
            if let Ok(c) = command(&self.t, Some(&dir), "-O exit") {
                exec::shell_within(Dur::secs(5), &c).ok();
            }
            std::fs::remove_dir_all(dir).ok();
        }
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.close();
    }
}

/// The ssh command line up to the host. Only the daemon's own key and the
/// recorded host key count, nothing of the user's or the system's ssh setup.
fn command(t: &Target, dir: Option<&Path>, extra: &str) -> base::Result<String> {
    let (host, port) =
        t.addr.rsplit_once(':').ok_or_else(|| err!("address {}: missing port in address", t.addr))?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty() || host.starts_with('-') || port.parse::<u16>().is_err() {
        bail!("bad address {}", base::quote(&t.addr));
    }
    let mut opts = vec![
        "BatchMode=yes".to_string(),
        "ConnectTimeout=8".into(),
        "GlobalKnownHostsFile=/dev/null".into(),
        // Match the key type recorded in known_hosts (OpenSSH stored ed25519).
        "HostKeyAlgorithms=ssh-ed25519".into(),
        "IdentitiesOnly=yes".into(),
        format!("IdentityFile={}", ssh_path(&t.key_file)?),
        "LogLevel=ERROR".into(),
        "PreferredAuthentications=publickey".into(),
        "ServerAliveInterval=15".into(),
        "StrictHostKeyChecking=yes".into(),
        "UpdateHostKeys=no".into(),
        format!("UserKnownHostsFile={}", ssh_path(&t.known_hosts)?),
    ];
    if let Some(d) = dir {
        opts.push("ControlMaster=auto".into());
        opts.push("ControlPersist=60".into());
        opts.push(format!("ControlPath={}", ssh_path(&d.join("s").to_string_lossy())?));
    }
    let opts = opts.iter().map(|o| sh_quote(o)).collect::<Vec<_>>().join(" -o ");
    Ok(format!(
        "exec ssh -F /dev/null -T -o {opts} {extra} -p {port} -l {} -- {}",
        sh_quote(&t.user),
        sh_quote(host)
    ))
}

/// A path for an ssh option: quoted for spaces, and without its % tokens.
fn ssh_path(p: &str) -> base::Result<String> {
    if p.contains(['"', '\\', '\n', '$']) {
        bail!("bad path {}", base::quote(p));
    }
    Ok(format!("\"{}\"", p.replace('%', "%%")))
}

fn private_dir() -> base::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let name = format!("oxidair-ssh-{}", base::text::hex(&base::rand::bytes::<8>()?));
    let dir = std::env::temp_dir().join(name);
    // Fails when the name exists: Never use a directory of somebody else.
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// For scripts that write on flash. `put FILE MODE` takes the new text on stdin
/// and writes it whole or not at all, also over a power cut. Its `cat` is there
/// for a reason: On a full flash the grep and awk of BusyBox write a part and
/// report success, cat does not. `settle FILE` makes sure that the data is on
/// flash before the file gets its name.
pub(crate) const PUT: &str = r#"settle() { fsync "$1" 2>/dev/null || sync; }
put() {
  cat > "$1.oxidair" && chmod "$2" "$1.oxidair" && settle "$1.oxidair" && mv "$1.oxidair" "$1" && return 0
  rm -f "$1.oxidair"
  return 1
}
"#;

/// One word for the shell.
pub(crate) fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Fills a shell template: `%s`, `%d` and `%t` in order, `%[2]s` by number, `%%`.
/// The arguments are ready texts. They are not looked through for verbs,
/// whatever they hold.
pub(crate) fn sprintf(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(args.iter().fold(template.len(), |n, a| n.saturating_add(a.len())));
    let mut rest = template;
    let mut next = 0;
    while let Some((text, verb)) = rest.split_once('%') {
        out.push_str(text);
        let numbered = verb
            .strip_prefix('[')
            .and_then(|v| v.split_once(']'))
            .and_then(|(n, v)| Some((n.parse::<usize>().ok()?.checked_sub(1)?, v)));
        let (n, verb) = numbered.unwrap_or((next, verb));
        rest = match (verb.strip_prefix('%'), verb.strip_prefix(['s', 'd', 't']), args.get(n)) {
            (Some(after), ..) => {
                out.push('%');
                after
            }
            (_, Some(after), Some(arg)) => {
                out.push_str(arg);
                next = n.saturating_add(1);
                after
            }
            _ => {
                // A fault in the template. The tests look for it.
                out.push_str("%!");
                verb
            }
        };
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_commands() {
        let cl = Client::new(Target { addr: "local".into(), ..Target::default() });
        assert!(cl.is_local());
        assert_eq!(cl.run("cat; echo a").unwrap(), b"a\n");
        assert_eq!(cl.run_stdin("cat", b"in").unwrap(), b"in");
        assert_eq!(cl.run("echo part; exit 2").unwrap_err().out, b"part\n");
        let cl = Client::new(Target { addr: "local".into(), timeout: Dur::millis(50), ..Target::default() });
        assert_eq!(cl.run("sleep 5").unwrap_err().to_string(), "no end after 50ms");
    }

    #[test]
    fn stand_in() {
        let cl = Client::func(|cmd, stdin| Ok(format!("{cmd}|{stdin:?}").into_bytes()));
        assert!(!cl.is_local());
        assert_eq!(cl.run("a").unwrap(), b"a|None");
        assert_eq!(cl.run_stdin("a", b"").unwrap(), b"a|Some([])");
    }

    #[test]
    fn templates() {
        assert_eq!(sprintf("a %s ${x%%.*} %d%%", &["%s", "7"]), "a %s ${x%.*} 7%");
        assert_eq!(sprintf("%[2]s %[1]s %s %[2]t", &["a", "b"]), "b a b b");
        assert_eq!(sprintf("%s %x", &[]), "%!s %!x");
    }

    #[test]
    fn local_timeout() {
        let local = |timeout| Client::new(Target { addr: "local".into(), timeout, ..Target::default() });
        let start = std::time::Instant::now();
        let e = local(Dur::millis(100)).run("sleep 20; echo done").unwrap_err();
        assert!(e.to_string().contains("no end after"), "{e}");
        assert!(start.elapsed().as_secs() < 10);
        let cl = local(Dur::secs(60));
        assert_eq!(cl.run("echo ok").unwrap(), b"ok\n");
        assert_eq!(cl.run("echo why >&2; exit 3").unwrap_err().to_string(), "exit status 3: why");
    }

    #[test]
    fn ssh_command_line() {
        let t = |addr: &str| Target {
            addr: addr.into(),
            user: "root".into(),
            key_file: "/k 1%h".into(),
            known_hosts: "/kh".into(),
            timeout: Dur::ZERO,
        };
        let c = command(&t("[fe80::1]:22"), None, "").unwrap();
        assert!(c.ends_with(" -p 22 -l 'root' -- 'fe80::1'"), "{c}");
        assert!(
            c.contains(r#"'IdentityFile="/k 1%%h"'"#) && c.contains("'StrictHostKeyChecking=yes'"),
            "{c}"
        );
        assert!(!c.contains("ControlPath"));
        assert!(command(&t("192.0.2.1:22"), Some(Path::new("/d")), "")
            .unwrap()
            .contains(r#"'ControlPath="/d/s"'"#));
        for bad in ["192.0.2.1", "-oProxyCommand=x:22", ":22", "h:x", "h:22 x"] {
            assert!(command(&t(bad), None, "").is_err(), "{bad}");
        }
        assert!(ssh_path("a\"b").is_err());
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        // A missing file is told before anything is dialled
        let e = Client::new(t("192.0.2.1:22")).run("true").unwrap_err();
        assert_eq!(e.to_string(), "open /k 1%h: no such file or directory");
    }
}
