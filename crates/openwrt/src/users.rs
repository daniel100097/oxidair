// SPDX-License-Identifier: GPL-2.0-or-later

//! The controller's device logins as accounts of the AP.

use crate::client::{sh_quote, Client, PUT};
use base::{bail, err, quote, Error, Result};
use std::fmt::Write;
use translate::User;

/// Keeps /etc/passwd and /etc/shadow in line with the controller's device
/// logins. stdin: one "name:hash" per line. It only touches the users it added
/// itself (listed in /etc/oxidair/users); an existing account it does not
/// manage is never changed. Logins are uid 0 (UniFi's device login is an admin
/// login), shell /bin/ash.
///
/// A login comes into the list before it gets its account. In the other order
/// a power cut in between would leave an account that nobody manages. A list
/// that is empty or gone is made again from the accounts' description.
const USERS: &str = r#"M=/etc/oxidair/users; mkdir -p /etc/oxidair
if [ ! -s "$M" ]; then
  ours=$(sed -n 's/^\([^:]*\):x:0:0:UniFi device admin:.*/\1/p' /etc/passwd)
  [ -z "$ours" ] || echo "$ours" | put "$M" 600
fi
[ -f "$M" ] || : > "$M"
case "$(ls -ld "$M")" in -rw-------*) ;; *) chmod 600 "$M";; esac
want=" "
while IFS=: read -r n h; do
  [ -n "$n" ] || continue
  want="$want$n "
  if grep -q "^$n:" /etc/passwd && ! grep -qx "$n" $M; then echo "skip $n: existing account"; continue; fi
  grep -qx "$n" $M || { cat $M; echo "$n"; } | put $M 600
  grep -q "^$n:" /etc/passwd || { cat /etc/passwd; echo "$n:x:0:0:UniFi device admin:/root:/bin/ash"; } | put /etc/passwd 644
  cur=$(grep "^$n:" /etc/shadow | cut -d: -f2 || true)
  if [ "$cur" != "$h" ]; then
    { grep -v "^$n:" /etc/shadow; echo "$n:$h:$(( $(date +%s) / 86400 )):0:99999:7:::"; } | put /etc/shadow 600
    echo "set $n"
  fi
done
for n in $(cat $M); do
  case "$want" in *" $n "*) continue;; esac
  grep -v "^$n:" /etc/passwd | put /etc/passwd 644
  grep -v "^$n:" /etc/shadow | put /etc/shadow 600
  grep -vx "$n" $M | put $M 600
  echo "removed $n"
done
echo done"#;

pub(crate) fn users_script() -> String {
    ["set -e\numask 077\n", PUT, USERS].concat()
}

fn users_input(users: &[User]) -> Result<String> {
    let mut input = String::new();
    for u in users {
        let bad = [':', ' ', '\t', '\n', '\r'];
        if u.name.contains(bad) || u.hash.contains(bad) {
            bail!("bad user entry {}", quote(&u.name)); // validated in translate::users too
        }
        _ = writeln!(input, "{}:{}", u.name, u.hash);
    }
    Ok(input)
}

impl Client {
    /// Makes the AP's extra admin logins match users. It returns what it
    /// changed (names only; hashes never leave stdin), also with an error.
    pub fn sync_users(&self, users: &[User]) -> (Vec<String>, Result<()>) {
        let input = match users_input(users) {
            Ok(i) => i,
            Err(e) => return (Vec::new(), Err(e)),
        };
        let out = match self.run_stdin(&format!("sh -c {}", sh_quote(&users_script())), input.as_bytes()) {
            Ok(out) => String::from_utf8_lossy(&out).into_owned(),
            Err(e) => return (Vec::new(), Err(Error::from(e).context("users"))),
        };
        let changed = out.trim().lines().filter(|l| *l != "done" && !l.is_empty()).map(Into::into).collect();
        (changed, if out.contains("done") { Ok(()) } else { Err(err!("users: unexpected output")) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{run, sh, TempDir};
    use std::time::{Duration, SystemTime};

    #[test]
    fn no_change() {
        let dir = TempDir::new();
        dir.write("users", "");
        run(&mut sh(&format!("chmod 600 {}", dir.path("users"))), b"");
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        std::fs::File::open(dir.path("users")).unwrap().set_modified(old).unwrap();
        let script = users_script().replace("/etc/oxidair", &dir.path(""));
        let (ok, out) = run(&mut sh(&format!("chmod() {{ exit 1; }}\n{script}")), b"");
        assert!(ok && out == "done\n", "{out}");
        assert_eq!(
            std::fs::metadata(dir.path("users")).unwrap().modified().unwrap(),
            old,
            "rewrote unchanged login list"
        );
    }

    // The device logins' hashes are written with nobody else able to read.
    #[test]
    fn umask() {
        assert!(users_script().starts_with("set -e\numask 077\n"));
    }

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/ash\nftp:*:55:55:ftp:/home/ftp:/bin/false\n";
    const SHADOW: &str = "root:$1$own:19000:0:99999:7:::\nftp:*:0:0:99999:7:::\n";

    /// A router's /etc in a directory.
    fn etc() -> TempDir {
        let dir = TempDir::new();
        dir.write("passwd", PASSWD);
        dir.write("shadow", SHADOW);
        dir
    }
    fn sync(dir: &TempDir, pre: &str, input: &str) -> (bool, String) {
        run(
            &mut sh(&(pre.to_string() + &users_script().replace("/etc/", &format!("{}/", dir.path(""))))),
            input.as_bytes(),
        )
    }
    fn files(dir: &TempDir) -> [String; 3] {
        ["passwd", "shadow", "oxidair/users"].map(|f| dir.read(f).unwrap_or_default())
    }

    #[test]
    fn logins_come_and_go() {
        use std::os::unix::fs::PermissionsExt;
        let dir = etc();
        assert_eq!(
            sync(&dir, "", "admin:$6$a\nroot:$6$b\n"),
            (true, "set admin\nskip root: existing account\ndone\n".into())
        );
        let [passwd, shadow, users] = files(&dir);
        assert_eq!(passwd, format!("{PASSWD}admin:x:0:0:UniFi device admin:/root:/bin/ash\n"));
        assert!(shadow.starts_with(SHADOW) && shadow.contains("\nadmin:$6$a:"), "{shadow}");
        assert_eq!(users, "admin\n");
        for (f, mode) in [("passwd", 0o644), ("shadow", 0o600), ("oxidair/users", 0o600)] {
            assert_eq!(std::fs::metadata(dir.path(f)).unwrap().permissions().mode() & 0o777, mode, "{f}");
        }
        // The list of our logins was lost: They are still ours
        for lost in ["", "gone"] {
            dir.write("oxidair/users", "");
            if lost == "gone" {
                dir.remove("oxidair/users");
            }
            assert_eq!(
                sync(&dir, "", "admin:$6$c\n").1,
                format!("{}done\n", if lost.is_empty() { "set admin\n" } else { "" })
            );
        }
        assert_eq!(sync(&dir, "", "").1, "removed admin\ndone\n");
        assert_eq!(files(&dir), [PASSWD, SHADOW, ""]);
        assert_eq!(std::fs::read_dir(dir.path("")).unwrap().count(), 3, "files left");
    }

    /// The flash is full at one of the writes: No account may be lost by it, and
    /// the next run ends what this one began.
    #[test]
    fn full_flash() {
        // Like BusyBox: cat writes a part and fails. `n` counts the writes.
        let full = |at: usize| {
            format!("n={at}\ncat() {{ [ $# = 0 ] || {{ command cat \"$@\"; return; }}; if [ -e $N.{at} ]; then command cat; else echo >> $N; [ $(wc -l < $N) -lt {at} ] || {{ : > $N.{at}; head -c 9; return 1; }}; command cat; fi; }}\n")
        };
        for (before, input) in [
            ("", "admin:$6$a\nsecond:$6$b\n"),
            ("admin:$6$a\n", "admin:$6$new\n"),
            ("admin:$6$a\nsecond:$6$b\n", ""),
        ] {
            let want = {
                let dir = etc();
                sync(&dir, "", before);
                sync(&dir, "", input);
                files(&dir)
            };
            for at in 1.. {
                let dir = etc();
                sync(&dir, "", before);
                let pre = format!("N={}\n{}", dir.path("count"), full(at));
                let (ok, out) = sync(&dir, &pre, input);
                let [passwd, shadow, _] = files(&dir);
                assert!(
                    passwd.starts_with(PASSWD) && shadow.starts_with("root:$1$own:"),
                    "{at}: {passwd}{shadow}"
                );
                assert!(shadow.contains("ftp:*:"), "{at}: {shadow}");
                assert_eq!(ok, out.ends_with("done\n"), "{at}: {out}");
                assert!(!dir.exists("passwd.uow") && !dir.exists("shadow.uow"), "{at}: a part is left");
                assert!(sync(&dir, "", input).0);
                assert_eq!(files(&dir), want, "{at}");
                if ok {
                    assert!(at > 1, "nothing was written");
                    break;
                }
            }
        }
    }

    #[test]
    fn answers() {
        let u = |name: &str| User { name: name.into(), hash: "$6$x".into() };
        let cl = Client::func(|_, stdin| {
            assert_eq!(stdin, Some(&b"a:$6$x\n"[..]));
            Ok(b"set a\nremoved b\ndone\n".to_vec())
        });
        let (changed, r) = cl.sync_users(&[u("a")]);
        assert!(r.is_ok() && changed == ["set a", "removed b"]);
        assert!(cl.sync_users(&[u("a:b")]).1.is_err());
        let (changed, r) = Client::func(|_, _| Ok(b"set a\n".to_vec())).sync_users(&[]);
        assert!(r.is_err() && changed == ["set a"]);
    }
}
