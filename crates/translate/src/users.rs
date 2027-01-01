// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{indices, Cfg};
use base::StrMap;

/// Device Authentication login. The crypt(3) hash is a secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub hash: String,
}

fn user_name(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn crypt_hash(hash: &str) -> bool {
    let Some((id, body)) = hash.strip_prefix('$').and_then(|h| h.split_once('$')) else { return false };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        && !body.is_empty()
        && !body.contains([':', ' ', '\t', '\n', '\r', '\x0c'])
}

/// Admin logins that can be installed locally, and notes for skipped entries.
pub fn users(cfg: &Cfg) -> (Vec<User>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    if cfg.s("users.status") == "enabled" {
        for n in indices(cfg, "users") {
            let field = |key: &str| cfg.s(&format!("users.{n}.{key}"));
            if field("status") != "enabled" {
                continue;
            }
            let (name, hash) = (field("name"), field("password"));
            if matches!(
                name,
                "root" | "nobody" | "daemon" | "ftp" | "network" | "dnsmasq" | "ntp" | "logd" | "ubus"
            ) {
                notes.push(format!("users.{n}: {name} is an AP system account: left alone"));
            } else if field("shell").ends_with("/false") {
                notes.push(format!("users.{n}: {name} has no shell: skipped"));
            } else if !user_name(name) || !crypt_hash(hash) {
                notes.push(format!("users.{n}: bad name or password hash: skipped"));
            } else {
                out.push(User { name: name.into(), hash: hash.into() });
            }
        }
    }
    (out, notes)
}

/// SSH adoption uses the site's actual logins, even names that cannot be
/// installed on OpenWrt. The controller's shell-less root entry is no login.
pub fn device_logins(cfg: &Cfg) -> Vec<User> {
    if cfg.s("users.status") != "enabled" {
        return Vec::new();
    }
    indices(cfg, "users")
        .into_iter()
        .filter_map(|n| {
            let field = |key: &str| cfg.s(&format!("users.{n}.{key}"));
            let (name, hash) = (field("name"), field("password"));
            (field("status") == "enabled"
                && !name.is_empty()
                && crypt_hash(hash)
                && !field("shell").ends_with("/false"))
            .then(|| User { name: name.into(), hash: hash.into() })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_cfg;

    #[test]
    fn local_users() {
        let c = parse_cfg(
            "users.status=enabled
users.1.name=Ab3xY
users.1.password=$6$salt$abcDEF./123
users.1.status=enabled
users.2.name=nobody
users.2.password=$6$x$y
users.2.shell=/bin/false
users.2.status=enabled
users.3.name=bad:name
users.3.password=$6$x$y
users.3.status=enabled
users.4.name=evil
users.4.password=$6$x$y:0:0
users.4.status=enabled",
        );
        let (u, notes) = users(&c);
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].name, "Ab3xY");
        assert_eq!(u[0].hash, "$6$salt$abcDEF./123");
        assert_eq!(notes.len(), 3);
        assert_eq!(
            device_logins(&c).iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            ["Ab3xY", "bad:name"]
        );
    }
}
