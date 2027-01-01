// SPDX-License-Identifier: GPL-2.0-or-later

use crate::settings::read_settings;
use std::path::Path;
use std::sync::Arc;

type Verify = dyn Fn(&str, &str) -> bool + Send + Sync;

/// Check the site's device login, reading the file anew for each attempt so
/// changes count at once. OpenWrt's rules for local accounts do not apply.
pub(crate) fn device_login(cfg_path: &Path) -> Arc<Verify> {
    let path = cfg_path.to_owned();
    Arc::new(move |user, password| {
        if user.is_empty() {
            return false;
        }
        let Ok(b) = read_settings(&path) else { return false };
        let cfg = translate::parse_cfg(&String::from_utf8_lossy(&b));
        let mut ok = false;
        // Check every hash, so timing does not tell which names exist.
        for u in translate::device_logins(&cfg) {
            ok |= device::check_sha512_crypt(password, &u.hash) && u.name == user;
        }
        ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_login_checks_the_current_site_config() {
        let dir = crate::tool_tests::TempDir::new();
        let p = dir.join("system_cfg.txt");
        let check = device_login(&p);
        assert!(!check("site", "Hello world!"));
        let hash = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
        let write = |status: &str, entry: &str, name: &str, extra: &str| {
            std::fs::write(
                &p,
                format!(
                    "users.status={status}\n\
                     users.1.status={entry}\n\
                     users.1.name={name}\n\
                     users.1.password={hash}\n{extra}"
                ),
            )
            .unwrap();
        };
        write("enabled", "enabled", "site", "users.1.shell=/bin/sh\n");
        assert!(check("site", "Hello world!"));
        assert!(
            !check("site", "hello world!")
                && !check("ubnt", "Hello world!")
                && !check("", "Hello world!")
                && !check("site", "")
        );
        for name in ["7site", "Site.Admin", "root"] {
            write("enabled", "enabled", name, "");
            assert!(check(name, "Hello world!"));
            assert!(!check(name, "hello world!") && !check("site", "Hello world!"));
        }
        write(
            "enabled",
            "enabled",
            "7site",
            "users.2.status=enabled\nusers.2.name=root\nusers.2.password=x\nusers.2.shell=/bin/false\n",
        );
        assert!(check("7site", "Hello world!"));
        assert!(!check("root", "x") && !check("root", "") && !check("root", "Hello world!"));
        write("enabled", "enabled", "site", "users.1.shell=/bin/false\n");
        assert!(!check("site", "Hello world!"));
        write("enabled", "disabled", "site", "");
        assert!(!check("site", "Hello world!"));
        write("disabled", "enabled", "site", "");
        assert!(!check("site", "Hello world!"));
    }
}
