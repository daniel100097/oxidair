// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, Dur, Result};

/// Only issue whole seconds that still fit in the controller's grant.
pub(crate) fn guest_seconds(ttl: Dur) -> Result<i64> {
    if ttl < Dur::secs(1) {
        bail!("guest grant expired or too short");
    }
    Ok(ttl.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_seconds() {
        for (ttl, want) in [
            (Dur::secs(-1), 0),
            (Dur::ZERO, 0),
            (Dur::millis(999), 0),
            (Dur::secs(1), 1),
            (Dur::millis(59500), 59),
            (Dur::secs(60), 60),
            (Dur::secs(3600), 3600),
        ] {
            let got = guest_seconds(ttl);
            assert_eq!((got.clone().unwrap_or(0), got.is_err()), (want, want == 0), "{ttl}");
        }
    }
}
