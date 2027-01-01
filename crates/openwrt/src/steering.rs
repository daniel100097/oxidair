// SPDX-License-Identifier: GPL-2.0-or-later

//! Band steering with usteer.

use crate::client::Client;
use base::{bail, err, quote, Result};
use std::fmt::Write;

const START: &str = r#"command -v usteerd >/dev/null || { echo "usteer not installed"; exit 3; }
uci batch && uci commit usteer && /etc/init.d/usteer enable && /etc/init.d/usteer restart && echo ok"#;

fn steering_batch(mode: &str, ssids: &[String]) -> Result<String> {
    let mut b = String::from("set usteer.@usteer[0].local_mode='1'\nset usteer.@usteer[0].syslog='1'\ndelete usteer.@usteer[0].ssid_list\n");
    for s in ssids {
        if s.contains(['\'', '\n', '\r']) {
            bail!("bad ssid {}", quote(s));
        }
        _ = writeln!(b, "add_list usteer.@usteer[0].ssid_list='{s}'");
    }
    b.push_str(match mode {
        "prefer_5g" => "set usteer.@usteer[0].band_steering_interval='120000'\nset usteer.@usteer[0].band_steering_min_snr='-60'\nset usteer.@usteer[0].load_balancing_threshold='0'\n",
        "equal" => "set usteer.@usteer[0].band_steering_interval='0'\nset usteer.@usteer[0].load_balancing_threshold='5'\n",
        _ => bail!("unknown band steering mode {}", quote(mode)),
    });
    Ok(b)
}

impl Client {
    /// Configures usteer (local mode: this AP only) for the controller's band
    /// steering, or stops it. ssids: the steered SSIDs.
    pub fn set_band_steering(&self, mode: &str, ssids: &[String]) -> Result<()> {
        if mode.is_empty() || ssids.is_empty() {
            self.run("[ -x /etc/init.d/usteer ] || exit 0; /etc/init.d/usteer stop; /etc/init.d/usteer disable; true")?;
            return Ok(());
        }
        self.run_stdin(START, steering_batch(mode, ssids)?.as_bytes())
            .map_err(|f| err!("band steering: {} ({})", f.err, String::from_utf8_lossy(&f.out).trim()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch() {
        let b = steering_batch("equal", &["a b".into(), "c".into()]).unwrap();
        assert!(
            b.contains("ssid_list='a b'\n")
                && b.contains("ssid_list='c'\n")
                && b.ends_with("threshold='5'\n")
        );
        assert!(steering_batch("equal", &["a'\nset x".into()]).is_err());
        assert!(steering_batch("other", &["a".into()]).is_err());
    }
}
