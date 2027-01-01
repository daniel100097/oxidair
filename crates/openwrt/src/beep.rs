// SPDX-License-Identifier: GPL-2.0-or-later

//! The "Locate" sound for APs with a speaker.

use crate::apply::RUN_DIR_SCRIPT;
use crate::client::Client;
use base::{Error, Result};

/// Builds a short double-beep (48 kHz, 16-bit stereo PCM WAV).
fn beep_wav() -> Vec<u8> {
    const RATE: u32 = 48000;
    const TONE: u32 = RATE * 12 / 100;
    // after the first and after the second tone
    const PAUSES: [u32; 2] = [RATE * 8 / 100, RATE * 4 / 10];
    // 4 bytes per frame, three times
    const DATA: u32 = 4 * 3 * (2 * TONE + PAUSES[0] + PAUSES[1]);
    let mut b = b"RIFF".to_vec();
    b.extend((36 + DATA).to_le_bytes());
    b.extend(b"WAVEfmt ");
    b.extend(16u32.to_le_bytes());
    // PCM, two channels
    b.extend([1, 0, 2, 0]);
    b.extend(RATE.to_le_bytes());
    b.extend((RATE * 4).to_le_bytes());
    // 4 bytes per frame, 16 bits per sample
    b.extend([4, 0, 16, 0]);
    b.extend(b"data");
    b.extend(DATA.to_le_bytes());
    for _ in 0..3 {
        for pause in PAUSES {
            for i in 0..TONE {
                let (at, left) = (f64::from(i), f64::from(TONE.saturating_sub(i)));
                let env = (at / 240.0).min(left / 240.0).min(1.0);
                let wave = (2.0 * std::f64::consts::PI * 2400.0 * at / f64::from(RATE)).sin();
                #[expect(clippy::cast_possible_truncation, reason = "at most 15 % of the range")]
                let [x, y] = ((32767.0 * 0.15 * env * wave) as i16).to_le_bytes();
                b.extend([x, y, x, y]);
            }
            b.extend((0..pause).flat_map(|_| [0; 4]));
        }
    }
    b
}

const PLAY_IF: &str = r"command -v aplay >/dev/null && grep -q . /proc/asound/cards 2>/dev/null || { echo nobeep; exit 0; }
";
const PLAY: &str = r" && cat > /var/run/oxidair/locate.wav && (aplay -q /var/run/oxidair/locate.wav >/dev/null 2>&1 &) ; echo beep";

impl Client {
    /// Plays the locate sound on the AP's speaker, if it has a sound card and
    /// aplay. It returns false (no error) when the AP cannot beep.
    pub fn beep(&self) -> Result<bool> {
        let out = self
            .run_stdin(&[PLAY_IF, RUN_DIR_SCRIPT, PLAY].concat(), &beep_wav())
            .map_err(|f| Error::from(f).context("beep"))?;
        let out = String::from_utf8_lossy(&out);
        Ok(out.contains("beep") && !out.contains("nobeep"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav() {
        let w = beep_wav();
        assert_eq!((&w[..4], &w[8..16], &w[36..40]), (&b"RIFF"[..], &b"WAVEfmt "[..], &b"data"[..]));
        assert_eq!(u32::from_le_bytes(w[4..8].try_into().unwrap()) as usize, w.len() - 8);
        assert_eq!(w.len(), 44 + 4 * 3 * (2 * 5760 + 3840 + 19200));
    }
}
