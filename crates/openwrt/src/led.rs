// SPDX-License-Identifier: GPL-2.0-or-later

use std::fmt;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Blink {
    #[default]
    Steady,
    Flash,
    FastFlash,
    Alternate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedState {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub brightness: u8,
    pub blink: Blink,
}

pub const LED_DARK: LedState = LedState { r: 0, g: 0, b: 0, brightness: 0, blink: Blink::Steady };
pub const LED_BLUE: LedState = LedState { b: 255, brightness: 255, ..LED_DARK };
pub const LED_WHITE: LedState = LedState { r: 255, g: 255, ..LED_BLUE };
pub const ERR_NO_LEDS: &str = "no LEDs found";

impl fmt::Display for LedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.r, self.g, self.b) {
            (0, 0, 0) => return f.write_str("off"),
            (255, 255, 255) => f.write_str("white")?,
            (0, 0, 255) => f.write_str("blue")?,
            (r, g, b) => write!(f, "#{r:02x}{g:02x}{b:02x}")?,
        }
        if self.brightness != 255 {
            write!(f, "@{}%", u16::from(self.brightness) * 100 / 255)?;
        }
        f.write_str(match self.blink {
            Blink::Steady => "",
            Blink::Flash => " flash",
            Blink::FastFlash => " fastflash",
            Blink::Alternate => " alternate",
        })
    }
}

/// One /sys/class/leds entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Led {
    pub name: String,
    pub color: String,
    pub func: String,
    pub max: i64,
}

fn status_leds(mut leds: Vec<Led>) -> Vec<Led> {
    for prefix in ["status", "power", "system"] {
        if leds.iter().any(|l| l.func.starts_with(prefix)) {
            leds.retain(|l| l.func.starts_with(prefix));
            break;
        }
    }
    leds
}

pub(super) fn parse_leds(out: &str) -> Vec<Led> {
    let mut leds = Vec::new();
    for line in out.lines() {
        let mut f = line.split_whitespace();
        let (Some(name), Some(max), None) = (f.next(), f.next(), f.next()) else { continue };
        // The sysfs name will be a path component and a shell word.
        if !safe_name(name) {
            continue;
        }
        let (color, func) =
            name.split_once(':').map_or(("", ""), |(c, f)| f.split_once(':').unwrap_or((c, f)));
        leds.push(Led {
            name: name.into(),
            color: color.into(),
            func: func.into(),
            max: base::text::atoi(max).max(1),
        });
    }
    leds.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    leds
}

pub(super) fn safe_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'-' | b'+'))
}

// The second value identifies the white phase of Alternate.
fn channel(l: &Led, s: LedState, rgb: bool, white: bool, blue: bool) -> (u8, bool) {
    if rgb {
        return match l.color.as_str() {
            "red" => (s.r, true),
            "green" => (s.g, true),
            "blue" => (s.b, false),
            _ => (0, false),
        };
    }
    // Light a matching single-colour LED, or any available LED as a fallback.
    let is_white = s.r > 0 && s.g > 0 && s.b > 0;
    if is_white && white {
        if l.color == "white" {
            (255, true)
        } else {
            (0, false)
        }
    } else if !is_white && s.b > 0 && blue {
        (if l.color == "blue" { 255 } else { 0 }, false)
    } else if (s.r, s.g, s.b) == (0, 0, 0) {
        (0, false)
    } else {
        (255, false)
    }
}

fn led_script(leds: &[Led], s: LedState) -> String {
    use std::fmt::Write;
    let groups = crate::rainbow::rgb_groups(leds);
    let white = leds.iter().any(|l| l.color == "white");
    let blue = leds.iter().any(|l| l.color == "blue");
    let mut out = String::new();
    for l in leds {
        let (level, white_part) = channel(l, s, groups.contains_key(&l.func), white, blue);
        let mut value = (i128::from(level).saturating_mul(i128::from(s.brightness)) / 255)
            .saturating_mul(i128::from(l.max))
            / 255;
        let delay = match s.blink {
            Blink::Flash => 500,
            Blink::FastFlash => 150,
            Blink::Alternate if white_part => {
                // Red and green blink over steady blue to alternate white and blue.
                if value == 0 {
                    value = i128::from(l.max).saturating_mul(i128::from(s.brightness)) / 255;
                }
                500
            }
            _ => 0,
        };
        let p = format!("/sys/class/leds/{}", l.name);
        // The timer trigger blinks at the brightness it finds.
        base::ignore(write!(out, "echo none > {p}/trigger; echo {value} > {p}/brightness"));
        if delay > 0 && value > 0 {
            base::ignore(write!(
                out,
                "; echo timer > {p}/trigger; echo {delay} > {p}/delay_on; echo {delay} > {p}/delay_off"
            ));
        }
        out.push('\n');
    }
    out
}

impl crate::Client {
    pub fn leds(&self) -> base::Result<Vec<Led>> {
        let out = self.run(r#"for l in /sys/class/leds/*; do [ -e "$l/brightness" ] || continue; echo "${l##*/} $(cat $l/max_brightness 2>/dev/null)"; done"#)?;
        let leds = status_leds(parse_leds(&String::from_utf8_lossy(&out)));
        if leds.is_empty() {
            return Err(base::Error::mark(ERR_NO_LEDS));
        }
        Ok(leds)
    }

    pub fn show_led(&self, s: LedState) -> base::Result<()> {
        self.run(&led_script(&self.leds()?, s))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn led_script_rgb() {
        let leds = status_leds(parse_leds("blue:status-0 255\nblue:status-1 255\ngreen:status-0 255\ngreen:status-1 255\nred:status-0 255\nred:status-1 255\n"));
        assert_eq!(leds.len(), 6);
        let script = led_script(&leds, LED_BLUE);
        assert!(script.contains("echo 255 > /sys/class/leds/blue:status-0/brightness"));
        assert!(script.contains("echo 0 > /sys/class/leds/red:status-0/brightness"));
        let script = led_script(&leds, LED_WHITE);
        for c in ["red", "green", "blue"] {
            assert!(script.contains(&format!("echo 255 > /sys/class/leds/{c}:status-1/brightness")));
        }
        let script = led_script(&leds, LedState { r: 255, g: 128, brightness: 128, ..LED_DARK });
        assert!(script.contains("echo 128 > /sys/class/leds/red:status-0/brightness"));
        assert!(script.contains("echo 64 > /sys/class/leds/green:status-0/brightness"));
        let script = led_script(&leds, LedState { blink: Blink::Alternate, ..LED_BLUE });
        assert!(script.contains("echo timer > /sys/class/leds/red:status-0/trigger"));
        assert!(!script.contains("echo timer > /sys/class/leds/blue:status-0/trigger"));
        assert!(Command::new("sh").args(["-n", "-c", &script]).status().unwrap().success());
    }

    #[test]
    fn led_script_single_colour() {
        let leds = status_leds(parse_leds("white:status 1\nblue:status 1\ngreen:wlan 1\n"));
        assert_eq!(leds.len(), 2);
        let script = led_script(&leds, LED_WHITE);
        assert!(script.contains("echo 1 > /sys/class/leds/white:status/brightness"));
        assert!(script.contains("echo 0 > /sys/class/leds/blue:status/brightness"));
        let script = led_script(&leds, LedState { blink: Blink::FastFlash, ..LED_BLUE });
        assert!(script.contains("echo timer > /sys/class/leds/blue:status/trigger"));
        let leds = status_leds(parse_leds("green:power 255\n"));
        assert!(led_script(&leds, LED_BLUE).contains("echo 255 > /sys/class/leds/green:power/brightness"));
    }

    #[test]
    fn leds_absent() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path("");
        let cl = crate::Client::func(move |cmd, _| {
            base::exec::shell(&cmd.replace("/sys/class/leds", &path), None)
        });
        let result = cl.show_led(LED_BLUE);
        assert!(result.unwrap_err().is(ERR_NO_LEDS));
    }

    #[test]
    fn names_stay_inside_sysfs() {
        assert_eq!(parse_leds("bad;cmd 1\n../../file 2\n.. 3\n$(cmd) 4"), Vec::<Led>::new());
        let leds = parse_leds("board:blue:status 0");
        assert_eq!(leds[0].color, "blue");
        assert_eq!(leds[0].max, 1);
        assert_eq!(
            LedState { blink: Blink::Flash, brightness: 128, ..LED_WHITE }.to_string(),
            "white@50% flash"
        );
    }
}
