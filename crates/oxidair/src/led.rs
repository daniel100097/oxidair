// SPDX-License-Identifier: GPL-2.0-or-later

//! Status LED (UniFi AP behaviour, docs/internals.md).

use crate::active::read_text;
use crate::daemon::{Core, Daemon};
use base::clock::MINUTE;
use base::{log, Dur, StrMap};
use openwrt::{start_rainbow, Blink, Client, LedState, Rainbow, ERR_NO_LEDS, LED_BLUE, LED_DARK, LED_WHITE};
use translate::parse_cfg;

#[derive(Default)]
pub(crate) struct Led {
    /// the controller has answered once
    pub started: bool,
    /// what the LEDs show now
    pub shown: Option<LedState>,
    /// the running idle effect
    rainbow: Option<Rainbow>,
}

impl Led {
    /// Ends the idle effect.
    pub(crate) fn stop(&mut self) {
        self.rainbow = None;
    }

    /// Flashing white while starting, white until adopted, fast blue flashing
    /// for Locate (also with the LED off), dark when the LED is off, else blue
    /// or the controller's ledbar colour at its brightness.
    pub(crate) fn wanted(&self, core: &Core) -> LedState {
        let state = &core.x.s;
        if !self.started {
            return LedState { blink: Blink::Flash, ..LED_WHITE };
        }
        if !state.adopted {
            return LED_WHITE;
        }
        if state.locating {
            return LedState { blink: Blink::FastFlash, ..LED_BLUE };
        }
        let c = parse_cfg(&read_text(&core.cfg_path()));
        if !state.led || c.s("ledbar.status") == "disabled" {
            return LED_DARK;
        }
        let mut s = LED_BLUE;
        let byte = |k: &str| c.s(k).parse::<i64>().ok().map(|v| u8::try_from(v.max(0)).unwrap_or(u8::MAX));
        if let Some(r) = byte("ledbar.color.1.r") {
            let g = byte("ledbar.color.1.g").unwrap_or(0);
            let b = byte("ledbar.color.1.b").unwrap_or(0);
            if r | g | b != 0 {
                (s.r, s.g, s.b) = (r, g, b);
            }
        }
        if let Some(b) = byte("ledbar.brightness").filter(|b| *b > 0) {
            s.brightness = b;
        }
        s
    }
}

impl Daemon {
    pub(crate) fn led_update(&mut self, ap: &Client) {
        let Daemon { led, core, .. } = self;
        let w = led.wanted(core);
        if led.shown == Some(w) {
            return;
        }
        led.rainbow = None; // ends it
        match ap.show_led(w) {
            Err(e) if e.is(ERR_NO_LEDS) => {
                led.shown = Some(w); // probe again only when the requested state changes
                return;
            }
            Err(e) => {
                log!("LED {w}: {e}");
                return;
            }
            Ok(()) => led.shown = Some(w),
        }
        // adopted and running (steady, lit, not Locate): the optional idle effect
        let s = &core.x.s;
        let idle = led.started && s.adopted && !s.locating && w.blink == Blink::Steady && w != LED_DARK;
        if core.opts.led_idle == "rainbow" && idle && ap.is_local() {
            if let Ok(leds) = ap.leds() {
                // one turn a minute, a 10 s fade from blue, at 50 % of the state's brightness
                led.rainbow = start_rainbow(&leds, w.brightness / 2, MINUTE, Dur::secs(10));
            }
        }
        if led.rainbow.is_some() {
            log!("LED -> {w}, fading into rainbow");
        } else {
            log!("LED -> {w}");
        }
    }
}
