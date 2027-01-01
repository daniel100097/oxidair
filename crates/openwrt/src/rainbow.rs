// SPDX-License-Identifier: GPL-2.0-or-later

//! Optional idle effect for local APs. Fade from blue into a slowly turning
//! rainbow, one hue per RGB group. Only changed values are written to sysfs.

use crate::Led;
use base::{clock, ignore, log, Dur};
use crossbeam_channel::{bounded, tick, Sender};
use std::collections::BTreeMap;
use std::thread::{self, JoinHandle};

pub(super) fn rgb_groups(leds: &[Led]) -> BTreeMap<String, [Led; 3]> {
    let mut by = BTreeMap::<String, [Led; 3]>::new();
    for l in leds.iter().filter(|l| crate::led::safe_name(&l.name)) {
        let [red, green, blue] = by.entry(l.func.clone()).or_default();
        match l.color.as_str() {
            "red" => red.clone_from(l),
            "green" => green.clone_from(l),
            "blue" => blue.clone_from(l),
            _ => (),
        }
    }
    by.retain(|_, group| group.iter().all(|l| !l.name.is_empty()));
    by
}

fn hue_rgb(h: f64) -> [f64; 3] {
    let h = h.rem_euclid(360.0);
    let x = 1.0 - ((h / 60.0) % 2.0 - 1.0).abs();
    match h {
        0.0..60.0 => [1.0, x, 0.0],
        60.0..120.0 => [x, 1.0, 0.0],
        120.0..180.0 => [0.0, 1.0, x],
        180.0..240.0 => [0.0, x, 1.0],
        240.0..300.0 => [x, 0.0, 1.0],
        _ => [1.0, 0.0, x],
    }
}

fn rainbow_frame(i: usize, n: usize, t: Dur, period: Dur, fade: Dur) -> [f64; 3] {
    let i = f64::from(u32::try_from(i).unwrap_or(u32::MAX));
    let n = f64::from(u32::try_from(n).unwrap_or(u32::MAX));
    let h = 240.0 + 360.0 * t.seconds() / period.seconds() + 360.0 * i / n;
    let [r, g, b] = hue_rgb(h);
    let a = if fade > Dur::ZERO && t < fade {
        let a = t.seconds() / fade.seconds();
        a * a * (3.0 - 2.0 * a)
    } else {
        1.0
    };
    [a * r, a * g, 1.0 - a + a * b]
}

/// Dropping the owner waits for the last write before a new state can take over.
pub struct Rainbow {
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Rainbow {
    pub fn stop(self) {
        drop(self);
    }
}
impl Drop for Rainbow {
    fn drop(&mut self) {
        ignore(self.stop.try_send(()));
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                log!("LED: rainbow worker failed");
            }
        }
    }
}

pub fn start_rainbow(leds: &[Led], br: u8, period: Dur, fade: Dur) -> Option<Rainbow> {
    let groups = rgb_groups(leds);
    if groups.len() < 2 || period <= Dur::ZERO {
        return None;
    }
    animate(groups, br, period, fade, |l, file, value| {
        ignore(std::fs::write(format!("/sys/class/leds/{}/{file}", l.name), value));
    })
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the LED driver accepts whole levels, rounded and scaled to its u32 maximum"
)]
fn level(v: f64, br: u8, max: i64) -> i64 {
    let max = u32::try_from(max).unwrap_or(u32::MAX);
    (v * f64::from(br) / 255.0 * f64::from(max)).round() as i64
}

fn animate(
    groups: BTreeMap<String, [Led; 3]>,
    br: u8,
    period: Dur,
    fade: Dur,
    mut write: impl FnMut(&Led, &str, &str) + Send + 'static,
) -> Option<Rainbow> {
    let (stop, rx) = bounded(1);
    let worker = thread::Builder::new().name("rainbow".into()).spawn(move || {
        let mut last = BTreeMap::new();
        for l in groups.values().flatten() {
            write(l, "trigger", "none");
        }
        let t0 = clock::now();
        let tick = tick(Dur::millis(80).std());
        loop {
            let t = clock::since(t0);
            for (i, group) in groups.values().enumerate() {
                for (l, v) in group.iter().zip(rainbow_frame(i, groups.len(), t, period, fade)) {
                    let n = level(v, br, l.max);
                    if last.insert(&l.name, n) != Some(n) {
                        write(l, "brightness", &n.to_string());
                    }
                }
            }
            crossbeam_channel::select! {
                recv(rx)->_=>break,
                recv(tick)->_=>{},
            }
        }
    });
    match worker {
        Ok(thread) => Some(Rainbow { stop, thread: Some(thread) }),
        Err(e) => {
            log!("LED: rainbow: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rainbow() {
        let leds = crate::led::parse_leds("red:status-0 255\ngreen:status-0 255\nblue:status-0 255\nred:status-1 255\ngreen:status-1 255\nblue:status-1 255\nath10k-phy0 1");
        let g = rgb_groups(&leds);
        assert_eq!(g.len(), 2);
        assert_eq!(g.first_key_value().unwrap().0, "status-0");
        assert_eq!(rainbow_frame(1, 2, Dur::ZERO, Dur::secs(20), Dur::secs(3)), [0., 0., 1.]);
        let [r, g1, b] = rainbow_frame(0, 2, Dur::secs(3), Dur::secs(30), Dur::secs(3));
        assert!(r.max(g1).max(b) >= 0.99 && r.min(g1).min(b) <= 0.01);
        assert_eq!(hue_rgb(0.), [1., 0., 0.]);
        // A quarter of the fade has reached 5/32 of the way from blue to red.
        assert_eq!(rainbow_frame(0, 2, Dur::secs(1), Dur::secs(3), Dur::secs(4)), [0.15625, 0., 0.84375]);
        // The receiver disconnects after the worker drops its writer.
        let (tx, rx) = bounded(1);
        let rb = animate(g, 127, Dur::secs(20), Dur::secs(3), move |_, _, _| {
            ignore(tx.try_send(()));
        })
        .unwrap();
        rb.stop();
        assert_eq!(rx.try_recv(), Ok(()));
        assert_eq!(rx.try_recv(), Err(crossbeam_channel::TryRecvError::Disconnected));
    }
}
