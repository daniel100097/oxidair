// SPDX-License-Identifier: GPL-2.0-or-later

//! `log!("...")` writes a line to stderr: date, time, text.

use std::cell::RefCell;
use std::fmt::Arguments;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static QUIET: AtomicBool = AtomicBool::new(false);

thread_local! {
    static CAPTURE: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::log::line(format_args!($($t)*)) };
}

/// Drop everything from now on.
pub fn quiet() {
    QUIET.store(true, Ordering::Relaxed);
}

pub fn line(text: Arguments<'_>) {
    let captured = CAPTURE.with_borrow_mut(|c| match c {
        Some(buf) => {
            buf.push_str(&text.to_string());
            buf.push('\n');
            true
        }
        None => false,
    });
    if captured || QUIET.load(Ordering::Relaxed) {
        return;
    }
    let mut s = format!("{} {text}", crate::clock::now().local("%Y/%m/%d %H:%M:%S"));
    if !s.ends_with('\n') {
        s.push('\n');
    }
    crate::ignore(std::io::stderr().lock().write_all(s.as_bytes()));
}

/// For tests: what this thread logs while `f` runs, without date and time.
pub fn capture<T>(f: impl FnOnce() -> T) -> (T, String) {
    CAPTURE.set(Some(String::new()));
    let r = f();
    (r, CAPTURE.take().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    #[test]
    fn captures_this_thread() {
        let ((), s) = super::capture(|| crate::log!("PLAN: {} change(s)", 2));
        assert_eq!(s, "PLAN: 2 change(s)\n");
    }
}
