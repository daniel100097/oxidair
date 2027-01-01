// SPDX-License-Identifier: GPL-2.0-or-later

//! Damaged input for every function that reads data from outside: The release
//! build ends at a panic, and guests, the air and the controller send the data.
//! A `Target` changes its seeds at random and watches each call for a panic,
//! for its time and for its memory. What fails is made smaller and shown.
//!
//! The tests are called `robust`, so `cargo test --workspace robust` runs them
//! all. They are the same each time, unless one of these says something else:
//! - `OXIDAIR_ROBUST_RUNS=100000`: calls per target.
//! - `OXIDAIR_ROBUST_SEED=7`: other random numbers.
//! - `OXIDAIR_ROBUST_TRACE=/tmp/x`: keeps the input of the running call in the file
//!   `/tmp/x-<target>`, for a call that ends the whole test (a stack overflow).

mod mutate;

use crate::ignore;
use mutate::mutate;
use serde_json::Value;
use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::panic::{catch_unwind, set_hook, take_hook, AssertUnwindSafe};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Mutex, Once, PoisonError};
use std::time::{Duration, Instant};

/// The input of one call: the arguments, or the messages in their order.
pub type Parts = Vec<Vec<u8>>;

/// Calls per target in the normal test run.
const RUNS: usize = 300;
/// An emulated processor takes about as many times longer.
const SLOW: u32 = if cfg!(target_arch = "x86_64") { 1 } else { 20 };
/// A call that takes longer never ends.
const HANGS: Duration = Duration::from_secs(60 * SLOW as u64);
/// The time to make the input of a failure smaller.
const SHRINKS: Duration = Duration::from_secs(5 * SLOW as u64);
/// Failures in different places that are shown before the target gives up.
const FAILURES: usize = 8;

pub struct Target {
    name: &'static str,
    seeds: Vec<Parts>,
    sequence: bool,
    share: usize,
    time: Duration,
    memory: usize,
    stack: usize,
    threads: &'static str,
}

impl Target {
    pub fn new(name: &'static str, seeds: impl IntoIterator<Item = Parts>) -> Target {
        Target {
            name,
            seeds: seeds.into_iter().collect(),
            sequence: false,
            share: 1,
            time: Duration::from_secs(1),
            memory: 32 << 20,
            stack: 1 << 20,
            threads: "",
        }
    }
    /// The parts are messages: Some get lost, come twice or in another order.
    pub fn sequence(mut self) -> Target {
        self.sequence = true;
        self
    }
    /// Only every n-th run, for a target that takes long.
    pub fn every(mut self, n: usize) -> Target {
        self.share = n;
        self
    }
    /// What a call may hold at most, in place of 32 MiB.
    pub fn memory(mut self, bytes: usize) -> Target {
        self.memory = bytes;
        self
    }

    /// A panic in a thread of this name counts as well.
    pub fn threads(mut self, name: &'static str) -> Target {
        self.threads = name;
        self
    }

    /// Calls `f` with each seed and then with changed ones.
    #[expect(clippy::expect_used, reason = "runs in tests only")]
    pub fn run(self, mut f: impl FnMut(&[Vec<u8>]) + Send) {
        assert!(!self.seeds.is_empty(), "{}: no seeds", self.name);
        quiet_panics();
        let now = Mutex::new((Instant::now(), Parts::new()));
        let (done, end) = channel();
        let found = std::thread::scope(|s| {
            let worker = std::thread::Builder::new().name(self.name.into()).stack_size(self.stack);
            let (me, seen) = (&self, &now);
            let worker = worker.spawn_scoped(s, move || {
                let found = me.calls(&mut f, seen);
                ignore(done.send(()));
                found
            });
            while end.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
                let now = now.lock().unwrap_or_else(PoisonError::into_inner);
                if now.0.elapsed() > HANGS {
                    let text = format!("{}: no end after {HANGS:?} with {}\n", self.name, show(&now.1));
                    ignore(std::io::stderr().write_all(text.as_bytes()));
                    std::process::abort(); // nothing else ends the thread
                }
            }
            worker.expect("a thread").join().expect("the harness itself")
        });
        assert!(found.is_empty(), "{}", found.join("\n"));
    }

    fn calls(&self, f: &mut dyn FnMut(&[Vec<u8>]), now: &Mutex<(Instant, Parts)>) -> Vec<String> {
        QUIET.set(true);
        let runs = env("OXIDAIR_ROBUST_RUNS").unwrap_or(RUNS).checked_div(self.share).unwrap_or(RUNS);
        let start: u64 = env("OXIDAIR_ROBUST_SEED").unwrap_or(1);
        let trace = std::env::var("OXIDAIR_ROBUST_TRACE").ok();
        let words = mutate::words(&self.seeds);
        let mut found: Vec<(String, String)> = Vec::new();
        for i in 0..self.seeds.len().saturating_add(runs) {
            // Each run has random numbers of its own, so that it can be repeated alone
            let mut rng = Rng::new(self.name, start, i);
            let input = match self.seeds.get(i) {
                Some(seed) => seed.clone(),
                None => mutate(&mut rng, &self.seeds, &words, self.sequence),
            };
            if let Some(t) = &trace {
                let name = self.name.replace(|c: char| !c.is_ascii_alphanumeric(), "_");
                ignore(std::fs::write(format!("{t}-{name}"), show_all(&input)));
            }
            *now.lock().unwrap_or_else(PoisonError::into_inner) = (Instant::now(), input.clone());
            let Some(Bad { place, text }) = self.call(f, &input) else { continue };
            if found.iter().any(|(p, _)| *p == place) {
                continue;
            }
            let small = self.shrink(f, input, &place, now);
            found.push((place, format!("{} (run {i}): {text}\n  with {}", self.name, show(&small))));
            if found.len() >= FAILURES {
                break;
            }
        }
        found.into_iter().map(|(_, text)| text).collect()
    }

    fn call(&self, f: &mut dyn FnMut(&[Vec<u8>]), input: &[Vec<u8>]) -> Option<Bad> {
        let limit = self.time.saturating_mul(SLOW);
        for _ in 0..3 {
            let before = HELD.with(|h| {
                h.set((h.get().0, h.get().0));
                h.get().0
            });
            let start = (Instant::now(), cpu_time());
            let (end, _) = crate::log::capture(|| catch_unwind(AssertUnwindSafe(|| f(input))));
            let mut took = start.0.elapsed();
            if took > limit {
                // Other programs on a busy machine do not count
                let own = cpu_time().saturating_sub(start.1);
                took = if own.is_zero() { took } else { own };
            }
            if end.is_err() {
                return Some(PANIC.take().unwrap_or_default());
            }
            let mut others = OTHERS.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(i) = others.iter().position(|(name, _)| *name == self.threads) {
                return Some(others.swap_remove(i).1);
            }
            drop(others);
            let held = HELD.get().1.saturating_sub(before);
            if held > self.memory {
                return Some(Bad { place: "memory".into(), text: format!("holds {held} bytes") });
            }
            if took <= limit {
                return None;
            } // else perhaps only the machine is busy
        }
        Some(Bad { place: "time".into(), text: format!("takes longer than {limit:?}") })
    }

    /// Takes away what the failure does not need.
    fn shrink(
        &self,
        f: &mut dyn FnMut(&[Vec<u8>]),
        mut input: Parts,
        place: &str,
        now: &Mutex<(Instant, Parts)>,
    ) -> Parts {
        let start = Instant::now();
        let mut fails = |input: &Parts| {
            *now.lock().unwrap_or_else(PoisonError::into_inner) = (Instant::now(), input.clone());
            start.elapsed() < SHRINKS && self.call(f, input).is_some_and(|b| b.place == place)
        };
        loop {
            let before = input.iter().map(|p| p.len().saturating_add(1)).sum::<usize>();
            let mut i = 0;
            while self.sequence && i < input.len() {
                let mut less = input.clone();
                less.remove(i);
                if fails(&less) {
                    input = less;
                } else {
                    i = i.saturating_add(1);
                }
            }
            for i in 0..input.len() {
                let mut size = input.get(i).map_or(0, Vec::len);
                while size > 0 {
                    let mut at = 0;
                    while let Some(rest) = input.get(i).map(Vec::len).filter(|len| at < *len) {
                        let end = at.saturating_add(size).min(rest);
                        let mut less = input.clone();
                        if let Some(p) = less.get_mut(i) {
                            p.drain(at..end);
                        }
                        if fails(&less) {
                            input = less;
                        } else {
                            at = end;
                        }
                    }
                    size /= 2;
                }
            }
            if input.iter().map(|p| p.len().saturating_add(1)).sum::<usize>() >= before {
                return input;
            }
        }
    }
}

/// How long this thread has run, 0 on a kernel that does not say it.
fn cpu_time() -> Duration {
    let all = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    Duration::from_nanos(all.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0))
}

fn env<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok()?.parse().ok()
}

#[derive(Default)]
struct Bad {
    /// The line of a panic. Two in the same place count once.
    place: String,
    text: String,
}

fn show_all(input: &[Vec<u8>]) -> String {
    let all: Vec<String> = input.iter().map(|p| format!("b\"{}\"", p.escape_ascii())).collect();
    format!("[{}]", all.join(", "))
}
fn show(input: &[Vec<u8>]) -> String {
    let text = show_all(input);
    match text.char_indices().nth(1500) {
        Some((i, _)) => format!("{}... ({} bytes)", text.get(..i).unwrap_or_default(), text.len()),
        None => text,
    }
}

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
    static PANIC: RefCell<Option<Bad>> = const { RefCell::new(None) };
    /// The bytes this thread holds now, and the most since a call began.
    static HELD: Cell<(usize, usize)> = const { Cell::new((1 << 30, 0)) };
}

/// The panics of other threads that have a name.
static OTHERS: Mutex<Vec<(String, Bad)>> = Mutex::new(Vec::new());

/// Keeps the panics of our calls for the report. Others are shown as ever.
fn quiet_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let before = take_hook();
        set_hook(Box::new(move |info| {
            let place = info.location().map_or_default(ToString::to_string);
            let bad = Bad { place, text: info.to_string() };
            if QUIET.get() {
                PANIC.set(Some(bad));
                return;
            }
            if let Some(name) = std::thread::current().name() {
                OTHERS.lock().unwrap_or_else(PoisonError::into_inner).push((name.into(), bad));
            }
            before(info);
        }));
    });
}

/// Counts the memory of each thread. A test crate with a `Target` has
/// `#[global_allocator] static COUNTING: Counting = Counting;`.
pub struct Counting;

/// Memory that another thread frees is missing here, which 1 GiB at the start
/// makes up for.
fn count(more: usize, less: usize) {
    ignore(HELD.try_with(|h| {
        let (held, most) = h.get();
        let held = held.saturating_add(more).saturating_sub(less);
        h.set((held, most.max(held)));
    }));
}

#[expect(unsafe_code, reason = "an allocator has to be unsafe, this one only counts")]
// SAFETY: Each call goes to the system's allocator with the same arguments.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size(), 0);
        // SAFETY: as the caller promised
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(0, l.size());
        // SAFETY: as the caller promised
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count(l.size(), 0);
        // SAFETY: as the caller promised
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        count(size, l.size());
        // SAFETY: as the caller promised
        unsafe { System.realloc(p, l, size) }
    }
}

/// Random numbers that are the same each time (splitmix64).
pub struct Rng(u64);

impl Rng {
    fn new(name: &str, seed: u64, run: usize) -> Rng {
        let mut h = seed;
        for b in name.bytes().chain(run.to_be_bytes()) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        Rng(h)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// 0 to n - 1, and 0 for n = 0.
    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n).unwrap_or(1).max(1);
        usize::try_from(self.next().checked_rem(n).unwrap_or(0)).unwrap_or(0)
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> Option<&'a T> {
        of.get(self.below(of.len()))
    }
}

/// Seeds: one for each list of arguments.
pub fn parts<T: AsRef<[u8]>>(args: impl IntoIterator<Item = T>) -> Parts {
    args.into_iter().map(|a| a.as_ref().to_vec()).collect()
}

/// Each text as a seed of one part.
pub fn each<T: AsRef<[u8]>>(texts: impl IntoIterator<Item = T>) -> Vec<Parts> {
    texts.into_iter().map(|t| parts([t])).collect()
}

/// The inputs of a golden file as seeds: these fields of each, or the whole
/// input without any. What is no text stands there as JSON.
pub fn golden(file: &str, fields: &[&str]) -> Vec<Parts> {
    let text = |v: &Value| match v {
        Value::String(s) => s.clone().into_bytes(),
        Value::Null => Vec::new(),
        v => v.to_string().into_bytes(),
    };
    let cases = crate::golden::cases(file).into_iter().map(|c| c.input);
    cases
        .map(|v| match fields {
            [] => vec![text(&v)],
            f => f.iter().map(|f| text(v.get(f).unwrap_or(&Value::Null))).collect(),
        })
        .collect()
}

/// The seeds with the hex digits of their argument `i` as bytes.
pub fn unhex(mut seeds: Vec<Parts>, i: usize) -> Vec<Parts> {
    for p in seeds.iter_mut().filter_map(|s| s.get_mut(i)) {
        *p = crate::text::unhex(&String::from_utf8_lossy(p)).unwrap_or_default();
    }
    seeds
}

/// An argument as text, "" when it is missing.
pub fn text(input: &[Vec<u8>], i: usize) -> Cow<'_, str> {
    String::from_utf8_lossy(input.get(i).map_or(&[], Vec::as_slice))
}
/// An argument as a number, 0 when it is none.
pub fn number(input: &[Vec<u8>], i: usize) -> i64 {
    crate::text::atoi(&text(input, i))
}

#[cfg(test)]
#[path = "robust_tests.rs"]
mod tests;
