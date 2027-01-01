// SPDX-License-Identifier: GPL-2.0-or-later

//! The command line: `-ap local`, `-ap=local`, `--ap`, `-x=1`. The init script
//! and people start the program with these flags. Syntax, texts and exit codes
//! are those of unifi-openwrt.

use base::{ignore, quote, Dur};
use std::fmt::Write;

/// Where the value of a flag goes. What stands there before is the default.
pub enum Value<'a> {
    Bool(&'a mut bool),
    Int(&'a mut i64),
    Str(&'a mut String),
    Dur(&'a mut Dur),
}

impl Value<'_> {
    /// The value as text.
    fn text(&self) -> String {
        match self {
            Value::Bool(b) => b.to_string(),
            Value::Int(n) => n.to_string(),
            Value::Str(s) => String::clone(s),
            Value::Dur(d) => d.to_string(),
        }
    }

    fn set(&mut self, text: &str) -> Result<(), &'static str> {
        match self {
            Value::Bool(b) => **b = parse_bool(text).ok_or(PARSE)?,
            Value::Int(n) => **n = parse_int(text)?,
            Value::Str(s) => **s = text.to_string(),
            Value::Dur(d) => **d = parse_duration(text).ok_or(PARSE)?,
        }
        Ok(())
    }
}

const PARSE: &str = "parse error";
const RANGE: &str = "value out of range";

struct Flag<'a> {
    name: &'static str,
    usage: &'static str,
    value: Value<'a>,
    default: String,
}

/// What the command line had besides the values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Given {
    /// The flags that were set, also to their default, sorted.
    pub names: Vec<&'static str>,
    pub args: Vec<String>,
}

impl Given {
    /// Whether the flag was set.
    pub fn has(&self, name: &str) -> bool {
        self.names.contains(&name)
    }
}

/// Why the program ends after the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    /// for stderr
    pub text: String,
    /// 0 after -help, else 2
    pub code: u8,
}

pub struct FlagSet<'a> {
    program: String,
    flags: Vec<Flag<'a>>,
}

impl<'a> FlagSet<'a> {
    pub fn new(program: &str) -> Self {
        FlagSet { program: program.into(), flags: Vec::new() }
    }

    pub fn add(&mut self, name: &'static str, value: Value<'a>, usage: &'static str) {
        let default = value.text();
        self.flags.push(Flag { name, usage, value, default });
    }

    /// Reads the arguments after the program's name.
    pub fn parse(mut self, args: &[String]) -> Result<Given, Stop> {
        let mut given = Given::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            let Some(name) = arg.strip_prefix('-').filter(|n| !n.is_empty()) else {
                given.args = std::iter::once(arg).chain(rest).cloned().collect();
                break;
            };
            if name == "-" {
                given.args = rest.cloned().collect();
                break;
            }
            let name = name.strip_prefix('-').unwrap_or(name);
            if name.is_empty() || name.starts_with(['-', '=']) {
                return Err(self.stop(&format!("bad flag syntax: {arg}")));
            }
            let (name, with) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (name, None),
            };
            let Some(flag) = self.flags.iter_mut().find(|f| f.name == name) else {
                if name == "help" || name == "h" {
                    return Err(Stop { text: self.usage(), code: 0 });
                }
                return Err(self.stop(&format!("flag provided but not defined: -{name}")));
            };
            let set = match (&flag.value, with) {
                (Value::Bool(_), None) => flag.value.set("true").map_err(String::from),
                (Value::Bool(_), Some(v)) => flag
                    .value
                    .set(v)
                    .map_err(|e| format!("invalid boolean value {} for -{name}: {e}", quote(v))),
                (_, with) => match with.or_else(|| rest.next().map(String::as_str)) {
                    Some(v) => flag
                        .value
                        .set(v)
                        .map_err(|e| format!("invalid value {} for flag -{name}: {e}", quote(v))),
                    None => Err(format!("flag needs an argument: -{name}")),
                },
            };
            let known = flag.name;
            if let Err(e) = set {
                return Err(self.stop(&e));
            }
            if !given.has(known) {
                given.names.push(known);
            }
        }
        given.names.sort_unstable();
        Ok(given)
    }

    /// The value of a flag as text.
    #[cfg(test)]
    pub(crate) fn text(&self, name: &str) -> String {
        self.flags.iter().find(|f| f.name == name).unwrap().value.text()
    }

    fn stop(&self, problem: &str) -> Stop {
        Stop { text: format!("{problem}\n{}", self.usage()), code: 2 }
    }

    /// The help text: each flag with its description and its default.
    fn usage(&self) -> String {
        let mut out = format!("Usage of {}:\n", self.program);
        let mut flags: Vec<&Flag<'_>> = self.flags.iter().collect();
        flags.sort_by_key(|f| f.name);
        for f in flags {
            let kind = match f.value {
                Value::Bool(_) => "",
                Value::Int(_) => " int",
                Value::Str(_) => " string",
                Value::Dur(_) => " duration",
            };
            let head = format!("  -{}{kind}", f.name);
            let gap = if head.len() <= 4 { "\t" } else { "\n    \t" };
            ignore(write!(out, "{head}{gap}{}", f.usage.replace('\n', "\n    \t")));
            match (&f.value, f.default.as_str()) {
                (_, "" | "0" | "false" | "0s") => {}
                (Value::Str(_), d) => ignore(write!(out, " (default {})", quote(d))),
                (_, d) => ignore(write!(out, " (default {d})")),
            }
            out.push('\n');
        }
        out
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Also 0x1f, 0o17, 017, 0b1 and 1_000.
fn parse_int(s: &str) -> Result<i64, &'static str> {
    let (negative, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let lower = digits.to_ascii_lowercase();
    let prefixed = |p: &str| lower.strip_prefix(p);
    let (base, body, prefix) = if let Some(d) = prefixed("0x") {
        (16, d, true)
    } else if let Some(d) = prefixed("0b") {
        (2, d, true)
    } else if let Some(d) = prefixed("0o") {
        (8, d, true)
    } else if let Some(d) = prefixed("0").filter(|d| !d.is_empty()) {
        (8, d, true)
    } else {
        (10, lower.as_str(), false)
    };
    // An underscore stands between two digits, or after the prefix.
    let mut before = prefix;
    let mut n: u64 = 0;
    let mut over = false;
    for c in body.chars() {
        if c == '_' {
            if !before {
                return Err(PARSE);
            }
            before = false;
            continue;
        }
        let d = c.to_digit(base).ok_or(PARSE)?;
        before = true;
        match n.checked_mul(base.into()).and_then(|n| n.checked_add(d.into())) {
            Some(v) => n = v,
            None => over = true,
        }
    }
    if body.is_empty() || !before {
        return Err(PARSE);
    }
    let n = if negative { 0i128 - i128::from(n) } else { i128::from(n) };
    if over || isize::try_from(n).is_err() {
        return Err(RANGE);
    }
    i64::try_from(n).map_err(|_| RANGE)
}

/// `1h30m`, `1.5s`, `-20ms`.
pub fn parse_duration(s: &str) -> Option<Dur> {
    let (negative, mut rest) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest == "0" {
        return Some(Dur::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let (whole, after) = digits(rest);
        let (fraction, after) = match after.strip_prefix('.') {
            Some(a) => digits(a),
            None => ("", after),
        };
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let end = after.find(|c: char| c == '.' || c.is_ascii_digit()).unwrap_or(after.len());
        let (unit, next) = after.split_at_checked(end)?;
        let unit: u64 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let mut part = whole.checked_mul(unit)?;
        if !fraction.is_empty() {
            // Digits that do not fit any more are dropped.
            let digits = fraction.get(..18).unwrap_or(fraction);
            let scale = 10u128.pow(u32::try_from(digits.len()).ok()?);
            let f = u128::from(digits.parse::<u64>().ok()?).checked_mul(u128::from(unit))?;
            part = part.checked_add(u64::try_from(f.checked_div(scale)?).ok()?)?;
        }
        total = total.checked_add(part).filter(|t| *t <= 1 << 63)?;
        rest = next;
    }
    if negative {
        return Some(Dur(0i64.checked_sub_unsigned(total)?));
    }
    i64::try_from(total).ok().map(Dur)
}

fn digits(s: &str) -> (&str, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s.split_at_checked(end).unwrap_or((s, ""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::clock::MINUTE;

    #[derive(Debug, PartialEq)]
    struct Vars {
        a: bool,
        on: bool,
        n: i64,
        name: String,
        every: Dur,
    }

    fn parse(args: &[&str]) -> (Vars, Result<Given, Stop>) {
        let mut v = Vars { a: false, on: true, n: 0, name: "x \"y\"".into(), every: MINUTE };
        let mut f = FlagSet::new("oxidair");
        f.add("name", Value::Str(&mut v.name), "the name");
        f.add("a", Value::Bool(&mut v.a), "short");
        f.add("on", Value::Bool(&mut v.on), "two\nlines");
        f.add("n", Value::Int(&mut v.n), "number");
        f.add("every", Value::Dur(&mut v.every), "period");
        let args: Vec<String> = args.iter().copied().map(String::from).collect();
        let r = f.parse(&args);
        (v, r)
    }

    #[test]
    fn syntax() {
        let (v, g) =
            parse(&["-a", "--on=0", "-n", "-5", "--name", "-a", "-every=1m30s", "-a=T", "rest", "-a=0"]);
        let g = g.unwrap();
        assert_eq!(v, Vars { a: true, on: false, n: -5, name: "-a".into(), every: Dur::secs(90) });
        assert_eq!(g.names, ["a", "every", "n", "name", "on"]);
        assert_eq!(g.args, ["rest", "-a=0"]);
        // `--` ends the flags, a single `-` is an argument, an empty value is one too
        let (v, g) = parse(&["-name=", "--", "-a"]);
        assert_eq!((v.name.as_str(), v.a, g.unwrap().args), ("", false, vec!["-a".to_string()]));
        assert_eq!(parse(&["-", "-a"]).1.unwrap().args, ["-", "-a"]);
        assert!(!parse(&["-name=x"]).1.unwrap().has("a"));
    }

    #[test]
    fn refused() {
        let usage = "Usage of oxidair:\n  -a\tshort\n  -every duration\n    \tperiod (default 1m0s)\n  \
                     -n int\n    \tnumber\n  -name string\n    \tthe name (default \"x \\\"y\\\"\")\n  \
                     -on\n    \ttwo\n    \tlines (default true)\n";
        for (args, problem) in [
            (&["-b"][..], "flag provided but not defined: -b"),
            (&["-name"], "flag needs an argument: -name"),
            (&["---a"], "bad flag syntax: ---a"),
            (&["-=x"], "bad flag syntax: -=x"),
            (&["-on=yes"], "invalid boolean value \"yes\" for -on: parse error"),
            (&["-n", "x"], "invalid value \"x\" for flag -n: parse error"),
            (
                &["-n=99999999999999999999"],
                "invalid value \"99999999999999999999\" for flag -n: value out of range",
            ),
            (&["-every", "5"], "invalid value \"5\" for flag -every: parse error"),
        ] {
            assert_eq!(parse(args).1.unwrap_err(), Stop { text: format!("{problem}\n{usage}"), code: 2 });
        }
        for help in ["-h", "--help"] {
            assert_eq!(parse(&[help]).1.unwrap_err(), Stop { text: usage.into(), code: 0 });
        }
    }

    #[test]
    fn numbers() {
        for (s, n) in [
            ("0x1F", Ok(31)),
            ("017", Ok(15)),
            ("0b11", Ok(3)),
            ("0o7", Ok(7)),
            ("1_000", Ok(1000)),
            ("0_7", Ok(7)),
            ("+4", Ok(4)),
            ("-0", Ok(0)),
            ("0x", Err(PARSE)),
            ("1__0", Err(PARSE)),
            ("_1", Err(PARSE)),
            ("1_", Err(PARSE)),
            ("08", Err(PARSE)),
            ("", Err(PARSE)),
            ("--1", Err(PARSE)),
        ] {
            assert_eq!(parse_int(s), n, "{s}");
        }
        for (s, d) in [
            ("0", Some(Dur::ZERO)),
            ("1.5s", Some(Dur::millis(1500))),
            (".5s", Some(Dur::millis(500))),
            ("1h2m3s", Some(Dur::secs(3723))),
            ("-20ms", Some(Dur::millis(-20))),
            ("+1us", Some(Dur(1000))),
            ("1µs", Some(Dur(1000))),
            ("3000000h", None),
            ("1", None),
            (".s", None),
            ("s", None),
            ("", None),
            ("-", None),
            ("1x", None),
            ("1s ", None),
        ] {
            assert_eq!(parse_duration(s), d, "{s}");
        }
    }
}
