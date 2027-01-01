// SPDX-License-Identifier: GPL-2.0-or-later

use crate::unifi::ReportRow;
use crate::{parent_device, pct};
use base::net::ifname_ok;
use base::{bail, err, json::repair_text, log, quote, text::atoi, Dur, Result, Time};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// One neighbour network seen by a scan. ESS, CCMP and AKMs are explicit
/// evidence for neighbour hints. A zero seen time means the result's time.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bss {
    pub bssid: String,
    pub ssid: String,
    pub freq: i64,
    pub channel: i64,
    pub width: i64,
    pub center_freq: i64,
    pub signal: i64,
    pub age_ms: i64,
    pub security: String,
    pub ess: bool,
    pub ccmp: bool,
    pub akms: Vec<String>,
    pub seen: Time,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChanSurvey {
    pub freq: i64,
    pub noise: i64,
    pub in_use: bool,
    pub active: i64,
    pub busy: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanResult {
    pub band: String,
    pub time: Time,
    pub bss: Vec<Bss>,
    pub spectrum: Vec<SpectrumEntry>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpectrumEntry {
    pub channel: i64,
    pub width: i64,
    pub center_freq: i64,
    pub utilization: i64,
    pub interference: i64,
}

pub const SCAN_IFACE: &str = "uowscan0";

pub(crate) fn first_line(s: &str) -> &str {
    let s = s.trim();
    s.split_once('\n').map_or(s, |(line, _)| line)
}

pub(crate) fn freq_channel(f: i64) -> i64 {
    match f {
        2484 => 14,
        2412..2484 => f.saturating_sub(2407) / 5,
        5000..5900 => f.saturating_sub(5000) / 5,
        _ => 0,
    }
}

pub(crate) fn channel_freq(ch: i64, reference: i64) -> i64 {
    if reference < 3000 && ch == 14 {
        return 2484;
    }
    ch.wrapping_mul(5).wrapping_add(if reference < 3000 { 2407 } else { 5000 })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Stepped,
    Spare,
}

impl crate::Client {
    /// A single full-band scan on ath10k gave each channel too little dwell
    /// time. Scan in steps, returning the radio to clients between them.
    pub fn scan(&self, iface: &str, per_step: i64) -> Result<(Vec<Bss>, Vec<ChanSurvey>)> {
        if !ifname_ok(iface) {
            bail!("scan: bad interface {}", quote(iface));
        }
        let n = if (1..=8).contains(&per_step) { per_step } else { 4 };
        let cmd = format!("IF={iface}\nN={n}\n{SCAN_STEPS}");
        self.read_scan(iface, &cmd, ScanMode::Stepped)
    }

    /// The listen-only interface on a spare radio is hidden by the collector.
    pub fn ensure_scan_iface(&self) -> bool {
        self.run(&format!("IF={SCAN_IFACE}\n{ENSURE}")).is_ok_and(|out| out.trim_ascii() == b"ok")
    }

    pub fn scan_spare(&self) -> Result<(Vec<Bss>, Vec<ChanSurvey>)> {
        let cmd = format!("iw dev {SCAN_IFACE} survey dump; echo @@SCAN@@; iw dev {SCAN_IFACE} scan || {{ sleep 2; iw dev {SCAN_IFACE} scan; }}; echo @@SURVEY@@; iw dev {SCAN_IFACE} survey dump");
        self.read_scan(SCAN_IFACE, &cmd, ScanMode::Spare)
    }

    fn read_scan(&self, iface: &str, cmd: &str, mode: ScanMode) -> Result<(Vec<Bss>, Vec<ChanSurvey>)> {
        let out = self
            .run(cmd)
            .map_err(|f| err!("scan {iface}: {} ({})", f.err, first_line(&repair_text(&f.out))))?;
        let text = repair_text(&out);
        let Some((before, (scan, after))) = text
            .split_once("@@SCAN@@")
            .and_then(|(before, rest)| rest.split_once("@@SURVEY@@").map(|pair| (before, pair)))
        else {
            bail!("scan {iface}: unexpected output");
        };
        if mode == ScanMode::Stepped {
            // A busy radio can fail every step. This is not an empty band.
            if let Some((failed, steps)) = scan_steps(scan).filter(|&(failed, _)| failed > 0) {
                if failed == steps {
                    bail!("scan {iface}: Every one of the {steps} steps failed (is the radio busy?)");
                }
                log!("scan {iface}: {failed} of {steps} steps failed, their channels are missing from this scan");
            }
        }
        let bss = if mode == ScanMode::Stepped {
            // Each step prints the entire cache. Keep only the newest copy
            // of each BSS in first-seen order as the kernel ages entries out.
            let mut rows: Vec<Bss> = Vec::new();
            let mut idx = BTreeMap::<String, usize>::new();
            scan_entries(scan, |b| {
                if let Some(old) = idx.get(&b.bssid).and_then(|&i| rows.get_mut(i)) {
                    *old = b;
                } else {
                    idx.insert(b.bssid.clone(), rows.len());
                    rows.push(b);
                }
            });
            rows
        } else {
            parse_scan(scan)
        };
        Ok((bss, survey_delta(&parse_survey(before), &parse_survey(after))))
    }
}

fn scan_steps(out: &str) -> Option<(i64, i64)> {
    let (_, rest) = out.split_once("@@STEPS ")?;
    let (counts, _) = rest.split_once("@@")?;
    let mut nums = counts.split_whitespace();
    let failed = nums.next()?.parse().ok()?;
    let steps = nums.next()?.parse().ok()?;
    (nums.next().is_none() && counts.trim_end() == counts && steps > 0 && (0..=steps).contains(&failed))
        .then_some((failed, steps))
}

#[derive(Default, PartialEq, Eq)]
enum Section {
    #[default]
    Other,
    Rsn,
    Wpa,
    Ht,
    Vht,
}

#[derive(Default)]
struct Entry<'a> {
    b: Bss,
    privacy: bool,
    protected: bool,
    eap: bool,
    ht_sec: &'a str,
    vht_width: i64,
    vht_seg: i64,
    wide: bool,
    section: Section,
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "iw frequencies are truncated to whole MHz and rounded signals to whole dBm"
)]
fn scan_integer(n: f64) -> i64 {
    if n.is_finite() && n < 2.0_f64.powi(63) {
        n as i64
    } else {
        i64::MIN
    }
}

impl<'a> Entry<'a> {
    fn line(&mut self, line: &'a str) {
        let t = line.trim();
        if !line.starts_with("\t\t") && !t.starts_with('*') {
            self.section = Section::Other;
        }
        let b = &mut self.b;
        if let Some(v) = t.strip_prefix("freq:") {
            b.freq = scan_integer(scan_value(v).parse::<f64>().unwrap_or_default());
        } else if let Some(v) = t.strip_prefix("signal:") {
            b.signal = scan_integer(scan_value(v).parse::<f64>().unwrap_or_default().round());
        } else if let Some(v) = t.strip_prefix("last seen:").filter(|v| v.ends_with("ms ago")) {
            b.age_ms = atoi(scan_value(v));
        } else if let Some(v) = t.strip_prefix("SSID:") {
            b.ssid = unescape_ssid(v.strip_prefix(' ').unwrap_or(v));
            if b.ssid.trim_matches('\0').is_empty() {
                b.ssid.clear();
            }
        } else if t.starts_with("capability:") {
            // Small iw builds may only print the numeric privacy bit.
            self.privacy = t.contains("Privacy")
                || t.split_once("(0x").is_some_and(|(_, hex)| {
                    !u16::from_str_radix(hex.strip_suffix(')').unwrap_or(hex), 16)
                        .is_ok_and(|bits| bits & 0x10 == 0)
                });
            b.ess = t.split_whitespace().any(|w| w == "ESS");
        } else if t.starts_with("RSN:") {
            self.protected = true;
            self.section = Section::Rsn;
        } else if t.starts_with("WPA:") {
            self.protected = true;
            self.section = Section::Wpa;
        } else if t.starts_with("HT operation:") {
            self.section = Section::Ht;
        } else if t.starts_with("VHT operation:") {
            self.section = Section::Vht;
        } else if t.starts_with("HE Operation:") || t.starts_with("HE operation:") {
            self.section = Section::Other;
        } else if self.section == Section::Rsn && t.starts_with("* Pairwise ciphers:") {
            b.ccmp = t.split_whitespace().any(|w| w == "CCMP");
        } else if let Some(v) = t
            .strip_prefix("* Authentication suites:")
            .filter(|_| matches!(self.section, Section::Rsn | Section::Wpa))
        {
            if self.section == Section::Rsn {
                b.akms = v.split_whitespace().map(str::to_owned).collect();
            }
            self.eap |= t.contains("802.1X");
        } else if self.section == Section::Ht {
            if let Some(v) = t.strip_prefix("* secondary channel offset:") {
                self.ht_sec = v.trim();
            }
        } else if self.section == Section::Vht {
            if let Some(v) = t.strip_prefix("* channel width:") {
                self.vht_width = atoi(scan_value(v));
            } else if let Some(v) = t.strip_prefix("* center freq segment 1:") {
                self.vht_seg = atoi(v.trim());
            } else if let Some(v) = t.strip_prefix("* center freq segment 2:") {
                let seg = atoi(v.trim());
                if seg > 0 && self.vht_width >= 1 && seg.abs_diff(self.vht_seg) == 8 {
                    self.vht_seg = seg;
                    self.wide = true; // 160 MHz uses segment 2 as its centre
                }
            }
        }
    }

    fn finish(self) -> Bss {
        let mut b = self.b;
        b.security = match (self.protected, self.eap, self.privacy) {
            (true, true, _) => "wpaeap",
            (true, false, _) => "wpapsk",
            (_, _, true) => "wep",
            _ => "open",
        }
        .into();
        b.channel = freq_channel(b.freq);
        (b.width, b.center_freq) = match self.ht_sec {
            "above" => (40, b.freq.wrapping_add(10)),
            "below" => (40, b.freq.wrapping_sub(10)),
            _ => (20, b.freq),
        };
        if self.vht_width >= 1 && self.vht_seg > 0 {
            b.width = 80;
            b.center_freq = channel_freq(self.vht_seg, b.freq);
        }
        if self.wide {
            b.width = 160;
        }
        b
    }
}

fn scan_value(value: &str) -> &str {
    value.trim().split(' ').next().unwrap_or_default()
}

fn scan_entries(out: &str, mut emit: impl FnMut(Bss)) {
    let mut entry = None::<Entry<'_>>;
    for line in out.lines().take_while(|l| l.len() < 1024 * 1024) {
        if let Some(mac) = line.strip_prefix("BSS ") {
            if let Some(e) = entry.take() {
                emit(e.finish());
            }
            let bssid = mac.split_once(['(', ' ']).filter(|(s, _)| !s.is_empty()).map_or(mac, |(s, _)| s);
            entry = Some(Entry {
                b: Bss { bssid: bssid.to_lowercase(), age_ms: -1, ..Default::default() },
                ..Default::default()
            });
        } else if let Some(e) = &mut entry {
            e.line(line);
        }
    }
    if let Some(e) = entry {
        emit(e.finish());
    }
}

pub fn parse_scan(out: &str) -> Vec<Bss> {
    let mut rows = Vec::new();
    scan_entries(out, |b| rows.push(b));
    rows
}

// iw escapes arbitrary SSID bytes, including spaces and backslashes.
fn unescape_ssid(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        if c == b'\\' {
            match rest {
                [b'x', hi, lo, more @ ..] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() => {
                    let hex = |c: u8| {
                        u8::try_from(char::from(c).to_digit(16).unwrap_or_default()).unwrap_or_default()
                    };
                    bytes.push((hex(*hi) << 4) | hex(*lo));
                    rest = more;
                    continue;
                }
                [ch @ (b' ' | b'\\'), more @ ..] => {
                    bytes.push(*ch);
                    rest = more;
                    continue;
                }
                _ => (),
            }
        }
        bytes.push(c);
    }
    // Replace each invalid byte separately.
    String::from_utf8(bytes).unwrap_or_else(|e| repair_text(e.as_bytes()).into_owned())
}

pub fn parse_survey(out: &str) -> Vec<ChanSurvey> {
    let mut rows = Vec::new();
    for line in out.lines().map(str::trim) {
        if line.starts_with("Survey data from") {
            rows.push(ChanSurvey::default());
            continue;
        }
        let Some(c) = rows.last_mut() else { continue };
        let Some((key, value)) = line.split_once(':') else { continue };
        let n = value.split_whitespace().next().map(atoi);
        match key {
            "frequency" => {
                if let Some(n) = n {
                    c.freq = n;
                }
                c.in_use = value.contains("[in use]");
            }
            "noise" => {
                if let Some(n) = n {
                    c.noise = n;
                }
            }
            "channel active time" => c.active = n.unwrap_or_default(),
            "channel busy time" => c.busy = n.unwrap_or_default(),
            _ => (),
        }
    }
    rows
}

/// The current channel counts since boot. A driver may give cumulative
/// counters or only its last dwell off-channel. Either gives a usable ratio.
pub fn survey_delta(before: &[ChanSurvey], after: &[ChanSurvey]) -> Vec<ChanSurvey> {
    let old: BTreeMap<_, _> = before.iter().map(|c| (c.freq, c)).collect();
    after
        .iter()
        .copied()
        .filter_map(|mut c| {
            if let Some(o) = old.get(&c.freq).filter(|o| c.in_use && c.active > o.active && c.busy >= o.busy)
            {
                c.active = c.active.wrapping_sub(o.active);
                c.busy = c.busy.wrapping_sub(o.busy);
            }
            (c.active > 0).then_some(c)
        })
        .collect()
}

const SCAN_STEPS: &str = r###"phy=$(cat /sys/class/net/$IF/phy80211/name) || exit 1
iw dev $IF survey dump; echo @@SCAN@@
set -- $(iw phy $phy info | awk '/^[ \t]+\* [0-9]+(\.[0-9]+)? MHz/ && !/disabled/ {print int($2)}')
t=0; f=0
while [ $# -gt 0 ]; do
	chunk="$1"; shift
	i=1; while [ $i -lt $N ] && [ $# -gt 0 ]; do chunk="$chunk $1"; shift; i=$((i+1)); done
	t=$((t+1))
	iw dev $IF scan freq $chunk ap-force 2>/dev/null || { sleep 1; iw dev $IF scan freq $chunk ap-force 2>/dev/null; } || f=$((f+1))
	sleep 0.3 2>/dev/null || sleep 1
done
echo; echo "@@STEPS $f $t@@"
echo @@SURVEY@@; iw dev $IF survey dump"###;

const ENSURE: &str = r###"if [ -e /sys/class/net/$IF ]; then ip link set $IF up 2>/dev/null; echo ok; exit 0; fi
used=" $(cat /sys/class/net/*/phy80211/name 2>/dev/null | tr '\n' ' ')"
for d in /sys/class/ieee80211/*; do
	p=$(basename $d)
	case "$used" in *" $p "*) continue;; esac
	iw phy $p interface add $IF type managed 2>/dev/null && ip link set $IF up 2>/dev/null && { echo ok; exit 0; }
done
echo none"###;

/// Include wide channels only when all their constituent channels were seen.
pub fn spectrum(sv: &[ChanSurvey], band: &str) -> Vec<SpectrumEntry> {
    let mut channels = BTreeMap::new();
    for &c in sv {
        let ch = freq_channel(c.freq);
        if ch <= 0 || c.active <= 0 || band == "ng" && c.freq > 2500 || band == "na" && c.freq < 4900 {
            continue;
        }
        channels.insert(ch, c);
    }
    // ath10k reports zero noise off channel. Substitute the current channel's
    // floor when possible, otherwise use a typical -95 dBm.
    let floor = channels.values().rev().find(|c| c.in_use && c.noise < 0).map_or(-95, |c| c.noise);
    let mut rows = Vec::new();
    for (&channel, c) in &mut channels {
        if c.noise >= 0 {
            c.noise = floor;
        }
        rows.push(SpectrumEntry {
            channel,
            width: 20,
            center_freq: c.freq,
            utilization: pct(c.busy, c.active),
            interference: c.noise,
        });
    }
    if band != "na" {
        return rows;
    }
    let mut block = |width: i64, first: i64| {
        let (mut busy, mut active, mut interference) = (0i64, 0i64, -200);
        for i in 0..width / 20 {
            let Some(c) = channels.get(&first.saturating_add(i.saturating_mul(4))) else { return };
            busy = busy.wrapping_add(c.busy);
            active = active.wrapping_add(c.active);
            interference = interference.max(c.noise);
        }
        rows.push(SpectrumEntry {
            channel: first,
            width,
            center_freq: channel_freq(first, 5000).saturating_add(width.saturating_sub(20) / 2),
            utilization: pct(busy, active),
            interference,
        });
    };
    for first in [36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165, 173] {
        block(40, first);
    }
    for first in [36, 52, 100, 116, 132, 149, 165] {
        block(80, first);
    }
    rows
}

/// Suppress unrecognized BSSIDs on our own SSIDs. Reporting them would
/// raise rogue AP alarms for other APs on the same site.
pub fn scan_table(
    r: &ScanResult,
    now: Time,
    own: &BTreeSet<String>,
    site: &BTreeSet<String>,
    neigh: &BTreeMap<String, String>,
) -> Value {
    let mut rows = vec![];
    for b in &r.bss {
        if own.contains(&b.bssid) || b.freq == 0 {
            continue;
        }
        let dev = parent_device(&b.bssid, neigh);
        if dev.is_empty() && !b.ssid.is_empty() && site.contains(&b.ssid) {
            continue;
        }
        let seen = if b.seen.is_zero() { r.time } else { b.seen };
        let age = now.since(seen).as_secs().max(0).saturating_add(b.age_ms.max(0) / 1000);
        let mut row = json!({
            "bssid":b.bssid,"essid":b.ssid,"channel":b.channel,"bw":b.width,"freq":b.freq,
            "center_freq":b.center_freq,"rssi":b.signal.wrapping_add(95).max(0),"signal":b.signal,
            "security":b.security,"age":age,"band":r.band,"is_unifi":!dev.is_empty(),"is_adhoc":false
        });
        if !dev.is_empty() {
            row.put("serialno", dev.into());
        }
        rows.push(row);
    }
    if rows.is_empty() {
        Value::Null
    } else {
        Value::Array(rows)
    }
}

pub fn spectrum_rows(sp: &[SpectrumEntry]) -> Value {
    Value::Array(
        sp.iter()
            .map(|e| {
                json!({
                    "channel":e.channel,"width":e.width,"center_freq":e.center_freq,
                    "utilization":e.utilization,"interference":e.interference
                })
            })
            .collect(),
    )
}

pub fn split_bands(bss: &[Bss], sv: &[ChanSurvey], now: Time) -> BTreeMap<String, ScanResult> {
    let mut res = BTreeMap::new();
    for band in ["ng", "na"] {
        let bss: Vec<_> = bss
            .iter()
            .filter(|b| (b.freq < 3000) == (band == "ng") && b.freq > 0 && b.freq < 5900)
            .cloned()
            .collect();
        let spectrum = spectrum(sv, band);
        if !bss.is_empty() || !spectrum.is_empty() {
            res.insert(band.into(), ScanResult { band: band.into(), time: now, bss, spectrum });
        }
    }
    res
}

/// A short dwell can miss BSSes. Carry them forward without resetting
/// their ages. The controller lists only young rows, 802.11k uses them all.
pub fn keep_seen(old: &ScanResult, mut cur: ScanResult, keep: Dur) -> ScanResult {
    let mut have = BTreeSet::new();
    for b in &mut cur.bss {
        if b.seen.is_zero() {
            b.seen = cur.time;
        }
        have.insert(b.bssid.as_str());
    }
    let missing: Vec<_> = old
        .bss
        .iter()
        .filter_map(|b| {
            let seen = if b.seen.is_zero() { old.time } else { b.seen };
            (!have.contains(b.bssid.as_str()) && cur.time.since(seen) < keep)
                .then(|| Bss { seen, ..b.clone() })
        })
        .collect();
    cur.bss.extend(missing);
    cur
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
