// SPDX-License-Identifier: GPL-2.0-or-later

use base::{bail, err, ignore, text::hex, Dur, Error, Result};
use openwrt::{mesh_serials, other_parent, parse_mesh_bss, pick_parent};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::net::UnixDatagram;

/// "oxidair mesh-parent IFACE scan" makes the wireless uplink look for parents, and
/// returns at once. "oxidair mesh-parent IFACE pick SSID SERIAL..." moves it to
/// the parent that is wanted most, of those it has heard lately, and with look
/// for pick it stays. "other" tries another parent after a path failure.
/// "oxidair mesh-parent IFACE to BSSID" moves it to this one. For the mesh-uplink watcher
/// (crates/openwrt/src/mesh.rs), as OpenWrt has no program that talks to
/// wpa_supplicant. Exit 0: done, and for pick and look: the most wanted parent is
/// the present one. Exit 1: It is not, and nothing better is there. Exit 3: The
/// station moves, and the BSSID that it had is printed. Exit 2: Could not ask.
pub(crate) fn mesh_parent(args: &[String]) -> u8 {
    // the watcher waits for this process
    if std::thread::Builder::new().spawn(end_late).is_err() {
        return 2; // as if there was no answer
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    mesh_parent_at("/var/run/wpa_supplicant", &args, &mut std::io::stdout(), &mut std::io::stderr())
}

#[expect(clippy::exit, reason = "this process does nothing else, and its caller waits for the code")]
fn end_late() {
    std::thread::sleep(Dur::secs(5).std());
    std::process::exit(2)
}

fn mesh_parent_at(dir: &str, args: &[&str], out: &mut dyn Write, errs: &mut dyn Write) -> u8 {
    ask_supplicant(dir, args, out).unwrap_or_else(|e| {
        ignore(writeln!(errs, "mesh-parent: {e}"));
        2
    })
}

fn usage() -> Error {
    err!("usage: oxidair mesh-parent IFACE scan [SSID] | pick|look SSID SERIAL... | other SSID [SERIAL...] | to BSSID")
}

struct Supplicant(UnixDatagram);

impl Supplicant {
    fn ask(&self, command: &str) -> Result<String> {
        let limit = Some(Dur::secs(2).std());
        self.0.set_write_timeout(limit)?;
        self.0.set_read_timeout(limit)?;
        self.0.send(command.as_bytes())?;
        let mut reply = vec![0; 8192];
        let n = self.0.recv(&mut reply)?;
        Ok(String::from_utf8_lossy(reply.get(..n).unwrap_or_default()).into_owned())
    }

    fn tell(&self, command: &str) -> Result<()> {
        let reply = self.ask(command)?;
        if reply != "OK\n" {
            bail!("{}: {}", command.split_whitespace().next().unwrap_or_default(), reply.trim());
        }
        Ok(())
    }

    fn roam(&self, bssid: &str) -> Result<()> {
        // It becomes part of a command
        if !bssid_ok(bssid) {
            bail!("bad BSSID");
        }
        self.tell(&format!("ROAM {bssid}"))
    }
}

/// Six bytes in the spelling that wpa_supplicant uses.
fn bssid_ok(s: &str) -> bool {
    ftrelay::parse_mac(s).is_ok_and(|m| m.to_string() == s)
}

#[derive(Clone, Copy, PartialEq)]
enum Parent {
    Pick,
    Look,
    Other,
}

fn ask_supplicant(dir: &str, args: &[&str], out: &mut dyn Write) -> Result<u8> {
    let [iface, command, rest @ ..] = args else { return Err(usage()) };
    let enough = match *command {
        "to" => rest.len() == 1,
        "pick" | "look" => rest.len() >= 2,
        "other" => !rest.is_empty(),
        _ => true,
    };
    if !enough {
        return Err(usage());
    }
    let c = Supplicant(ftrelay::control(dir, iface)?);
    match (*command, rest) {
        ("scan", []) => c.tell("SCAN").map(|()| 0),
        // A wildcard scan can refresh only the hidden entry for a BSSID.
        ("scan", [ssid]) if (1..=32).contains(&ssid.len()) => {
            c.tell(&format!("SCAN ssid {}", hex(ssid.as_bytes()))).map(|()| 0)
        }
        ("scan", _) => Err(err!("bad scan SSID")),
        ("to", [bssid, ..]) => c.roam(bssid).map(|()| 0),
        ("pick", [ssid, serials @ ..]) => move_parent(&c, Parent::Pick, ssid, serials, out),
        ("look", [ssid, serials @ ..]) => move_parent(&c, Parent::Look, ssid, serials, out),
        ("other", [ssid, serials @ ..]) => move_parent(&c, Parent::Other, ssid, serials, out),
        _ => Err(err!("unknown command")),
    }
}

fn move_parent(c: &Supplicant, how: Parent, ssid: &str, serials: &[&str], out: &mut dyn Write) -> Result<u8> {
    let status = c.ask("STATUS")?;
    let st: BTreeMap<&str, &str> = status.split('\n').map(|l| l.split_once('=').unwrap_or((l, ""))).collect();
    let field = |k: &str| st.get(k).copied().unwrap_or_default();
    let present = field("bssid");
    if field("wpa_state") != "COMPLETED" || field("ssid") != ssid || !bssid_ok(present) {
        bail!("not associated");
    }
    let mut seen = Vec::new();
    // id, bssid, level, age, ie, flags, ssid. One answer has room for one BSS only
    const MASK: &str = " MASK=0x1e83";
    let mut next = "BSS FIRST".to_string();
    for _ in 0..1000 {
        let Some(b) = parse_mesh_bss(&c.ask(&(next + MASK))?) else { break };
        next = format!("BSS NEXT-{}", b.id);
        seen.push(b);
    }
    let serials = mesh_serials(serials);
    let (to, first) = match how {
        Parent::Other => (other_parent(&seen, present, ssid, &serials), false),
        _ => pick_parent(&seen, present, ssid, &serials),
    };
    if to.is_empty() || how == Parent::Look {
        return Ok(u8::from(!first));
    }
    c.roam(&to)?;
    ignore(writeln!(out, "{present}"));
    Ok(3)
}

#[cfg(test)]
#[path = "meshparent_tests.rs"]
mod tests;
