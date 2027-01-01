// SPDX-License-Identifier: GPL-2.0-or-later

//! Runs on the AP. Only the main loop restores policy. While it may be waiting
//! for an inform, the reader can install the cut-off.

use crate::client::lock;
use crate::guest::{guest_closed_table, GUEST_PORT_RULES, NO_GATEWAY};
use crate::guest_vlan::vlan_local_rules;
use crate::nftwatch_linux::{listen, Gone, Reader, ANY};
use crate::Client;
use base::error::ignore;
use base::log;
use crossbeam_channel::{bounded, never, Receiver, Sender};
use std::sync::{Arc, Mutex};

pub struct NFTWatch {
    shared: Arc<Shared>,
}

/// What the main loop and the reader have in common.
pub(crate) struct Shared {
    ap: Arc<Client>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// the socket that is in use
    socket: Option<Socket>,
    /// numbers the sockets, so that a reader knows whether it is still in use
    last: u64,
    failed: bool,
    names: Vec<String>,
    portal_vlan: bool,
}

struct Socket {
    id: u64,
    /// ends its thread when it is dropped
    _reader: Reader,
    wake: Sender<()>,
    woken: Receiver<()>,
}

impl NFTWatch {
    pub fn new(ap: Arc<Client>) -> NFTWatch {
        NFTWatch { shared: Arc::new(Shared { ap, state: Mutex::default() }) }
    }

    /// Gives the reader a snapshot independent of the main loop. The channel
    /// gets a message when the main loop has to look at its rules.
    pub fn update(&self, names: &[String], portal_vlan: bool, other: bool) -> Receiver<()> {
        let mut s = lock(&self.shared.state);
        (s.names, s.portal_vlan) = (names.to_vec(), portal_vlan);
        if names.is_empty() && !other {
            s.socket = None;
        } else if s.socket.is_none() && !s.failed {
            s.last = s.last.wrapping_add(1);
            match listen(&self.shared, s.last) {
                Ok(reader) => s.connect(reader),
                Err(e) => {
                    s.failed = true;
                    log!("nftables notifications unavailable: {e}");
                }
            }
        }
        s.socket.as_ref().map_or_else(never, |s| s.woken.clone())
    }
}

impl Drop for NFTWatch {
    fn drop(&mut self) {
        // The reader holds the rest of it
        self.update(&[], false, false);
    }
}

impl State {
    fn connect(&mut self, reader: Reader) {
        let (wake, woken) = bounded(1);
        self.socket = Some(Socket { id: self.last, _reader: reader, wake, woken });
    }
}

impl Shared {
    /// The reader of this socket cannot go on.
    pub(crate) fn stopped(&self, id: u64, e: &std::io::Error) {
        let mut s = lock(&self.state);
        if s.socket.as_ref().is_some_and(|s| s.id == id) {
            s.failed = true;
            log!(
                "nftables notifications stopped: {}",
                base::Error::from(std::io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(0)))
            );
        }
    }

    /// Looks at the tables that the reader of this socket heard of.
    pub(crate) fn check(&self, id: u64, gone: &Gone) {
        // Our replacements also delete a table. Only act on a table still
        // missing after the transaction.
        let Ok(out) = self.ap.run("nft list tables") else { return };
        let out = String::from_utf8_lossy(&out);
        let missing = |t: &'static str| {
            (gone.contains(t) || gone.contains(ANY))
                && !out.split('\n').any(|l| l.strip_prefix("table ") == Some(t))
        };
        let s = lock(&self.state);
        let Some(socket) = s.socket.as_ref().filter(|s| s.id == id) else { return };
        let guest = missing("bridge unifi_guest");
        let port = missing("inet unifi_guest_port");
        let vlan = missing("bridge unifi_vlan");
        let protection =
            s.portal_vlan && (missing("inet unifi_guest_vlan") || missing("bridge unifi_guest_vlan"));
        let portal = protection || s.portal_vlan && vlan;
        let wake = !s.names.is_empty() && (guest || port || portal || missing("ip unifi_guest_nat"));
        if wake {
            if guest {
                // Exclusive creation cannot replace a policy the main loop
                // has just loaded. Do not share the main loop's staging file.
                // The line of its own is for nft 1.0.8 (OpenWrt 23.05), which
                // wants the content in a block after it.
                if let Ok(rules) = guest_closed_table(&s.names, NO_GATEWAY) {
                    let rules = format!("create table bridge unifi_guest\n{rules}");
                    ignore(self.ap.run_stdin("nft -f -", rules.as_bytes()));
                }
            }
            if port {
                ignore(self.ap.run_stdin("nft -f -", GUEST_PORT_RULES.as_bytes()));
            }
        }
        if vlan {
            ignore(self.ap.check_vlans(false));
        } else if wake && protection {
            // The rules for the VLAN bridges leave out those of the portal, which
            // had this table. Closed for them as well, until the main loop has
            // loaded both again.
            ignore(self.ap.run_stdin("nft -f -", vlan_local_rules(&[]).as_bytes()));
        }
        if wake {
            // Last: What the main loop loads must not be closed again
            ignore(socket.wake.try_send(()));
        }
        if missing("bridge unifi_mesh_down") {
            ignore(self.ap.run(r"[ ! -x /etc/oxidair/mesh-down.sh ] || { /etc/oxidair/mesh-down.sh guard && : >/var/run/oxidair/mesh-down.recheck; }"));
        }
        if missing("bridge unifi_mesh") {
            ignore(self.ap.run(r"cd /var/run/oxidair && { [ ! -e mesh.guard ] || : >mesh.recheck; }"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nftwatch_linux::idle_reader;

    #[test]
    fn restores_the_cut_off() {
        #[derive(Default)]
        struct Ap {
            tables: String,
            writes: Vec<String>,
        }
        let ap = Arc::new(Mutex::new(Ap::default()));
        let on = ap.clone();
        let client = Client::func(move |cmd, input| {
            let mut ap = on.lock().unwrap();
            if cmd == "nft list tables" {
                return Ok(ap.tables.clone().into_bytes());
            }
            ap.writes.push(cmd.to_string() + &String::from_utf8_lossy(input.unwrap_or_default()));
            Ok(Vec::new())
        });
        let w = NFTWatch::new(Arc::new(client));
        let writes = || ap.lock().unwrap().writes.clone();
        let set = |tables: &str| ap.lock().unwrap().tables = tables.into();
        w.update(&[], false, false);
        assert!(w.shared.state.lock().unwrap().socket.is_none(), "idle watcher");
        // A reader that hears nothing, without a netlink socket
        {
            let mut s = w.shared.state.lock().unwrap();
            assert!(!s.failed);
            s.last = 7;
            s.connect(idle_reader());
        }
        let names = vec!["phy0-ap1".to_string()];
        let wake = w.update(&names, true, true);
        let all = Gone::from([ANY]);
        let check = |gone: &Gone| w.shared.check(7, gone);
        let tables = [
            "bridge unifi_guest",
            "ip unifi_guest_nat",
            "inet unifi_guest_port",
            "bridge unifi_vlan",
            "inet unifi_guest_vlan",
            "bridge unifi_guest_vlan",
            "bridge unifi_mesh",
            "bridge unifi_mesh_down",
        ];
        let without = |gone: &str| {
            let there: Vec<String> = tables
                .iter()
                .filter(|t| **t != gone)
                .map(|t| {
                    format!(
                        "table {t}
"
                    )
                })
                .collect();
            there.concat()
        };
        set(&without(""));
        check(&all);
        assert!(writes().is_empty() && wake.is_empty(), "replaced table triggered recovery");
        set(&without("ip unifi_guest_nat"));
        check(&Gone::from(["ip unifi_guest_nat"]));
        check(&Gone::from(["ip unifi_guest_nat"]));
        assert!(wake.len() == 1 && writes().is_empty(), "expected one wake only");
        wake.recv().unwrap();
        // Without one of these the AP is closed for the VLANs of the portal too
        for name in ["inet unifi_guest_vlan", "bridge unifi_guest_vlan"] {
            set(&without(name));
            check(&Gone::from([name]));
            assert!(wake.try_recv().is_ok(), "{name}: no wake");
            assert_eq!(
                std::mem::take(&mut ap.lock().unwrap().writes),
                ["nft -f -".to_string() + &vlan_local_rules(&[])],
                "{name}"
            );
        }
        // These are the same for all guests: The watcher loads them by itself
        set(&without("inet unifi_guest_port"));
        check(&all);
        assert!(wake.try_recv().is_ok(), "no wake");
        assert_eq!(
            std::mem::take(&mut ap.lock().unwrap().writes),
            ["nft -f -".to_string() + GUEST_PORT_RULES]
        );
        w.update(&names, false, true);
        check(&Gone::from(["bridge unifi_guest_vlan"]));
        assert!(wake.is_empty(), "retired portal table triggered recovery");
        w.update(&names, true, true);
        set(&without("bridge unifi_guest"));
        w.shared.check(6, &all);
        assert!(writes().is_empty(), "the reader of an earlier socket did work");
        check(&all);
        let done = writes();
        assert!(done.len() == 1 && wake.len() == 1, "{done:?}");
        assert!(
            done[0].contains("create table bridge unifi_guest\ntable bridge unifi_guest {")
                && done[0].contains("\"phy0-ap1\"")
                && !done[0].contains("delete table"),
            "{done:?}"
        );
        w.update(&[], false, false);
        check(&all);
        assert!(
            writes().len() == 1 && w.shared.state.lock().unwrap().socket.is_none(),
            "retired reader did work"
        );
    }

    // The kernel's own messages, with the real nft. It changes the rules of the
    // network namespace that it runs in, so it only runs when asked, as root in
    // a container without a network (see guest_vlan_net_tests.rs).
    #[test]
    fn hears_the_kernel() {
        use crate::guest_vlan::guest_vlan_rules;
        use std::os::unix::fs::MetadataExt;
        let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
        if std::env::var("OXIDAIR_GUEST_NETTEST").as_deref() != Ok("1") || !root {
            eprintln!("skipped: needs root in a container without a network");
            return;
        }
        let ap = Arc::new(Client::new(crate::Target { addr: "local".into(), ..Default::default() }));
        let nft = |cmd: &str| base::exec::either(ap.run(&format!("nft {cmd}")));
        let there = || String::from_utf8(nft("list table bridge unifi_guest")).unwrap();
        let names = vec!["phy0-ap1".to_string()];
        let rules = crate::guest::guest_closed(&names, NO_GATEWAY).unwrap();
        ap.run_stdin("nft -f -", rules.as_bytes()).unwrap();
        nft("add table ip unifi_guest_nat");
        let w = NFTWatch::new(ap.clone());
        let wake = w.update(&names, false, false);
        let woken = |ms| wake.recv_timeout(std::time::Duration::from_millis(ms)).is_ok();
        // One transaction that replaces the table is ours
        ap.run_stdin("nft -f -", rules.as_bytes()).unwrap();
        assert!(!woken(700), "a replaced table triggered recovery");
        nft("delete table ip unifi_guest_nat");
        assert!(woken(3000), "a deleted table went unnoticed");
        nft("add table ip unifi_guest_nat");
        nft("delete table bridge unifi_guest");
        assert!(woken(3000), "the deleted guest rules went unnoticed");
        assert!(there().contains("iifname @guest_ifs drop"), "the guests are not cut off:\n{}", there());
        // The protection of the AP on a VLAN of the portal
        let bridges = ["br-uow77".to_string()];
        ap.run_stdin("nft -f -", guest_vlan_rules(&bridges, &[]).0.as_bytes()).unwrap();
        w.update(&names, true, true);
        while woken(700) {}
        let local = || String::from_utf8(nft("list table bridge unifi_vlan")).unwrap();
        assert!(local().contains("chain portal"), "{}", local());
        nft("delete table inet unifi_guest_vlan");
        assert!(woken(3000), "the deleted protection went unnoticed");
        let closed = local();
        assert!(closed.matches("drop").count() == 2 && !closed.contains("br-uow77"), "not closed:\n{closed}");
        // Without guests nobody listens, and the channel is silent
        assert!(w.update(&[], false, false).try_recv().is_err());
        nft("delete table bridge unifi_guest");
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(there(), "", "retired reader did work");
    }
}
