// SPDX-License-Identifier: GPL-2.0-or-later

//! Opt-in test in an isolated Linux container. A veth peer stands in for
//! each phone and for the wireless station.

#[cfg(test)]
mod tests {
    use super::super::MESH_SCRIPT;
    use base::{clock, net::if_index, Dur};
    use netcheck::packet::{Packet, ALL};
    use std::process::Command;

    fn sh(script: &str) -> String {
        let output = Command::new("sh").args(["-c", script]).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{}\n{script}\n{text}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        text.into_owned()
    }

    fn watcher(cmd: &str) {
        let (functions, _) =
            MESH_SCRIPT.split_once("\nMESH_UOW=\n").expect("no end of the functions in mesh.sh");
        let stubs = r#"
ubus() { echo "$*"; }
jsonfilter() { read l; case "$l" in *br-uow*) l=${l##*br-uow}; echo eth0.${l%%\"*} ;; *device\ status) echo eth0 ;; esac; }
uci() { [ -n "$UPLINK" ] || return 1; case "$*" in *.uow_mesh) echo uplink;; *) echo wifi-iface;; esac; }
logger() { echo "$*" >&2; }
last=phy1-sta0
[ -s $H ] && held=$(cat $H)
"#;
        sh(&format!("{functions}{stubs}{cmd}"));
    }

    fn copies(from: &str) -> [usize; 2] {
        const MARKER: &[u8] = b"oxidair mesh test";
        let open = |name: &str| Packet::open(if_index(name).unwrap(), ALL, &[]).unwrap();
        let ends = [open("n-cable"), open("n-mesh")];
        let mut frame = [0; 64];
        frame[..14].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 0x77, 0x88, 0xb5]);
        frame[14..27].copy_from_slice(MARKER);
        let source = open(from);
        source.send(if_index(from).unwrap(), &frame).unwrap();
        let mut counts = [0usize; 2];
        let mut buf = [0; 200];
        let end = clock::now() + Dur::millis(200);
        while clock::now().before(end) {
            let mut idle = true;
            for (port, count) in ends.iter().zip(&mut counts) {
                let Ok((len, outgoing)) = port.recv(&mut buf) else { continue };
                idle = false;
                if !outgoing && buf[..len].windows(MARKER.len()).any(|w| w == MARKER) {
                    *count = count.saturating_add(1);
                }
            }
            if idle {
                clock::sleep(Dur::millis(1));
            }
        }
        counts
    }

    fn want(when: &str, from: &str, cable: usize, mesh: usize) {
        assert_eq!(copies(from), [cable, mesh], "{when}: [cable, mesh] copies");
    }

    // Changes the current network namespace. Set OXIDAIR_MESH_NETTEST=1 only in
    // a disposable OpenWrt container with --network none and NET_ADMIN.
    #[test]
    #[expect(unsafe_code, reason = "check the effective UID before changing the isolated test network")]
    fn mesh_packets() {
        if std::env::var("OXIDAIR_MESH_NETTEST").as_deref() != Ok("1") {
            return;
        }
        // SAFETY: geteuid has no arguments and returns the effective user ID.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        // br-net is the shared upstream network of the switch and parent AP.
        sh(r#"for b in br-net br-lan br-uow20 br-iot; do ip link add $b type bridge; ip link set $b up; done
for p in "eth0 n-cable" "phy1-sta0 n-mesh" "phy0-ap0 phone" "phy0-ap1 phone20" "phy0-ap2 phone-iot"; do
  ip link add ${p% *} type veth; ip link set veth0 name ${p#* }; ip link set ${p% *} up; ip link set ${p#* } up
done
ip link add link eth0 name eth0.20 type vlan id 20; ip link set eth0.20 up
for m in "n-cable br-net" "n-mesh br-net" "eth0 br-lan" "phy0-ap0 br-lan" "eth0.20 br-uow20" "phy0-ap1 br-uow20" "phy0-ap2 br-iot"; do
  ip link set ${m% *} master ${m#* }
done"#);
        want("on the cable, LAN", "phone", 1, 0);
        want("on the cable, VLAN", "phone20", 1, 0);

        // Check that the unguarded bridge really does loop.
        sh("ip link add link phy1-sta0 name uowm20 type vlan id 20; ip link set uowm20 master br-uow20; ip link set uowm20 up");
        let [c, m] = copies("phone20");
        sh("ip link del uowm20");
        assert!(
            c.saturating_add(m) >= 50,
            "no loop with both ports in the bridge ({c} and {m} copies): The test shows nothing"
        );

        watcher("UPLINK=1; hold; carry; ip link set phy1-sta0 master br-lan");
        let bridges = "ls /sys/class/net/br-lan/brif /sys/class/net/br-uow20/brif";
        let ports = sh(bridges);
        assert!(!ports.contains("eth0") && ports.contains("uowm20"), "the bridges have {ports}");
        want("meshing, LAN", "phone", 0, 1);
        want("meshing, VLAN", "phone20", 0, 1);

        // A reload puts the ports back before the next pass of the watcher.
        sh("ip link set eth0 master br-lan; ip link set eth0.20 master br-uow20");
        want("after a network reload, LAN", "phone", 0, 1);
        want("after a network reload, VLAN", "phone20", 0, 1);

        // The guard must let a named port work on a different bridge.
        sh("ip link set eth0 master br-iot");
        want("in another bridge", "phone-iot", 1, 0);
        sh("ip link set eth0 master br-lan");
        watcher("UPLINK=1; hold; carry; :");
        let ports = sh(bridges);
        assert!(!ports.contains("eth0"), "the bridges have {ports}");

        // The uplink is out of the config but Wi-Fi has not settled yet.
        watcher("turn");
        let ports = sh("ls /sys/class/net/br-lan/brif");
        assert!(ports.contains("eth0") && ports.contains("phy1-sta0"), "br-lan has {ports}");
        want("the station blocked, LAN", "phone", 1, 0);
        want("the station blocked, VLAN", "phone20", 1, 0);
        sh("ip link set phy1-sta0 nomaster");
        watcher("release");
        let left = sh("ls /sys/class/net; nft list tables");
        assert!(!left.contains("uowm20") && !left.contains("unifi_mesh"), "left behind:\n{left}");
        want("on the cable again, LAN", "phone", 1, 0);
        want("on the cable again, VLAN", "phone20", 1, 0);
    }
}
