// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{client::sh_quote, Client};
use base::{bail, Result};

// The guard. The names are fixed, so it can be loaded before there is a child,
// or a daemon.
macro_rules! down_rules {
    () => { r###"table bridge unifi_mesh_down
delete table bridge unifi_mesh_down
table bridge unifi_mesh_down {
	set open { type ifname; }
	set own { type ether_addr; }
	set looped { type ifname; flags dynamic,timeout; timeout 1m; }
	set flood { type ifname; flags dynamic,timeout; timeout 1m; }
	chain child {
		ether type 0x888e accept
		iifname != @open drop
		ether saddr @own update @looped { iifname } drop
		meta pkttype broadcast update @flood { iifname limit rate over 500/second burst 1000 packets } update @looped { iifname } drop
		iifname @looped drop
	}
	chain in { type filter hook prerouting priority -350; policy accept;
		iifname "uowmesh0*" jump child
		iifname "uowd*" jump child
	}
	chain out { type filter hook postrouting priority 350; policy accept;
		ether type 0x888e accept
		oifname "uowmesh0*" oifname != @open drop
		oifname "uowd*" oifname != @open drop
		oifname @looped drop
	}
}
"### };
}

// The script that serves mesh children (docs/internals.md, "Serving mesh
// children"): Other APs that uplink to this one over the VAP uowmesh0. hostapd
// makes an interface uowmesh0.sta<N> for each, and netifd puts it into br-lan.
// It carries the child's LAN and, with an 802.1Q tag, its VLANs.
//
// Two things must never happen: A child behind an AP that has no cable to the
// network itself, and a circle of bridges. So
//   - hostapd takes children only while a cable is this AP's uplink, and none
//     before this AP becomes a child itself (mesh.sh runs "mesh-down.sh off"
//     first). Its allow list is empty and on by default (macfilter in UCI). The
//     watcher switches it off and on. With it hostapd ignores probes too, so a
//     child does not find the hidden network. The interface is never set down and
//     up: hostapd does not start the VAP again afterwards, and the kernel does
//     not keep its group key;
//   - a table in the kernel lets no frame of a child through that the watcher
//     has not opened, so nothing passes when the watcher does not run yet;
//   - a frame from the child with the MAC of the gateway or of this AP has come
//     around by another path (the child has a cable too). The table then shuts
//     that child's interface for a minute, again with each such frame. The
//     watcher sends a broadcast out of the cable every now and then, so that
//     there is one. More broadcasts than any network has shut it as well: That
//     ends a storm that starts with a frame of somebody else within a second.
//
// Words: "guard" loads the table if it is not there, "off" shuts everything at
// once, no word is the watcher.
const MESH_DOWN_SCRIPT: &str = concat!(
    r###"#!/bin/sh
A=uowmesh0
T=unifi_mesh_down
N=/sys/class/net
R=/var/run/oxidair
OFF=$R/mesh-down.off
UOW=/usr/bin/oxidair
say() { logger -t unifi-mesh "$1"; }
# load: The table, with nobody let in
load() {
	nft -f - <<'NFT'
"###,
    down_rules!(),
    r###"NFT
}
guarded() { nft list set bridge $T open >/dev/null 2>&1; }
# take 0|1: hostapd takes every child, or none. It answers OK
take() { [ "$(hostapd_cli -i $A set macaddr_acl $((1 - $1)) 2>/dev/null | tail -n 1)" = OK ]; }
part() { hostapd_cli -i $A deauthenticate ff:ff:ff:ff:ff:ff >/dev/null 2>&1; }
case "$1" in
guard)
	guarded || load
	exit ;;
off)
	mkdir -p $R && chmod 700 $R && : > $OFF
	! guarded || nft flush set bridge $T open
	# Nothing passes any more, so nobody has to wait for hostapd
	[ ! -d $N/$A ] || { take 0; part; } </dev/null >/dev/null 2>&1 &
	exit 0 ;;
esac
# opened: What the table lets in now, "?" when that is not known
opened='?'
air='?'  # whether hostapd takes children: 1, 0, ? when that is not known
shut() {
	[ -z "$opened" ] || { load && opened=; }
	[ $air = 0 ] || [ ! -d $N/$A ] || { take 0 && part && air=0; }
}
# cables: The wired ports of br-lan that have link, in c
cables() {
	c=
	for p in $N/br-lan/brif/*; do
		p=${p##*/}
		[ -e "$N/$p" ] && [ ! -e "$N/$p/phy80211" ] || continue
		# the fast roaming relay's own port, and the VLANs of a mesh link
		case "$p" in uowft*|uowfp*|uowd*|uowm*) continue ;; esac
		l=
		read l 2>/dev/null < $N/$p/carrier
		[ "$l" = 1 ] && c="${c:+$c }$p"
	done
	[ -n "$c" ]
}
# tagged: The cable's ports in the bridges of the VLANs, in e
tagged() {
	e=
	for p in $N/br-uow[0-9]*/brif/*; do
		p=${p##*/}
		[ -e "$N/$p" ] && [ ! -e "$N/$p/phy80211" ] || continue
		case "$p" in uow*) continue ;; esac
		e="${e:+$e }$p"
	done
}
gw() { ip route show default 2>/dev/null | while read a b d e; do [ "$b" = via ] && { echo "$d"; break; }; done; }
# arp: The gateway's MAC in h, if it has answered
arp() {
	h=
	while read a t f m x; do
		[ "$a" = "$g" ] && [ "$f" = 0x2 ] && h=$m
	done < /proc/net/arp
	[ -n "$h" ]
}
# look: ok=1 while a cable is the uplink: One has link, this AP is no mesh child,
# and the gateway answers. A gateway that filters pings counts when the kernel
# has its MAC. An AP without a default gateway cannot ask: A cable is enough.
# Four looks without an answer (about 25 s) are one too many: That is before
# mesh.sh gives up on the cable.
ok=0
miss=0
tick=0
look() {
	if ! cables || [ "$(uci -q get wireless.unifi_mesh)" = wifi-iface ] || [ -e $N/br-oxmgmt ]; then
		ok=0 miss=0 tick=0
		return
	fi
	[ $tick -gt 0 ] && { tick=$((tick - 1)); return; }
	tick=4
	g=$(gw)
	h=
	if [ -z "$g" ]; then
		ok=1 miss=0
	elif ping -c 1 -W 1 "$g" >/dev/null 2>&1 || arp; then
		arp
		ok=1 miss=0
	else
		miss=$((miss + 1))
		[ $miss -ge 4 ] && ok=0
	fi
}
digits() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; }
# children: The children's interfaces, and one more for each VLAN bridge of this
# AP, in k. Tagged frames of a VLAN that has no bridge here pass through br-lan.
children() {
	k=
	n=0
	for s in $N/$A.sta*; do
		i=${s##*.sta}
		digits "$i" && [ -d "$s" ] || continue
		n=$((n + 1))
		k="$k ${s##*/}"
		for b in $N/br-uow[0-9]*; do
			v=${b##*/br-uow}
			digits "$v" && [ -d "$b/brif" ] || continue
			d=uowd${i}v$v
			[ -d $N/$d ] || ip link add link "${s##*/}" name $d type vlan id $v
			[ -e $b/brif/$d ] || { ip link set $d master br-uow$v && ip link set $d up; }
			[ -e $b/brif/$d ] && k="$k $d"
		done
	done
	# those of a VLAN that is gone would swallow its frames
	for d in $N/uowd*v*; do
		[ -d "$d" ] && [ ! -d "$N/br-uow${d##*v}" ] && ip link del ${d##*/}
	done
}
# list ITEM...: As nft wants them
list() {
	o=
	for x in $*; do o="${o:+$o, }$x"; done
	echo "$o"
}
serve() {
	children
	tagged
	m=$h
	for p in br-lan $c $e; do
		x=
		read x 2>/dev/null < $N/$p/address
		[ -n "$x" ] && m="$m $x"
	done
	if [ "$k|$m" != "$opened" ]; then
		q=
		for x in $A $k; do q="$q \"$x\""; done
		# The table can be gone (nft flush ruleset)
		guarded || load
		if ! nft -f - <<NFT
flush set bridge $T open
flush set bridge $T own
add element bridge $T own { $(list $m) }
add element bridge $T open { $(list $q) }
NFT
		then
			opened='?'
			shut
			return 1
		fi
		opened="$k|$m"
	fi
	# Asked again with each look: After a restart of the Wi-Fi it takes none
	[ $air = 1 ] && [ $tick != 4 ] && return
	air='?'
	take 1 && air=1
}
# around: Is a child on this network by another path as well? The broadcast is
# an ARP request that leaves by the cables only: For the gateway, and in the VLANs
# for an address that nobody has (RFC 5737), as nobody there is to learn another.
around() {
	if [ -x $UOW ]; then
		[ -z "$e" ] || $UOW wire-probe 192.0.2.1 1 $e </dev/null >/dev/null 2>&1 &
		$UOW wire-probe "${g:-192.0.2.1}" 1 $c >/dev/null 2>&1
	fi
	case "$(nft list set bridge $T looped 2>/dev/null)" in
	*elements*)
		[ $loop = 0 ] && say "a mesh child has another path to this network (a cable?): Its wireless port is shut until that ends"
		loop=1 ;;
	*) loop=0 ;;
	esac
}
trap 'shut; exit 0' TERM INT
state=
loop=0
seen=
fresh=0  # looks left of the close watch on a new child
beat=0
load || say "the rules for mesh children did not load (is kmod-nft-bridge there?)"
while :; do
	[ -e $R/mesh-down.recheck ] && { rm -f $R/mesh-down.recheck; opened='?'; }
	[ -e $OFF ] && { rm -f $OFF; opened='?' air='?' ok=0 miss=0 tick=0; }
	if [ ! -d $N/$A ]; then
		# not configured, or the Wi-Fi restarts
		[ -z "$opened" ] || { load && opened=; }
		state= seen= air='?'
		sleep 1
		continue
	fi
	look
	now=off
	if [ $ok = 1 ]; then serve && now=on; else shut; fi
	if [ $now != "$state" ]; then
		[ $now = on ] && say "other APs can uplink to this one"
		[ $now = off ] && say "no other AP can uplink to this one$([ $ok = 1 ] || echo ": No cable is its uplink")"
		state=$now
	fi
	if [ $now = on ] && [ $n -gt 0 ]; then
		[ "$k" = "$seen" ] || { seen=$k; fresh=10; }
		beat=$((beat + 1))
		if [ $fresh -gt 0 ] || [ $beat -ge 10 ]; then
			[ $fresh -gt 0 ] && fresh=$((fresh - 1))
			beat=0
			guarded || opened='?'
			around
		fi
	else
		seen=
	fi
	sleep 1
done
"###,
);

// Reads the script on stdin. A watcher that runs an older one is ended, and
// procd starts it again with the new one.
const GUARD_MESH_DOWN: &str = r###"set -e
umask 077
mkdir -p /etc/oxidair
f=/etc/oxidair/mesh-down.sh
cat > $f.new
chmod 700 $f.new
if cmp -s $f.new $f; then
	rm -f $f.new
else
	fsync $f.new 2>/dev/null || sync
	mv $f.new $f
	pid=$(ubus call service list '{"name":"oxidair"}' 2>/dev/null | jsonfilter -e '@[*].instances.meshdown.pid' 2>/dev/null) || pid=
	case "$pid" in ''|*[!0-9]*) ;; *) kill "$pid" 2>/dev/null || true ;; esac
fi
$f guard"###;

// procd starts the instance only if the script is there when the service starts.
const WATCH_MESH_DOWN: &str = r###"[ "$(ubus call service list '{"name":"oxidair"}' | jsonfilter -e '@[*].instances.meshdown.running')" = true ] || /etc/init.d/oxidair reload"###;

// For when the VAP is out of the config. The table stays for as long as the VAP
// is there: Without a watcher it keeps the children out.
const REMOVE_MESH_DOWN: &str = r###"[ -e /etc/oxidair/mesh-down.sh ] || exit 0
[ "$(uci -q get wireless.unifi_meshdown)" != wifi-iface ] && [ ! -e /sys/class/net/uowmesh0 ] || exit 0
rm -f /etc/oxidair/mesh-down.sh /var/run/oxidair/mesh-down.off
nft delete table bridge unifi_mesh_down 2>/dev/null
true"###;

pub(crate) const MESH_DOWN_OWNED: &str = r###"[ "$(uci -q get wireless.unifi_meshdown)" = wifi-iface ] || exit 0
	case "$(uci -q get wireless.unifi_meshdown.uow_mesh)" in
		downlink) ;;
		'') [ "$(uci -q get wireless.unifi_meshdown.mode)" = ap ] &&
			[ "$(uci -q get wireless.unifi_meshdown.ifname)" = uowmesh0 ] || exit 0 ;;
		*) exit 0 ;;
	esac
echo wifi-iface"###;

impl Client {
    /// Install the watcher and its guard before applying the VAP.
    pub fn guard_mesh_down(&self) -> Result<()> {
        if let Err(f) =
            self.run_stdin(&format!("sh -c {}", sh_quote(GUARD_MESH_DOWN)), MESH_DOWN_SCRIPT.as_bytes())
        {
            bail!("mesh children: {f} ({})", String::from_utf8_lossy(&f.out).trim());
        }
        Ok(())
    }

    pub fn sync_mesh_down(&self, on: bool) -> Result<()> {
        let cmd = if on {
            let out = self.run(MESH_DOWN_OWNED).map_err(|f| f.err.context("mesh children"))?;
            if String::from_utf8_lossy(&out).trim() != "wifi-iface" {
                return Ok(());
            }
            self.guard_mesh_down()?;
            WATCH_MESH_DOWN
        } else {
            REMOVE_MESH_DOWN
        };
        if let Err(f) = self.run(cmd) {
            bail!("mesh children: {f} ({})", String::from_utf8_lossy(&f.out).trim());
        }
        Ok(())
    }
}

use crate::{FDBEntry, MeshChild, Radio, SecMap, Station};
use serde_json::{json, Value};
use translate::MESH_DOWN_IFNAME;

fn bridge_port(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (radix, digits) = match s.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, s.get(2..)?),
        [b'0', b'o' | b'O', ..] => (8, s.get(2..)?),
        [b'0', b'b' | b'B', ..] => (2, s.get(2..)?),
        [b'0', ..] => (8, s),
        _ => (10, s),
    };
    // A single underscore may stand between digits or after an explicit prefix,
    // never a sign.
    if digits.ends_with('_') || digits.contains("__") || (digits.starts_with('_') && s.len() == digits.len())
    {
        return None;
    }
    let plain;
    let digits = if digits.contains('_') {
        plain = digits.replace('_', "");
        plain.as_str()
    } else {
        digits
    };
    if digits.starts_with('+') {
        return None;
    }
    u16::from_str_radix(digits, radix).ok().filter(|n| *n > 0).map(i64::from)
}

fn child_capabilities(raw: &str) -> std::collections::BTreeMap<String, (bool, bool, bool)> {
    let mut clients = std::collections::BTreeMap::new();
    for field in base::json::object(&base::json::repair(raw.as_bytes()), "hostapd").unwrap_or_default() {
        if !field.is("clients") {
            continue;
        }
        if field.raw == "null" {
            clients.clear();
        }
        for client in field.object().unwrap_or_default() {
            let (mut ht, mut vht, mut he) = (false, false, false);
            for f in client.object().unwrap_or_default() {
                let flag = if f.is("ht") {
                    &mut ht
                } else if f.is("vht") {
                    &mut vht
                } else if f.is("he") {
                    &mut he
                } else {
                    continue;
                };
                base::ignore(f.set(flag));
            }
            clients.insert(client.name, (ht, vht, he));
        }
    }
    clients
}

/// Keep children separate from clients. Put the downlink VAP last, since
/// one hostapd hasn't started yet says nothing about the radio's channel.
pub(crate) fn take_mesh_children(mut radios: Vec<Radio>, fdb: &[FDBEntry], secs: &SecMap<'_>) -> Vec<Radio> {
    let Some(i) = radios.iter().position(|v| v.iface == MESH_DOWN_IFNAME && v.mode != "Client") else {
        return radios;
    };
    let mut vap = radios.remove(i);
    let clients = child_capabilities(secs.get(&format!("hostapd {}", vap.iface)));
    let mut add = |stations: Vec<Station>, macs: &[String]| {
        for mut station in stations {
            if vap.children.iter().any(|c| c.station.mac == station.mac) {
                continue;
            }
            if let Some(&flags) = clients.get(&station.mac) {
                (station.ht, station.vht, station.he) = flags;
            }
            vap.children.push(MeshChild { station, macs: macs.to_vec() });
        }
    };
    let prefix = format!("{MESH_DOWN_IFNAME}.sta");
    radios.retain_mut(|r| {
        if !r.iface.starts_with(&prefix) {
            return r.iface != MESH_DOWN_IFNAME;
        }
        let port = bridge_port(secs.get(&format!("meshport {}", r.iface)));
        let macs: Vec<_> = fdb
            .iter()
            .filter(|e| !e.local && Some(e.port) == port)
            .map(|e| e.mac.to_ascii_lowercase())
            .collect();
        add(std::mem::take(&mut r.stations), &macs);
        false
    });
    // Before the first 4-address frame a child is only on the main VAP.
    add(std::mem::take(&mut vap.stations), &[]);
    radios.push(vap);
    radios
}

impl MeshChild {
    /// The station itself also sends frames. Without one unique device
    /// address, let the controller make its own match from the station MAC.
    fn device(&self) -> String {
        if !self.station.mesh_serial.is_empty() {
            return self.station.mesh_serial.clone();
        }
        let neigh = self.macs.iter().map(|m| (m.clone(), String::new())).collect();
        crate::unifi::parent_device(&self.station.mac, &neigh)
    }
}

pub(crate) fn downlink_vap(vname: &str, radio_name: &str, r: &Radio, v: &Radio) -> Value {
    let up = v.channel > 0;
    let stat = |k: &str| v.stats.get(k).copied().unwrap_or_default();
    let mut stas = Vec::with_capacity(v.children.len());
    for child in &v.children {
        let c = &child.station;
        let mut sta = json!({
            "mac":c.mac,"bssid":v.bssid,"essid":v.ssid,
            "signal":c.signal,"noise":c.noise,"rssi":c.signal.wrapping_sub(c.noise),
            "tx_rate":c.tx_rate,"rx_rate":c.rx_rate,
            "tx_bytes":c.tx_bytes,"rx_bytes":c.rx_bytes,"tx_packets":c.tx_packets,"rx_packets":c.rx_packets,
            "tx_retries":c.tx_retries,"uptime":c.connected,"idletime":c.inactive/1000,
            "channel":r.channel,"radio":r.band,"is_11n":c.ht,"is_11ac":c.vht,"is_11ax":c.he,
            "authorized":true,"state":15
        });
        let serial = child.device();
        if let (false, Value::Object(fields)) = (serial.is_empty(), &mut sta) {
            fields.insert("serialno".into(), serial.into());
        }
        stas.push(sta);
    }
    let mut row = json!({
        "name":vname,"radio_name":radio_name,"radio":r.band,
        "essid":v.ssid,"bssid":v.bssid,"channel":v.channel,
        "state":if up {"RUN"} else {"INIT"},"up":up,"usage":"downlink","is_guest":false,"is_wds":true,
        "num_sta":stas.len(),"sta_table":stas,
        "rx_bytes":stat("rx_bytes"),"tx_bytes":stat("tx_bytes"),
        "rx_packets":stat("rx_packets"),"tx_packets":stat("tx_packets"),
    });
    v.vap_radio_fields(&mut row);
    row
}

#[cfg(test)]
#[path = "meshdown_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "meshdown_run_tests.rs"]
mod run;
