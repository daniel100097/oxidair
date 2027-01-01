// SPDX-License-Identifier: GPL-2.0-or-later

//! One reading of the AP from the sections printed by the collection script.

use crate::LLDPNeighbor;
use base::{Result, Time};
use std::collections::{BTreeMap, BTreeSet};
use translate::MGMT_BRIDGE;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub time: Time,
    pub model: String,
    pub hostname: String,
    pub release: String,
    pub uptime: i64,
    pub load: [f64; 3],
    pub cpu_total: i64, // /proc/stat jiffies, user through softirq
    pub cpu_idle: i64,  // idle + iowait
    pub mem_total: i64,
    pub mem_used: i64,
    pub mem_buf: i64,
    pub mac: String, // br-lan MAC (the AP's identity)
    pub ip: String,
    pub netmask: String,
    pub gateway: String,
    /// eth0.20: the port of the AP's own VLAN (Network Override), "" = the AP
    /// has its address on br-lan
    pub mgmt_port: String,
    pub radios: Vec<Radio>,
    pub ports: Vec<Port>,
    pub arp: BTreeMap<String, String>, // mac -> ip
    // (mac, bridge) -> ip, on br-lan and the br-uow bridges. A phone that has
    // changed its network stays on the old bridge as well for some minutes.
    pub arp_on: BTreeMap<(String, String), String>,
    pub fdb: Vec<FDBEntry>,      // br-lan forwarding database
    pub lldp: Vec<LLDPNeighbor>, // what lldpd hears on the ports (empty without lldpd)
    pub wifi6e: bool,            // a PHY supports AP mode on 6 GHz
    // wifi-devices switched off locally (disabled '1') that have no interface,
    // so they are not in `radios` and the controller never hears of them. Left
    // alone on purpose: it is how a radio is kept out.
    pub off_radios: Vec<String>,
    // The port that is always the uplink (-uplink-port, not read from the AP);
    // empty = found from the gateway's FDB entry.
    pub uplink_name: String,
    // The port number the model gives its rear uplink jack; 0 = the uplink is
    // port 1.
    pub rear_uplink: i64,
    // AP interface -> its name in vap_table, filled by `fields`.
    pub vap_names: BTreeMap<String, String>,

    // Report bookkeeping, independent of setup and health checks.
    pub uptime_read: bool,
    pub devices_read: bool,
    pub devices: Vec<String>, // what iwinfo lists, read or not
    pub estimated_boot: Time,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FDBEntry {
    pub mac: String,
    pub port: i64,   // bridge port number (Port::bridge_port)
    pub local: bool, // one of the AP's own addresses
    pub age: i64,    // s since the MAC was last seen
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Radio {
    pub iface: String,
    pub phy: String,
    pub if_index: i64,   // kernel identity, unchanged by a rename
    pub section: String, // UCI wifi-device (radio0, ...) from network.wireless status
    pub mode: String,    // iwinfo mode: "Master" (AP), "Client" (STA: mesh uplink), ...
    pub band: String,    // "ng" (2.4 GHz) or "na" (5 GHz)
    pub ssid: String,
    pub bssid: String,
    pub channel: i64,
    pub freq: i64,        // MHz, 0 = not on a channel or not reported
    pub width: i64,       // MHz
    pub ext_channel: i64, // secondary 20 MHz above (+1) or below (-1)
    pub tx_power: i64,
    pub tx_measured: bool, // includes a measured zero
    pub tx_range: bool,    // both ends of iwinfo txpowerlist are known
    pub tx_min: i64,
    pub tx_max_only: bool, // iw phy supplied a maximum without a known minimum
    pub tx_max: i64,
    pub noise: i64,
    pub nss: i64,
    pub hw_name: String,
    pub encryption: String,
    pub vht: bool, // hardware supports 802.11ac / ax
    pub he: bool,
    pub w160: bool, // hardware supports 160 MHz (iwinfo htmodes)
    pub survey: Survey,
    pub stats: BTreeMap<String, i64>,
    pub stations: Vec<Station>,
    pub stations_read: bool, // a present, possibly empty assoclist
    pub bss_status: String,  // hostapd BSS state
    pub last_read: Time,     // retained interface in a partial inform
    pub bridge_vlan: i64,    // live br-uow bridge
    pub tx: VapTx,           // accumulated by `fields` for the next inform
    // Addresses learned on this station outside br-lan.
    pub uplink_macs: Vec<String>,
    pub mesh_uplink: bool, // netifd names this station unifi_mesh
    // The APs that uplink to this one over this VAP (meshdown.rs). They are not
    // in `stations`, as they are no clients.
    pub children: Vec<MeshChild>,

    // On a phy-level Radio, one entry per AP interface on that radio (each
    // carries its own ssid, bssid, stats and stations).
    pub vaps: Vec<Radio>,
}

#[derive(Clone, Debug, Default, PartialEq, Copy)]
pub struct Survey {
    pub active: i64, // cumulative ms, -1 for missing busy/rx/tx
    pub busy: i64,
    pub rx: i64,
    pub tx: i64,
    pub bss_rx: bool, // only frames in this BSS
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Station {
    pub vlan: i64,                // AP/VLAN, -1 if ambiguous
    pub power_save: Option<bool>, // None without mac80211 station flags
    pub ft: bool,                 // negotiated FT AKM
    pub mac: String,
    pub signal: i64,
    pub signal_avg: i64,
    pub noise: i64,
    pub inactive: i64,  // ms
    pub connected: i64, // s
    pub authorized: bool,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub rx_packets: i64,
    pub tx_packets: i64,
    pub rx_rate: i64, // kbit/s
    pub tx_rate: i64,
    pub tx_retries: i64,
    pub tx_failed: i64,
    // HT, VHT, HE: 802.11n/ac/ax as hostapd negotiated them at association
    // or as the current rates show them, whichever says yes
    pub ht: bool,
    pub vht: bool,
    pub he: bool,
    pub mhz: i64,
    pub nss: i64,    // spatial streams of the current rates (the more of rx/tx), 0 = legacy rates
    pub tx_mcs: i64, // MCS index of the tx rate, -1 = a legacy rate

    pub mesh_serial: String, // device named by a mesh peer, for topology only
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Port {
    pub name: String,
    pub mac: String,
    pub speed: i64,
    pub full_duplex: bool,
    pub up: bool,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub rx_pkts: i64,
    pub tx_pkts: i64,
    pub bridge_port: i64, // port number in br-lan, 0 = not a br-lan member
    pub switch: String,   // swconfig switch, empty for Linux interfaces
    pub switch_port: i64,
    pub switch_macs: Vec<String>, // learned addresses; age and VLAN are not exported by all drivers
    pub switch_vlan: i64,         // sole untagged VLAN, zero if ambiguous
    pub switch_cpu: Vec<String>,  // Linux interfaces facing the hardware switch
    // The VLAN of a learned address, from br-lan or the FDB of <cpu>.<vid>
    pub switch_mac_vlan: BTreeMap<String, i64>,
    pub vlan_age: BTreeMap<String, u32>,

    pub rx_errors: i64,
    pub tx_errors: i64,
    pub rx_dropped: i64,
    pub tx_dropped: i64,
    pub rx_multicast: i64,
    pub hardware_packets: bool,
    pub admin_down: bool,
    pub tx_multicast: i64,
    pub rx_broadcast: i64,
    pub tx_broadcast: i64,
    pub ifindex: i64,
    pub linked: i64, // positive ifindex when iflink names a different device (DSA conduit)
}

#[derive(Clone, Debug, Default, PartialEq, Copy)]
pub struct RadioCaps {
    pub ieee_modes: i64,
    pub radio_caps: i64,
    pub radio_caps2: i64,
    pub has_dfs: bool,
    pub has_fcc_dfs: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct VapTx {
    pub packets: i64,
    pub retries: i64,
    pub failed: i64,
    pub success: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MeshChild {
    pub station: Station,
    // What the bridge has learned on the child's interface.
    pub macs: Vec<String>,
}

pub fn parse(out: &[u8], now: Time) -> Result<Snapshot> {
    parse_snapshot(out, now, false)
}

/// Section bodies borrow the command output. Only CRLF or a missing final
/// newline need a copy.
#[derive(Default)]
pub(crate) struct SecMap<'a> {
    pub(crate) order: Vec<&'a str>,
    data: BTreeMap<&'a str, std::borrow::Cow<'a, str>>,
}
impl<'a> SecMap<'a> {
    pub(crate) fn get(&self, name: &str) -> &str {
        self.data.get(name).map_or("", |v| v.as_ref())
    }

    fn insert(&mut self, name: &'a str, body: &'a str) {
        if name.is_empty() {
            return;
        }
        let mut content = std::borrow::Cow::Borrowed(body);
        if body.contains("\r\n") {
            content = std::borrow::Cow::Owned(body.replace("\r\n", "\n"));
        }
        if !body.is_empty() && !body.ends_with('\n') {
            if body.ends_with('\r') {
                content.to_mut().pop();
            }
            content.to_mut().push('\n');
        }
        // Keep duplicate names in order, each resolving to the last body.
        self.order.push(name);
        self.data.insert(name, content);
    }
}

pub(crate) fn sections(out: &str) -> SecMap<'_> {
    let mut m = SecMap::default();
    let (mut name, mut start, mut end) = ("", 0, 0usize);
    for line in out.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if text.len() >= 8 << 20 {
            break;
        }
        if let Some(header) = text.strip_suffix('\r').unwrap_or(text).strip_prefix("=== ") {
            m.insert(name, out.get(start..end).unwrap_or_default());
            name = header;
            start = end.saturating_add(line.len());
        }
        end = end.saturating_add(line.len());
    }
    m.insert(name, out.get(start..end).unwrap_or_default());
    m
}

pub(crate) fn keyvals(b: &str) -> BTreeMap<&str, &str> {
    b.lines().filter_map(|line| line.split_once('=')).map(|(k, v)| (k.trim(), v.trim())).collect()
}

pub(crate) fn atoi(s: &str) -> i64 {
    base::text::atoi(s.trim())
}

/// brforward hexdump: mac port_no is_local ageing port_hi. The timer
/// counts clock ticks (USER_HZ, 100/s).
pub(crate) fn parse_fdb(b: impl AsRef<[u8]>) -> Vec<FDBEntry> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(b.as_ref()).lines() {
        let mut fields = line.split_whitespace();
        let (Some(mac), Some(lo), Some(local), Some(age), Some(hi), None) =
            (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if mac.len() != 12 {
            continue;
        }
        out.push(FDBEntry {
            mac: colon_mac(mac),
            port: atoi(hi) << 8 | atoi(lo),
            local: local != "0",
            age: atoi(age) / 100,
        });
    }
    out
}
pub(crate) fn colon_mac(hex: &str) -> String {
    let mut mac = String::with_capacity(17);
    for pair in hex.as_bytes().chunks(2) {
        if !mac.is_empty() {
            mac.push(':');
        }
        mac.push_str(&String::from_utf8_lossy(pair));
    }
    mac
}

pub(crate) fn atoi32(s: &str) -> i64 {
    s.trim().parse::<i32>().unwrap_or_default().into()
}

pub fn collect_script() -> &'static str {
    r###"
echo "=== board"; ubus call system board
echo "=== info"; ubus call system info
echo "=== bootclock"; read -r up rest < /proc/uptime && echo "${up%%.*}"
echo "=== route"; ip route show default
echo "=== cpu"; head -1 /proc/stat
echo "=== arp"; cat /proc/net/arp
echo "=== wifi6e"
iw phy 2>/dev/null | awk '
  $1 == "Wiphy" || $1 == "Band" { ap = six = 0 }
  ($1 == "HE" || $1 == "EHT") && $2 == "Iftypes:" && /[ ,]AP(,|$)/ { ap = 1 }
  $1 == "*" && $2 ~ /^[0-9]+([.]0+)?$/ && $3 == "MHz" && $2 >= 5935 && $2 <= 7115 { six = 1 }
  ap && six { print 1; exit }'
iwdev=$(iw dev 2>/dev/null)
stas=$(printf '%s\n' "$iwdev" | awk '$1=="Interface"{i=$2} $1=="type" && $2=="managed" && i!="" {print i}')
echo "=== apvlans"; printf '%s\n' "$iwdev" | awk '
  $1=="Interface" {i=$2}
  $1=="type" && $2=="AP/VLAN" && i!="" {print i}
  $1=="channel" && i ~ /^[a-zA-Z0-9_.-]+$/ && $2 ~ /^[0-9]+$/ &&
    $3 ~ /^\([0-9]+([.]0+)?$/ && $4=="MHz)," && $5=="width:" &&
    $6 ~ /^[0-9]+$/ && $7=="MHz," && $8=="center1:" && $9 ~ /^[0-9]+([.]0+)?$/ && $10=="MHz" {
      channel[i]=$2 " " (substr($3,2)+0) " " $6 " " ($9+0)
    }
  END {for (i in channel) print "=== channel " i "\n" channel[i]}'
devices=$(ubus call iwinfo devices)
echo "=== iwdevices"; printf '%s\n' "$devices"
for i in $(printf '%s\n' "$devices" | jsonfilter -e '@.devices[*]'); do
  case $i in uowscan*) continue;; esac
  p=$(cat /sys/class/net/$i/phy80211/name 2>/dev/null)
  # A schedule can rename two interfaces while iwinfo reads the SSID.
  read -r before 2>/dev/null < "/sys/class/net/$i/ifindex" || before=
  info=$(ubus call iwinfo info "{\"device\":\"$i\"}")
  if read -r after 2>/dev/null < "/sys/class/net/$i/ifindex" && [ "$before" = "$after" ]; then
    echo "=== ifindex $i"; echo "$after"
  fi
  echo "=== iface $i $p"; printf '%s\n' "$info"
  stations=$(ubus call iwinfo assoclist "{\"device\":\"$i\"}")
  echo "=== assoc $i"; printf '%s\n' "$stations"
  clients=$(ubus call "hostapd.$i" get_clients 2>/dev/null)
  echo "=== hostapd $i"; printf '%s\n' "$clients"
  echo "=== bss $i"
  if ! ubus call hostapd.$i get_status 2>/dev/null && [ -S "/var/run/hostapd/$i" ]; then
    # During channel selection and DFS CAC only the control socket is ready.
    hostapd_cli -p /var/run/hostapd -i "$i" status 2>/dev/null |
      sed -n 's/^state=\([A-Z_]*\)$/{"status":"\1"}/p'
  fi
  echo "=== master $i"; readlink "/sys/class/net/$i/master" 2>/dev/null
  echo "=== ps $i"
  for f in /sys/kernel/debug/ieee80211/"$p"/netdev:"$i"/stations/*/flags; do
    [ -r "$f" ] || continue
    d=${f%/*}; ps=; assoc=
    while read -r flag; do
      case "$flag" in ASSOC) assoc=1;; PS_STA) ps=1;; esac
    done < "$f"
    [ -n "$assoc" ] && echo "${d##*/}=${ps:-0}"
  done
  echo "=== akm $i"
  # iwinfo can put a station on an AP/VLAN, hostapd on its parent.
  case "$stations$clients" in
  *??:??:??:??:??:??*)
    if [ -S "/var/run/hostapd/$i" ] && command -v hostapd_cli >/dev/null; then
      hostapd_cli -p /var/run/hostapd -i "$i" all_sta 2>/dev/null | awk '
        length($0)==17 && /^[0-9a-fA-F:]+$/ { mac=$0 }
        mac && /^AKMSuiteSelector=00-0f-ac-[0-9]+$/ { print mac "=" substr($0,18); mac="" }'
    fi
    ;;
  esac
  unset stations clients
  echo "=== txpw $i"; ubus call iwinfo txpowerlist "{\"device\":\"$i\"}"
  freq=$(printf '%s\n' "$info" | jsonfilter -e '@.frequency' 2>/dev/null)
  echo "=== ant $i"
  iw phy "$p" info | awk -v freq="$freq" -v iface="$i" '
    /Available Antennas/ { print }
    $1 == "*" && $2 == freq && $3 == "MHz" { line = $0 }
    END { if (line != "") print "=== freqpower " iface "\n" line }'
  echo "=== survey $i"; iw dev $i survey dump | grep -A9 'in use'
  echo "=== stats $i"
  for f in rx_bytes tx_bytes rx_packets tx_packets rx_errors tx_errors rx_dropped tx_dropped; do
    read -r value 2>/dev/null < "/sys/class/net/$i/statistics/$f" || value=0
    printf '%s=%s\n' "$f" "$value"
  done
done
echo "=== wstatus"; ubus call network.wireless status 2>/dev/null
echo "=== uowdisabled"
devices=
for entry in $(uci show wireless 2>/dev/null | sed -n \
    -e "s/^wireless\.\([A-Za-z0-9_][A-Za-z0-9_]*\)\.uow_disabled='1'$/off-\1/p" \
    -e "s/^wireless\.\([A-Za-z0-9_][A-Za-z0-9_]*\)=wifi-device$/dev-\1/p"); do
  case "$entry" in
    off-*) echo "${entry#off-}";;
    dev-*) devices="$devices ${entry#dev-}";;
  esac
done
echo "=== devphy"
for d in $devices; do
  echo "$d $(ubus call iwinfo info "{\"device\":\"$d\"}" 2>/dev/null | jsonfilter -e "@.phy" 2>/dev/null)"
done
for e in $(ls /sys/class/net); do
  [ -e /sys/class/net/$e/phy80211 ] && continue
  case $e in lo|br-*) continue;; esac
  [ -e /sys/class/net/$e/device ] || continue # virtual (miireg, tunnels, VLANs)
  [ -d /sys/class/net/$e/dsa ] && continue    # a switch's CPU port (DSA conduit), not a jack
  echo "=== port $e"; printf 'mac=%s\nspeed=%s\nduplex=%s\noper=%s\n' $(cat /sys/class/net/$e/address) $(cat /sys/class/net/$e/speed 2>/dev/null || echo 0) $(cat /sys/class/net/$e/duplex 2>/dev/null || echo unknown) $(cat /sys/class/net/$e/operstate)
  for f in rx_bytes tx_bytes rx_packets tx_packets rx_errors tx_errors rx_dropped tx_dropped multicast; do
    read -r n < "/sys/class/net/$e/statistics/$f" && printf '%s=%s\n' "$f" "$n"
  done
  read -r flags < "/sys/class/net/$e/flags" && printf 'flags=%s\n' "$flags"
  if read -r idx < "/sys/class/net/$e/ifindex"; then
    echo "ifindex=$idx"
    read -r link < "/sys/class/net/$e/iflink" && [ "$idx" != "$link" ] && echo "linked=$idx"
  fi
  b=$(readlink /sys/class/net/$e/brport/bridge 2>/dev/null)
  [ "${b##*/}" = br-lan ] && printf 'brport=%s\n' $(cat /sys/class/net/$e/brport/port_no)
done
echo "=== fdb"; hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' /sys/class/net/br-lan/brforward 2>/dev/null
sws=$(command -v swconfig >/dev/null 2>&1 && swconfig list 2>/dev/null | awk '/^Found: / {print $2}')
if [ -n "$sws" ]; then
  echo "=== switchmeta"; jsonfilter -i /etc/board.json -e '@.switch' 2>/dev/null
  for sw in $sws; do
    echo "=== swconfig $sw"
    swconfig dev "$sw" show 2>/dev/null | awk '/^[[:space:]]*(Port [0-9]+:|VLAN [0-9]+:|link:|pvid:|vid:|ports:|RxGoodByte[[:space:]]*:|TxByte[[:space:]]*:|arl_table:)/'
  done
fi
# swconfig needs all bridges for wired client VLANs. Otherwise only
# collect extra bridges carrying a station, for mesh parent discovery.
if [ -n "$sws$stas" ]; then
  for f in /sys/class/net/*/brforward; do
    [ -e "$f" ] || continue
    b=${f%/brforward}; b=${b##*/}
    if [ -z "$sws" ]; then
      [ "$b" = br-lan ] && continue
      found=
      for sta in $stas; do
        if [ -e "/sys/class/net/$b/brif/$sta/port_no" ]; then found=1; break; fi
      done
      [ -n "$found" ] || continue
    fi
    echo "=== brif $b"; for i in /sys/class/net/$b/brif/*; do [ -e "$i/port_no" ] && printf '%s %s\n' "$(cat "$i/port_no")" "${i##*/}"; done
    [ "$b" = br-lan ] && continue
    echo "=== brfdb $b"; hexdump -v -e '6/1 "%02x" 1/1 " %u" 1/1 " %u" 1/4 " %u" 1/1 " %u" 3/1 "" "\n"' "$f" 2>/dev/null
  done
fi
for i in /sys/class/net/uowmesh0.sta*; do [ -e "$i/brport/port_no" ] && printf '=== meshport %s\n%s\n' "${i##*/}" "$(cat "$i/brport/port_no")"; done
echo "=== lldp"; lldpctl -f json0 2>/dev/null || true
echo "=== lan"; if [ -d /sys/class/net/br-oxmgmt/bridge ]; then ip -4 addr show br-oxmgmt; else (ip -4 addr show br-lan.1 2>/dev/null; ip -4 addr show br-lan); fi; cat /sys/class/net/br-lan/address
for i in /sys/class/net/br-oxmgmt/brif/*.[0-9]*; do [ -e "$i" ] && [ ! -e "/sys/class/net/${i##*/}/phy80211" ] && printf '=== mgmt\n%s\n' "${i##*/}"; done; true
"###
}

type Wait<'a> = Option<&'a mut dyn FnMut(&crossbeam_channel::Receiver<()>)>;

impl crate::Client {
    /// Setup, policy and health checks require a strict reading.
    pub fn collect(&self) -> Result<Snapshot> {
        self.read_ap(false, None)
    }

    /// The portal can still accept callbacks while the shell is running.
    /// Only the command runs in the background. The caller owns the reading.
    pub fn collect_for_inform(&self, wait: Wait<'_>) -> Result<Snapshot> {
        self.read_ap(true, wait)
    }

    fn read_ap(&self, report: bool, wait: Wait<'_>) -> Result<Snapshot> {
        let run = || self.run(collect_script());
        let out = if let Some(wait) = wait.filter(|_| self.is_local() || self.is_func()) {
            std::thread::scope(|scope| -> Result<Vec<u8>> {
                let (tx, rx) = crossbeam_channel::bounded::<()>(0);
                let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                    let out = run();
                    drop(tx);
                    out
                })?;
                wait(&rx);
                Ok(worker.join().map_err(|_| base::err!("collection thread failed"))??)
            })?
        } else {
            run()?
        };
        let mut s = parse_snapshot(&out, base::clock::now(), report)?;
        drop(out);
        if self.is_local() {
            s.fill_bss_status(crate::apply::HOSTAPD_CTRL_DIR);
            s.mesh_peers(self, "/var/run/wpa_supplicant");
            crate::client::lock(&self.mib).sample(&mut s, crate::port_mib::read_port_mib);
        }
        Ok(s)
    }
}

// The controller takes the width from the first VAP row. An uplink
// carries none, so sort it after the APs even with custom interface names.
pub(crate) fn sort_vaps(v: &mut [Radio]) {
    v.sort_by(|a, b| (a.mode == "Client", &a.iface).cmp(&(b.mode == "Client", &b.iface)));
}
impl Snapshot {
    /// The bridge with the AP's own address.
    pub fn own_bridge(&self) -> &'static str {
        if self.mgmt_port.is_empty() {
            "br-lan"
        } else {
            MGMT_BRIDGE
        }
    }

    // During startup stock OpenWrt may have no hostapd_cli. Ask the
    // control socket only when neither ubus nor the CLI gave a state.
    pub(crate) fn fill_bss_status(&mut self, dir: &str) {
        for v in self.radios.iter_mut().flat_map(|r| &mut r.vaps) {
            if v.mode == "Master" && v.bss_status.is_empty() {
                v.bss_status = crate::apply::hostapd_ctrl_state(dir, &v.iface);
            }
        }
    }

    pub(crate) fn sort_radios(&mut self) {
        // ng, na, 6e. Within a band, order named neighbours by section
        // so an idle radio coming up does not move the wifiN names.
        self.radios.sort_by(|a, b| b.band.cmp(&a.band));
        for group in self
            .radios
            .chunk_by_mut(|a, b| a.band == b.band && !a.section.is_empty() && !b.section.is_empty())
        {
            group.sort_by(|a, b| a.section.cmp(&b.section));
        }
    }
}

impl Radio {
    // Copy only the per-radio fields. Stations, counters and VAPs can
    // dominate the size of the whole reading.
    pub(crate) fn header(&self) -> Radio {
        Radio {
            iface: self.iface.clone(),
            phy: self.phy.clone(),
            if_index: self.if_index,
            section: self.section.clone(),
            mode: self.mode.clone(),
            band: self.band.clone(),
            channel: self.channel,
            freq: self.freq,
            width: self.width,
            ext_channel: self.ext_channel,
            tx_power: self.tx_power,
            tx_measured: self.tx_measured,
            tx_range: self.tx_range,
            tx_min: self.tx_min,
            tx_max_only: self.tx_max_only,
            tx_max: self.tx_max,
            noise: self.noise,
            nss: self.nss,
            hw_name: self.hw_name.clone(),
            encryption: self.encryption.clone(),
            vht: self.vht,
            he: self.he,
            w160: self.w160,
            survey: self.survey,
            bss_status: self.bss_status.clone(),
            last_read: self.last_read,
            bridge_vlan: self.bridge_vlan,
            tx: self.tx,
            uplink_macs: self.uplink_macs.clone(),
            mesh_uplink: self.mesh_uplink,
            children: self.children.clone(),
            ..Default::default()
        }
    }
}

// Decode the known fields directly from ubus. Deriving Deserialize on
// structs would also accept positional arrays and reject repeated fields.
// Keys match regardless of case, in input order. For ordinary keys borrow the
// text, even in a long association list.
#[derive(serde::Deserialize)]
pub(crate) struct ReadingKey<'a>(#[serde(borrow)] pub(crate) std::borrow::Cow<'a, str>);

macro_rules! reading {
    ($name:ident { $($(#[$attr:ident])? $field:ident: $t:ty),* $(,)? }) => {
        #[derive(Default)]
        struct $name {
            $($field: $t,)*
        }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> base::Result<Self, D::Error> {
                struct Object;
                impl<'de> serde::de::Visitor<'de> for Object {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("an object")
                    }

                    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> base::Result<$name, A::Error> {
                        let mut v = $name::default();
                        while let Some($crate::collect::ReadingKey(mut key)) = m.next_key()? {
                            if key.bytes().any(|c| c.is_ascii_uppercase()) {
                                key.to_mut().make_ascii_lowercase();
                            }
                            match key.as_ref() {
                                $(stringify!($field) => $crate::collect::reading!(@set m, v.$field $(, $attr)?),)*
                                _ => { m.next_value::<serde::de::IgnoredAny>()?; }
                            }
                        }
                        Ok(v)
                    }
                }
                d.deserialize_map(Object)
            }
        }
    };
    // null clears an optional value or a list and leaves everything else alone.
    (@set $m:ident, $v:ident.$f:ident, slice) => {
        $v.$f = $m.next_value::<Option<Vec<Option<_>>>>()?.unwrap_or_default()
            .into_iter().map(Option::unwrap_or_default).collect()
    };
    (@set $m:ident, $v:ident.$f:ident, nullable) => { $v.$f = $m.next_value()? };
    (@set $m:ident, $v:ident.$f:ident) => {
        if let Some(value) = $m.next_value::<Option<_>>()? {
            $v.$f = value;
        }
    };
}

pub(crate) use reading;

reading!(Board { hostname: String, model: String, release: Release });
reading!(Release { description: String });
reading!(Info { #[nullable] uptime: Option<i64>, load: Load, memory: Memory });
reading!(Memory { total: i64, free: i64, buffered: i64, #[nullable] available: Option<i64> });
reading!(Devices { #[nullable] devices: Option<Vec<Option<String>>> });

// Extra values are skipped regardless of their type, missing entries are zero.
#[derive(Default)]
struct Load([i64; 3]);

impl<'de> serde::Deserialize<'de> for Load {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Values;
        impl<'de> serde::de::Visitor<'de> for Values {
            type Value = Load;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a load average array")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut values: A) -> Result<Load, A::Error> {
                let mut load = Load::default();
                for n in &mut load.0 {
                    let Some(v) = values.next_element::<Option<i64>>()? else { return Ok(load) };
                    *n = v.unwrap_or_default();
                }
                while values.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(load)
            }
        }
        d.deserialize_seq(Values)
    }
}

pub(crate) fn decode<T: serde::de::DeserializeOwned + Default>(b: &str) -> Result<T> {
    let text = base::json::repair(b.as_bytes());
    serde_json::from_str::<Option<T>>(&text).map(Option::unwrap_or_default).map_err(|e| json_error(&text, e))
}

pub(crate) fn json_error(b: &str, e: serde_json::Error) -> base::Error {
    if e.is_eof() {
        return base::err!("unexpected end of JSON input");
    }
    // serde_json counts a consumed line feed as column zero on the
    // following line. The scanner adds that feed even to a cut last line.
    let bad = if e.column() == 0 && e.line() > 1 {
        b'\n'
    } else {
        let Some(&bad) = b
            .split('\n')
            .nth(e.line().saturating_sub(1))
            .and_then(|line| line.as_bytes().get(e.column().saturating_sub(1)))
        else {
            return e.into();
        };
        bad
    };
    let msg = e.to_string();
    if msg.starts_with("control character") {
        let q = base::quote([bad]);
        return base::err!("invalid character '{}' in string", q.trim_matches('"'));
    }
    let why = if msg.starts_with("key must be a string") {
        "looking for beginning of object key string"
    } else if msg.starts_with("expected value") {
        "looking for beginning of value"
    } else if msg.starts_with("trailing characters") {
        "after top-level value"
    } else if msg.starts_with("expected `:`") {
        "after object key"
    } else if msg.starts_with("expected `,` or `}`") {
        "after object key:value pair"
    } else if msg.starts_with("expected `,` or `]`") {
        "after array element"
    } else {
        return e.into();
    };
    base::err!("invalid character {:?} {why}", char::from(bad))
}

pub(crate) fn parse_snapshot(out: &[u8], now: Time, report: bool) -> Result<Snapshot> {
    let out = base::json::repair_text(out);
    let secs = sections(&out);
    let board: Board = decode(secs.get("board")).map_err(|e| e.context("board"))?;
    let mut s = Snapshot {
        time: now,
        model: board.model,
        hostname: board.hostname,
        release: board.release.description,
        wifi6e: secs.get("wifi6e").trim() == "1",
        ..Default::default()
    };
    s.read_system(&secs);
    let mut interfaces = Vec::new();
    for &name in &secs.order {
        let mut f = name.split_whitespace();
        match (f.next(), f.next(), f.next()) {
            (Some("iface"), Some(iface), Some(phy)) => match parse_radio(iface, phy, &secs) {
                Ok(r) if !report || r.stations_read && !r.mode.is_empty() => interfaces.push(r),
                Err(e) if !report => return Err(e.context(iface)),
                _ => {}
            },
            (Some("port"), Some(port), _) => s.ports.push(parse_port(port, secs.get(name))),
            _ => {}
        }
    }
    if report {
        if let Ok(Devices { devices: Some(devices) }) = decode(secs.get("iwdevices")) {
            s.devices_read = true;
            s.devices = devices.into_iter().map(Option::unwrap_or_default).collect();
        }
    }
    merge_vlan_stations(&mut interfaces, &secs);
    s.fdb = parse_fdb(secs.get("fdb"));
    let interfaces = crate::meshdown::take_mesh_children(interfaces, &s.fdb, &secs);
    s.ports = crate::swconfig::with_legacy_switches(s.ports, &secs);
    s.lldp = crate::lldp::parse_lldp(secs.get("lldp"));
    s.group_radios(interfaces, &secs);
    Ok(s)
}

impl Snapshot {
    fn read_system(&mut self, secs: &SecMap<'_>) {
        if let Ok(info) = decode::<Info>(secs.get("info")) {
            if let Some(up) = info.uptime.filter(|&n| n >= 0) {
                self.uptime = up;
                self.uptime_read = true;
            }
            for (dst, n) in self.load.iter_mut().zip(info.load.0) {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "the load is a small fixed-point number, and its rounding does not matter"
                )]
                let load = n as f64;
                *dst = load / 65536.0;
            }
            let m = info.memory;
            self.mem_total = m.total;
            self.mem_buf = m.buffered;
            // Older releases omit MemAvailable.
            let available = m.available.filter(|n| (0..=m.total).contains(n)).unwrap_or(m.free);
            if (0..=m.total).contains(&available) {
                self.mem_used = m.total.saturating_sub(available);
            }
        }
        if !self.uptime_read {
            if let Some(up) = unsigned(secs.get("bootclock").trim(), 63) {
                self.uptime = up;
                self.uptime_read = true;
            }
        }
        let mut cpu = secs.get("cpu").split_whitespace();
        if cpu.next() == Some("cpu") {
            let (mut total, mut idle) = (0i64, 0i64);
            for i in 0..7 {
                let Some(n) = cpu.next().and_then(|v| unsigned(v, 60)) else { break };
                total = total.saturating_add(n);
                if i == 3 || i == 4 {
                    idle = idle.saturating_add(n);
                }
                if i == 6 {
                    self.cpu_total = total;
                    self.cpu_idle = idle;
                }
            }
        }
        let mut route = secs.get("route").split_whitespace();
        if route.next() == Some("default") {
            self.gateway = route.nth(1).unwrap_or_default().into();
        }
        for line in secs.get("arp").lines().skip(1) {
            let mut f = line.split_whitespace();
            if let (Some(ip), Some(mac)) = (f.next(), f.nth(2)) {
                if mac != "00:00:00:00:00:00" {
                    // br-lan.1 is br-lan with a bridge that filters VLANs
                    let bridge = f.nth(1).and_then(|dev| dev.split('.').next()).unwrap_or_default();
                    if matches!(bridge, "br-lan" | MGMT_BRIDGE) || bridge.starts_with("br-uow") {
                        self.arp_on.insert((mac.to_lowercase(), bridge.into()), ip.into());
                    }
                    self.arp.insert(mac.to_lowercase(), ip.into());
                }
            }
        }
        self.mgmt_port = secs.get("mgmt").trim().into();
        // br-lan.1 may precede br-lan. Keep the first address.
        for line in secs.get("lan").lines() {
            let mut f = line.split_whitespace();
            match (f.next(), f.next()) {
                (Some("inet"), Some(addr)) if self.ip.is_empty() => {
                    if let Some((ip, mask)) = cidr(addr) {
                        self.ip = ip;
                        self.netmask = mask;
                    }
                }
                (Some(mac), None) if mac.matches(':').count() == 5 => self.mac = mac.to_lowercase(),
                _ => {}
            }
        }
    }
}

pub(crate) fn unsigned(s: &str, bits: u32) -> Option<i64> {
    if s.starts_with('+') {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|v| *v < 1u64.checked_shl(bits).unwrap_or(0))
        .and_then(|n| i64::try_from(n).ok())
}

fn cidr(addr: &str) -> Option<(String, String)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (a, b) = addr.split_once('/')?;
    let ip = a.parse::<IpAddr>().ok()?;
    let prefix = b.parse::<u32>().ok()?;
    if b.starts_with('+') {
        return None;
    }
    let mask = match ip {
        IpAddr::V4(_) if prefix <= 32 => {
            Ipv4Addr::from(!u32::MAX.checked_shr(prefix).unwrap_or_default()).to_string()
        }
        IpAddr::V6(_) if prefix <= 128 => {
            Ipv6Addr::from(!u128::MAX.checked_shr(prefix).unwrap_or_default()).to_string()
        }
        _ => return None,
    };
    Some((ip.to_canonical().to_string(), mask))
}

// sysfs bridge port numbers and flags are usually hexadecimal.
pub(crate) fn auto_number(s: &str) -> Option<i64> {
    let (sign, s) =
        if let Some(rest) = s.strip_prefix('-') { (-1, rest) } else { (1, s.strip_prefix('+').unwrap_or(s)) };
    let (radix, digits) = match s.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, s.get(2..)?),
        [b'0', b'b' | b'B', ..] => (2, s.get(2..)?),
        [b'0', b'o' | b'O', ..] => (8, s.get(2..)?),
        [b'0', _, ..] => (8, s),
        _ => (10, s),
    };
    if digits.starts_with(['+', '-']) {
        return None;
    }
    i64::from_str_radix(digits, radix).ok()?.checked_mul(sign)
}

fn parse_port(name: &str, body: &str) -> Port {
    let kv = keyvals(body);
    let val = |k: &str| kv.get(k).copied().unwrap_or_default();
    let admin_down =
        auto_number(val("flags")).and_then(|v| u32::try_from(v).ok()).is_some_and(|n| n & 1 == 0);
    let up = val("oper") == "up" && !admin_down;
    let speed = atoi32(val("speed"));
    Port {
        name: name.into(),
        mac: val("mac").into(),
        admin_down,
        up,
        speed: if up { speed.max(0) } else { 0 },
        full_duplex: up && speed >= 0 && val("duplex") == "full",
        rx_bytes: atoi(val("rx_bytes")),
        tx_bytes: atoi(val("tx_bytes")),
        rx_pkts: atoi(val("rx_packets")),
        tx_pkts: atoi(val("tx_packets")),
        rx_errors: atoi(val("rx_errors")),
        tx_errors: atoi(val("tx_errors")),
        rx_dropped: atoi(val("rx_dropped")),
        tx_dropped: atoi(val("tx_dropped")),
        rx_multicast: atoi(val("multicast")),
        linked: atoi32(val("linked")),
        ifindex: atoi32(val("ifindex")),
        bridge_port: auto_number(val("brport"))
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or_default()
            .into(),
        ..Default::default()
    }
}

reading!(Interface {
    ssid: String, bssid: String, mode: String, channel: i64, frequency: i64,
    #[nullable] txpower: Option<i64>,
    noise: i64, htmode: String,
    #[slice] hwmodes: Vec<String>,
    #[slice] htmodes: Vec<String>,
    hardware: Hardware, encryption: Encryption,
});
reading!(Hardware { name: String });
reading!(Encryption {
    #[nullable] enabled: Option<bool>,
    #[slice] wpa: Vec<i64>,
    #[slice] authentication: Vec<String>,
});
reading!(BssStatus { status: String, bssid: String });
reading!(AssocList { #[nullable] results: Option<Vec<Option<Association>>> });
reading!(Association {
    mac: String,
    signal: i64,
    signal_avg: i64,
    noise: i64,
    inactive: i64,
    connected_time: i64,
    authorized: bool,
    rx: IwRate,
    tx: IwRate
});
reading!(IwRate {
    packets: i64,
    bytes: i64,
    rate: i64,
    mhz: i64,
    mcs: i64,
    nss: i64,
    ht: bool,
    vht: bool,
    he: bool,
    eht: bool,
    retries: i64,
    failed: i64
});
reading!(Hostapd { clients: BTreeMap<String, Option<Capabilities>> });
reading!(Capabilities { ht: bool, vht: bool, he: bool });

pub(crate) fn power_levels(list: &str) -> impl Iterator<Item = i64> {
    reading!(PowerList { #[slice] results: Vec<Power> });
    reading!(Power { #[nullable] dbm: Option<i64> });
    let powers: PowerList = decode(list).unwrap_or_default();
    powers.results.into_iter().filter_map(|p| p.dbm)
}

impl IwRate {
    fn streams(&self) -> i64 {
        if self.nss > 0 {
            self.nss
        } else if self.ht && (0..32).contains(&self.mcs) {
            (self.mcs / 8).saturating_add(1)
        } else {
            0
        }
    }
    fn mcs(&self) -> i64 {
        if self.ht || self.vht || self.he || self.eht {
            self.mcs
        } else {
            -1
        }
    }
}

fn ft_suite(akm: Option<&&str>) -> bool {
    // Negotiated selector in the station MIB, not the advertised suites.
    matches!(
        akm.copied(),
        Some(
            "00-0f-ac-3"
                | "00-0f-ac-4"
                | "00-0f-ac-9"
                | "00-0f-ac-13"
                | "00-0f-ac-16"
                | "00-0f-ac-17"
                | "00-0f-ac-25"
        )
    )
}

fn vlan(id: &str) -> Option<i64> {
    if id.starts_with(['0', '+']) {
        return None;
    }
    id.parse().ok().filter(|n| (1..=4094).contains(n))
}

/// The VLAN of a port such as eth0.20, 0 without one.
pub(crate) fn mgmt_vlan(port: &str) -> i64 {
    port.rsplit_once('.').and_then(|(_, id)| vlan(id)).unwrap_or_default()
}

// A missing association list is different from a successful empty one.
pub(crate) fn parse_radio(iface: &str, phy: &str, secs: &SecMap<'_>) -> Result<Radio> {
    let get = |prefix: &str| secs.get(&format!("{prefix} {iface}"));
    let info: Interface = decode(secs.get(&format!("iface {iface} {phy}")))?;
    let power = info.txpower.filter(|&n| n != 255);
    let mut r = Radio {
        iface: iface.into(),
        phy: phy.into(),
        if_index: atoi32(get("ifindex")),
        ssid: info.ssid,
        bssid: info.bssid.to_lowercase(),
        mode: info.mode,
        channel: info.channel,
        freq: info.frequency,
        noise: info.noise,
        hw_name: info.hardware.name,
        tx_power: power.unwrap_or_default(),
        tx_measured: power.is_some(),
        band: match info.frequency {
            0 => "",
            ..3000 => "ng",
            5926.. => "6e",
            _ => "na",
        }
        .into(),
        encryption: if info.encryption.enabled == Some(false) {
            "open".into()
        } else {
            info.encryption.authentication.join("+")
        },
        vht: info.hwmodes.iter().any(|m| m == "ac"),
        he: info.hwmodes.iter().any(|m| m == "ax"),
        w160: info.htmodes.iter().any(|m| m.ends_with("160")),
        nss: get("ant")
            .split_whitespace()
            .nth(3)
            .and_then(|v| u32::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16).ok())
            .map_or(1, |mask| i64::from(mask.count_ones().max(1))),
        survey: crate::current_survey(get("survey"), info.frequency),
        stats: keyvals(get("stats")).into_iter().map(|(k, v)| (k.into(), atoi(v))).collect(),
        bridge_vlan: get("master")
            .trim()
            .rsplit('/')
            .next()
            .and_then(|s| match s {
                MGMT_BRIDGE => Some(mgmt_vlan(secs.get("mgmt").trim())),
                _ => s.strip_prefix("br-uow").and_then(vlan),
            })
            .unwrap_or_default(),
        ..Default::default()
    };
    if let Ok(bss) = decode::<BssStatus>(get("bss")) {
        // A scheduled rename can give this name and socket to another BSS.
        r.bss_status = if !bss.bssid.is_empty() && !bss.bssid.eq_ignore_ascii_case(&r.bssid) {
            "UNKNOWN".into()
        } else {
            bss.status
        };
    }
    if r.mode == "Client" {
        r.uplink_macs = station_macs(secs, iface);
    }
    r.operating_width(&info.htmode, get("channel"));
    r.power_limits(get("txpw"), get("freqpower"));
    let assoc: AssocList = decode(get("assoc")).map_err(|e| e.context("assoclist"))?;
    let Some(rows) = assoc.results else { return Ok(r) };
    r.stations_read = true;
    if rows.is_empty() {
        return Ok(r);
    }
    let hostapd: Hostapd = decode(get("hostapd")).unwrap_or_default();
    let ps = keyvals(get("ps"));
    let akms = keyvals(get("akm"));
    r.stations.reserve(rows.len());
    for a in rows {
        let a = a.unwrap_or_default();
        let mac = a.mac.to_lowercase();
        let c = hostapd.clients.get(&mac).and_then(Option::as_ref);
        let (rx, tx) = (a.rx, a.tx);
        // Keep-alives can use legacy rates. Either hostapd or the latest
        // frame can establish support for an association mode.
        r.stations.push(Station {
            power_save: match ps.get(mac.as_str()).copied() {
                Some("0") => Some(false),
                Some("1") => Some(true),
                _ => None,
            },
            ft: ft_suite(akms.get(mac.as_str())),
            mac,
            signal: a.signal,
            signal_avg: a.signal_avg,
            noise: a.noise,
            inactive: a.inactive,
            connected: a.connected_time,
            authorized: a.authorized,
            rx_bytes: rx.bytes,
            tx_bytes: tx.bytes,
            rx_packets: rx.packets,
            tx_packets: tx.packets,
            rx_rate: rx.rate,
            tx_rate: tx.rate,
            tx_retries: tx.retries,
            tx_failed: tx.failed,
            ht: rx.ht || tx.ht || c.is_some_and(|c| c.ht),
            vht: rx.vht || tx.vht || c.is_some_and(|c| c.vht),
            he: rx.he || tx.he || c.is_some_and(|c| c.he),
            mhz: rx.mhz.max(tx.mhz),
            nss: rx.streams().max(tx.streams()),
            tx_mcs: tx.mcs(),
            ..Default::default()
        });
    }
    Ok(r)
}

// Bridge port numbers are local to each bridge. Never add addresses from
// another bridge to the global neighbours used for RF scans.
fn station_macs(secs: &SecMap<'_>, iface: &str) -> Vec<String> {
    for &name in &secs.order {
        let Some(br) = name.strip_prefix("brif ").filter(|b| *b != "br-lan") else { continue };
        for line in secs.get(name).lines() {
            let mut f = line.split_whitespace();
            let (Some(port), Some(dev), None) = (f.next(), f.next(), f.next()) else { continue };
            if dev != iface {
                continue;
            }
            let Some(port) = auto_number(port).filter(|n| (1..=65535).contains(n)) else { continue };
            return parse_fdb(secs.get(&format!("brfdb {br}")))
                .into_iter()
                .filter(|e| !e.local && e.port == port)
                .map(|e| e.mac.to_lowercase())
                .collect();
        }
    }
    Vec::new()
}

// netifd names PPSK AP/VLANs <BSS>-v<vid>. Only merge interfaces confirmed
// by the kernel on the parent's phy. Index the parent's clients once even
// when many VLANs share a BSS.
fn merge_vlan_stations(radios: &mut Vec<Radio>, secs: &SecMap<'_>) {
    let vlans: BTreeSet<_> = secs.get("apvlans").split_whitespace().collect();
    if vlans.is_empty() {
        return;
    }
    let by_name: BTreeMap<_, _> = radios.iter().enumerate().map(|(i, r)| (r.iface.clone(), i)).collect();
    let mut parents = BTreeMap::new();
    let mut merged = BTreeSet::new();
    for i in 0..radios.len() {
        let Some(child) = radios.get(i) else { continue };
        if child.mode == "Client" || !vlans.contains(child.iface.as_str()) {
            continue;
        }
        let Some((name, id)) = child.iface.rsplit_once("-v") else { continue };
        let (Some(&index), Some(vid)) = (by_name.get(name), vlan(id)) else { continue };
        let Some(parent) = radios.get(index) else { continue };
        if name.is_empty() || parent.phy != child.phy || parent.mode != "Master" {
            continue;
        }
        let (hc, akms, seen) = parents.entry(index).or_insert_with(|| {
            let hc: Hostapd = decode(secs.get(&format!("hostapd {name}"))).unwrap_or_default();
            let akms = keyvals(secs.get(&format!("akm {name}")));
            let seen: BTreeMap<_, _> =
                parent.stations.iter().enumerate().map(|(i, s)| (s.mac.clone(), i)).collect();
            (hc, akms, seen)
        });
        merged.insert(child.iface.clone());
        let Some(child) = radios.get_mut(i) else { continue };
        let stations = std::mem::take(&mut child.stations);
        let Some(parent) = radios.get_mut(index) else { continue };
        for mut st in stations {
            st.vlan = vid;
            st.ft |= ft_suite(akms.get(st.mac.as_str()));
            if let Some(c) = hc.clients.get(&st.mac) {
                (st.ht, st.vht, st.he) = c.as_ref().map_or_default(|c| (c.ht, c.vht, c.he));
            }
            if let Some(old) = seen.get(&st.mac).and_then(|&i| parent.stations.get_mut(i)) {
                if st.authorized && !old.authorized {
                    *old = st;
                } else if old.vlan != 0 && old.vlan != vid {
                    old.vlan = -1;
                } else {
                    old.vlan = vid;
                    old.power_save = st.power_save.or(old.power_save);
                }
            } else {
                seen.insert(st.mac.clone(), parent.stations.len());
                parent.stations.push(st);
            }
        }
    }
    radios.retain(|r| !merged.contains(&r.iface));
}

reading!(WirelessStatus {
    disabled: bool, config: WirelessConfig,
    #[slice] interfaces: Vec<WirelessIface>,
});
reading!(WirelessConfig { band: String, channel: String, htmode: String });
reading!(WirelessIface { ifname: String, section: String });

struct WifiDevice {
    section: String,
    band: &'static str,
    channel: i64,
    width: i64,
    ifaces: Vec<String>,
    mesh_sta: String,
}

fn parse_wireless_status(status: &str, managed: &str) -> (Vec<WifiDevice>, Vec<String>) {
    let Ok(data) = decode::<BTreeMap<String, Option<WirelessStatus>>>(status) else {
        return Default::default();
    };
    let managed: BTreeSet<_> = managed.split_whitespace().collect();
    let mut devs = Vec::new();
    let mut off = Vec::new();
    for (section, r) in data {
        let Some(r) = r else { continue };
        if r.disabled && !managed.contains(section.as_str()) {
            off.push(section);
            continue;
        }
        let band = match r.config.band.as_str() {
            "2g" => "ng",
            "5g" => "na",
            "6g" => "6e",
            _ => continue,
        };
        let mut d = WifiDevice {
            section,
            band,
            channel: atoi32(&r.config.channel),
            width: crate::radio_report::mode_width(&r.config.htmode),
            ifaces: Vec::new(),
            mesh_sta: String::new(),
        };
        for iface in r.interfaces.into_iter().filter(|i| !i.ifname.is_empty()) {
            if iface.section == "unifi_mesh" {
                d.mesh_sta.clone_from(&iface.ifname);
            }
            d.ifaces.push(iface.ifname);
        }
        devs.push(d);
    }
    (devs, off)
}

impl Snapshot {
    fn group_radios(&mut self, interfaces: Vec<Radio>, secs: &SecMap<'_>) {
        let (devs, off) = parse_wireless_status(secs.get("wstatus"), secs.get("uowdisabled"));
        let phys: BTreeMap<_, _> = secs
            .get("devphy")
            .lines()
            .filter_map(|line| {
                let mut f = line.split_whitespace();
                match (f.next(), f.next(), f.next()) {
                    (Some(sec), Some(phy), None) => Some((sec, phy)),
                    _ => None,
                }
            })
            .collect();

        // On ath12k one wiphy can serve all three bands. During setup
        // netifd can leave ifnames blank. Recover the wifi-device by phy
        // only when it is unique, or a new plan could switch bands.
        let mut by_phy = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        let mut uplinks = BTreeSet::new();
        for (i, d) in devs.iter().enumerate() {
            if let Some(&phy) = phys.get(d.section.as_str()) {
                by_phy.entry(phy).and_modify(|v| *v = None).or_insert(Some(i));
            }
            if !d.mesh_sta.is_empty() {
                uplinks.insert(d.mesh_sta.as_str());
            }
            for iface in &d.ifaces {
                // First matching device groups the interfaces. A later
                // duplicate in wireless status sets the reported band.
                by_name.entry(iface.as_str()).and_modify(|(_, last)| *last = i).or_insert((i, i));
            }
        }
        // A radio that the user has switched off can still have the interface
        // that its driver made. It says nothing about the band.
        let off_phys: BTreeSet<_> = off
            .iter()
            .filter_map(|section| phys.get(section.as_str()).copied())
            .filter(|phy| !by_phy.contains_key(phy))
            .collect();
        let mut used = BTreeSet::new();
        let mut indices = BTreeMap::new();
        let mut last_dev = BTreeMap::new();
        for mut r in interfaces {
            if off_phys.contains(r.phy.as_str()) && !by_name.contains_key(r.iface.as_str()) {
                continue;
            }
            r.mesh_uplink = r.mode == "Client" && uplinks.contains(r.iface.as_str());
            let dev = by_name
                .get(r.iface.as_str())
                .copied()
                .or_else(|| by_phy.get(r.phy.as_str()).copied().flatten().map(|n| (n, n)));
            let key = match dev {
                Some((i, _)) => Ok(i),
                None => Err(r.phy.clone()),
            };
            let index = *indices.entry(key).or_insert_with(|| {
                let i = self.radios.len();
                self.radios.push(r.header());
                i
            });
            let Some(radio) = self.radios.get_mut(index) else { continue };
            if let Some((first, last)) = dev {
                used.insert(first);
                used.insert(last);
                let latest = last_dev.entry(index).or_insert(last);
                *latest = (*latest).max(last);
                if let Some(d) = devs.get(*latest) {
                    radio.section.clone_from(&d.section);
                    radio.band = d.band.into();
                }
            }
            radio.vaps.push(r);
        }
        for r in &mut self.radios {
            if r.band.is_empty() {
                r.band = "ng".into();
            }
            sort_vaps(&mut r.vaps);
        }
        // Keep idle radios visible even before there is a WLAN on them.
        for (i, d) in devs.iter().enumerate() {
            if used.contains(&i) {
                continue;
            }
            self.radios.push(Radio {
                section: d.section.clone(),
                band: d.band.into(),
                channel: d.channel,
                width: d.width,
                phy: phys.get(d.section.as_str()).copied().unwrap_or_default().into(),
                ..Default::default()
            });
        }
        if self.radios.len() < devs.len().saturating_add(off.len()) {
            self.off_radios = off;
        }
        self.sort_radios();
    }
}

#[cfg(test)]
#[path = "collect_tests.rs"]
pub(crate) mod tests;
