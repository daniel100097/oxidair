// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{client::sh_quote, collect::unsigned, Snapshot};
use base::{clock, exec, Dur, Time};
use std::collections::BTreeMap;

// The generic rx_bytes etc. can count only CPU traffic on DSA. Match
// complete pairs from one driver: bytes, unicast, multicast, broadcast.
const MIB_NAMES: [[&str; 8]; 4] = [
    ["RxGoodByte", "TxByte", "RXUnicast", "TXUnicast", "RxMulti", "TxMulti", "RxBroad", "TxBroad"], // qca8k
    [
        "RxBytes",
        "TxBytes",
        "RxUnicast",
        "TxUnicast",
        "RxMulticast",
        "TxMulticast",
        "RxBroadcast",
        "TxBroadcast",
    ], // mt7530
    [
        "in_good_octets",
        "out_octets",
        "in_unicast",
        "out_unicast",
        "in_multicasts",
        "out_multicasts",
        "in_broadcasts",
        "out_broadcasts",
    ], // mv88e6xxx
    [
        "RxGoodOctets",
        "TxOctets",
        "RxUnicastPkts",
        "TxUnicastPkts",
        "RxMulticastPkts",
        "TxMulticastPkts",
        "RxBroadcastPkts",
        "TxBroadcastPkts",
    ], // b53
];

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct PortSample {
    driver: Option<usize>,
    packets: bool,
    raw: [i64; 8],
}

pub(crate) fn parse_port_mib(out: &str) -> PortSample {
    let values: BTreeMap<_, _> = out
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim(), unsigned(v.trim(), 63)?))
        })
        .collect();
    for (i, names) in MIB_NAMES.iter().enumerate() {
        let mut sample = PortSample { driver: Some(i), packets: true, ..Default::default() };
        for (j, (dst, key)) in sample.raw.iter_mut().zip(names).enumerate() {
            let value = values.get(key);
            *dst = value.copied().unwrap_or_default();
            if value.is_none() || j >= 2 && *dst > i64::from(u32::MAX) {
                if j < 2 {
                    sample.driver = None;
                    break;
                }
                sample.packets = false;
            }
        }
        if sample.driver.is_some() {
            return sample;
        }
    }
    PortSample::default()
}

pub(crate) fn read_port_mib(left: Dur, name: &str) -> PortSample {
    if left <= Dur::ZERO || name.is_empty() || name.starts_with('-') || name.contains(['/', '\0']) {
        return PortSample::default();
    }
    // exec lets the command deadline terminate ethtool itself.
    let cmd = format!("exec ethtool -S {}", sh_quote(name));
    exec::shell_within(left, &cmd).map_or_default(|out| parse_port_mib(&String::from_utf8_lossy(&out)))
}

#[derive(Debug, Default)]
pub(crate) struct PortMIBs {
    ports: BTreeMap<String, PortMIB>,
}

#[derive(Debug, Default)]
struct PortMIB {
    index: i64,
    next: Time,
    last: PortSample,
    total: [i64; 8],
    seen: bool,
}

impl PortMIBs {
    // Health checks can cause several samples per inform. Use one common
    // deadline and retry missing drivers or tools slowly.
    pub(crate) fn sample(&mut self, s: &mut Snapshot, mut read: impl FnMut(Dur, &str) -> PortSample) {
        let start = clock::now();
        for p in &mut s.ports {
            if p.linked <= 0 || !p.switch.is_empty() {
                continue;
            }
            let c = self.ports.entry(p.name.clone()).or_default();
            if c.index != p.linked {
                *c = PortMIB { index: p.linked, ..Default::default() }
            }
            if !s.time.before(c.next) {
                let v = read(Dur::secs(2) - clock::since(start), &p.name);
                c.next = s.time
                    + if v.driver.is_none() && c.last.driver.is_none() {
                        clock::MINUTE * 5
                    } else {
                        Dur::secs(30)
                    };
                c.update(v);
            }
            if c.last.driver.is_none() {
                c.total = [p.rx_bytes, p.tx_bytes, p.rx_pkts, p.tx_pkts, 0, 0, 0, 0];
                continue;
            }
            let [rx, tx, ru, tu, rm, tm, rb, tb] = c.total;
            p.rx_bytes = rx;
            p.tx_bytes = tx;
            if c.last.packets {
                p.hardware_packets = true;
                p.rx_pkts = ru.wrapping_add(rm).wrapping_add(rb);
                p.tx_pkts = tu.wrapping_add(tm).wrapping_add(tb);
                p.rx_multicast = rm;
                p.tx_multicast = tm;
                p.rx_broadcast = rb;
                p.tx_broadcast = tb;
            }
        }
    }
}

impl PortMIB {
    // Hold totals across failures. Never splice absolute CPU and switch
    // counter values together when the source changes.
    fn update(&mut self, mut v: PortSample) {
        if !self.seen {
            self.seen = true;
            self.last = v;
            self.total = v.raw;
            return;
        }
        if v.driver.is_none() {
            return;
        }
        if self.last.driver.is_some() {
            if self.last.driver != v.driver || self.last.packets && !v.packets {
                return;
            }
            v.packets = self.last.packets;
            for (i, ((n, old), total)) in v.raw.iter_mut().zip(self.last.raw).zip(&mut self.total).enumerate()
            {
                if i >= 2 && !self.last.packets {
                    break;
                }
                if *n == 0 {
                    // Some drivers return zero on a failed register read.
                    *n = old;
                    continue;
                }
                let mut delta = n.saturating_sub(old);
                if i >= 2 && (0xf0000000..=i64::from(u32::MAX)).contains(&old) && *n < 0x10000000 {
                    delta = delta.saturating_add(1 << 32);
                }
                if delta > 0 {
                    *total = total.checked_add(delta).unwrap_or(*total);
                }
            }
        }
        self.last = v;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse, Port};
    #[test]
    fn driver_names() {
        for raw in [
            "RxGoodByte: 123\nTxByte: 456",
            "RxBytes: 123\nTxBytes: 456",
            "in_good_octets: 123\nout_octets: 456",
            "RxOctets: 999\nRxGoodOctets: 123\nTxOctets: 456",
        ] {
            let s = parse_port_mib(&format!("NIC statistics:\n rx_bytes: 12\n tx_bytes: 34\n  {raw}\n"));
            assert!(s.driver.is_some() && !s.packets);
            assert_eq!(&s.raw[..2], [123, 456]);
        }
        for raw in [
            "rx_bytes: 123\ntx_bytes: 456",
            "RxBytes: 123\nTxByte: 456",
            "RxBytes: -1\nTxBytes: 4",
            "RxBytes: 18446744073709551615\nTxBytes: 2",
        ] {
            assert!(parse_port_mib(raw).driver.is_none());
        }
    }

    #[test]
    fn counter_wrap() {
        let mut c = PortMIB::default();
        let mut v = PortSample { driver: Some(0), packets: true, ..Default::default() };
        v.raw[2] = 0xfffffffe;
        c.update(v);
        v.raw[2] = 3;
        c.update(v);
        assert_eq!(c.total[2], (1 << 32) + 3);
    }

    #[test]
    fn port_mib() {
        let mut s=parse(b"=== board\n{}\n=== port lan1\nmac=02:00:00:00:00:01\noper=up\nlinked=4\nrx_bytes=20\ntx_bytes=10\nrx_errors=1\ntx_errors=2\nrx_dropped=3\ntx_dropped=4\n",Time::unix(1)).unwrap();
        let mut raw=parse_port_mib("RxBytes: 1500\nTxBytes: 2000\nRxUnicast: 10\nTxUnicast: 15\nRxMulticast: 2\nTxMulticast: 3\nRxBroadcast: 1\nTxBroadcast: 2");
        let mut m = PortMIBs::default();
        let calls = std::cell::Cell::new(0);
        let mut sample = |s: &mut Snapshot, secs, v| -> Port {
            s.time = s.time + Dur::secs(secs);
            s.ports[0].rx_bytes = 20;
            m.sample(s, |_, _| {
                calls.set(calls.get() + 1);
                v
            });
            s.ports[0].clone()
        };
        let empty = PortSample::default();
        sample(&mut s, 0, raw);
        assert_eq!(sample(&mut s, 5, empty).rx_bytes, 1500);
        assert_eq!(calls.get(), 1);
        let fields =
            s.fields(None, &crate::CfgInfo::default(), &BTreeMap::new(), &crate::StationSink::default());
        for table in ["if_table", "port_table"] {
            let row = &fields[table][0];
            if table == "port_table" {
                assert_eq!(row["tx_multicast"], 3);
                assert_eq!(row["rx_broadcast"], 1);
                assert_eq!(row["tx_broadcast"], 2);
            }
            for (key, n) in [
                ("rx_bytes", 1500),
                ("tx_bytes", 2000),
                ("rx_packets", 13),
                ("tx_packets", 20),
                ("rx_multicast", 2),
                ("rx_errors", 1),
                ("tx_errors", 2),
                ("rx_dropped", 3),
                ("tx_dropped", 4),
            ] {
                assert_eq!(row[key], n, "{table} {key}");
            }
        }
        assert_eq!(sample(&mut s, 60, empty).rx_bytes, 1500);
        assert_eq!(calls.get(), 2);
        for (n, want) in [(0, 1500), (1510, 1510), (5, 1510), (17, 1522)] {
            raw.raw[0] = n;
            assert_eq!(sample(&mut s, 60, raw).rx_bytes, want);
        }
        s.ports[0].linked = 5;
        assert_eq!(sample(&mut s, 60, empty).rx_bytes, 20);
        raw.raw[0] = 99999;
        assert_eq!(sample(&mut s, 360, raw).rx_bytes, 20);
        raw.raw[0] += 10;
        assert_eq!(sample(&mut s, 60, raw).rx_bytes, 30);
        s.ports[0].linked = 0;
        assert_eq!(sample(&mut s, 60, raw).rx_bytes, 20);
    }
}
