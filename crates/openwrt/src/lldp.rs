// SPDX-License-Identifier: GPL-2.0-or-later

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LLDPNeighbor {
    pub port: String, // local interface (lan1, wan, ...)
    pub chassis_id: String,
    pub chassis_des: String,
    pub port_id: String,
    pub port_descr: String,
}
use serde_json::Value;

// lldpd's json0 emits arrays even for single elements. Older json uses
// the interface and chassis names as object keys.
pub(crate) fn parse_lldp(b: &str) -> Vec<LLDPNeighbor> {
    let Ok(root) = base::json::value(b.as_bytes()) else { return Vec::new() };
    let mut out = Vec::new();
    for l in list(root.get("lldp")) {
        for entry in list(l.get("interface")) {
            for (name, iface) in named(entry, &["chassis", "port", "via"]) {
                let mut n = LLDPNeighbor { port: name.into(), ..Default::default() };
                for chassis in list(iface.get("chassis")) {
                    for (_, ch) in named(chassis, &["id", "descr"]) {
                        n.chassis_id = string(ch.get("id")).into();
                        n.chassis_des = string(ch.get("descr")).into();
                    }
                }
                for p in list(iface.get("port")).iter().filter(|v| v.is_object()) {
                    n.port_id = string(p.get("id")).into();
                    n.port_descr = string(p.get("descr")).into();
                }
                if !n.port.is_empty() && !n.chassis_id.is_empty() {
                    out.push(n);
                }
            }
        }
    }
    out.sort_by(|a, b| a.port.cmp(&b.port));
    out
}

fn list(value: Option<&Value>) -> &[Value] {
    match value {
        None | Some(Value::Null) => &[],
        Some(Value::Array(rows)) => rows,
        Some(one) => std::slice::from_ref(one),
    }
}
fn string(mut value: Option<&Value>) -> &str {
    loop {
        value = match value {
            Some(Value::String(s)) => return s,
            Some(Value::Array(a)) => a.first(),
            Some(Value::Object(m)) => m.get("value"),
            _ => return "",
        };
    }
}
fn named<'a>(v: &'a Value, keys: &[&str]) -> Vec<(&'a str, &'a Value)> {
    let Some(m) = v.as_object() else { return Vec::new() };
    if keys.iter().any(|k| m.contains_key(*k)) {
        return vec![(string(m.get("name")), v)];
    }
    m.iter()
        .filter_map(|(name, e)| {
            list(Some(e)).iter().rev().find(|x| x.is_object()).map(|x| (name.as_str(), x))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const JSON0: &str = r#"{"lldp":[{"interface":[
 {"name":"lan1","via":"LLDP","rid":"1","age":"0 day, 00:01:23",
  "chassis":[{"id":[{"type":"mac","value":"02:00:00:00:00:01"}],"name":[{"value":"switch"}],"descr":[{"value":"A switch"}],
              "capability":[{"type":"Bridge","enabled":true}]}],
  "port":[{"id":[{"type":"local","value":"Port 5"}],"descr":[{"value":"Port 5"}],"ttl":[{"value":"120"}]}]},
 {"name":"br-lan","via":"LLDP","chassis":[{"id":[{"type":"mac","value":"02:00:00:00:00:02"}]}],"port":[{"id":[{"type":"ifname","value":"eth9"}]}]}
]}]}"#;
    const KEYED: &str = r#"{"lldp":{"interface":{"lan1":{"via":"LLDP","rid":"1",
 "chassis":{"switch":{"id":{"type":"mac","value":"02:00:00:00:00:01"},"descr":"A switch"}},
 "port":{"id":{"type":"local","value":"Port 5"},"descr":"Port 5"}}}}}"#;
    #[test]
    fn both_formats() {
        let want = LLDPNeighbor {
            port: "lan1".into(),
            chassis_id: "02:00:00:00:00:01".into(),
            chassis_des: "A switch".into(),
            port_id: "Port 5".into(),
            port_descr: "Port 5".into(),
        };
        let rows = parse_lldp(JSON0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], want);
        assert_eq!(rows[0].port, "br-lan");
        assert_eq!(parse_lldp(KEYED), [want]);
        for s in ["", "not json", r#"{"lldp":[{}]}"#, r#"{"lldp":{"interface":[]}}"#] {
            assert_eq!(parse_lldp(s), Vec::<LLDPNeighbor>::new());
        }
    }

    #[test]
    fn lldp_table() {
        let base="=== board\n{}\n=== port lan1\nmac=02:00:00:00:00:01\nspeed=1000\nduplex=full\noper=up\nbrport=0x1\n=== lldp\n";
        let fields = |lldp: &str| {
            let mut s = crate::parse(format!("{base}{lldp}").as_bytes(), base::Time::ZERO).unwrap();
            s.fields(
                None,
                &crate::CfgInfo::default(),
                &std::collections::BTreeMap::new(),
                &crate::StationSink::default(),
            )
        };
        assert_eq!(
            fields(JSON0)["lldp_table"],
            serde_json::json!([{"local_port_idx":1,"local_port_name":"lan1","is_wired":true,"chassis_id":"02:00:00:00:00:01","chassis_descr":"A switch","port_id":"Port 5","port_descr":"Port 5"}])
        );
        assert!(!fields("").contains_key("lldp_table"));
    }
}
