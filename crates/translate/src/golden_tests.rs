// SPDX-License-Identifier: GPL-2.0-or-later

//! The plan against the recorded results.

use crate::testutil::in_parts;
use crate::{parse_cfg, parse_uci, plan, Features, Op, Plan, ACL, VAP};
use serde::de::DeserializeOwned;
use serde_json::{from_str, from_value, json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A field of the input. An empty map or list may be recorded as null.
fn field<T: DeserializeOwned + Default>(v: &Value, name: &str) -> T {
    from_value::<Option<T>>(v[name].clone()).unwrap_or_else(|e| panic!("{name}: {e}")).unwrap_or_default()
}

fn names(set: BTreeMap<String, bool>) -> BTreeSet<String> {
    set.into_iter().filter(|(_, on)| *on).map(|(name, _)| name).collect()
}

/// `Features` out of the recorded input.
pub(crate) fn features(v: &Value) -> Features {
    Features {
        defer_vlans: field(v, "DeferVLANs"),
        refused_bridge: field(v, "RefusedBridge"),
        tdls: field(v, "TDLS"),
        pmksa: field(v, "PMKSA"),
        owe_transition: field(v, "OWETransition"),
        owe: field(v, "OWE"),
        ap_addr: field(v, "APAddr"),
        uplink_port: field(v, "UplinkPort"),
        switch_uplink: field(v, "SwitchUplink"),
        switch_ports: field(v, "SwitchPorts"),
        k: field(v, "K"),
        v: field(v, "V"),
        r: field(v, "R"),
        bridge_filter: field(v, "BridgeFilter"),
        bridge_multicast: field(v, "BridgeMulticast"),
        force11k: field(v, "Force11k"),
        mesh_down: field(v, "MeshDown"),
        phys: field(v, "Phys"),
        sections: field(v, "Sections"),
        allow_wired_only: field(v, "AllowWiredOnly"),
        tx_power: field(v, "TxPower"),
        auto_channel: field(v, "AutoChannel"),
        channels: field(v, "Channels"),
        ft_relay: field(v, "FTRelay"),
        no_ft_psk: names(field(v, "NoFTPSK")),
        no_ft_sae: names(field(v, "NoFTSAE")),
        split_bss_options: field(v, "SplitBSSOptions"),
        requires_psk_file: field(v, "RequiresPSKFile"),
        apvlan: field::<Option<_>>(v, "APVLAN").map(names),
        radius: field(v, "RADIUS"),
        eap_sha256: field(v, "EAPSHA256"),
        dynamic_vlan: field(v, "DynamicVLAN"),
        enterprise_unknown: field(v, "EnterpriseUnknown"),
        probe_error: field(v, "ProbeError"),
        no_radios: field(v, "NoRadios"),
        ccmp: field(v, "CCMP"),
        cmac: field(v, "CMAC"),
        // not in the recorded input
        ..Features::default()
    }
}

/// An empty list or map is recorded as null.
fn nil_if_empty(v: Value) -> Value {
    match &v {
        Value::Array(a) if a.is_empty() => Value::Null,
        Value::Object(o) if o.is_empty() => Value::Null,
        _ => v,
    }
}

/// `Op` as it is recorded.
pub(crate) fn op_json(op: &Op) -> Value {
    json!({
        "List": nil_if_empty(json!(op.values())),
        "Del": op.is_del(),
        "Key": op.key,
        "Value": op.value(),
        "Old": op.old,
        "Secret": op.secret,
    })
}

fn plan_json(r: &Plan) -> BTreeMap<&'static str, Value> {
    let ap = |ap: &VAP| json!({"SSID": ap.ssid, "Device": ap.device, "Guest": ap.guest, "Scheduled": ap.scheduled});
    let acl = |a: &ACL| json!({"Section": a.section, "Policy": a.policy.as_str(), "MACs": nil_if_empty(json!(a.macs))});
    let aps: serde_json::Map<String, Value> =
        r.required_aps.iter().map(|(s, a)| (s.clone(), ap(a))).collect();
    let schedules: Vec<Value> = r
        .schedules
        .iter()
        .map(|s| json!({"Section": s.section, "OnDuring": s.on_during, "Windows": nil_if_empty(json!(s.windows))}))
        .collect();
    // The notes were recorded in no fixed order.
    let mut notes = r.notes.clone();
    notes.sort();
    [
        ("ManagedVLANs", json!(r.managed_vlans)),
        ("RequiredAPs", json!(aps)),
        ("EnabledRadios", json!(r.enabled_radios)),
        ("Ops", r.ops.iter().map(op_json).collect()),
        ("Lines", r.ops.iter().map(Op::to_string).collect()),
        ("Notes", json!(notes)),
        ("Skipped", json!(r.skipped)),
        ("Schedules", json!(schedules)),
        ("ACLs", r.acls.iter().map(acl).collect()),
        ("EnterpriseDeferred", json!(r.enterprise_deferred.as_deref().unwrap_or_default())),
        ("NoRadios", json!(r.no_radios)),
        ("WiredOnly", json!(r.wired_only)),
    ]
    .into_iter()
    .map(|(k, v)| (k, nil_if_empty(v)))
    .collect()
}

/// The fields that differ, one line for each difference in a list.
fn differences(input: &Value, output: &Value) -> Vec<String> {
    let r = plan(&field(input, "cfg"), &field(input, "cur"), &features(&input["features"]));
    let got = plan_json(&r);
    assert_eq!(got.len(), output.as_object().unwrap().len(), "a field is not compared");
    let mut out = Vec::new();
    for (name, got) in got {
        let mut want = nil_if_empty(output[name].clone());
        if name == "Schedules" {
            for s in want.as_array_mut().into_iter().flatten() {
                s["Windows"] = nil_if_empty(s["Windows"].take());
            }
        }
        if got == want {
            continue;
        }
        let list = |v: &Value| v.as_array().cloned().unwrap_or_else(|| vec![v.clone()]);
        let (got, want) = (list(&got), list(&want));
        let before = out.len();
        out.extend(got.iter().filter(|g| !want.contains(g)).map(|g| format!("{name}: only planned: {g}")));
        out.extend(want.iter().filter(|w| !got.contains(w)).map(|w| format!("{name}: only recorded: {w}")));
        if out.len() == before {
            out.push(format!("{name}: the order differs: {got:?}, want {want:?}"));
        }
    }
    out
}

#[test]
fn golden_plan() {
    for case in base::golden::cases("translate/plan.jsonl") {
        let diff = differences(&case.input, &case.output);
        assert!(diff.is_empty(), "{}:\n{}", case.name, diff.join("\n"));
    }
}

// Files of the same form that are too big for the tree: OXIDAIR_GOLDEN_PLAN names
// one.
#[test]
fn golden_plan_random() {
    let Ok(path) = std::env::var("OXIDAIR_GOLDEN_PLAN") else { return };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines.is_empty(), "{path}: no cases");
    let failed = std::sync::Mutex::new(Vec::new());
    in_parts(0..lines.len() as u64, |part| {
        for i in part {
            let case: Value = from_str(lines[usize::try_from(i).unwrap()]).unwrap();
            let diff = differences(&case["in"], &case["out"]);
            if !diff.is_empty() {
                failed.lock().unwrap().push(format!("{}:\n{}\n", case["name"], diff.join("\n")));
            }
        }
    });
    let failed = failed.into_inner().unwrap();
    println!("{} cases, {} differ", lines.len(), failed.len());
    assert!(
        failed.is_empty(),
        "{} of {} differ\n{}",
        failed.len(),
        lines.len(),
        failed[..failed.len().min(15)].join("\n")
    );
}

#[test]
fn golden_parsers() {
    fn compare(file: &str, parse: impl Fn(&str) -> BTreeMap<String, String>) {
        for case in base::golden::cases(file) {
            let got = parse(case.input.as_str().unwrap());
            assert_eq!(json!(got), case.output, "{file}: {}", case.name);
        }
    }
    compare("translate/parse_cfg.jsonl", parse_cfg);
    compare("translate/parse_uci.jsonl", parse_uci);
}
