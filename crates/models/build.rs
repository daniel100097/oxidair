// SPDX-License-Identifier: GPL-2.0-or-later

//! Compile the catalogue once on the build host. The router gets a sorted
//! slice of borrowed strings and radio profiles, with no JSON parser, heap
//! allocation or initialization step for the catalogue.

use serde_json::Value;
use std::{collections::BTreeMap, env, fs::File, io::Write, path::PathBuf};

fn text<'a>(item: &'a Value, key: &str) -> Result<&'a str, String> {
    item.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing text for {key}"))
}

fn number(item: &Value, key: &str) -> Result<i64, String> {
    item.get(key).and_then(Value::as_i64).ok_or_else(|| format!("missing number for {key}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=catalog.json");
    let catalog: Value = serde_json::from_slice(include_bytes!("catalog.json"))?;
    let mut sorted = BTreeMap::new();
    for m in catalog.get("models").and_then(Value::as_array).ok_or("missing models")? {
        sorted.insert(text(m, "model")?, m);
    }
    let path = PathBuf::from(env::var("OUT_DIR")?).join("catalog.rs");
    let mut out = File::create(path)?;
    writeln!(out, "// SPDX-License-Identifier: GPL-2.0-or-later")?;
    writeln!(out, "static CATALOG: &[Model] = &[")?;
    for (code, m) in sorted {
        writeln!(
            out,
            "Model {{ code:{code:?}, display:{:?}, version:{:?}, gen:{}, radios:&[",
            text(m, "display")?,
            text(m, "version")?,
            number(m, "gen")?
        )?;
        for r in m.get("radios").and_then(Value::as_array).ok_or("missing radios")? {
            writeln!(
                out,
                "Radio {{ band:{:?}, nss:{}, min_tx:{}, max_tx:{} }},",
                text(r, "band")?,
                number(r, "nss")?,
                number(r, "min_tx")?,
                number(r, "max_tx")?
            )?;
        }
        writeln!(out, "] }},")?;
    }
    writeln!(out, "];")?;
    Ok(())
}
