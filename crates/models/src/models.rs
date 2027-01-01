// SPDX-License-Identifier: GPL-2.0-or-later

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Radio {
    pub band: &'static str,
    pub nss: i64,
    pub min_tx: i64,
    pub max_tx: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Model {
    pub code: &'static str,
    pub display: &'static str,
    pub version: &'static str,
    pub gen: i64,
    pub radios: &'static [Radio],
}

include!(concat!(env!("OUT_DIR"), "/catalog.rs"));

pub fn all() -> &'static [Model] {
    CATALOG
}

pub fn lookup(code: &str) -> Option<Model> {
    let i = CATALOG
        .binary_search_by(|m| m.code.bytes().cmp(code.bytes().map(|b| b.to_ascii_uppercase())))
        .ok()?;
    CATALOG.get(i).copied()
}

impl Model {
    /// In-wall units number front jacks first. Zero keeps the usual port 1.
    pub fn rear_uplink_port(&self) -> i64 {
        match self.code {
            "U6IW" | "UAIW6" | "U6ENTIW" | "UHDIW" => 5,
            "U7IW" => 3,
            _ => 0,
        }
    }

    pub fn bands(&self) -> String {
        let mut bands = String::new();
        for r in self.radios {
            if !bands.is_empty() {
                bands.push('+');
            }
            bands.push_str(r.band);
        }
        bands
    }
}

impl std::fmt::Display for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:<8} {:<28} Wi-Fi {}  {}", self.code, self.display, self.gen, self.bands())
    }
}

/// The AC-Pro has the only measured set of capability words. Other models
/// keep those words with their own identity, radio limits and generation.
pub fn profile(m: Model) -> inform::Profile {
    let mut p = inform::u7pg2();
    if m.code == p.model {
        return p;
    }
    p.model = m.code.into();
    p.display = m.display.into();
    if !m.version.is_empty() {
        p.version = m.version.into();
    }
    let base = std::mem::take(&mut p.radios);
    for r in m.radios {
        let band = if r.band == "6e" { "na" } else { r.band };
        let rp = inform::RadioProfile {
            nss: r.nss,
            min_tx: r.min_tx,
            max_tx: r.max_tx,
            is_11ac: r.band != "ng" && m.gen >= 5,
            ..base.get(band).copied().unwrap_or_default()
        };
        p.radios.insert(r.band.into(), rp);
    }
    p
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AP {
    pub bands: Vec<String>,
    pub nss: i64,
    pub gen: i64,
}

// Each distance is at most u64::MAX. Even both weighted terms
// together are below 2^68, so subtraction cannot overflow i128.
#[expect(clippy::arithmetic_side_effects, reason = "weighted u64 differences fit in i128")]
pub fn suggest(ap: &AP) -> Vec<Model> {
    let mut ranked = Vec::new();
    for m in CATALOG.iter().filter(|m| m.gen != 0) {
        // Count each band, including duplicates. The catalogue has at most
        // three radios per AP, so no scratch vector or sorting is needed.
        let same = m.radios.len() == ap.bands.len()
            && m.radios.iter().all(|r| {
                m.radios.iter().filter(|x| x.band == r.band).count()
                    == ap.bands.iter().filter(|b| *b == r.band).count()
            });
        let streams = m.radios.iter().map(|r| r.nss).max().unwrap_or_default();
        let score = 100 * i128::from(same)
            - 10 * i128::from(m.gen.abs_diff(ap.gen))
            - 3 * i128::from(streams.abs_diff(ap.nss))
            + i128::from(m.code == inform::U7PG2_MODEL);
        ranked.push((score, m));
    }
    ranked.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.code.cmp(y.code)));
    ranked.into_iter().map(|(_, m)| *m).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::golden;

    #[test]
    fn catalog() {
        let m = lookup("u7pg2").unwrap();
        assert_eq!((m.display, m.gen), ("UniFi AP-AC-Pro", 5));
        let p = profile(m);
        assert_eq!(p.model, "U7PG2");
        assert!(p.radios["na"].is_11ac);
        assert!(!p.radios["ng"].is_11ac);
        assert_eq!(p, inform::u7pg2());
        assert_eq!(all().len(), 68);
        assert!(all().windows(2).all(|pair| pair[0].code < pair[1].code));
        assert!(lookup("missing").is_none());
        let tri = profile(lookup("U6ENT").unwrap());
        assert_eq!(tri.radios["6e"].radio_caps, p.radios["na"].radio_caps);
        assert_eq!(m.to_string(), "U7PG2    UniFi AP-AC-Pro              Wi-Fi 5  ng+na");
    }

    #[test]
    fn suggestions() {
        for (bands, nss, gen) in [("ng+na", 3, 5), ("ng+na+6e", 2, 6)] {
            let ap = AP { bands: bands.split('+').map(Into::into).collect(), nss, gen };
            let top = suggest(&ap)[0];
            assert_eq!(top.gen, gen);
            assert_eq!(top.bands(), bands);
        }
    }

    #[test]
    fn rear_uplink_port() {
        for (code, port) in [("U6IW", 5), ("U6ENTIW", 5), ("U7IW", 3), ("U7PG2", 0)] {
            assert_eq!(lookup(code).unwrap().rear_uplink_port(), port);
        }
    }

    #[test]
    fn golden_suggest() {
        for c in golden::cases("models/suggest.jsonl") {
            let ap = AP {
                bands: serde_json::from_value::<Option<Vec<String>>>(c.input["Bands"].clone())
                    .unwrap()
                    .unwrap_or_default(),
                nss: c.input["NSS"].as_i64().unwrap(),
                gen: c.input["Gen"].as_i64().unwrap(),
            };
            let codes = suggest(&ap).iter().map(|m| m.code).collect::<Vec<_>>();
            assert_eq!(serde_json::json!(codes), c.output, "{}", c.name);
        }
    }
}
