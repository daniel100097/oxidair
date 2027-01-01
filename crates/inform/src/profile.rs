// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{U7PG2_MODEL, U7PG2_MODEL_DISPLAY, U7PG2_VERSION};
use std::collections::BTreeMap;

/// The controller gates WPA3, 80 MHz, mesh etc. on these words. The
/// translator clamps whatever the real hardware cannot do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    pub model: String,
    pub display: String,
    pub version: String,
    pub fw_caps: i64,
    pub fw2_caps: i64,
    pub wifi_caps: i64,
    pub wifi_caps2: i64,
    pub radios: BTreeMap<String, RadioProfile>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RadioProfile {
    pub ieee_modes: i64,
    pub radio_caps: i64,
    pub radio_caps2: i64,
    pub is_11ac: bool,
    pub has_dfs: bool,
    pub has_fccdfs: bool,
    pub min_tx: i64,
    pub max_tx: i64,
    pub nss: i64,
}

/// The UAP-AC-Pro on 6.8.2.15592 recorded by open-unifi's test harness.
pub fn u7pg2() -> Profile {
    let ng = RadioProfile {
        ieee_modes: 10,
        radio_caps: 16420,
        radio_caps2: 27,
        min_tx: 6,
        max_tx: 22,
        nss: 3,
        ..Default::default()
    };
    let na = RadioProfile {
        ieee_modes: 21,
        radio_caps: 50479140,
        is_11ac: true,
        has_dfs: true,
        has_fccdfs: true,
        ..ng
    };
    Profile {
        model: U7PG2_MODEL.into(),
        display: U7PG2_MODEL_DISPLAY.into(),
        version: U7PG2_VERSION.into(),
        fw_caps: 3892247871,
        fw2_caps: 1208549376,
        wifi_caps: 559857373,
        wifi_caps2: 48,
        radios: BTreeMap::from([("ng".into(), ng), ("na".into(), na)]),
    }
}
