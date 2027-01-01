// SPDX-License-Identifier: GPL-2.0-or-later

//! Turns a UniFi AP system_cfg into OpenWrt UCI wireless settings and diffs
//! them against the AP's current UCI.
//!
//! `plan` returns the changes. Nothing here applies them. Secrets
//! (passphrases) are never printed, nor anything worked out from them.

mod acl;
mod bcfilt;
mod channels;
mod countries;
mod duplicate;
mod enterprise;
mod guest;
mod guest_dns;
mod management;
mod meshdown;
mod multicast;
mod network;
mod owe;
mod owe_pair;
mod power;
mod ppsk;
mod qos;
mod rates;
#[cfg(test)]
mod robust_tests;
mod schedule;
mod stamgr;
mod steering;
mod syslog;
mod translate;
mod users;
mod vlan;
mod wlan_options;

#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod testutil;

pub use acl::*;
pub use bcfilt::*;
pub use channels::*;
pub use duplicate::*;
pub use guest::*;
pub use guest_dns::*;
pub use management::{MGMT_BRIDGE, MGMT_DEVICE};
pub use meshdown::*;
pub use qos::*;
pub use schedule::*;
pub use steering::*;
pub use translate::*;
pub use users::*;
