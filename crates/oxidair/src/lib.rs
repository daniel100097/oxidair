// SPDX-License-Identifier: GPL-2.0-or-later

//! Oxidair is a daemon: it makes an OpenWrt access point adopt
//! into a UniFi controller as a UniFi AP model (-model, default U7PG2), reports
//! the AP's radios, clients and stats in the model's inform format, and
//! applies the controller's settings to OpenWrt (-apply; log-only otherwise).
//! It normally runs on the AP itself (-ap local, see /etc/init.d/oxidair);
//! without -ap it runs a made-up device for protocol testing.
//!
//! Safety:
//!   - every apply is checked and rolled back automatically if the Wi-Fi does
//!     not come up or the daemon cannot confirm it;
//!   - Ubiquiti firmware upgrades are answered but never downloaded or applied;
//!   - a made-up device uses only a locally administered MAC (02:...);
//!   - optional read-only UniFi health check (GET) every -health-every;
//!   - bad answers: keep informing, up to a minute apart (-max-errors N
//!     stops after N in a row instead);
//!   - keys are never logged; system_cfg is never logged (it holds the
//!     Wi-Fi passphrase).
//!
//! `Daemon` (daemon.rs) owns everything that changes. Its parts are fields, so
//! that one can work while it borrows `Core`, what they have in common. Threads
//! only send on channels, which `Daemon::wait_inform` (run.rs) serves.

pub mod flag;
pub mod settings;

mod acs;
mod actions;
mod active;
mod assoc;
mod bcfilt;
mod bssevents;
mod clientrate;
mod daemon;
mod devicelogin;
mod discovery;
mod doctor;
mod enterprise;
mod ft;
#[cfg(test)]
mod golden_tests;
mod guest;
mod guest_binding;
mod guest_dns;
mod leaves;
mod led;
mod mesh;
mod meshparent;
mod options;
mod policy;
mod portal;
mod portallimit;
mod radar;
mod reach;
mod refused_bridge;
mod replan;
mod report;
#[cfg(test)]
mod robust_tests;
mod rollback;
mod rssi;
mod run;
mod scan;
mod showplan;
mod signals;
#[cfg(test)]
mod sim;
mod snmp;
mod start;
mod status;
mod status_words;
mod sync;
mod syslog;
#[cfg(test)]
mod tool_tests;
mod traffic;
mod vlan_guard;
mod wireprobe_linux;

pub use start::main;
