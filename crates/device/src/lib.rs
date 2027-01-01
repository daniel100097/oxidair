// SPDX-License-Identifier: GPL-2.0-or-later

//! The device side of the inform protocol: the state a UniFi AP keeps (key,
//! cipher, cfgversion, adopted), the payload it sends, and what it does with
//! each controller reply. It never applies firmware.
//!
//! Reply handling: docs/internals.md (open-unifi docs/PROTOCOL-mgmt.md §6,
//! unifi-emu inform/session.go).

mod clientrate;
mod event;
#[cfg(test)]
mod golden_tests;
mod portal;
#[cfg(test)]
mod robust_tests;
mod session;
mod sha512crypt;
mod sshadopt;
mod syslog;
#[cfg(test)]
mod testutil;
mod unhandled;

pub use clientrate::{ClientRate, CLIENT_RATE_GRACE};
pub use portal::{decrypt_ec, encrypt_ec, new_guest_token, parse_portal_guest, PortalGuest, PORTAL_PORT};
pub use session::{
    mask_hex, parse_macs, valid_inform_url, write_file, write_file_atomic, Action, Outcome, Reply,
    RollbackReason, Session, State, CONFIRMED_SETTINGS, HISTORY_KEEP,
};
pub use sha512crypt::check_sha512_crypt;
pub use sshadopt::{AdoptRequest, GuestGate, SshAdopt, SshServer};
pub use syslog::{new_hash_id, open_syslog, seal_syslog, MAX_SYSLOG_DATAGRAM};
pub use unhandled::{Ledger, Unhandled};
