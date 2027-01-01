// SPDX-License-Identifier: GPL-2.0-or-later

//! What every crate needs: errors, time, log, text formats and JSON. They give
//! the same bytes as unifi-openwrt did, whose files Oxidair takes over.

pub mod clock;
pub mod error;
pub mod exec;
pub mod golden;
pub mod json;
pub mod log;
pub mod net;
pub mod rand;
pub mod robust;
pub mod text;

pub use clock::{Dur, Time};
pub use error::{ignore, Error, Result};
pub use net::Url;
pub use text::{quote, StrMap};
