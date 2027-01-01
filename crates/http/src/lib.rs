// SPDX-License-Identifier: GPL-2.0-or-later

//! HTTP/1.1 as far as the program needs it: a client for the inform and the
//! UniFi API and a server for the guest portal.

mod client;
mod head;
mod io;
pub mod server;
mod tls;
mod url;

pub use client::{dial, Client, Dial, Reply};
pub use tls::{handshake, Roots};
