// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The same work, done over a call of `bitcoin2050-private-line` and over TLS 1.3: each end proves who it is, then
//! they talk.

mod keys;
mod ours;
mod rustls_side;
mod tls;
mod tunnel;

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

pub use ours::Ours;
pub use rustls_side::Rustls;
pub use tls::Tls;

/// Why a side of the comparison fails: it stops there.
pub type Failure = Box<dyn Error + Send + Sync>;

/// A connection that is open, both ends known.
pub trait Connection {
    /// Sends a message.
    ///
    /// # Errors
    ///
    /// The line failed.
    fn say(&mut self, message: &[u8]) -> Result<(), Failure>;

    /// Waits for a message, and gives how many bytes it has.
    ///
    /// # Errors
    ///
    /// The line failed.
    fn hear(&mut self) -> Result<usize, Failure>;
}

/// One side of the comparison: a server that runs, and a client that connects to it.
pub trait Side {
    /// For the table.
    fn name(&self) -> String;

    /// Where the server listens.
    fn address(&self) -> SocketAddr;

    /// Connects to `address`: the server, or what stands in front of it.
    ///
    /// # Errors
    ///
    /// The server is not the one expected, or the line failed.
    fn open(&self, address: SocketAddr) -> Result<Box<dyn Connection>, Failure>;

    /// Connects, sends a message, and waits for its answer. The connection closes.
    ///
    /// # Errors
    ///
    /// Those of [`Side::open`].
    fn ask(&self, address: SocketAddr, message: &[u8]) -> Result<usize, Failure> {
        let mut connection = self.open(address)?;
        connection.say(message)?;
        connection.hear()
    }
}

/// The server answers the messages that begin with this letter, with the same bytes. It is silent for the others.
pub const PLEASE_ANSWER: u8 = b'q';
/// Nobody waits longer than this, on either side.
pub const PATIENCE: Duration = Duration::from_secs(60);
