// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Where a line has its time from, and what it reads and writes.
//!
//! It is the system, but for some tests of this crate: they judge what a line does at an hour, and no loaded computer may choose that hour. There,
//! two threads share a clock that goes on when both of them wait, and a connection that takes exactly as long as it is told to
//! (`src/simulated_tests.rs`).

#[cfg(not(test))]
pub(crate) use std::{
    net::TcpStream as Socket,
    thread::sleep,
    time::{Instant, SystemTime},
};

/// The one who waits for the other end.
#[cfg(not(test))]
pub(crate) type SocketReader =
    bitcoin2050_timed_stream::TimedReader<std::sync::Arc<std::net::TcpStream>>;

#[cfg(test)]
pub(crate) use simulated::{Instant, Socket, SocketReader, SystemTime, sleep};

#[cfg(test)]
#[path = "simulated_tests.rs"]
pub(crate) mod simulated;
