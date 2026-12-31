// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A call between two programs of yours: nobody else reads it, nobody else changes it, and each end knows who is at
//! the other. It is made to resist quantum computers. Nobody signs during a call, each program does it once or twice a
//! day: a call opens faster than one of TLS 1.3 where both sides sign with keys that resist too.
//!
//! Each end has a key, and the public key of those it talks with. There is no name to buy and no authority to ask.
//! [`Caller`] is the side that calls, [`Door`] the side that is called, and [`KnownPeer`] a call over TCP, with its
//! words and its time limits. Over another stream, whatever reads and writes, [`Caller::call_on`] and
//! [`Door::let_in_on`] give a [`Line`].
//!
//! ```
//! use std::net::TcpListener;
//! use std::sync::Arc;
//! use std::thread;
//!
//! use bitcoin2050_private_line::{Caller, Door, OwnKey, PeopleInFolder, new_key_files, read_person, serve};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let folder = std::env::temp_dir().join(format!("private-line-doc-{}", std::process::id()));
//! # std::fs::create_dir_all(folder.join("may-call"))?;
//! // Once: a key for each program. `till.secret` stays with the till, and the warehouse gets `till.public`.
//! new_key_files(folder.join("warehouse"))?;
//! new_key_files(folder.join("till"))?;
//! std::fs::copy(folder.join("till.public"), folder.join("may-call/till.public"))?;
//!
//! // The warehouse. "stock v1" is the name of the program: both ends give the same.
//! let own_key = OwnKey::from_file(folder.join("warehouse.secret"))?;
//! let door = Door::new("stock v1", own_key, PeopleInFolder::new(folder.join("may-call"))?)?;
//! let listener = TcpListener::bind("127.0.0.1:0")?;
//! let address = listener.local_addr()?.to_string();
//! thread::spawn(move || {
//!     serve(&listener, &Arc::new(door), |_address, till| {
//!         let Ok(mut till) = till else { return }; // or say who was not let in, and why
//!         while let Ok(item) = till.hear("how many") {
//!             let count: &[u8] = if item == b"lamps" { b"12" } else { b"0" };
//!             till.say("count", count).ok();
//!         }
//!     })
//! });
//!
//! // The till.
//! let caller = Caller::new("stock v1", OwnKey::from_file(folder.join("till.secret"))?);
//! let mut warehouse = caller.call(&address, &read_person(folder.join("warehouse.public"))?)?;
//! warehouse.say("how many", b"lamps")?;
//! assert_eq!(warehouse.hear("count")?, b"12");
//! warehouse.hang_up()?; // Ok: they have heard everything
//! # std::fs::remove_dir_all(&folder)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Who gets what
//!
//! - **Nobody reads what is said, and nobody changes it.** To open a call that was recorded, somebody must break both
//!   ML-KEM and X25519, or take the secrets from one of the two computers during the call.
//! - **Each end knows who is at the other.** Who does not have the secret key of somebody, or their keys of the day,
//!   does not take their place. That rests on ML-KEM, X25519 and the signatures of SHRINCS.
//! - **Stolen keys of the day open no call that was recorded**, be they those of both ends: the name of the caller
//!   does not show either. Whoever has them takes the place of their owner until they end by the clock of the other end:
//!   a day, and as much more as this clock is late. Whoever has the keys of the caller finds which of the calls of that
//!   day were theirs, and not what was said.
//! - **A key that is stolen from one end does not make others of the other end.** Whoever has the key of the
//!   warehouse can say to the tills that they are the warehouse, and cannot say to the warehouse that they are a
//!   till.
//! - **The name of the caller is shown to the one who was called, and to nobody else.** A caller who is refused does
//!   not learn why, and somebody who shows the public key of another learns nothing of the list.
//! - **A call that somebody plays again gives nothing**, and nobody can have the two ends take an older version or
//!   another cipher.
//! - **Inside a call, the keys change**: who takes them from the memory does not open what was said more than 1,024
//!   messages before.
//!
//! # Seen by whoever listens
//!
//! That this is a call of this protocol, between which two addresses, when, how many bytes each message has, and whether
//! each processor has instructions for AES. That a line is slow, or that a lot is said on it at once: it leaves in pieces
//! then. Whether the program at the other end hears or is at work, for its line answers when it hears; and how
//! long the one who speaks, or waits, is patient. Whether a caller was refused: the line ends there. That two addresses are the
//! same server, which shows the same keys all day, and when these end. For whoever has the public key of the server, that
//! this is the one, and whether a name of a program that they think of is the right one. And that two calls have the same
//! caller, when the same caller has called more than 256 times in a day, or was started again; not which caller. Somebody
//! who holds the line can also cut it, or keep a message back: [`KnownPeer::said_ago`] tells how old it is.
//!
//! # How it works
//!
//! The exchange is written at the top of `src/exchange.rs`: three messages, 18,853 bytes, and then sealed messages
//! alone. The clocks of the two computers must agree within ten hours, because keys last for a day.

#![warn(missing_debug_implementations)]

mod call_keys;
mod caller;
mod clock;
mod crossing;
mod day;
mod day_keys;
mod door;
mod error;
mod exchange;
mod files;
mod key_text;
mod known_peer;
mod line;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod memory_tests;
mod moment;
mod own_key;
mod people;
mod people_in_folder;
mod private_file;
mod question;
mod rights;
mod seal;
mod secrets;
mod seen_signatures;
mod server;
mod their_clock;
mod timed_stream;
mod unheard;
mod waiting_room;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod whole_memory;

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

pub use bitcoin2050_shrincs::{PublicKey, SecretKey};
pub use caller::Caller;
#[cfg(feature = "test-support")]
pub use caller::file_of_the_day_is_sound;
pub use door::Door;
pub use error::{CallError, KeyFileError, KeyFileProblem};
pub use exchange::BYTES_OF_AN_EXCHANGE;
pub use files::{new_key_files, read_person};
pub use known_peer::KnownPeer;
pub use line::{Line, MOST_BYTES, MOST_WORD_BYTES};
pub use own_key::OwnKey;
pub use people::{People, Person, fingerprint};
pub use people_in_folder::PeopleInFolder;
pub use seal::Cipher;
pub use server::{MOST_CALLS, MOST_CALLS_OF_ONE, MOST_STRANGERS, Server, Stop, serve};
