// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The other end of a line, that says what the input tells it to.

#![allow(dead_code, reason = "each target takes what it needs")]

use std::io::{self, Read, Write};
use std::sync::LazyLock;

use bitcoin2050_private_line::{Caller, Door, OwnKey, Person, SecretKey};
use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};

pub(crate) const PURPOSE: &str = "fuzzing";
/// Later than any run of these targets, and earlier than what a caller refuses.
const HOURS: u64 = 30 * 3_600;

/// What to say next, from all that was heard. Nothing more: the line ends.
type Parts<'a> = Box<dyn FnMut(&[u8]) -> Option<Vec<u8>> + 'a>;

/// Says each part in turn. A part may depend on all that was heard until then.
pub(crate) struct Scripted<'a> {
    heard: Vec<u8>,
    to_say: Vec<u8>,
    said: usize,
    parts: Parts<'a>,
}

impl<'a> Scripted<'a> {
    pub(crate) fn new(parts: impl FnMut(&[u8]) -> Option<Vec<u8>> + 'a) -> Self {
        Self {
            heard: Vec::new(),
            to_say: Vec::new(),
            said: 0,
            parts: Box::new(parts),
        }
    }
}

impl Read for Scripted<'_> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        while self.said == self.to_say.len() {
            let Some(next) = (self.parts)(&self.heard) else {
                return Ok(0);
            };
            (self.to_say, self.said) = (next, 0);
        }
        let count = self
            .to_say
            .get(self.said..)
            .unwrap_or_default()
            .read(room)?;
        self.said += count;
        Ok(count)
    }
}

impl Write for Scripted<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.heard.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[expect(
    clippy::expect_used,
    reason = "a fixed seed gives a key, or nothing here has a sense"
)]
pub(crate) fn key_of(person: u8) -> SecretKey {
    let structure =
        FxmssStructure::new(TreeShape::Unbalanced, 255).expect("a shape of the standard");
    generate_keys(&[person; 48], structure)
}

pub(crate) fn person(number: u8) -> Person {
    Person {
        name: number.to_string(),
        key: key_of(number).public_key(),
    }
}

/// The server has the key 1, and Ana, whom it knows, the key 2.
#[expect(
    clippy::expect_used,
    reason = "without a door, nothing here has a sense"
)]
pub(crate) static DOOR: LazyLock<Door> = LazyLock::new(|| {
    Door::new(PURPOSE, OwnKey::in_memory(key_of(1)), vec![person(2)]).expect("a door")
});

pub(crate) static ANA: LazyLock<Caller> =
    LazyLock::new(|| Caller::new(PURPOSE, OwnKey::in_memory(key_of(2))));

#[expect(
    clippy::expect_used,
    reason = "a computer whose clock is before 1970 does not fuzz"
)]
pub(crate) fn end_of_the_day() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.expect("a clock").as_secs() + HOURS
}
