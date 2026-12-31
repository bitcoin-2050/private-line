// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Those who may come in.

use std::io;

use bitcoin2050_primitives::{Sha256, hex};
use bitcoin2050_shrincs::PublicKey;

/// How much of the hash of a key its fingerprint shows: enough that nobody makes another key with the same one.
const FINGERPRINT_BYTES: usize = 16;

/// Somebody, and the key that proves it is them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// For you alone: it is never sent.
    pub name: String,
    /// Their public key.
    pub key: PublicKey,
}

/// The list of those who may come in, wherever you keep it. It is asked at each call, once the caller has proved that
/// the key is theirs.
///
/// A `Vec<Person>` is one, [`PeopleInFolder`](crate::PeopleInFolder) another, and so is a function of yours:
///
/// ```
/// use bitcoin2050_private_line::{Door, OwnKey, Person, PublicKey};
///
/// fn open(own_key: OwnKey) -> Result<Door, bitcoin2050_private_line::CallError> {
///     let in_my_database = |key: &PublicKey| -> std::io::Result<Option<Person>> {
///         // Look for `key` there. An error says that nobody knows: the caller is not refused, and calls again.
///         Ok(None)
///     };
///     Door::new("my program", own_key, in_my_database)
/// }
/// ```
pub trait People: Send + Sync {
    /// The person who has this key, or nobody.
    ///
    /// # Errors
    ///
    /// The list cannot be read now.
    fn who_has(&self, key: &PublicKey) -> io::Result<Option<Person>>;
}

impl People for Vec<Person> {
    fn who_has(&self, key: &PublicKey) -> io::Result<Option<Person>> {
        Ok(self.iter().find(|person| person.key == *key).cloned())
    }
}

impl<Function> People for Function
where
    Function: Fn(&PublicKey) -> io::Result<Option<Person>> + Send + Sync,
{
    fn who_has(&self, key: &PublicKey) -> io::Result<Option<Person>> {
        self(key)
    }
}

/// Eight groups of four digits that stand for the whole of a key. A key came by mail, and somebody may have changed
/// it on the way: its owner reads these to you by telephone.
#[must_use]
pub fn fingerprint(key: &PublicKey) -> String {
    let hash = Sha256::digest(&key.to_bytes());
    let digits = hex::encode(
        hash.first_chunk::<FINGERPRINT_BYTES>()
            .map_or(&[], |part| part),
    );
    let mut groups = String::new();
    for (place, digit) in digits.chars().enumerate() {
        if place > 0 && place.is_multiple_of(4) {
            groups.push(' ');
        }
        groups.push(digit);
    }
    groups
}
