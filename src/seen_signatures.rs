// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The signatures that were verified already. Those of a day are the same bytes at each call, and on a processor without
//! instructions for SHA-256, to verify two of them takes as long as half of a call.
//!
//! A signature that is remembered was good once, for the same signer, the same role and the same text: nothing else is
//! taken for it. That of a stranger is remembered as that of a friend: how long a call takes says nothing of who is in
//! the list. It tells the first call of a day from the next ones, to whoever listens and knows that they come from the
//! same person.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use bitcoin2050_primitives::Sha256;
use bitcoin2050_shrincs::PublicKey;
use bitcoin2050_shrincs::params::PUBLIC_KEY_SIZE_BYTES;

use crate::day::{Role, SIGNATURE_BYTES, is_signed_by};

/// More people than most programs know. One more makes the program forget another: strangers fill no memory.
const MOST_SIGNERS: usize = 1_024;

/// For each signer, the hash of the last signature that was good, with all that it signs.
#[derive(Default)]
pub(crate) struct SeenSignatures {
    by_signer: Mutex<HashMap<[u8; PUBLIC_KEY_SIZE_BYTES], [u8; 32]>>,
}

impl SeenSignatures {
    /// Whether `signer` has signed `text` for this role. The same signature is verified once.
    pub(crate) fn is_signed_by(
        &self,
        signer: &PublicKey,
        role: Role,
        text: &[u8],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        let signer_bytes = signer.to_bytes();
        let shown = hash_of(&signer_bytes, role, text, signature);
        if self.lock().get(&signer_bytes) == Some(&shown) {
            return true;
        }
        if !is_signed_by(signer, role, text, signature) {
            return false;
        }
        self.remember(signer_bytes, shown);
        true
    }

    fn remember(&self, signer: [u8; PUBLIC_KEY_SIZE_BYTES], shown: [u8; 32]) {
        let mut by_signer = self.lock();
        if by_signer.len() >= MOST_SIGNERS && !by_signer.contains_key(&signer) {
            let forgotten = by_signer.keys().next().copied();
            if let Some(forgotten) = forgotten {
                by_signer.remove(&forgotten);
            }
        }
        by_signer.insert(signer, shown);
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<[u8; PUBLIC_KEY_SIZE_BYTES], [u8; 32]>> {
        // Each change is one step: a thread that stopped in the middle of another leaves the table whole.
        self.by_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One hash for each signer, role, text and signature. The first three parts have lengths that nobody chooses: that of the
/// text cannot be moved into another.
fn hash_of(
    signer: &[u8; PUBLIC_KEY_SIZE_BYTES],
    role: Role,
    text: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> [u8; 32] {
    let mut shown = Sha256::new();
    shown.update(role.as_bytes());
    shown.update(signer);
    shown.update(signature);
    shown.update(text);
    shown.finalize()
}

#[cfg(test)]
mod tests {
    use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};

    use super::*;
    use crate::own_key::OwnKey;

    fn own_key(seed: u8) -> OwnKey {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, u8::MAX).unwrap();
        OwnKey::in_memory(generate_keys(&[seed; 48], structure))
    }

    fn remembered(seen: &SeenSignatures) -> usize {
        seen.lock().len()
    }

    #[test]
    fn passing_a_good_signature_is_remembered_and_a_false_one_is_not() {
        let (ana, seen) = (own_key(7), SeenSignatures::default());
        let signature = ana.sign(Role::Calls, b"text").unwrap();
        assert!(!seen.is_signed_by(ana.public_key(), Role::Calls, b"another text", &signature));
        assert_eq!(remembered(&seen), 0);
        for _ in 0..2 {
            assert!(seen.is_signed_by(ana.public_key(), Role::Calls, b"text", &signature));
            assert_eq!(remembered(&seen), 1);
        }
    }

    /// While there is room, whoever comes makes nobody forgotten.
    #[test]
    fn neutral_two_signers_are_remembered_together() {
        let seen = SeenSignatures::default();
        for (signer, count) in [(1, 1), (2, 2), (1, 2), (3, 3)] {
            seen.remember([signer; PUBLIC_KEY_SIZE_BYTES], [signer; 32]);
            assert_eq!(remembered(&seen), count);
        }
    }

    /// Once a signature is remembered, nothing near it is taken for it.
    #[test]
    fn breaking_nothing_else_is_taken_for_a_signature_that_was_seen() {
        let (ana, bob, seen) = (own_key(7), own_key(8), SeenSignatures::default());
        let signature = ana.sign(Role::Calls, b"text").unwrap();
        assert!(seen.is_signed_by(ana.public_key(), Role::Calls, b"text", &signature));

        assert!(!seen.is_signed_by(bob.public_key(), Role::Calls, b"text", &signature));
        assert!(!seen.is_signed_by(ana.public_key(), Role::Answers, b"text", &signature));
        for text in [&b"texu"[..], b"tex", b"text ", b""] {
            assert!(!seen.is_signed_by(ana.public_key(), Role::Calls, text, &signature));
        }
        for place in [0, SIGNATURE_BYTES / 2, SIGNATURE_BYTES - 1] {
            let mut changed = signature;
            changed[place] ^= 1;
            assert!(!seen.is_signed_by(ana.public_key(), Role::Calls, b"text", &changed));
        }
    }

    /// The keys of the next day take the place of those of the day before.
    #[test]
    fn inverse_a_new_signature_of_the_same_signer_takes_the_place_of_the_last() {
        let (ana, seen) = (own_key(7), SeenSignatures::default());
        for text in [&b"monday"[..], b"tuesday", b"monday"] {
            let signature = ana.sign(Role::Answers, text).unwrap();
            assert!(seen.is_signed_by(ana.public_key(), Role::Answers, text, &signature));
            assert_eq!(remembered(&seen), 1);
        }
    }

    /// However many strangers call, the memory taken stays the same, and the last one is in it.
    #[test]
    fn derived_strangers_fill_no_memory() {
        let seen = SeenSignatures::default();
        for number in 0..3 * u32::try_from(MOST_SIGNERS).unwrap() {
            let mut signer = [0; PUBLIC_KEY_SIZE_BYTES];
            signer[..4].copy_from_slice(&number.to_le_bytes());
            seen.remember(signer, [1; 32]);
            assert!(remembered(&seen) <= MOST_SIGNERS);
            assert!(seen.lock().contains_key(&signer));
        }
    }
}
