// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys of the day of the one who answers: one pair, the same for every call, that its owner has signed.

use bitcoin2050_shrincs::PublicKey;

use crate::day::{END_BYTES, Role, SIGNATURE_BYTES, text_to_sign};
use crate::error::CallError;
use crate::own_key::OwnKey;
use crate::secrets::{KeyPair, PUBLIC_PAIR_BYTES, STACK_OF_THE_KEYS, leaving_nothing};

/// What shows that the keys of the day are those of somebody: the two public keys, their end, and the signature.
pub(crate) const DAY_PROOF_BYTES: usize = PUBLIC_PAIR_BYTES + END_BYTES + SIGNATURE_BYTES;

pub(crate) struct DayKeys {
    pub(crate) pair: KeyPair,
    pub(crate) owner: PublicKey,
    /// In seconds since 1970.
    pub(crate) end: u64,
    /// The same for every caller: a stranger who calls all day costs no signature.
    pub(crate) proof: Vec<u8>,
}

impl DayKeys {
    pub(crate) fn signed(own_key: &OwnKey, purpose: &str, end: u64) -> Result<Self, CallError> {
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let pair = KeyPair::fresh()?;
            let (public, end_bytes) = (pair.public(), end.to_be_bytes());
            let signature =
                own_key.sign(Role::Answers, &text_to_sign(&public, end_bytes, purpose))?;
            let proof = [&public[..], &end_bytes, &signature].concat();
            Ok(Self {
                pair,
                owner: *own_key.public_key(),
                end,
                proof,
            })
        })
    }
}
