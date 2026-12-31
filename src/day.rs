// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the keys of a day have in common: their end, and the text that their owner signs.

use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_shrincs::PublicKey;
use bitcoin2050_shrincs::params::SHRINCS_SL_SIGNATURE_SIZE_BYTES;
use bitcoin2050_shrincs::verify;

use crate::error::CallError;
use crate::secrets::Secret;

/// Somebody who once read the memory of a program, or its file of the keys of the day, can take its place until these
/// keys end by the clock of the other end: a day, and as much more as this clock is late.
pub(crate) const KEYS_LAST_SECONDS: u64 = 24 * 3_600;
/// New keys are made when half of the day has passed.
pub(crate) const SECONDS_LEFT_FOR_NEW_KEYS: u64 = KEYS_LAST_SECONDS / 2;
/// Keys are shown while they have this left: the clock of the other end may be ahead by as much. It is less than what is
/// left when new ones are made, so that nobody waits for these.
pub(crate) const LEAST_SECONDS_SHOWN: u64 = 10 * 3_600;
/// The keys of a day end up to this much earlier. Everybody reads the end of those of a server: it does not tell the
/// second when they were signed, which is often the one when the program was started.
const MOST_SECONDS_EARLIER: u16 = 3_540;
/// A clock that is late sees keys that last longer. Beyond that, it is the clock that is wrong, or the keys that are
/// false.
const MOST_SECONDS_LEFT: u64 = KEYS_LAST_SECONDS + KEYS_LAST_SECONDS / 2;
/// The end of the keys, in seconds since 1970.
pub(crate) const END_BYTES: usize = 8;
/// A signature of SHRINCS that needs no memory of those before it. All have this length.
pub(crate) const SIGNATURE_BYTES: usize = SHRINCS_SL_SIGNATURE_SIZE_BYTES;

/// What a signature is for. The two differ, so that nobody sends our own signature back to us.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    Answers,
    Calls,
}

impl Role {
    pub(crate) fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Answers => b"private-line 1, the keys of the one who answers",
            Self::Calls => b"private-line 1, the keys of the one who calls",
        }
    }
}

/// In seconds since 1970. A clock that is before that is wrong.
pub(crate) fn now() -> Result<u64, CallError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map(|now| now.as_secs())
        .map_err(|_| CallError::AnotherDay)
}

/// When keys that are signed now end.
pub(crate) fn end_of_new_keys(now: u64) -> Result<u64, CallError> {
    let random = u16::from_le_bytes(*Secret::fresh()?);
    Ok(now + KEYS_LAST_SECONDS - u64::from(random % MOST_SECONDS_EARLIER))
}

/// Whether keys that somebody else signed are for today.
pub(crate) fn check_end(end: [u8; END_BYTES], now: u64) -> Result<(), CallError> {
    let left = u64::from_be_bytes(end).saturating_sub(now);
    if (1..=MOST_SECONDS_LEFT).contains(&left) {
        Ok(())
    } else {
        Err(CallError::AnotherDay)
    }
}

/// What the owner of the keys signs: `keys`, their end, and the name of the program. The first two have always the
/// same length in a role: nobody can move the limit between two parts.
pub(crate) fn text_to_sign(keys: &[u8], end: [u8; END_BYTES], purpose: &str) -> Vec<u8> {
    [keys, &end, purpose.as_bytes()].concat()
}

/// Whether `signer` has signed these keys for this role and this program.
pub(crate) fn is_signed_by(
    signer: &PublicKey,
    role: Role,
    text: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    verify(text, signature, role.as_bytes(), &signer.to_bytes()).is_ok()
}
