// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The secrets of a call: how two ends come to share them, what keys come out of them, and how they are wiped.

use std::ops::{Deref, DerefMut};

use bitcoin2050_primitives::Sha256;
use bitcoin2050_shrincs::wipe;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, MlKem768,
    Seed, TryKeyInit,
};
use zeroize::{Zeroizing, zeroize_stack};

use crate::error::CallError;

/// The public key of ML-KEM-768, and what is made with it for its owner (FIPS 203, table 3).
pub(crate) const KEM_KEY_BYTES: usize = 1184;
pub(crate) const SEALED_SECRET_BYTES: usize = 1088;
/// Of X25519, the secret and the public one alike.
pub(crate) const POINT_BYTES: usize = 32;
/// Both public keys of a pair, that of ML-KEM first.
pub(crate) const PUBLIC_PAIR_BYTES: usize = KEM_KEY_BYTES + POINT_BYTES;
/// A secret that two ends share, and a key that comes out of all of them.
pub(crate) const SECRET_BYTES: usize = 32;
/// The seed of a pair: 64 bytes for ML-KEM, 32 for X25519.
pub(crate) const PAIR_SEED_BYTES: usize = 96;
const KEM_SEED_BYTES: usize = 64;
/// How many secrets the two ends of a call share.
const SECRETS_OF_A_CALL: usize = 6;

/// What is wiped of the stack after a work on secret keys: more than it takes of it, with or without optimisation.
pub(crate) const STACK_OF_THE_KEYS: usize = 256 * 1024;

/// Does a work on secrets, then wipes the `BYTES` of the stack that it had under it. The libraries wipe what they
/// own, but what they have on the stack for a moment stays there: the program must wipe it, they say. So nothing
/// secret comes out of `work` but in a box.
pub(crate) fn leaving_nothing<const BYTES: usize, T>(work: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn under_us<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    let done = under_us(work);
    zeroize_stack::<BYTES>();
    done
}

/// For the tests that look for every secret in the memory once it has served.
#[cfg(all(test, target_os = "linux"))]
pub(crate) use crate::memory_tests::note;

#[cfg(not(all(test, target_os = "linux")))]
pub(crate) fn note(_name: &'static str, _secret: &[u8]) {}

/// Secret bytes. They have a place of their own in the memory, so that they leave no copy behind when they are passed
/// on, and they are wiped when they go.
pub(crate) struct Secret<const BYTES: usize>(Box<[u8; BYTES]>);

impl<const BYTES: usize> Secret<BYTES> {
    pub(crate) fn zeros() -> Self {
        Self(Box::new([0; BYTES]))
    }

    /// Bytes that nobody can guess.
    pub(crate) fn fresh() -> Result<Self, CallError> {
        let mut bytes = Self::zeros();
        getrandom::fill(&mut *bytes).map_err(|_| CallError::NoRandomness)?;
        note("fresh bytes", &*bytes);
        Ok(bytes)
    }

    pub(crate) fn copy_of(bytes: &[u8; BYTES]) -> Self {
        let mut copy = Self::zeros();
        copy.copy_from_slice(bytes);
        copy
    }
}

/// For the name of a file that nobody else takes.
pub(crate) fn random_digits() -> std::io::Result<String> {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bitcoin2050_primitives::hex::encode(&bytes))
}

impl Secret<SECRET_BYTES> {
    pub(crate) fn hash_of(text: &[u8]) -> Self {
        let mut hash = Sha256::digest(text);
        note("a hash of secrets", &hash);
        let copy = Self::copy_of(&hash);
        wipe(&mut hash);
        copy
    }
}

impl<const BYTES: usize> Deref for Secret<BYTES> {
    type Target = [u8; BYTES];

    fn deref(&self) -> &[u8; BYTES] {
        &self.0
    }
}

impl<const BYTES: usize> DerefMut for Secret<BYTES> {
    fn deref_mut(&mut self) -> &mut [u8; BYTES] {
        &mut self.0
    }
}

impl<const BYTES: usize> Drop for Secret<BYTES> {
    fn drop(&mut self) {
        wipe(&mut *self.0);
    }
}

/// Two secret keys that do the same work, ML-KEM-768 and X25519: who breaks one of them still has the other in front
/// of them.
pub(crate) struct KeyPair {
    kem: DecapsulationKey<MlKem768>,
    curve: CurveKey,
}

impl KeyPair {
    pub(crate) fn fresh() -> Result<Self, CallError> {
        let seed = Secret::fresh()?;
        Ok(Self::from_seed(&seed))
    }

    pub(crate) fn from_seed(seed: &[u8; PAIR_SEED_BYTES]) -> Self {
        let (of_the_kem, of_the_curve) = seed.split_at(KEM_SEED_BYTES);
        let mut kem_seed = Seed::default();
        kem_seed.copy_from_slice(of_the_kem);
        let kem = DecapsulationKey::from_seed(kem_seed);
        wipe(&mut kem_seed);
        let mut curve = Secret::zeros();
        curve.copy_from_slice(of_the_curve);
        Self {
            kem,
            curve: CurveKey(curve),
        }
    }

    pub(crate) fn public(&self) -> [u8; PUBLIC_PAIR_BYTES] {
        let mut public = [0; PUBLIC_PAIR_BYTES];
        let (kem_key, point) = public.split_at_mut(KEM_KEY_BYTES);
        kem_key.copy_from_slice(&self.kem.encapsulation_key().to_bytes());
        point.copy_from_slice(&self.curve.point());
        public
    }

    /// The secret that the other end made for us. ML-KEM never says that it was made for somebody else: the secret is
    /// then another one, and nothing that comes next can be opened.
    pub(crate) fn open_secret(
        &self,
        sealed: &[u8; SEALED_SECRET_BYTES],
        secrets: &mut SharedSecrets,
    ) {
        let mut secret = self.kem.decapsulate(&Ciphertext::<MlKem768>::from(*sealed));
        secrets.add(&mut secret);
    }

    /// The secret that X25519 gives with the point of the other end.
    pub(crate) fn share(
        &self,
        their_point: &[u8; POINT_BYTES],
        secrets: &mut SharedSecrets,
    ) -> Result<(), CallError> {
        self.curve.share(their_point, secrets)
    }
}

/// Both public keys of somebody, read from what they sent.
pub(crate) struct PublicPair<'a> {
    kem: EncapsulationKey<MlKem768>,
    pub(crate) point: &'a [u8; POINT_BYTES],
}

impl<'a> PublicPair<'a> {
    pub(crate) fn read(bytes: &'a [u8; PUBLIC_PAIR_BYTES]) -> Result<Self, CallError> {
        let (kem_key, point) = bytes.split_last_chunk().ok_or(CallError::Changed)?;
        // FIPS 203, 7.2: a key with a number that is too large is refused.
        let kem = EncapsulationKey::new_from_slice(kem_key).map_err(|_| CallError::Changed)?;
        Ok(Self { kem, point })
    }

    /// Makes a secret that the owner of this key alone can open, adds it to ours, and gives what to send them.
    pub(crate) fn seal_secret(
        &self,
        secrets: &mut SharedSecrets,
    ) -> Result<[u8; SEALED_SECRET_BYTES], CallError> {
        // The library stops the program when the system has no random bytes. Here, that is an error. No test takes this
        // away: a system that gives none is not found.
        drop(Secret::<SECRET_BYTES>::fresh()?);
        let (sealed, mut secret) = self.kem.encapsulate();
        secrets.add(&mut secret);
        Ok(sealed.into())
    }
}

/// A secret key of X25519.
pub(crate) struct CurveKey(Secret<POINT_BYTES>);

impl CurveKey {
    pub(crate) fn fresh() -> Result<Self, CallError> {
        Secret::fresh().map(Self)
    }

    pub(crate) fn point(&self) -> [u8; POINT_BYTES] {
        MontgomeryPoint::mul_base_clamped(*self.0).to_bytes()
    }

    pub(crate) fn share(
        &self,
        their_point: &[u8; POINT_BYTES],
        secrets: &mut SharedSecrets,
    ) -> Result<(), CallError> {
        let mut shared = MontgomeryPoint(*their_point)
            .mul_clamped(*self.0)
            .to_bytes();
        // Some false points give zeros whatever the key is (RFC 7748, 6.1): whoever sends one would know this secret.
        let is_known_to_all = shared == [0; POINT_BYTES];
        secrets.add(&mut shared);
        if is_known_to_all {
            Err(CallError::Changed)
        } else {
            Ok(())
        }
    }
}

/// All that the two ends of a call share and that nobody else has, in the order that both follow. It is wiped when it
/// goes.
pub(crate) struct SharedSecrets(Zeroizing<Vec<u8>>);

impl SharedSecrets {
    pub(crate) fn none_yet() -> Self {
        // All its room at once: a vector that grows leaves pieces of them behind.
        Self(Zeroizing::new(Vec::with_capacity(
            SECRETS_OF_A_CALL * SECRET_BYTES,
        )))
    }

    /// Takes one more secret, and wipes the place where it was.
    fn add(&mut self, secret: &mut [u8]) {
        note("a shared secret", secret);
        self.0.extend_from_slice(secret);
        wipe(secret);
    }

    /// A key for one use: the hash of all the secrets, of all that was said, and of what the key is for (NIST SP
    /// 800-56C, the derivation in one step). Who lacks one of the secrets, or heard one bit otherwise, has another
    /// key.
    pub(crate) fn key_for(&self, usage: &[u8], said: &[u8; 32]) -> Secret<SECRET_BYTES> {
        const COUNTER: [u8; 4] = 1_u32.to_be_bytes();
        let text = Zeroizing::new([&COUNTER[..], &self.0, said, usage].concat());
        Secret::hash_of(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::{SECRET_BYTES, SharedSecrets};

    /// The place where a secret was before it went with the others is empty: the program does not count on the wiping of
    /// the stack alone for it.
    #[test]
    fn derived_the_place_of_a_secret_that_was_added_is_empty() {
        let mut secrets = SharedSecrets::none_yet();
        let mut place = [7; SECRET_BYTES];
        secrets.add(&mut place);
        assert_eq!(place, [0; SECRET_BYTES]);
        assert_eq!(**secrets.0, [7; SECRET_BYTES]);
    }
}
