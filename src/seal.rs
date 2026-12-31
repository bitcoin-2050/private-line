// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What seals each message of a call: AES-256-GCM when both processors have the instructions for it,
//! ChaCha20-Poly1305 otherwise.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;

use crate::error::CallError;
use crate::secrets::{SECRET_BYTES, Secret, leaving_nothing};

/// What a seal adds to a message.
pub(crate) const TAG_BYTES: usize = 16;
/// How many messages a key seals before the next one takes its place. A message has 2^16 blocks of 16 bytes at most,
/// so a key of AES never sees more than 2^26 of them: somebody who has them all tells them from noise with a chance
/// of 2^-77. NIST (SP 800-38D) and TLS 1.3 (RFC 8446, 5.5) stop much later. The other reason: who steals the keys
/// from the memory in the middle of a call does not open what was said under the keys before.
pub(crate) const MESSAGES_PER_KEY: u64 = 1_024;
/// The key that comes after another one is its hash with these words: nobody goes back.
const NEXT_KEY: &[u8] = b"private-line 1, the next key";
/// What is wiped of the stack after a message is sealed or opened: more than that takes of it.
const STACK_OF_A_MESSAGE: usize = if cfg!(debug_assertions) { 32 } else { 8 } * 1024;

/// How a call is sealed. The number is what the two ends say to each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cipher {
    /// For the processors that have no instructions for AES (RFC 8439).
    ChaCha20Poly1305 = 1,
    /// The fastest, where the processor has the instructions for it (NIST SP 800-38D).
    Aes256Gcm = 2,
}

/// The ciphers that a processor does well, one bit for each. Both do ChaCha20-Poly1305 always.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CipherSet(u8);

impl CipherSet {
    pub(crate) const CHACHA_ALONE: Self = Self(Cipher::ChaCha20Poly1305 as u8);
    const BOTH: Self = Self(Cipher::ChaCha20Poly1305 as u8 | Cipher::Aes256Gcm as u8);

    /// Without the instructions, AES is slow: ChaCha20 is faster then.
    pub(crate) fn of_this_processor() -> Self {
        if has_aes_instructions() {
            Self::BOTH
        } else {
            Self::CHACHA_ALONE
        }
    }

    pub(crate) fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    pub(crate) fn as_byte(self) -> u8 {
        self.0
    }

    fn has(self, cipher: Cipher) -> bool {
        self.0 & cipher as u8 != 0
    }

    /// The one to take with somebody who has `theirs`. None when they have nothing that we know.
    pub(crate) fn best_with(self, theirs: Self) -> Option<Cipher> {
        let both_have = |cipher: &Cipher| self.has(*cipher) && theirs.has(*cipher);
        [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305]
            .into_iter()
            .find(both_have)
    }

    /// The cipher that somebody chose among ours.
    pub(crate) fn chosen(self, byte: u8) -> Option<Cipher> {
        let is_it = |cipher: &Cipher| self.has(*cipher) && *cipher as u8 == byte;
        [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305]
            .into_iter()
            .find(is_it)
    }
}

fn has_aes_instructions() -> bool {
    #[cfg(target_arch = "aarch64")]
    let is_there = std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(target_arch = "x86_64")]
    let is_there = is_x86_feature_detected!("aes")
        && is_x86_feature_detected!("avx")
        && is_x86_feature_detected!("pclmulqdq");
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let is_there = false;
    is_there
}

/// Seals the messages of one end, or opens them at the other. Each has its number, which is never said: a message
/// that comes twice, late, or without the one before it does not open.
pub(crate) struct Seal {
    cipher: Cipher,
    key: Secret<SECRET_BYTES>,
    ready: ReadyKey,
    next_number: u64,
}

/// The key as the cipher works with it. It has a place of its own: a call goes from hand to hand, and its keys stay
/// there.
enum ReadyKey {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl ReadyKey {
    fn new(cipher: Cipher, key: &Secret<SECRET_BYTES>) -> Self {
        match cipher {
            Cipher::Aes256Gcm => Self::Aes(Box::new(Aes256Gcm::new((&**key).into()))),
            Cipher::ChaCha20Poly1305 => {
                Self::ChaCha(Box::new(ChaCha20Poly1305::new((&**key).into())))
            }
        }
    }
}

impl Seal {
    pub(crate) fn new(cipher: Cipher, key: Secret<SECRET_BYTES>) -> Self {
        let ready = ReadyKey::new(cipher, &key);
        Self {
            cipher,
            key,
            ready,
            next_number: 0,
        }
    }

    pub(crate) fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// Seals `message` where it is, and gives the tag that goes after it. `in_plain` goes with it as it is, and
    /// cannot be changed either.
    pub(crate) fn close(
        &mut self,
        in_plain: &[u8],
        message: &mut [u8],
    ) -> Result<[u8; TAG_BYTES], CallError> {
        let (nonce, bytes) = (self.next_nonce(), message.len());
        let sealed = leaving_nothing::<STACK_OF_A_MESSAGE, _>(|| match &self.ready {
            ReadyKey::Aes(key) => key.encrypt_inout_detached(
                &Nonce::<Aes256Gcm>::from(nonce),
                in_plain,
                message.into(),
            ),
            ReadyKey::ChaCha(key) => key.encrypt_inout_detached(
                &Nonce::<ChaCha20Poly1305>::from(nonce),
                in_plain,
                message.into(),
            ),
        });
        // The one reason is a message of 64 GB.
        sealed
            .map(Into::into)
            .map_err(|_| CallError::TooLong { bytes })
    }

    /// Opens `message` where it is. When something was changed, it is left as it came.
    pub(crate) fn open(
        &mut self,
        in_plain: &[u8],
        message: &mut [u8],
        tag: [u8; TAG_BYTES],
    ) -> Result<(), CallError> {
        let nonce = self.next_nonce();
        let opened = leaving_nothing::<STACK_OF_A_MESSAGE, _>(|| match &self.ready {
            ReadyKey::Aes(key) => {
                let (nonce, tag) = (Nonce::<Aes256Gcm>::from(nonce), Tag::<Aes256Gcm>::from(tag));
                key.decrypt_inout_detached(&nonce, in_plain, message.into(), &tag)
            }
            ReadyKey::ChaCha(key) => {
                let (nonce, tag) = (
                    Nonce::<ChaCha20Poly1305>::from(nonce),
                    Tag::<ChaCha20Poly1305>::from(tag),
                );
                key.decrypt_inout_detached(&nonce, in_plain, message.into(), &tag)
            }
        });
        opened.map_err(|_| CallError::Changed)
    }

    /// The number of this message, and a new key when it is time for one.
    fn next_nonce(&mut self) -> [u8; 12] {
        if self.next_number > 0 && self.next_number.is_multiple_of(MESSAGES_PER_KEY) {
            self.take_the_next_key();
        }
        let mut nonce = [0; 12];
        let (_, number) = nonce.split_at_mut(4);
        number.copy_from_slice(&self.next_number.to_le_bytes());
        self.next_number += 1; // a call would last for centuries before it goes round
        nonce
    }

    fn take_the_next_key(&mut self) {
        leaving_nothing::<STACK_OF_A_MESSAGE, _>(|| {
            let text = zeroize::Zeroizing::new([&self.key[..], NEXT_KEY].concat());
            self.key = Secret::hash_of(&text);
            self.ready = ReadyKey::new(self.cipher, &self.key);
        });
    }
}

#[cfg(test)]
#[path = "seal_tests.rs"]
mod tests;
