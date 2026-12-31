// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The seals against the vectors of their standards, and the keys that change.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use bitcoin2050_primitives::hex;
use chacha20poly1305::ChaCha20Poly1305;

use super::{Cipher, CipherSet, MESSAGES_PER_KEY, Seal, TAG_BYTES};
use crate::error::CallError;
use crate::secrets::Secret;

const CIPHERS: [Cipher; 2] = [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305];

fn bytes(digits: &str) -> Vec<u8> {
    hex::decode(&digits.replace(char::is_whitespace, "")).unwrap()
}

fn seal(cipher: Cipher, key: u8) -> Seal {
    Seal::new(cipher, Secret::copy_of(&[key; 32]))
}

/// A whole message with its tag, as a library makes it from this number.
fn sealed_by<Library: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    in_plain: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let library = Library::new_from_slice(key).unwrap();
    let mut sealed = message.to_vec();
    let nonce = nonce.try_into().unwrap();
    let tag = library
        .encrypt_inout_detached(&nonce, in_plain, sealed.as_mut_slice().into())
        .unwrap();
    [&sealed[..], &tag].concat()
}

/// NIST, "The Galois/Counter Mode of Operation", test cases 13 to 16 of AES-256. Our first message has the number
/// zero, as the two first ones.
#[test]
fn passing_aes_gcm_gives_the_vectors_of_its_standard() {
    for (message, expected) in [
        ("", "530f8afbc74536b9a963b4f1c4cb738b"),
        (
            "00000000000000000000000000000000",
            "cea7403d4d606b6e074ec5d3baf39d18 d0d1c8a799996bf0265b98b5d48ab919",
        ),
    ] {
        let mut message = bytes(message);
        let tag = seal(Cipher::Aes256Gcm, 0).close(b"", &mut message).unwrap();
        assert_eq!([&message[..], &tag].concat(), bytes(expected));
    }
    let key = bytes("feffe9928665731c6d6a8f9467308308 feffe9928665731c6d6a8f9467308308");
    let nonce = bytes("cafebabefacedbaddecaf888");
    let message = bytes(
        "d9313225f88406e5a55909c5aff5269a 86a7a9531534f7da2e4c303d8a318a72
         1c3c0c95956809532fcf0e2449a6b525 b16aedf5aa0de657ba637b391aafd255",
    );
    let sealed = bytes(
        "522dc1f099567d07f47f37a32a84427d 643a8cdcbfe5c0c97598a2bd2555d1aa
         8cb08e48590dbb3da7b08b1056828838 c5f61e6393ba7a0abcc9f662898015ad",
    );
    let tag = bytes("b094dac5d93471bdec1a502270e3cc6c");
    let without_more = sealed_by::<Aes256Gcm>(&key, &nonce, b"", &message);
    assert_eq!(without_more, [&sealed[..], &tag].concat());

    let in_plain = bytes("feedfacedeadbeeffeedfacedeadbeef abaddad2");
    let tag_with_more = bytes("76fc6ece0f4e1768cddf8853bb2d551b");
    let with_more = sealed_by::<Aes256Gcm>(&key, &nonce, &in_plain, &message[..60]);
    assert_eq!(with_more, [&sealed[..60], &tag_with_more].concat());
}

/// RFC 8439, 2.8.2.
#[test]
fn passing_chacha20_poly1305_gives_the_vector_of_its_standard() {
    let key: Vec<u8> = (0x80..=0x9f).collect();
    let nonce = bytes("070000004041424344454647");
    let message = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
         3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
         92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b 6116 1ae10b594f09e26a7e902ecbd0600691",
    );
    let in_plain = bytes("50515253c0c1c2c3c4c5c6c7");
    assert_eq!(
        sealed_by::<ChaCha20Poly1305>(&key, &nonce, &in_plain, message),
        expected
    );
}

/// The number of the message is all that changes in the nonce, and what goes in plain is covered.
#[test]
fn derived_a_seal_is_that_of_the_library_with_the_number_of_the_message() {
    for cipher in CIPHERS {
        let mut ours = seal(cipher, 7);
        for number in 0..5_u64 {
            let nonce = [&[0; 4][..], &number.to_le_bytes()].concat();
            let expected = match cipher {
                Cipher::Aes256Gcm => sealed_by::<Aes256Gcm>(&[7; 32], &nonce, b"plain", b"message"),
                Cipher::ChaCha20Poly1305 => {
                    sealed_by::<ChaCha20Poly1305>(&[7; 32], &nonce, b"plain", b"message")
                }
            };
            let mut message = b"message".to_vec();
            let tag = ours.close(b"plain", &mut message).unwrap();
            assert_eq!([&message[..], &tag].concat(), expected);
        }
    }
}

/// The key changes at the same message on both sides, again and again, and never comes back.
#[test]
fn inverse_every_message_opens_through_the_changes_of_the_key() {
    for cipher in CIPHERS {
        let (mut ours, mut theirs) = (seal(cipher, 1), seal(cipher, 1));
        let mut keys = vec![*ours.key];
        for number in 0..=3 * MESSAGES_PER_KEY {
            let mut message = number.to_le_bytes();
            let tag = ours.close(b"", &mut message).unwrap();
            assert_ne!(message, number.to_le_bytes());
            theirs.open(b"", &mut message, tag).unwrap();
            assert_eq!(message, number.to_le_bytes());
            if keys.last() != Some(&*ours.key) {
                assert_eq!(
                    number,
                    u64::try_from(keys.len()).unwrap() * MESSAGES_PER_KEY
                );
                keys.push(*ours.key);
            }
        }
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 4);
    }
}

/// Nothing of a message that was changed is shown, not even as it was made.
#[test]
fn breaking_a_message_that_does_not_open_stays_as_it_came() {
    for cipher in CIPHERS {
        let mut message = *b"open the door";
        let tag = seal(cipher, 1).close(b"plain", &mut message).unwrap();
        let sealed = message;
        let mut changed_tag = tag;
        changed_tag[TAG_BYTES - 1] ^= 1;
        for (key, in_plain, shown) in [
            (2, &b"plain"[..], tag),
            (1, b"plane", tag),
            (1, b"plain", changed_tag),
        ] {
            assert_eq!(
                seal(cipher, key).open(in_plain, &mut message, shown),
                Err(CallError::Changed)
            );
            assert_eq!(message, sealed);
        }
        seal(cipher, 1).open(b"plain", &mut message, tag).unwrap();
        assert_eq!(message, *b"open the door");
    }
}

/// AES when both have it, ChaCha20 otherwise, and nothing with somebody who has neither.
#[test]
fn neutral_the_cipher_is_one_that_both_have() {
    let set = CipherSet::from_byte;
    for (ours, theirs, expected) in [
        (3, 3, Some(Cipher::Aes256Gcm)),
        (3, 1, Some(Cipher::ChaCha20Poly1305)),
        (1, 3, Some(Cipher::ChaCha20Poly1305)),
        (3, 0xff, Some(Cipher::Aes256Gcm)),
        (1, 2, None),
        (3, 0, None),
        (3, 0xfc, None),
    ] {
        assert_eq!(
            set(ours).best_with(set(theirs)),
            expected,
            "{ours} {theirs}"
        );
    }
    let chosen = [0, 1, 2, 3, 4].map(|choice| CipherSet::CHACHA_ALONE.chosen(choice));
    assert_eq!(
        chosen,
        [None, Some(Cipher::ChaCha20Poly1305), None, None, None]
    );
}
