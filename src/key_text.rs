// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A key as a file holds it, in hexadecimal digits. Every place where a digit goes is wiped: a function that takes any
//! text gives the memory that it used back to the system as it is.

use bitcoin2050_primitives::hex;
use zeroize::Zeroizing;

const RADIX: u32 = 16;

/// The bytes that these digits write, without the spaces and the line ends around them. `None` when this is something
/// else.
pub(crate) fn bytes_of(digits: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (pairs, alone) = digits.trim_ascii().as_chunks::<2>();
    if !alone.is_empty() {
        return None;
    }
    // All its room at once: a vector that grows leaves pieces of the key behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(pairs.len()));
    for [high, low] in pairs {
        bytes.push((value_of(*high)? << 4) | value_of(*low)?);
    }
    Some(bytes)
}

fn value_of(digit: u8) -> Option<u8> {
    let value = char::from(digit).to_digit(RADIX)?;
    u8::try_from(value).ok()
}

/// Two digits for each byte.
pub(crate) fn digits_of(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut digits = Zeroizing::new(Vec::with_capacity(2 * bytes.len()));
    for byte in bytes {
        for half in [byte >> 4, byte & 0xf] {
            digits.extend(
                char::from_digit(u32::from(half), RADIX).and_then(|digit| u8::try_from(digit).ok()),
            );
        }
    }
    digits
}

/// A public key and its line end.
pub(crate) fn public_line(bytes: &[u8]) -> String {
    format!("{}\n", hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::{bytes_of, digits_of, hex};

    #[test]
    fn inverse_every_byte_is_read_back_and_written_as_everybody_does() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let digits = digits_of(&bytes);
        assert_eq!(*digits, hex::encode(&bytes).into_bytes());
        assert_eq!(*bytes_of(&digits).unwrap(), bytes);
        assert_eq!(*bytes_of(b" \r\n0aFF\n").unwrap(), [0x0a, 0xff]);
    }

    #[test]
    fn breaking_what_is_no_key_gives_nothing() {
        for text in [&b"0"[..], b"0g", b"0 0a", b"\xff\xfe", b"+1"] {
            assert!(bytes_of(text).is_none(), "{text:?}");
        }
    }
}
