// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Somebody calls the door, and says anything: raw bytes, bytes after a sound hello, or sealed papers that make no
//! sense.

#![no_main]

#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    dead_code,
    reason = "it is the one of the tests"
)]
#[path = "../../tests/support/by_hand.rs"]
mod by_hand;
#[path = "../support/scripted.rs"]
mod scripted;

use std::sync::LazyLock;

use bitcoin2050_private_line::CallError;
use libfuzzer_sys::fuzz_target;

use by_hand::{ANSWER, Calls};
use scripted::{DOOR, PURPOSE, Scripted, end_of_the_day, key_of, person};

static ANA_BY_HAND: LazyLock<Calls> =
    LazyLock::new(|| Calls::new(&key_of(2), PURPOSE, end_of_the_day()));

/// What the input changes of a message that was sound: some bytes, from a place that it says.
fn changed(mut message: Vec<u8>, input: &[u8]) -> Vec<u8> {
    let Some((place, bytes)) = input.split_first_chunk::<2>() else {
        return message;
    };
    let place = usize::from(u16::from_le_bytes(*place));
    for (byte, change) in message.iter_mut().skip(place).zip(bytes) {
        *byte ^= change;
    }
    message
}

fuzz_target!(|input: &[u8]| {
    let Some((mode, input)) = input.split_first() else {
        return;
    };
    let hello = ANA_BY_HAND.hello(by_hand::CHACHA | (mode & by_hand::AES));
    let mut step = 0;
    let stranger = Scripted::new(|heard| {
        step += 1;
        match (mode % 4, step) {
            (0, 1) | (2, 2) => Some(input.to_vec()),
            (1, 1) => Some(changed(hello.clone(), input)),
            (2 | 3, 1) => Some(hello.clone()),
            (3, 2) => {
                let answer = heard.get(..ANSWER)?;
                let (start, secrets) = ANA_BY_HAND.secrets(&[7; 32], answer);
                let papers = Calls {
                    purpose: PURPOSE.to_owned(),
                    pair: by_hand::Pair::from_seed(&[1; 96]),
                    who: changed(ANA_BY_HAND.who.clone(), input),
                };
                let key = person(1).key.to_bytes();
                Some(
                    papers
                        .request_with(&key, [&hello, answer], start, &secrets)
                        .0,
                )
            }
            _ => None,
        }
    });
    let outcome = DOOR.let_in_on(stranger).map(|line| line.person().key);
    // Nobody comes in but Ana, with papers where nothing was changed.
    let is_changed = input
        .get(2..)
        .is_some_and(|bytes| bytes.iter().any(|byte| *byte != 0));
    match outcome {
        Ok(key) => {
            assert!(key == person(2).key && mode % 4 == 3 && !(is_changed && reaches(input)));
        }
        Err(error) => assert!(
            !matches!(error, CallError::Silence | CallError::KeyFile(_)),
            "{error}"
        ),
    }
});

/// Whether some byte that is not zero falls on the papers.
fn reaches(input: &[u8]) -> bool {
    let Some((place, bytes)) = input.split_first_chunk::<2>() else {
        return false;
    };
    let place = usize::from(u16::from_le_bytes(*place));
    let on_the_papers = ANA_BY_HAND.who.len().saturating_sub(place);
    bytes.iter().take(on_the_papers).any(|byte| *byte != 0)
}
