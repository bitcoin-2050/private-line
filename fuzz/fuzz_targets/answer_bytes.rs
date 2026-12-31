// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Ana calls, and whoever answers says anything: raw bytes, a sound answer that is changed, or anything after a sound
//! answer.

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

use by_hand::{Answerer, HELLO};
use scripted::{ANA, PURPOSE, Scripted, end_of_the_day, key_of, person};

static SERVER_BY_HAND: LazyLock<Answerer> =
    LazyLock::new(|| Answerer::new(&key_of(1), PURPOSE, end_of_the_day()));

fuzz_target!(|input: &[u8]| {
    let Some((mode, input)) = input.split_first() else {
        return;
    };
    let mut step = 0;
    let server = Scripted::new(|heard| {
        step += 1;
        let hello = heard.get(..HELLO)?;
        match (mode % 3, step) {
            (0, 1) | (2, 2) => Some(input.to_vec()),
            (1 | 2, 1) => {
                let mut answer = SERVER_BY_HAND.answer(by_hand::CHACHA, hello).message;
                if mode % 3 == 1 {
                    let (place, bytes) = input.split_first_chunk::<2>()?;
                    let place = usize::from(u16::from_le_bytes(*place));
                    for (byte, change) in answer.iter_mut().skip(place).zip(bytes) {
                        *byte ^= change;
                    }
                }
                Some(answer)
            }
            _ => None,
        }
    });
    // Nobody here says a welcome that is sealed as it should: the call never begins.
    let error = ANA.call_on(server, &person(1)).err();
    let is_told = !matches!(
        error,
        None | Some(CallError::Silence | CallError::KeyFile(_))
    );
    assert!(is_told, "{error:?}");
});
