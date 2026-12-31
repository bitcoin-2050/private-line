// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Ana is in. Then comes anything: raw bytes, from somebody on the way, or messages that she sealed and that make no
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

use bitcoin2050_private_line::{CallError, MOST_BYTES, MOST_WORD_BYTES};
use libfuzzer_sys::fuzz_target;

use by_hand::{ANSWER, Calls};
use scripted::{DOOR, PURPOSE, Scripted, end_of_the_day, key_of, person};

static ANA_BY_HAND: LazyLock<Calls> =
    LazyLock::new(|| Calls::new(&key_of(2), PURPOSE, end_of_the_day()));

/// The messages of an input: their length in two bytes, then what they hold.
fn messages(mut input: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();
    while let Some((length, rest)) = input.split_first_chunk::<2>() {
        let length = usize::from(u16::from_le_bytes(*length)).min(rest.len());
        let (message, after) = rest.split_at(length);
        messages.push(message);
        input = after;
    }
    messages
}

#[expect(
    clippy::expect_used,
    reason = "Ana has sound papers: a door that refuses her is a fault"
)]
fn hears(input: &[u8], is_sealed: bool) {
    let hello = ANA_BY_HAND.hello(by_hand::CHACHA);
    let mut step = 0;
    let ana = Scripted::new(|heard| {
        step += 1;
        if step == 1 {
            return Some(hello.clone());
        }
        let answer = heard.get(..ANSWER).filter(|_| step == 2)?;
        let key = person(1).key.to_bytes();
        let (mut said, [mut ours, _]) = ANA_BY_HAND.request(&key, &hello, answer);
        if is_sealed {
            for message in messages(input) {
                said.extend(ours.raw_message(message));
            }
        } else {
            said.extend_from_slice(input);
        }
        Some(said)
    });
    let mut line = DOOR.let_in_on(ana).expect("Ana comes in");
    let end = loop {
        match line.hear_any() {
            Ok((word, bytes)) => {
                assert!(is_sealed, "somebody on the way has said something");
                assert!(word.len() <= MOST_WORD_BYTES && bytes.len() <= MOST_BYTES);
            }
            Err(CallError::Declined(_)) => assert!(is_sealed),
            Err(end) => break end,
        }
    };
    assert!(
        matches!(end, CallError::Changed | CallError::Cut | CallError::HungUp),
        "{end}"
    );
    assert_eq!(line.hear_any(), Err(end), "it has ended for good");
}

fuzz_target!(|input: &[u8]| {
    let Some((mode, input)) = input.split_first() else {
        return;
    };
    hears(input, mode % 2 == 1);
});
