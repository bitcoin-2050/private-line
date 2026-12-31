// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How much of what we have said may wait for their program.
//!
//! Their line keeps four of the longest words for a program that is at work, and reads nothing more. A question of ours that comes behind them is not even
//! read before their program has heard some, and one word may take it almost half of our patience: we would take somebody at work for somebody who has gone.
//! So we stay when more than three of the longest words may wait there, until their program has heard about half of that: the question leaves in front of the
//! last word, where their line finds it, and they tell each word that is heard.
//!
//! A program that hears as fast as the line carries is not waited for: it is asked again from time to time, as it may become slow.

use std::collections::VecDeque;
use std::time::Duration;

use crate::clock::Instant;
use crate::line::MOST_BYTES;

/// Three of the longest words, and a little more. Their line reads the question behind as much, and the word that follows it.
const MOST_BYTES_UNHEARD: u64 = 3 * MOST_BYTES as u64 + BYTES_BETWEEN_MARKS;
/// What a word takes in their memory beside its bytes, at most, without what is said in front of them.
const BYTES_BESIDE_A_WORD: usize = 128;
/// One mark for as many bytes: that is enough to know when half of them were heard.
const BYTES_BETWEEN_MARKS: u64 = 64 << 10;
const MOST_MARKS: usize = 64;
/// All that the two systems hold is four times what we wait for here. A program that hears this much in so little of the patience hears the rest in half of it.
const PARTS_OF_A_PATIENCE_FOR_A_FAST_PROGRAM: u32 = 8;
/// What it costs to ask a fast one is a hundredth of the time.
const TIMES_BETWEEN_CHECKS: u32 = 100;

/// After this many words, they hold this much, all together from the first one on.
struct Mark {
    words: u64,
    bytes: u64,
}

pub(crate) struct Unheard {
    said_bytes: u64,
    heard_bytes: u64,
    /// Those of the last words.
    marks: VecDeque<Mark>,
    checked_at: Instant,
    /// How long a program that is fast took to hear what we had asked about. Nothing for one that is slow: it is asked each time.
    check_took: Duration,
}

impl Unheard {
    pub(crate) fn new() -> Self {
        Self {
            said_bytes: 0,
            heard_bytes: 0,
            marks: VecDeque::new(),
            checked_at: Instant::now(),
            check_took: Duration::ZERO,
        }
    }

    /// We say one more word, the last of so many.
    pub(crate) fn says(&mut self, words: u64, word_bytes: usize, bytes: usize) {
        let held = bytes + 2 * word_bytes + BYTES_BESIDE_A_WORD;
        self.said_bytes += u64::try_from(held).unwrap_or(u64::MAX);
        let marked = self
            .marks
            .back()
            .map_or(self.heard_bytes, |mark| mark.bytes);
        if self.said_bytes - marked >= BYTES_BETWEEN_MARKS {
            if self.marks.len() == MOST_MARKS {
                self.marks.pop_front();
            }
            self.marks.push_back(Mark {
                words,
                bytes: self.said_bytes,
            });
        }
    }

    /// Their program has heard so many words.
    pub(crate) fn were_heard(&mut self, words: u64) {
        while let Some(mark) = self.marks.front().filter(|mark| mark.words <= words) {
            self.heard_bytes = mark.bytes;
            self.marks.pop_front();
        }
    }

    /// How many words their program must have heard before we go on, if we have to know it.
    pub(crate) fn is_to_be_heard(&self) -> Option<u64> {
        let is_little = self.said_bytes - self.heard_bytes <= MOST_BYTES_UNHEARD;
        let was_checked_long_ago =
            self.checked_at.elapsed() >= self.check_took.saturating_mul(TIMES_BETWEEN_CHECKS);
        if is_little || !was_checked_long_ago {
            return None;
        }
        let leaves_half = |mark: &&Mark| self.said_bytes - mark.bytes >= MOST_BYTES_UNHEARD / 2;
        let marks = self.marks.iter().rev();
        marks.clone().find(leaves_half).map(|mark| mark.words)
    }

    /// It took them this long, or we have stopped waiting.
    pub(crate) fn was_checked(&mut self, took: Option<Duration>, patience: Duration) {
        let most = patience / PARTS_OF_A_PATIENCE_FOR_A_FAST_PROGRAM;
        self.checked_at = Instant::now();
        self.check_took = took.filter(|took| *took <= most).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, MOST_BYTES, Unheard};

    const MINUTE: Duration = Duration::from_secs(60);

    /// So many words of this many bytes were said, and none is heard.
    fn said(words: u64, bytes: usize) -> Unheard {
        let mut unheard = Unheard::new();
        for number in 1..=words {
            unheard.says(number, 0, bytes);
        }
        unheard
    }

    #[test]
    fn passing_the_fourth_of_the_longest_words_waits_for_the_second_to_be_heard() {
        assert_eq!(said(3, MOST_BYTES).is_to_be_heard(), None);
        let mut unheard = said(4, MOST_BYTES);
        assert_eq!(unheard.is_to_be_heard(), Some(2));
        unheard.were_heard(1);
        assert_eq!(unheard.is_to_be_heard(), None);
    }

    /// They hold more than their bytes: a hundred thousand words without any would fill the memory of the other line too.
    #[test]
    fn derived_words_without_bytes_count_for_what_they_hold() {
        assert_eq!(said(20_000, 0).is_to_be_heard(), None);
        let many = said(100_000, 0);
        let words = many.is_to_be_heard().unwrap();
        assert!((85_000..90_000).contains(&words), "{words}");
        assert!(many.marks.len() <= super::MOST_MARKS);
    }

    /// The time that it took is what says when it is asked again, and somebody slow is asked each time.
    #[test]
    fn neutral_a_fast_program_is_left_alone_for_a_while() {
        let mut unheard = said(4, MOST_BYTES);
        for (took, is_asked) in [
            (Some(Duration::from_secs(1)), false),
            (Some(Duration::ZERO), true),
            (Some(MINUTE / 2), true),
            (None, true),
        ] {
            unheard.was_checked(took, MINUTE);
            assert_eq!(unheard.is_to_be_heard().is_some(), is_asked, "{took:?}");
        }
    }
}
