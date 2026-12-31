// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! "How much has come?": what a line asks before a long message, and when the other end may answer.
//!
//! A word to somebody who has left makes a system throw away what they had said, and nobody has read. So nothing is ever written
//! to the one who speaks, unless they have asked: they say for how long they listen, and they listen for as long again after
//! each answer that says something new. Once as much has come as they wanted to know, they listen no more.

use std::time::Duration;

/// How often they are told, as long as something comes.
const ANSWERS_IN_A_PATIENCE: u32 = 4;
/// A program that takes a word may work on it for almost half of the patience, and no answer leaves meanwhile. So they are told what is new
/// when it takes one, unless they were told this short a part of the patience ago: a thousand words in a row are not a thousand answers.
const TIMES_THAT_A_PROGRAM_GOES_TO_WORK: u32 = 64;
/// They listen for a quarter more than they say, and no answer leaves in the last quarter of the time that they say. So an answer has half of that
/// time to come: one that came after they have left would take away what the other end has not read. And a program may work for half of that time
/// before it comes back to its line: the quarter that is left is for a loaded computer, and for their clock, that is known within a trip.
const PARTS_OF_A_PATIENCE: u32 = 4;
/// On a far line, it is half of what the trip leaves of that time: their clock is known by what has crossed the line, and the trip is counted already.
const PARTS_FOR_AN_ANSWER_TO_COME: u32 = 2;

/// When a line may answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Occasion {
    /// Something has come, or leaves.
    OnTheLine,
    /// Our program takes a word: it may be at work after that, and the line says nothing until it comes back.
    BeforeAWork,
}

pub(crate) struct Question {
    /// Answers are waited for until this many bytes have come, from the first message on.
    until: u64,
    /// They listen for as long after each answer.
    patience: Duration,
    /// The time of the last answer that they still hear, and those of the next one, by our clock.
    answered_by: Duration,
    next_answer: Duration,
    next_before_a_work: Duration,
    /// When that is enough, they may have left already.
    told_bytes: u64,
    /// The first answer says something, whatever its number: that our program is there.
    is_answered_at_once: bool,
}

/// What they have been told last, by the answer to any question, and when, by our clock.
#[derive(Clone, Copy)]
pub(crate) struct Told {
    pub(crate) bytes: u64,
    pub(crate) told_at: Duration,
}

impl Question {
    pub(crate) const BYTES: usize = 24;

    /// What to say: `answered_by` is what their clock shows when the last answer leaves.
    pub(crate) fn to_bytes(
        until: u64,
        patience: Duration,
        answered_by: Duration,
    ) -> [u8; Self::BYTES] {
        let [patience_ms, answered_by_ms] = [patience, answered_by].map(in_milliseconds);
        let mut bytes = [0; Self::BYTES];
        let numbers = [until, patience_ms, answered_by_ms].map(u64::to_le_bytes);
        bytes.copy_from_slice(numbers.as_flattened());
        bytes
    }

    /// It is answered at once, if it comes in time. They may have asked before they heard what they were told last: they listen
    /// for as long after that too.
    pub(crate) fn read(bytes: &[u8], told: Option<Told>, now: Duration) -> Option<Self> {
        let bytes = <&[u8; Self::BYTES]>::try_from(bytes).ok()?;
        let (until, rest) = bytes.split_first_chunk::<8>()?;
        let (patience_ms, rest) = rest.split_first_chunk::<8>()?;
        let (answered_by_ms, _) = rest.split_first_chunk::<8>()?;
        let mut question = Self {
            until: u64::from_le_bytes(*until),
            patience: Duration::from_millis(u64::from_le_bytes(*patience_ms)),
            answered_by: Duration::from_millis(u64::from_le_bytes(*answered_by_ms)),
            next_answer: now,
            next_before_a_work: now,
            told_bytes: 0,
            is_answered_at_once: false,
        };
        if let Some(told) = told {
            question.told_bytes = told.bytes;
            let last = Self::last_answer_after(told.told_at, question.patience);
            question.answered_by = question.answered_by.max(last);
        }
        Some(question)
    }

    /// Whether to say now that this many bytes have come.
    pub(crate) fn is_answered_with(&self, came: u64, now: Duration, occasion: Occasion) -> bool {
        if self.is_over(now) {
            return false;
        }
        let next_answer = match occasion {
            Occasion::OnTheLine => self.next_answer,
            Occasion::BeforeAWork => self.next_before_a_work,
        };
        let is_the_last = came >= self.until;
        let is_news = came > self.told_bytes && (is_the_last || now >= next_answer);
        is_news || self.is_answered_at_once
    }

    /// They listen until the time that they have said, whatever they are told before; and for as long again after this answer.
    pub(crate) fn was_answered(&mut self, told: Told) {
        self.told_bytes = told.bytes;
        self.is_answered_at_once = false;
        let after = |part: Duration| told.told_at.saturating_add(part);
        self.next_answer = after(self.patience / ANSWERS_IN_A_PATIENCE);
        self.next_before_a_work = after(self.patience / TIMES_THAT_A_PROGRAM_GOES_TO_WORK);
        let last = Self::last_answer_after(told.told_at, self.patience);
        self.answered_by = self.answered_by.max(last);
    }

    /// Until when the next answer may leave, for somebody who listens for this time after the one before.
    pub(crate) fn last_answer_after(told_at: Duration, patience: Duration) -> Duration {
        told_at.saturating_add(patience.saturating_sub(kept_for_the_way(patience, patience)))
    }

    /// Nobody listens for an answer any more.
    pub(crate) fn is_over(&self, now: Duration) -> bool {
        now >= self.answered_by || self.told_bytes >= self.until
    }
}

/// The end of the time that they say, when no answer leaves any more. The trip leaves them this much to spare.
pub(crate) fn kept_for_the_way(time: Duration, spare: Duration) -> Duration {
    let to_come = spare / PARTS_FOR_AN_ANSWER_TO_COME;
    to_come.saturating_sub(listened_after(time))
}

/// For how long whoever says this time listens.
pub(crate) fn listened_for(time: Duration) -> Duration {
    time.saturating_add(listened_after(time))
}

/// How much longer that is than what they say.
pub(crate) fn listened_after(time: Duration) -> Duration {
    time / PARTS_OF_A_PATIENCE
}

/// "How many of our words has your program heard?": what a line asks when its own program waits for theirs.
///
/// It listens until all of them are heard, and hears no answer once it has a word: that is what it was waiting for.
pub(crate) struct TheirWait {
    /// The same question, about words instead of bytes.
    pub(crate) question: Question,
    /// They wait no more once we have said more words than this.
    pub(crate) ends_after: u64,
}

impl TheirWait {
    pub(crate) const BYTES: usize = Question::BYTES + 8;

    pub(crate) fn to_bytes(
        until: u64,
        patience: Duration,
        answered_by: Duration,
        ends_after: u64,
    ) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        let (question, end) = bytes.split_at_mut(Question::BYTES);
        question.copy_from_slice(&Question::to_bytes(until, patience, answered_by));
        end.copy_from_slice(&ends_after.to_le_bytes());
        bytes
    }

    pub(crate) fn read(bytes: &[u8], told: Option<Told>, now: Duration) -> Option<Self> {
        let (question, end) = bytes.split_at_checked(Question::BYTES)?;
        let mut question = Question::read(question, told, now)?;
        question.is_answered_at_once = true;
        Some(Self {
            question,
            ends_after: u64::from_le_bytes(end.try_into().ok()?),
        })
    }
}

pub(crate) fn in_milliseconds(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        Duration, Occasion::BeforeAWork, Occasion::OnTheLine, Question, TheirWait, Told,
        listened_for,
    };

    const MINUTE: Duration = Duration::from_secs(60);
    const SECOND: Duration = Duration::from_secs(1);

    /// Asked when their clock shows ten seconds, and it has come at this time.
    fn asked_until(until: u64, now: Duration) -> Question {
        let bytes = Question::to_bytes(until, MINUTE, 10 * SECOND + MINUTE / 2);
        Question::read(&bytes, None, now).unwrap()
    }

    /// At once, then four times in each patience, as long as something comes; and when all of it has come.
    #[test]
    fn passing_a_question_is_answered_until_all_has_come() {
        let mut question = asked_until(5_000, 12 * SECOND);
        for (came, at_second, is_said) in [
            (100, 12, true),
            (200, 13, false),
            (300, 26, false),
            (400, 27, true),
            (400, 45, false), // nothing more has come
            (500, 46, true),
            (5_100, 47, true),
        ] {
            let now = at_second * SECOND;
            assert_eq!(
                question.is_answered_with(came, now, OnTheLine),
                is_said,
                "{at_second}"
            );
            if is_said {
                assert!(!question.is_over(now));
                question.was_answered(Told {
                    bytes: came,
                    told_at: now,
                });
            }
        }
        assert!(question.is_over(47 * SECOND));
    }

    /// Our program was at work: they may have left when it comes back.
    #[test]
    fn breaking_a_late_answer_is_not_said() {
        let question = asked_until(5_000, 39 * SECOND);
        assert!(question.is_answered_with(100, 39 * SECOND, OnTheLine));
        assert!(!question.is_answered_with(100, 40 * SECOND, OnTheLine));
        assert!(question.is_over(40 * SECOND));
    }

    /// They listen as long again after each answer, and no longer.
    #[test]
    fn breaking_the_answer_after_a_long_work_is_not_said() {
        let mut question = asked_until(5_000, 12 * SECOND);
        question.was_answered(Told {
            bytes: 100,
            told_at: 12 * SECOND,
        });
        assert!(question.is_answered_with(200, 56 * SECOND, OnTheLine));
        assert!(!question.is_answered_with(5_000, 57 * SECOND, OnTheLine));
        assert!(question.is_over(57 * SECOND));
    }

    /// A minute is said. The last answer leaves after 45 seconds, and whoever asked is there for 75: the answer has half a minute to come, and nobody
    /// leaves before it does.
    #[test]
    fn derived_the_last_answer_has_half_of_the_patience_to_come() {
        assert_eq!(Question::last_answer_after(SECOND, MINUTE), 46 * SECOND);
        assert_eq!(listened_for(MINUTE), 75 * SECOND);
    }

    /// They listen until the time that they have said, however early the first answer came: the word may still be on its way then.
    #[test]
    fn passing_an_early_answer_takes_no_time_from_the_next_one() {
        let bytes = Question::to_bytes(5_000, MINUTE, 60 * SECOND);
        let mut question = Question::read(&bytes, None, SECOND).unwrap();
        question.was_answered(Told {
            bytes: 100,
            told_at: SECOND,
        });
        assert!(question.is_answered_with(5_000, 59 * SECOND, OnTheLine));
        assert!(!question.is_answered_with(5_000, 60 * SECOND, OnTheLine));
    }

    /// A program that takes a word may be away until long after the next answer is due: what is new is said before. Not for each of a
    /// thousand words in a row, and not twice.
    #[test]
    fn derived_what_is_new_is_said_before_a_work() {
        let mut question = asked_until(5_000, 12 * SECOND);
        question.was_answered(Told {
            bytes: 100,
            told_at: 12 * SECOND,
        });
        for (came, at_ms, before_a_work, on_the_line) in [
            (200, 12_500, false, false),
            (200, 13_000, true, false),
            (100, 13_000, false, false),
            (5_000, 12_500, true, true),
            (200, 27_000, true, true),
        ] {
            let now = Duration::from_millis(at_ms);
            let is_said = [BeforeAWork, OnTheLine]
                .map(|occasion| question.is_answered_with(came, now, occasion));
            assert_eq!(is_said, [before_a_work, on_the_line], "{came}, {at_ms}");
        }
    }

    #[test]
    fn neutral_who_never_leaves_is_no_overflow() {
        let bytes = Question::to_bytes(u64::MAX, Duration::MAX, Duration::MAX);
        let mut question = Question::read(&bytes, None, SECOND).unwrap();
        assert!(question.is_answered_with(1, SECOND, OnTheLine));
        question.was_answered(Told {
            bytes: 1,
            told_at: SECOND,
        });
        assert!(!question.is_over(1_000_000 * MINUTE));
    }

    #[test]
    fn derived_a_question_is_three_numbers() {
        let bytes = Question::to_bytes(5, 4 * SECOND, 7 * SECOND);
        let numbers = [5_u64, 4_000, 7_000].map(u64::to_le_bytes);
        assert_eq!(bytes, numbers.as_flattened());
        for length in [0, 8, 23] {
            assert!(Question::read(&bytes[..length], None, SECOND).is_none());
        }
        assert!(Question::read(&[&bytes[..], &[0]].concat(), None, SECOND).is_none());
    }

    /// The answer to the question before said enough for this one too: they went on, and may have left.
    #[test]
    fn breaking_what_was_told_already_is_not_said_again() {
        let question = Question::to_bytes(5_000, MINUTE, 10 * SECOND + MINUTE / 2);
        let after = |bytes| {
            let told = Told {
                bytes,
                told_at: SECOND,
            };
            Question::read(&question, Some(told), SECOND).unwrap()
        };
        assert!(after(5_000).is_over(SECOND));
        assert!(!after(5_000).is_answered_with(6_000, SECOND, OnTheLine));
        assert!(after(4_999).is_answered_with(6_000, SECOND, OnTheLine));
    }

    /// The question left long ago, behind a piece that crosses the line more slowly than thought: they were told that it comes, and
    /// listen still.
    #[test]
    fn passing_a_question_that_was_long_on_its_way_is_answered() {
        let told = Told {
            bytes: 5_000,
            told_at: 60 * SECOND,
        };
        let question = Question::to_bytes(9_000, MINUTE, 50 * SECOND);
        let question = Question::read(&question, Some(told), 61 * SECOND).unwrap();
        assert!(question.is_answered_with(5_100, 61 * SECOND, OnTheLine));
        assert!(!question.is_over(104 * SECOND));
        assert!(question.is_over(105 * SECOND));
    }

    /// Whoever listens for nothing is told nothing.
    #[test]
    fn inverse_who_does_not_stay_is_not_answered() {
        let bytes = Question::to_bytes(5, Duration::ZERO, 9 * SECOND);
        let question = Question::read(&bytes, None, 9 * SECOND).unwrap();
        assert!(!question.is_answered_with(5, 9 * SECOND, OnTheLine));
    }

    /// The first answer says that their program is there, even when it has heard nothing yet. Then it is told what it hears, and no more once it has heard all.
    #[test]
    fn passing_who_waits_for_a_program_is_told_at_once_and_each_time_that_it_hears() {
        let bytes = TheirWait::to_bytes(3, MINUTE, 10 * SECOND + MINUTE / 2, 5);
        let mut wait = TheirWait::read(&bytes, None, 12 * SECOND).unwrap();
        assert_eq!(wait.ends_after, 5);
        for (heard, at_second, is_said) in [
            (0, 12, true),
            (0, 30, false), // it is still at work
            (1, 31, true),
            (2, 32, false),
            (3, 33, true),
        ] {
            let now = at_second * SECOND;
            let question = &mut wait.question;
            assert_eq!(
                question.is_answered_with(heard, now, OnTheLine),
                is_said,
                "{at_second}"
            );
            if is_said {
                question.was_answered(Told {
                    bytes: heard,
                    told_at: now,
                });
            }
        }
        assert!(wait.question.is_over(34 * SECOND));
    }

    #[test]
    fn breaking_a_wait_of_another_length_says_nothing() {
        let bytes = TheirWait::to_bytes(3, MINUTE, MINUTE, 5);
        for length in [0, Question::BYTES, TheirWait::BYTES - 1] {
            assert!(
                TheirWait::read(&bytes[..length], None, SECOND).is_none(),
                "{length}"
            );
        }
    }
}
