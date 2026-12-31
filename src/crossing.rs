// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How much of what we say may be on its way when nobody has told us that it comes.
//!
//! A system takes millions of bytes at once, and says nothing until a good part of them has left: minutes later, on a slow
//! line. So a question leaves in front of a long word there, and the other end says all the time that it comes. Only the end of
//! the word is not asked about: what crosses the line in a part of our patience. When we leave, or ask something else, it is
//! not long behind us.
//!
//! A line that is fast now may be slow in an hour, for somebody who walks away with a telephone. So a long word is asked about there
//! too, from time to time. We stay for a trip then: asked each time, a hundred words in a row would take a hundred trips more.

use std::time::Duration;

use crate::clock::Instant;

/// Somebody who waits for hardly more than a trip has at least this part of their patience to spare.
const LEAST_PARTS_TO_SPARE: u32 = 4;
/// What crosses the line in this many eighths of the time to spare may be on its way. The question behind it comes in the first
/// half: this leaves an eighth for a line that is slower than it was.
const EIGHTHS_ON_ITS_WAY: u32 = 3;
/// This many times as much as has crossed the line may be on its way, at most: a line may take a little fast, and be slow for the
/// rest.
const MOST_GROWTH: u128 = 64;
/// On a line that looks fast, the first long word is asked about up to here all the same, to learn how fast: the rest leaves
/// meanwhile, up to two of the longest words. So a far line never waits for us, and TCP begins slowly.
const FIRST_PIECE_BYTES: usize = 256 << 10;
const MOST_BYTES_AT_FIRST: u128 = 2 << 20;
/// No less may be on its way: what the seal adds to it would cost more than what it carries.
const LEAST_BYTES_ON_THEIR_WAY: usize = 1024;
/// The first piece leaves in several trips, and a computer may be busy.
const TRIPS_FOR_AN_ANSWER: u32 = 32;
const LEAST_TIME_FOR_AN_ANSWER: Duration = Duration::from_secs(1);
/// No system keeps more than this for one line, both ends together. When all of it crosses the line in half of the time to
/// spare, nothing is asked any more.
const MOST_BYTES_IN_A_SYSTEM: u128 = 8 << 20;
/// Where nothing has to be asked, a question leaves once this many times as long has passed as the last one took: what it costs is a
/// hundredth of the time at most.
const TIMES_BETWEEN_CHECKS: u32 = 100;
/// No more than this is left alone then: a line that carries a thousand bytes a second takes a minute for it.
const MOST_BYTES_NOT_CHECKED: usize = 64 << 10;

/// What we know of the line, by the last bytes that have crossed it.
pub(crate) struct Crossing {
    /// This many have crossed it in this time.
    crossed_bytes: u64,
    took: Duration,
    /// The shortest time that anything of ours took to be answered: a trip there and back is no longer.
    round_trip: Duration,
    /// How much longer it may have become: nobody answered in time.
    late_by: Duration,
    /// Nothing but the exchange has crossed it.
    is_new: bool,
    last_left: Instant,
    /// When we stopped waiting for an answer, and how long after the question.
    last_checked: Instant,
    check_took: Duration,
}

/// How a word leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Departure {
    AsItIs,
    /// Behind a question about all of it.
    Asked,
    /// In two pieces: this many bytes behind a question about them, then the rest.
    InTwo(usize),
    /// Behind a question about all of it, to learn whether the line is as fast as it was: nobody waits long for the answer.
    Checked,
}

/// A question of ours, about this many bytes behind it.
#[derive(Clone, Copy)]
pub(crate) struct Asked {
    bytes: u64,
    left_at: Instant,
}

impl Asked {
    /// It leaves now.
    pub(crate) fn about(bytes: u64) -> Self {
        Self {
            bytes,
            left_at: Instant::now(),
        }
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.left_at.elapsed()
    }
}

impl Crossing {
    /// A call begins: this many of our bytes have crossed the line in this time, and what they were answered came back.
    pub(crate) fn new(bytes: usize, took: Duration) -> Self {
        Self {
            crossed_bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
            took,
            round_trip: took,
            late_by: Duration::ZERO,
            is_new: true,
            last_left: Instant::now(),
            last_checked: Instant::now(),
            check_took: took,
        }
    }

    /// The connection was made in this time: almost no bytes, there and back. Longer than all that has crossed the line, it was
    /// not the trip alone: a system tries again after a second, for example. And somebody near may have made it, and pass
    /// everything on to a line that is far: the trip may be longer.
    pub(crate) fn knows_the_connection(&mut self, took: Duration) {
        if self.is_new && took < self.took {
            self.took -= took;
        }
    }

    #[cfg(test)]
    pub(crate) fn of_a_fast_line() -> Self {
        let mut crossing = Self::new(1 << 30, Duration::from_secs(1));
        crossing.is_new = false;
        crossing
    }

    /// The next long word is asked about.
    #[cfg(test)]
    pub(crate) fn of_a_fast_line_to_check() -> Self {
        Self {
            check_took: Duration::ZERO,
            round_trip: Duration::from_millis(3),
            ..Self::of_a_fast_line()
        }
    }

    /// What is left of this time once the trip is taken away. A question crosses the line in the first half of it, behind what had
    /// left before, and nobody answers in the last quarter.
    pub(crate) fn time_to_spare(&self, patience: Duration) -> Duration {
        let spare = patience.saturating_sub(self.longest_trip());
        spare.max(patience / LEAST_PARTS_TO_SPARE)
    }

    fn longest_trip(&self) -> Duration {
        self.round_trip.saturating_add(self.late_by)
    }

    /// How much may be on its way that nobody was asked about, for somebody who waits for this time. `None` when nothing has to be
    /// asked, and for somebody who waits for nothing: no answer would come in time.
    pub(crate) fn most_on_its_way(&self, patience: Duration) -> Option<usize> {
        if patience.is_zero() {
            return None;
        }
        let spare = self.time_to_spare(patience);
        let half = self.bytes_in(spare / 2);
        let most = if self.is_new {
            // The answer to the hello is eight times as long, and took a part of that time too.
            half.min(MOST_BYTES_AT_FIRST)
        } else {
            let most_growth = u128::from(self.crossed_bytes) * MOST_GROWTH;
            if half.min(most_growth) >= MOST_BYTES_IN_A_SYSTEM {
                return None;
            }
            self.bytes_in(spare / 8 * EIGHTHS_ON_ITS_WAY)
                .min(most_growth)
        };
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        Some(most.max(LEAST_BYTES_ON_THEIR_WAY))
    }

    /// How long this much takes to cross the line, at most.
    pub(crate) fn time_to_cross(&self, bytes: u64) -> Duration {
        let nanoseconds = u128::from(bytes).saturating_mul(self.took.as_nanos())
            / u128::from(self.crossed_bytes.max(1));
        Duration::from_nanos(u64::try_from(nanoseconds).unwrap_or(u64::MAX))
    }

    fn bytes_in(&self, time: Duration) -> u128 {
        u128::from(self.crossed_bytes).saturating_mul(time.as_nanos()) / self.took.as_nanos().max(1)
    }

    /// How a word of this many bytes leaves, behind those that are on their way.
    pub(crate) fn departure_of(
        &self,
        bytes: usize,
        on_its_way: usize,
        patience: Duration,
    ) -> Departure {
        if patience.is_zero() {
            return Departure::AsItIs;
        }
        let together = on_its_way.saturating_add(bytes);
        if let Some(most) = self.most_on_its_way(patience) {
            if bytes > most {
                return Departure::InTwo(bytes - most);
            }
            if self.is_new && bytes > FIRST_PIECE_BYTES {
                return Departure::InTwo(FIRST_PIECE_BYTES);
            }
            if on_its_way > 0 && together > most {
                return Departure::Asked;
            }
        }
        if together > MOST_BYTES_NOT_CHECKED && self.was_checked_long_ago() {
            Departure::Checked
        } else {
            Departure::AsItIs
        }
    }

    fn was_checked_long_ago(&self) -> bool {
        self.last_checked.elapsed() >= self.check_took.saturating_mul(TIMES_BETWEEN_CHECKS)
    }

    fn was_checked_in(&mut self, took: Duration) {
        self.last_checked = Instant::now();
        self.check_took = took;
    }

    /// Whether what is on its way is to be asked about before we say goodbye.
    pub(crate) fn is_long_behind(&self, on_its_way: usize, patience: Duration) -> bool {
        let most = self.most_on_its_way(patience);
        most.is_some_and(|most| on_its_way > most / 2)
    }

    /// How long we wait for each answer: the patience on a slow line. On a new one that looks fast, it comes soon if anybody hears
    /// us at all, and somebody at work is not waited for.
    pub(crate) fn time_for_an_answer(&self, patience: Duration) -> Duration {
        let most = self.most_on_its_way(patience);
        if self.is_new && most.is_some_and(|most| most > FIRST_PIECE_BYTES) {
            self.time_for_a_check(patience)
        } else {
            patience
        }
    }

    pub(crate) fn time_for_a_check(&self, patience: Duration) -> Duration {
        let time = self.round_trip.saturating_mul(TRIPS_FOR_AN_ANSWER);
        time.max(LEAST_TIME_FOR_AN_ANSWER).min(patience)
    }

    /// A question that left before they heard us is there after a trip. This is twice as long, for a computer that is busy.
    pub(crate) fn time_for_a_question(&self, patience: Duration) -> Duration {
        self.longest_trip().saturating_mul(2).min(patience)
    }

    pub(crate) fn has_left(&mut self) {
        self.last_left = Instant::now();
    }

    /// Whether nothing is on its way any more: what may be there without a question has crossed the line since.
    pub(crate) fn is_at_rest(&self, patience: Duration) -> bool {
        let half = self.time_to_spare(patience) / 2;
        let crosses_in = self.longest_trip().saturating_add(half);
        self.last_left.elapsed() >= crosses_in
    }

    /// All of it has come. What left right behind it waited until now in our own system, and crosses the line from this moment on.
    ///
    /// It crossed the line in this time or less: the trip is counted, and their work, so a line is never thought to be faster than it is.
    /// The time between two of their answers would tell more, and be wrong: whoever was at work reads in no time what came meanwhile.
    pub(crate) fn is_answered(&mut self, asked: Asked) {
        self.has_left();
        let since_it_left = asked.left_at.elapsed();
        let trip = self.longest_trip().min(since_it_left);
        self.round_trip = self.round_trip.min(since_it_left);
        self.late_by = trip.saturating_sub(self.round_trip);
        (self.crossed_bytes, self.took) = (asked.bytes, since_it_left);
        self.is_new = false;
        self.was_checked_in(since_it_left);
    }

    /// Nobody has said that it came. Their program is at work, or the trip is longer than it was: the question came too late then,
    /// and the next one leaves with more time before it. Nobody waits longer for the answer: their work may last for hours.
    pub(crate) fn is_not_answered(&mut self, asked: Asked, patience: Duration) {
        let more = patience / LEAST_PARTS_TO_SPARE;
        self.late_by = self.late_by.saturating_add(more).min(patience);
        self.was_checked_in(asked.left_at.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Asked, Crossing, Departure, Duration, FIRST_PIECE_BYTES, Instant, LEAST_BYTES_ON_THEIR_WAY,
        MOST_BYTES_NOT_CHECKED,
    };

    const MINUTE: Duration = Duration::from_secs(60);
    const SECOND: Duration = Duration::from_secs(1);
    const MEGABYTE: usize = 1 << 20;
    /// The slowest line that is promised.
    const SLOWEST_BYTES_A_SECOND: u64 = 300;

    /// A line that carried this many bytes a second, with a trip of this time, there and back.
    fn known(bytes_a_second: u64, round_trip: Duration) -> Crossing {
        Crossing {
            crossed_bytes: bytes_a_second,
            took: SECOND,
            round_trip,
            is_new: false,
            check_took: SECOND,
            ..Crossing::new(0, Duration::ZERO)
        }
    }

    fn ago(time: Duration) -> Instant {
        Instant::now().checked_sub(time).unwrap()
    }

    fn asked_ago(bytes: u64, time: Duration) -> Asked {
        Asked {
            bytes,
            left_at: ago(time),
        }
    }

    /// Whatever the line, what is on its way without a question crosses it in less than half of what the trip leaves.
    #[test]
    fn passing_what_is_not_asked_about_comes_long_before_the_patience_is_over() {
        for (bytes_a_second, round_trip, patience, spare) in [
            (SLOWEST_BYTES_A_SECOND, SECOND, 61 * SECOND, MINUTE),
            (100_000, SECOND / 5, SECOND * 6 / 5, SECOND),
            (100_000, SECOND, SECOND * 3 / 2, SECOND / 2),
        ] {
            let most = known(bytes_a_second, round_trip).most_on_its_way(patience);
            let crosses_in = SECOND * u32::try_from(most.unwrap()).unwrap()
                / u32::try_from(bytes_a_second).unwrap();
            let is_in_time = (spare / 4..spare / 2).contains(&crosses_in);
            assert!(is_in_time, "{bytes_a_second}: {crosses_in:?}");
        }
    }

    #[test]
    fn inverse_the_time_of_so_many_bytes_is_that_of_the_line() {
        let line = known(8_000, SECOND);
        assert_eq!(line.time_to_cross(0), Duration::ZERO);
        assert_eq!(line.time_to_cross(20_000), SECOND * 5 / 2);
        assert!(line.time_to_cross(u64::MAX) > MINUTE);
        let nothing_known = Crossing::new(0, Duration::ZERO);
        assert_eq!(nothing_known.time_to_cross(20_000), Duration::ZERO);
    }

    #[test]
    fn neutral_nothing_is_asked_on_a_line_that_carries_all_that_a_system_holds() {
        for round_trip in [100, 600].map(Duration::from_millis) {
            let line = known(1_000_000, round_trip);
            assert_eq!(line.most_on_its_way(MINUTE), None, "{round_trip:?}");
            let departure = line.departure_of(MEGABYTE, usize::MAX, MINUTE);
            assert_eq!(departure, Departure::AsItIs);
            assert!(!line.is_long_behind(usize::MAX, MINUTE));
        }
    }

    /// A thousand bytes that took no time say little of ten millions.
    #[test]
    fn breaking_a_line_that_took_a_little_fast_is_not_trusted_with_everything() {
        let new = Crossing::new(1_000, Duration::ZERO);
        assert_eq!(new.most_on_its_way(MINUTE), Some(2 * MEGABYTE));
        let mut line = Crossing::new(1_000, Duration::ZERO);
        line.is_answered(Asked::about(5_000));
        assert_eq!(line.most_on_its_way(MINUTE), Some(64 * 5_000));
    }

    /// Whoever waits for less than anything takes to cross the line still speaks; and whoever waits for nothing asks nothing.
    #[test]
    fn breaking_a_patience_too_short_for_the_line_leaves_a_little() {
        let line = known(SLOWEST_BYTES_A_SECOND, 30 * SECOND);
        for patience in [Duration::from_millis(1), SECOND] {
            let most = line.most_on_its_way(patience);
            assert_eq!(most, Some(LEAST_BYTES_ON_THEIR_WAY));
        }
        assert_eq!(line.most_on_its_way(Duration::ZERO), None);
        assert!(line.most_on_its_way(Duration::MAX).is_some());
    }

    /// Longer than what may be on its way, a word leaves in two; behind too much, it is asked about whole; and otherwise it leaves
    /// as it is.
    #[test]
    fn derived_a_word_leaves_as_the_line_allows() {
        let line = known(1_000, Duration::ZERO);
        let most = line.most_on_its_way(MINUTE).unwrap();
        assert_eq!(most, 22_500);
        for (bytes, on_its_way, departure) in [
            (most, 0, Departure::AsItIs),
            (most + 1, 0, Departure::InTwo(1)),
            (100_000, most, Departure::InTwo(100_000 - most)),
            (most / 2, most / 2, Departure::AsItIs),
            (most / 2 + 1, most / 2, Departure::Asked),
        ] {
            let leaves = line.departure_of(bytes, on_its_way, MINUTE);
            assert_eq!(leaves, departure, "{bytes} behind {on_its_way}");
        }
        assert!(line.is_long_behind(most / 2 + 1, MINUTE));
        assert!(!line.is_long_behind(most / 2, MINUTE));
    }

    /// Nothing has to be asked there. The last question took a second, and this many have passed since.
    fn fast_line_checked(seconds: u32) -> Crossing {
        Crossing {
            last_checked: ago(seconds * SECOND),
            ..known(1_000_000, SECOND / 10)
        }
    }

    /// It may have become slow since. A few bytes are not worth a question, alone; many short words are, together.
    #[test]
    fn passing_a_fast_line_is_checked_again_after_a_while() {
        for (seconds, bytes, on_its_way, departure) in [
            (100, MEGABYTE, 0, Departure::Checked),
            (100, 100, MEGABYTE, Departure::Checked),
            (100, MOST_BYTES_NOT_CHECKED, 0, Departure::AsItIs),
            (50, MEGABYTE, MEGABYTE, Departure::AsItIs),
        ] {
            let line = fast_line_checked(seconds);
            let leaves = line.departure_of(bytes, on_its_way, MINUTE);
            assert_eq!(
                leaves, departure,
                "{bytes} behind {on_its_way}, {seconds} s"
            );
        }
        let waits_for_nothing = fast_line_checked(100).departure_of(MEGABYTE, 0, Duration::ZERO);
        assert_eq!(waits_for_nothing, Departure::AsItIs);
    }

    /// Whether it was answered or not, a question costs little: a hundred times as long passes before the next one.
    #[test]
    fn neutral_a_line_that_was_just_checked_is_left_alone() {
        let mut answered = fast_line_checked(100);
        answered.is_answered(asked_ago(1 << 40, SECOND));
        let mut not_answered = fast_line_checked(100);
        not_answered.is_not_answered(asked_ago(1 << 40, SECOND), SECOND);
        for line in [answered, not_answered] {
            let departure = line.departure_of(MEGABYTE, 0, MINUTE);
            assert_eq!(departure, Departure::AsItIs);
        }
    }

    /// It is asked about alone, and the rest leaves meanwhile.
    #[test]
    fn derived_the_first_long_word_of_a_call_shows_how_fast_the_line_is() {
        let fast = Crossing::new(1_225, Duration::from_millis(20));
        let departure = fast.departure_of(MEGABYTE, 0, MINUTE);
        assert_eq!(departure, Departure::InTwo(FIRST_PIECE_BYTES));
        let short = fast.departure_of(FIRST_PIECE_BYTES, 0, MINUTE);
        assert_eq!(short, Departure::AsItIs);
    }

    /// The trip is counted, and the time that their program was at work: what is on its way then is less than the line carries, never more.
    #[test]
    fn breaking_a_line_is_never_thought_to_be_faster_than_it_is() {
        for (trip, at_work) in [(0, 0), (1, 0), (0, 12), (1, 12)] {
            let mut line = Crossing::new(1_225, SECOND);
            let crosses_in = 10 + trip + at_work;
            line.is_answered(asked_ago(80_000, crosses_in * SECOND));
            let most = line.most_on_its_way(MINUTE).unwrap();
            let carried = 8_000 * 60 * 3 / 8;
            assert!(
                (carried / 3..=carried).contains(&most),
                "{most} bytes, {crosses_in} s"
            );
        }
    }

    /// Both ways: what is on its way follows the line.
    #[test]
    fn inverse_a_line_that_slows_down_is_given_less() {
        let mut line = known(1_000, SECOND / 10);
        let before = line.most_on_its_way(MINUTE);
        for (took_ms, is_less) in [(10_000, true), (1_000, false)] {
            line.is_answered(asked_ago(5_000, Duration::from_millis(took_ms)));
            let most = line.most_on_its_way(MINUTE);
            assert_eq!(most < before, is_less, "{took_ms}");
        }
    }

    /// The question came too late: the trip is longer than it was. The next one has more time, until an answer says that it was
    /// for another reason.
    #[test]
    fn derived_a_question_without_an_answer_leaves_more_time_to_the_next_one() {
        let mut line = known(100_000, SECOND / 10);
        let before = line.time_to_spare(2 * SECOND);
        line.is_not_answered(Asked::about(1_000), 2 * SECOND);
        assert_eq!(line.time_to_spare(2 * SECOND) + SECOND / 2, before);
        for _ in 0..10 {
            line.is_not_answered(Asked::about(1_000), 2 * SECOND);
        }
        assert_eq!(line.time_to_spare(2 * SECOND), SECOND / 2);

        line.is_answered(asked_ago(1_000, SECOND));
        let spare = line.time_to_spare(2 * SECOND);
        assert!(spare <= SECOND, "a trip of a second: {spare:?} left");
        line.is_answered(Asked::about(1_000));
        assert!(line.time_to_spare(2 * SECOND) > before);
    }

    /// The connection took almost all the time of the exchange: a line to the other side of the world is not slow from the first
    /// word on. One that is slow stays so, and a connection that was tried twice says nothing.
    #[test]
    fn derived_the_time_of_the_connection_is_taken_away_at_once() {
        for (connected_ms, took_ms, left_ms) in
            [(140, 150, 10), (140, 30_000, 29_860), (1_140, 150, 150)]
        {
            let mut line = Crossing::new(1_000, Duration::from_millis(took_ms));
            line.knows_the_connection(Duration::from_millis(connected_ms));
            assert_eq!(line.took, Duration::from_millis(left_ms), "{connected_ms}");
            assert_eq!(line.round_trip, Duration::from_millis(took_ms));
        }
    }

    /// A minute on a slow line; on one that looks fast, some trips, and a second at least. Never more than the patience.
    #[test]
    fn derived_somebody_at_work_is_not_waited_for_on_a_fast_line() {
        for (took_ms, patience, expected) in [
            (3, MINUTE, SECOND),
            (110, MINUTE, SECOND * 352 / 100),
            (30_000, MINUTE, MINUTE),
            (3, SECOND / 2, SECOND / 2),
        ] {
            let line = Crossing::new(1_225, Duration::from_millis(took_ms));
            let time = line.time_for_an_answer(patience);
            assert_eq!(time, expected, "{took_ms} ms, {patience:?}");
        }
        let slow = known(100, SECOND / 100);
        assert_eq!(slow.time_for_an_answer(MINUTE), MINUTE);
        assert_eq!(slow.time_for_a_check(MINUTE), SECOND);
    }

    /// They work for an hour: each word is held for as long as the first one, and no longer. The answer that comes just when they are
    /// back changes nothing to that.
    #[test]
    fn neutral_questions_without_an_answer_do_not_make_the_next_one_wait_longer() {
        let new = Crossing::new(1_225, SECOND / 100);
        for mut line in [new, known(1_000_000, SECOND / 100)] {
            let wait = line.time_for_a_check(MINUTE);
            let before = line.time_for_an_answer(MINUTE);
            for _ in 0..20 {
                line.is_not_answered(Asked::about(300_000), wait);
            }
            assert_eq!(line.time_for_a_check(MINUTE), wait);
            assert_eq!(line.time_for_an_answer(MINUTE), before);
            line.is_answered(asked_ago(300_000, SECOND * 9 / 10));
            assert_eq!(line.time_for_a_check(MINUTE), wait);
        }
    }

    /// The end of a long word left with the rest of it, long ago, and waited behind it: it is on its way once the rest has come.
    #[test]
    fn breaking_the_end_of_a_long_word_does_not_cross_the_line_before_the_rest() {
        let mut line = known(1_000, SECOND / 10);
        line.has_left();
        std::thread::sleep(SECOND * 6 / 10);
        line.is_answered(Asked::about(5_000));
        assert!(!line.is_at_rest(SECOND));
    }

    /// Who has said nothing for a while has nothing on the line any more.
    #[test]
    fn neutral_a_line_at_rest_owes_nothing() {
        let mut line = known(1_000, SECOND / 10);
        line.has_left();
        assert!(!line.is_at_rest(SECOND));
        std::thread::sleep(SECOND * 6 / 10);
        assert!(line.is_at_rest(SECOND));
    }
}
