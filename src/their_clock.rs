// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the clock of the other end shows, at least.
//!
//! Each end counts from the beginning of the call, by its own clock, and says in each message what it shows. The message took
//! some time to come, so that clock shows as much by now, or more. Who says "before your clock shows this" by that is sure
//! that no more time than that has passed.

use std::time::Duration;

use crate::clock::Instant;

pub(crate) struct TheirClock {
    showed: Duration,
    since: Instant,
}

impl TheirClock {
    /// It had begun by then.
    pub(crate) fn begun_by(since: Instant) -> Self {
        Self {
            showed: Duration::ZERO,
            since,
        }
    }

    /// Their first message: whatever we thought before, their clock may have begun after.
    pub(crate) fn begins_with(&mut self, said_at: Duration) {
        *self = Self {
            showed: said_at,
            since: Instant::now(),
        };
    }

    /// A message that came faster than the others says more than they did.
    pub(crate) fn hears(&mut self, said_at: Duration) {
        if said_at > self.shows_in(Duration::ZERO) {
            self.begins_with(said_at);
        }
    }

    /// What it shows after this time, at least.
    pub(crate) fn shows_in(&self, time: Duration) -> Duration {
        self.showed
            .saturating_add(self.since.elapsed())
            .saturating_add(time)
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, TheirClock};

    const HOUR: Duration = Duration::from_secs(3_600);

    #[test]
    fn passing_it_goes_on_from_what_it_showed() {
        let mut clock = TheirClock::begun_by(Instant::now());
        clock.hears(HOUR);
        let shows = clock.shows_in(HOUR);
        assert!(shows >= 2 * HOUR && shows < 3 * HOUR, "{shows:?}");
    }

    /// It was kept back on the way: it says nothing that we do not know.
    #[test]
    fn neutral_a_message_that_comes_late_changes_nothing() {
        let mut clock = TheirClock::begun_by(Instant::now());
        clock.hears(2 * HOUR);
        clock.hears(HOUR);
        assert!(clock.shows_in(Duration::ZERO) >= 2 * HOUR);
    }

    /// Theirs begins when they have our last message of the exchange, and we do not know when.
    #[test]
    fn derived_the_first_message_counts_even_when_it_says_less() {
        let mut clock = TheirClock::begun_by(Instant::now());
        clock.hears(2 * HOUR);
        clock.begins_with(HOUR);
        assert!(clock.shows_in(Duration::ZERO) < 2 * HOUR);
    }

    /// Whoever says that a century has passed only fools themselves.
    #[test]
    fn breaking_a_clock_that_shows_anything_is_no_overflow() {
        let mut clock = TheirClock::begun_by(Instant::now());
        clock.hears(Duration::MAX);
        assert_eq!(clock.shows_in(HOUR), Duration::MAX);
    }
}
