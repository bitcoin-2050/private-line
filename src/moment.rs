// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How long ago something was, on a computer that may have slept meanwhile.

use std::time::Duration;

use crate::clock::{Instant, SystemTime};

/// A moment, by the two clocks of this computer. One never goes back, and on most systems it stops while the computer
/// sleeps. The other counts this time too, and somebody may set it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Moment {
    without_sleep: Instant,
    of_the_wall: SystemTime,
}

impl Moment {
    pub(crate) fn now() -> Self {
        Self {
            without_sleep: Instant::now(),
            of_the_wall: SystemTime::now(),
        }
    }

    /// This computer has slept for as long since.
    #[cfg(test)]
    pub(crate) fn before_a_sleep_of(time: Duration) -> Self {
        Self {
            without_sleep: Instant::now(),
            of_the_wall: SystemTime::now() - time,
        }
    }

    /// The time that this computer was awake.
    pub(crate) fn elapsed_without_sleep(&self) -> Duration {
        self.without_sleep.elapsed()
    }

    /// The longer of the two times: an order that waited while this computer slept never looks young. A clock that was
    /// set back meanwhile says nothing, and the other one counts then.
    pub(crate) fn elapsed_at_most(&self) -> Duration {
        let on_the_wall = self.of_the_wall.elapsed().unwrap_or_default();
        self.elapsed_without_sleep().max(on_the_wall)
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Moment, SystemTime};

    const HOUR: Duration = Duration::from_secs(3_600);

    /// The lid was closed for an hour: one of the two clocks did not see it.
    #[test]
    fn derived_the_time_of_a_sleep_counts() {
        assert!(Moment::now().elapsed_at_most() < HOUR);
        let moment = Moment::before_a_sleep_of(HOUR);
        assert!(moment.elapsed_at_most() >= HOUR);
        assert!(moment.elapsed_without_sleep() < HOUR);
    }

    /// Somebody sets the clock back by an hour. The time that passed is still there.
    #[test]
    fn neutral_a_clock_that_is_set_back_takes_no_time_away() {
        let mut moment = Moment::now();
        std::thread::sleep(Duration::from_millis(20));
        moment.of_the_wall = SystemTime::now() + HOUR;
        let elapsed = moment.elapsed_at_most();
        assert!(
            elapsed >= Duration::from_millis(20) && elapsed < HOUR,
            "{elapsed:?}"
        );
    }
}
