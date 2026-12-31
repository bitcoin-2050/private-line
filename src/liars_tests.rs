// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Somebody whose key we know may lie about what has come, or about what their program has heard. None of it holds us for longer than
//! somebody who says nothing at all: every wait has an end that they do not choose.

use super::*;
use crate::clock::simulated::{Route, two_programs};
use crate::clock::sleep;
use crate::known_peer::KnownPeer;

/// It is fast, and the other end says that it is slow: each deed takes its own time, by the clock of its world.
const ROUTE: Route = Route {
    bytes_a_second: 200_000,
    trip: Duration::from_millis(1),
    late_welcome: Duration::ZERO,
    system_bytes: 200_000,
};

/// How often a liar says it: many times in a patience.
const PAUSE: Duration = Duration::from_millis(50);
/// They would go on for as long, if it held us.
const LIE_LASTS: Duration = Duration::from_secs(12);
/// What is on its way gives a patience more, at most.
const LONGEST_HOLD: Duration = Duration::from_secs(4);
const WORDS: u64 = 3;
const HOUR: Duration = Duration::from_secs(3_600);

#[derive(Clone, Copy, Debug)]
enum Lie {
    SaysNothing,
    SaysTheSame,
    /// The same, as fast as the line takes it.
    Floods,
    OneMoreEachTime,
    GoesBack,
    /// More than what we have said, at once: whoever asks nothing more must not be held by the rest.
    SaysTooMuch,
    /// One message that is said to be long, this many bytes at a time.
    NeverFinishes(usize),
}

impl Lie {
    fn number(self, turn: u64) -> u64 {
        match self {
            Self::SaysTheSame | Self::Floods => 1,
            Self::OneMoreEachTime => turn,
            Self::GoesBack => 500 * (turn % 2),
            Self::SaysTooMuch => u64::MAX,
            Self::SaysNothing | Self::NeverFinishes(_) => 0,
        }
    }

    /// Until nobody is there any more. Whoever says nothing stays on the line.
    fn is_told_by<Stream: Read + Write>(
        self,
        mut theirs: Line<Stream>,
        about: Kind,
    ) -> Line<Stream> {
        let begins = Instant::now();
        let longest = u32::try_from(MOST_SEALED_BYTES).unwrap().to_le_bytes();
        if matches!(self, Self::NeverFinishes(_)) {
            theirs.stream.write_all(&longest).unwrap();
        }
        for turn in 1.. {
            let said = match self {
                Self::SaysNothing => return theirs,
                Self::NeverFinishes(bytes) => {
                    theirs.stream.write_all(&vec![7; bytes]).map_err(Into::into)
                }
                _ if about == Kind::StillHere => theirs.still_here(),
                _ if about == Kind::Asks => {
                    theirs.say_as(about, "", &Question::to_bytes(turn * 1_000, HOUR, HOUR))
                }
                _ if about == Kind::Waits => {
                    theirs.say_as(about, "", &TheirWait::to_bytes(turn, HOUR, HOUR, turn))
                }
                Self::SaysTheSame
                | Self::Floods
                | Self::OneMoreEachTime
                | Self::GoesBack
                | Self::SaysTooMuch => theirs.say_as(about, "", &self.number(turn).to_le_bytes()),
            };
            if said.is_err() || begins.elapsed() > LIE_LASTS {
                break;
            }
            if !matches!(self, Self::Floods) {
                sleep(PAUSE);
            }
        }
        theirs
    }
}

/// What our program does, and how it ends when nobody hears it.
type Deed = (&'static str, fn(KnownPeer) -> Result<(), CallError>);

fn says_a_long_word(mut ours: KnownPeer) -> Result<(), CallError> {
    ours.say("photo", &[7; 9_000])
}

/// What is on its way takes a third of our patience to come, as far as we know.
fn hangs_up_behind_a_word(mut ours: KnownPeer) -> Result<(), CallError> {
    ours.say("photo", &[7; 700]).unwrap();
    ours.hang_up()
}

fn says_words(ours: &mut KnownPeer) {
    for _ in 0..WORDS {
        ours.say("word", b"").unwrap();
    }
}

fn hangs_up_behind_words(mut ours: KnownPeer) -> Result<(), CallError> {
    says_words(&mut ours);
    ours.hang_up()
}

fn hears(mut ours: KnownPeer) -> Result<(), CallError> {
    says_words(&mut ours);
    ours.hear_any().map(|_| ())
}

fn hears_for_a_time(mut ours: KnownPeer) -> Result<(), CallError> {
    says_words(&mut ours);
    match ours.hear_within(PATIENCE)? {
        Some(_) => Ok(()),
        None => Err(CallError::Silence),
    }
}

/// How long each of these deeds is held by this lie, and how it ends.
fn held_by(lie: Lie, about: Kind, deeds: &[Deed]) {
    for (name, deed) in deeds {
        let stream_of = |socket| TimedStream::new(socket, Limit::Patience(PATIENCE)).unwrap();
        let ((outcome, held), _, _) = two_programs(
            ROUTE,
            None,
            |socket| {
                let mut ours = end(1, stream_of(socket));
                ours.crossing = Crossing::new(SLOW.0, SLOW.1);
                let mut ours = KnownPeer::new(ours);
                ours.set_patience(PATIENCE);
                let begins = Instant::now();
                (deed(ours), begins.elapsed())
            },
            |socket| lie.is_told_by(end(2, stream_of(socket)), about),
        );
        assert!(held < LONGEST_HOLD, "{name}, {lie:?}: {held:?}");
        let expected = if *name == "say" {
            Ok(())
        } else {
            Err(CallError::Silence)
        };
        assert_eq!(outcome, expected, "{name}, {lie:?}");
    }
}

const ALL: [Deed; 5] = [
    ("say", says_a_long_word),
    ("hang_up behind a word", hangs_up_behind_a_word),
    ("hang_up behind words", hangs_up_behind_words),
    ("hear", hears),
    ("hear_within", hears_for_a_time),
];

#[test]
fn breaking_who_says_nothing_does_not_hold_us() {
    held_by(Lie::SaysNothing, Kind::Comes, &ALL);
}

#[test]
fn breaking_who_says_the_same_again_does_not_hold_us() {
    for about in [Kind::Comes, Kind::Hears] {
        held_by(Lie::SaysTheSame, about, &ALL);
    }
}

#[test]
fn breaking_who_says_it_as_fast_as_the_line_goes_does_not_hold_us() {
    held_by(Lie::Floods, Kind::Comes, &ALL);
}

#[test]
fn breaking_who_says_that_a_byte_more_has_come_each_time_does_not_hold_us() {
    held_by(Lie::OneMoreEachTime, Kind::Comes, &ALL);
}

#[test]
fn breaking_who_takes_back_what_has_come_does_not_hold_us() {
    held_by(Lie::GoesBack, Kind::Comes, &ALL);
}

#[test]
fn breaking_who_says_that_more_has_come_than_we_have_said_does_not_hold_us() {
    held_by(Lie::SaysTooMuch, Kind::Comes, &ALL);
}

/// It is said to be a mebibyte long, and comes more slowly than the slowest line that is promised.
#[test]
fn breaking_a_message_that_never_ends_does_not_hold_us() {
    held_by(Lie::NeverFinishes(5), Kind::Comes, &ALL);
}

/// Now it comes faster than that, and a program that hears may wait for it. Whoever hangs up hears nothing more.
#[test]
fn breaking_a_word_that_never_ends_does_not_hold_who_hangs_up() {
    held_by(Lie::NeverFinishes(200), Kind::Said, &ALL[1..3]);
}

/// The first question of their line gives time to a program that hears. The others, about more each time, give none.
#[test]
fn breaking_who_asks_all_the_time_does_not_hold_us() {
    for about in [Kind::Asks, Kind::Waits] {
        held_by(Lie::OneMoreEachTime, about, &ALL);
    }
}

/// They send faster than we open it, so there is always more to look at.
#[test]
fn breaking_a_flood_does_not_hold_who_looks_at_what_came() {
    let (mut ours, _theirs) = call();
    let there_is_always_more: fn(&mut Line<TimedStream>) = |line| {
        line.incoming.has_come(1);
    };
    ours.ways.as_mut().unwrap().look = there_is_always_more;
    ours.stream.allow(Limit::InAll(PATIENCE / 4));
    ours.looked_at = Instant::now().checked_sub(TIME_BETWEEN_LOOKS).unwrap();
    let (tells, ends) = std::sync::mpsc::channel();

    thread::spawn(move || {
        ours.looks_ahead();
        tells.send(()).unwrap();
    });

    assert_eq!(ends.recv_timeout(PATIENCE), Ok(()));
}

/// Their program is at work and says so all the time. That holds a program that hears, as it must, and nobody else.
#[test]
fn breaking_signs_of_life_do_not_hold_who_does_not_hear() {
    let without_hear = [ALL[0], ALL[1], ALL[2], ALL[4]];
    held_by(Lie::SaysTheSame, Kind::StillHere, &without_hear);
}

/// Each word of ours that their program has heard gives the patience again, and there are no more of them than we have said.
#[test]
fn derived_our_words_hold_us_once_each() {
    held_by(Lie::OneMoreEachTime, Kind::Hears, &ALL);
}

/// The first message of a server is a welcome, which has no bytes. Somebody on the way who puts a long one in its place is known by its length.
#[test]
fn breaking_a_welcome_that_never_ends_does_not_hold_who_calls() {
    let (mut ours, theirs) = call();
    let liar = thread::spawn(move || Lie::NeverFinishes(200).is_told_by(theirs, Kind::Welcome));
    let begins = Instant::now();

    assert_eq!(ours.wait_for_the_welcome(), Err(CallError::SomebodyElse));

    assert!(begins.elapsed() < PATIENCE, "{:?}", begins.elapsed());
    drop(ours);
    liar.join().unwrap();
}

/// Their line keeps this many words without bytes, and more: we ask how many were heard.
const SHORT_WORDS: u64 = 30_000;
/// They would go on for as long, if it held us.
const PATIENCES_OF_THE_LIE: u64 = 40;
/// What the README promises.
const MOST_PATIENCES: u32 = 8;

/// How somebody lies who takes one word of ours in each patience, just before it ends.
#[derive(Clone, Copy, Debug)]
enum SlowLie {
    /// Our bytes come little by little too, as on the slowest line that is promised.
    TakesFewBytes,
    TakesAllBytes,
    /// It asks us something while we wait: two programs that both speak do not wait for each other.
    AsksMeanwhile,
}

impl SlowLie {
    fn is_told_by(self, mut theirs: Line<TimedStream>) -> Line<TimedStream> {
        for heard in 1..PATIENCES_OF_THE_LIE {
            sleep(PATIENCE * 9 / 10);
            let came = match self {
                Self::TakesAllBytes => u64::MAX,
                Self::TakesFewBytes | Self::AsksMeanwhile => 300 * heard,
            };
            if matches!(self, Self::AsksMeanwhile) && heard == 6 {
                let question = TheirWait::to_bytes(u64::MAX, HOUR, HOUR, u64::MAX);
                theirs.say_as(Kind::Waits, "", &question).unwrap();
            }
            let is_there = [(Kind::Comes, came), (Kind::Hears, heard)]
                .into_iter()
                .all(|(kind, number)| theirs.say_as(kind, "", &number.to_le_bytes()).is_ok());
            if !is_there {
                break;
            }
        }
        theirs
    }
}

#[expect(clippy::unnecessary_wraps, reason = "it ends a call, as `hang_up`")]
fn lets_go(ours: KnownPeer) -> Result<(), CallError> {
    drop(ours);
    Ok(())
}

/// How long the slowest of these words is held, then the end of the call, and what it says.
fn held_by_a_slow_lie(
    lie: SlowLie,
    words: u64,
    ends: fn(KnownPeer) -> Result<(), CallError>,
) -> (Duration, Duration, Result<(), CallError>) {
    let stream_of = |socket| TimedStream::new(socket, Limit::Patience(PATIENCE)).unwrap();
    let (held, ..) = two_programs(
        ROUTE,
        None,
        |socket| {
            let mut ours = KnownPeer::new(end(1, stream_of(socket)));
            ours.set_patience(PATIENCE);
            let mut longest = Duration::ZERO;
            for _ in 0..words {
                let begins = Instant::now();
                ours.say("w", b"").unwrap();
                longest = longest.max(begins.elapsed());
                if longest > PATIENCE {
                    break; // the next ones would wait as long each
                }
            }
            let begins = Instant::now();
            let outcome = ends(ours);
            (longest, begins.elapsed(), outcome)
        },
        |socket| lie.is_told_by(end(2, stream_of(socket))),
    );
    held
}

/// A word that is heard gives time again, but one `say`, one `hang_up` and one peer that is let go end after eight patiences in all, however many words there are.
/// Whoever hangs up is told that they were not heard.
#[test]
fn breaking_who_hears_one_word_in_each_patience_does_not_hold_us() {
    for (lie, words) in [
        (SlowLie::TakesFewBytes, 40),
        (SlowLie::TakesFewBytes, SHORT_WORDS),
        (SlowLie::TakesAllBytes, 40),
        (SlowLie::TakesAllBytes, SHORT_WORDS),
        (SlowLie::AsksMeanwhile, SHORT_WORDS),
    ] {
        for ends in [KnownPeer::hang_up, lets_go] {
            let held = held_by_a_slow_lie(lie, words, ends);
            let (say, end, outcome) = &held;
            let most = PATIENCE * MOST_PATIENCES + PATIENCE / 10;
            assert!(*say < most && *end < most, "{lie:?}, {words}: {held:?}");
            let is_told = matches!(outcome, Ok(()) | Err(CallError::NotAllHeard { .. }));
            assert!(is_told, "{lie:?}, {words}: {held:?}");
        }
    }
}

/// `say` has stopped waiting, and their line may answer still: whoever leaves then stays for that. Nobody stays when nothing was asked.
#[test]
fn derived_who_is_owed_an_answer_stays_for_it() {
    for (words, stays) in [(SHORT_WORDS, true), (40, false)] {
        let (_, end, _) = held_by_a_slow_lie(SlowLie::TakesFewBytes, words, lets_go);
        assert_eq!(end > PATIENCE, stays, "{words}: {end:?}");
    }
}
