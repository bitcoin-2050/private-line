// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What two programs hear when each of them does things at an exact hour. The clock is theirs: see `src/simulated_tests.rs`.

use super::*;
use crate::caller::Caller;
use crate::clock::simulated::{Route, two_programs};
use crate::clock::{Socket, sleep};
use crate::door::Door;
use crate::known_peer::KnownPeer;

/// What surrounds two programs that talk.
#[derive(Clone, Copy, Debug)]
struct Setting {
    route: Route,
    patience: Duration,
    /// A number, and for how long this computer stands still at most, now and then.
    stops: Option<(u64, Duration)>,
}

impl Setting {
    /// A line that is near and carries everything at once, for this patience.
    fn near(patience: Duration) -> Self {
        Self {
            route: Route {
                bytes_a_second: 100_000_000,
                trip: Duration::from_millis(1),
                late_welcome: Duration::ZERO,
                system_bytes: 4 << 20,
            },
            patience,
            stops: None,
        }
    }
}

const PURPOSE: &str = "tests";
const TIME_FOR_AN_EXCHANGE: Duration = Duration::from_secs(45);
const MINUTE: Duration = Duration::from_secs(60);

/// The two sides of every call: their keys are signed once.
struct Sides {
    caller: Caller,
    server: Person,
    door: Door,
}

fn sides() -> &'static Sides {
    static SIDES: OnceLock<Sides> = OnceLock::new();
    SIDES.get_or_init(|| {
        let key_of = |seed| {
            let structure = FxmssStructure::new(TreeShape::Unbalanced, u8::MAX).unwrap();
            OwnKey::in_memory(generate_keys(&[seed; 48], structure))
        };
        let person = |name: &str, own: &OwnKey| Person {
            name: name.to_owned(),
            key: *own.public_key(),
        };
        let [ana, server] = [key_of(1), key_of(2)];
        let ana_alone = vec![person("ana", &ana)];
        let who_answers = person("server", &server);
        Sides {
            caller: Caller::new(PURPOSE, ana),
            server: who_answers,
            door: Door::new(PURPOSE, server, ana_alone).unwrap(),
        }
    })
}

fn stream_of(socket: Socket) -> TimedStream {
    TimedStream::new(socket, Limit::Patience(TIME_FOR_AN_EXCHANGE)).unwrap()
}

/// The one who calls, as over a connection that was made in one trip.
fn who_calls(socket: Socket, setting: Setting) -> Line<TimedStream> {
    let sides = sides();
    let line = sides.caller.call_on(stream_of(socket), &sides.server);
    let mut line = line.unwrap();
    line.knows_the_connection(setting.route.trip);
    line
}

fn calls(socket: Socket, setting: Setting) -> KnownPeer {
    peer(who_calls(socket, setting), setting)
}

/// The one who answers.
fn answers(socket: Socket, setting: Setting) -> KnownPeer {
    peer(sides().door.let_in_on(stream_of(socket)).unwrap(), setting)
}

fn peer(line: Line<TimedStream>, setting: Setting) -> KnownPeer {
    let mut peer = KnownPeer::new(line);
    peer.set_patience(setting.patience);
    peer
}

/// Each program has its end of a call.
fn call_of<Ours: Send, Theirs: Send>(
    setting: Setting,
    ours: impl FnOnce(KnownPeer) -> Ours + Send,
    theirs: impl FnOnce(KnownPeer) -> Theirs + Send,
) -> (Ours, Theirs, usize) {
    two_programs(
        setting.route,
        setting.stops,
        |socket| ours(calls(socket, setting)),
        |socket| theirs(answers(socket, setting)),
    )
}

/// The same numbers each time: a talk that goes wrong does so again.
struct Chance(u64);

impl Chance {
    fn new(number: u64) -> Self {
        let mut chance = Self(number.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..8 {
            chance.below(2); // the first ones are hardly at random
        }
        chance
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) % limit
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[usize::try_from(self.below(u64::try_from(all.len()).unwrap())).unwrap()]
    }
}

/// Three words at most, as long as the line and the patience allow, or short.
fn words_at_random(chance: &mut Chance, longest: u64) -> Vec<usize> {
    let mut length = |()| {
        let limit = chance.one_of(&[longest, longest / 8, 40]);
        usize::try_from(chance.below(limit + 1)).unwrap()
    };
    let words = [(); 3].map(&mut length).to_vec();
    let count = chance.below(4);
    words
        .into_iter()
        .take(usize::try_from(count).unwrap())
        .collect()
}

fn work_at_random(chance: &mut Chance, longest: u64) -> u32 {
    let any = chance.below(longest + 1);
    u32::try_from(chance.one_of(&[0, longest, any])).unwrap()
}

/// Two programs that talk at random: in each turn, both say some words, then hear those of the other, and work before some of them.
#[derive(Clone, Debug)]
struct Talk {
    setting: Setting,
    /// How long each word is that the two say in each turn.
    turns: Vec<[Vec<usize>; 2]>,
    /// Before each word that is heard, in parts of a thousand of the patience.
    works: Vec<[Vec<u32>; 2]>,
}

impl Talk {
    /// Nobody works for longer than `longest_work`, nor stands still for longer than `longest_stop`, in parts of a thousand of the patience.
    fn at_random(number: u64, longest_work: u64, longest_stop: u32) -> Self {
        let mut chance = Chance::new(number);
        let patience = Duration::from_secs(chance.one_of(&[2, 6, 60]));
        // The slowest line that is promised carries this much in a patience: 300 bytes a second, for a minute.
        let slowest = 18_000 / patience.as_secs();
        let bytes_a_second = slowest * chance.one_of(&[1, 4, 30, 400, 4_000]);
        // Whoever speaks looks every ten milliseconds whether a small system has room again: an hour of that is long for a test.
        let is_fast = bytes_a_second >= 100 * slowest;
        let system_bytes = chance.one_of(&[4 << 20, if is_fast { 64 << 10 } else { 4 << 20 }]);
        let route = Route {
            bytes_a_second,
            trip: Duration::from_millis(chance.one_of(&[0, 40, 200, 600])),
            late_welcome: patience * u32::try_from(chance.below(120)).unwrap() / 1_000,
            system_bytes,
        };
        let most_bytes = (bytes_a_second * patience.as_secs() * 3).min(1 << 20);
        let turns = [(); 4].map(|()| [(); 2].map(|()| words_at_random(&mut chance, most_bytes)));
        let works = turns.each_ref().map(|[ours, theirs]| {
            [theirs, ours].map(|words| {
                let work = |_: &usize| work_at_random(&mut chance, longest_work);
                words.iter().map(work).collect()
            })
        });
        let stops = (longest_stop > 0).then(|| (number, patience * longest_stop / 1_000));
        Self {
            setting: Setting {
                route,
                patience,
                stops,
            },
            turns: turns.to_vec(),
            works: works.to_vec(),
        }
    }

    fn is_held_by(&self, side: usize, mut peer: KnownPeer) -> Result<(), String> {
        for (number, (words, works)) in self.turns.iter().zip(&self.works).enumerate() {
            let named = |what: &str, bytes: usize, error: CallError| {
                format!("turn {number}, {what} {bytes} bytes: {error:?}")
            };
            for bytes in &words[side] {
                let said = peer.say("word", &vec![7; *bytes]);
                said.map_err(|error| named("says", *bytes, error))?;
            }
            for (bytes, work) in words[1 - side].iter().zip(&works[side]) {
                sleep(self.setting.patience * *work / 1_000);
                let heard = peer.hear("word").map(|heard| heard.len());
                let heard = heard.map_err(|error| named("hears", *bytes, error))?;
                assert_eq!(heard, *bytes, "{self:?}");
            }
        }
        let ended = if side == 0 {
            peer.hang_up()
        } else {
            peer.hear_any().map(|_| ())
        };
        match ended {
            Ok(()) | Err(CallError::HungUp) => Ok(()),
            Err(error) => Err(format!("the end: {error:?}")),
        }
    }

    fn takes_place(&self) -> Result<(), String> {
        let (ours, theirs, lost_bytes) = call_of(
            self.setting,
            |peer| self.is_held_by(0, peer),
            |peer| self.is_held_by(1, peer),
        );
        match (ours, theirs, lost_bytes) {
            (Ok(()), Ok(()), 0) => Ok(()),
            wrong => Err(format!("{wrong:?} in {self:?}")),
        }
    }
}

/// Those that go wrong, among these talks.
fn that_go_wrong(
    numbers: std::ops::Range<u64>,
    longest_work: u64,
    longest_stop: u32,
) -> Vec<String> {
    let wrong = |number| {
        let talk = Talk::at_random(number, longest_work, longest_stop);
        let error = talk.takes_place().err()?;
        Some(format!("{number}: {error}"))
    };
    numbers.filter_map(wrong).collect()
}

/// The longest work before each word, and the longest time that this computer stands still beside it, both in parts of a thousand of the patience.
const HARDEST: [(u64, u32); 3] = [(500, 0), (450, 50), (450, 100)];

/// Whatever the line, a program that works for up to half of the patience before each word is never taken for gone, nor is one that works for a little less on a
/// loaded computer.
#[test]
fn passing_talks_at_random_by_their_own_clock_are_heard_to_the_end() {
    thread::scope(|scope| {
        for (longest_work, longest_stop) in HARDEST {
            scope.spawn(move || {
                let wrong = that_go_wrong(0..40, longest_work, longest_stop);
                assert!(
                    wrong.is_empty(),
                    "{longest_work}, {longest_stop}: {wrong:#?}"
                );
            });
        }
    });
}

#[test]
#[ignore = "it takes minutes: cargo test --lib by_their_own_clock -- --ignored"]
fn passing_thousands_of_talks_by_their_own_clock_are_heard_to_the_end() {
    let from =
        |name: &str, other: u64| std::env::var(name).map_or(other, |text| text.parse().unwrap());
    let first = from("PRIVATE_LINE_FIRST_TALK", 1_000);
    let numbers = first..first + from("PRIVATE_LINE_TALKS", 5_000);
    let [work, stop] = [("PRIVATE_LINE_WORK", 500), ("PRIVATE_LINE_STOP", 0)]
        .map(|(name, other)| from(name, other));
    let wrong = that_go_wrong(numbers, work, u32::try_from(stop).unwrap());
    let shown = wrong.iter().take(5).collect::<Vec<_>>();
    assert!(wrong.is_empty(), "{} went wrong: {shown:#?}", wrong.len());
}

/// One of two programs says some words and leaves without a goodbye, right after the last one. The other one works before each word that it hears, for longer than it
/// should sometimes, and hears again after a silence. What was lost of the talk of this number, if anything was.
fn what_is_lost_when_one_leaves(number: u64) -> Option<String> {
    let talk = Talk::at_random(number, 1_100, 250);
    let words = talk
        .turns
        .iter()
        .flat_map(|turn| turn[0].clone())
        .collect::<Vec<_>>();
    let pauses = talk
        .works
        .iter()
        .flat_map(|works| works[1].clone())
        .collect::<Vec<_>>();
    let patience = talk.setting.patience;
    let hears_a_silence_first = number.is_multiple_of(2);
    let (said, heard, lost_bytes) = call_of(
        talk.setting,
        |mut leaves| {
            let said = words
                .iter()
                .filter(|bytes| leaves.say("word", &vec![7; **bytes]).is_ok());
            let said = said.count();
            if hears_a_silence_first {
                leaves.hear_any().unwrap_err();
            }
            said
        },
        |mut stays| {
            let mut heard = 0;
            loop {
                sleep(patience * pauses.get(heard).copied().unwrap_or(0) / 1_000);
                match stays.hear("word") {
                    Ok(_) => heard += 1,
                    Err(CallError::Silence) => {}
                    Err(_) => return heard,
                }
            }
        },
    );
    let is_whole = said == words.len() && heard == said && lost_bytes == 0;
    (!is_whole)
        .then(|| format!("{number}: {heard} heard of {said}, {lost_bytes} bytes lost in {talk:?}"))
}

/// Whoever asked has left when it stops listening, and an answer that came after that would take away what the other end has not read.
#[test]
fn neutral_nothing_is_lost_when_who_asked_leaves_at_once() {
    let lost: Vec<_> = (0..60).filter_map(what_is_lost_when_one_leaves).collect();
    assert!(lost.is_empty(), "{lost:#?}");
}

#[test]
#[ignore = "it takes minutes: cargo test --lib -- --ignored leave_thousands"]
fn neutral_nothing_is_lost_when_those_who_asked_leave_thousands_of_times() {
    let lost: Vec<_> = (1_000..11_000)
        .filter_map(what_is_lost_when_one_leaves)
        .collect();
    let shown = lost.iter().take(5).collect::<Vec<_>>();
    assert!(lost.is_empty(), "{} went wrong: {shown:#?}", lost.len());
}

/// Many long words wait for a program that works for a while before each of them: far more than what its line keeps for it. Whoever waits for its answer, or
/// hangs up, is told all the time that it is there.
#[test]
fn passing_a_program_that_works_before_each_of_many_long_words_is_not_taken_for_gone() {
    for (words, work) in [(4, MINUTE * 29 / 60), (12, MINUTE / 6), (12, MINUTE / 3)] {
        for hangs_up in [false, true] {
            let (ours, theirs, lost_bytes) = call_of(
                Setting::near(MINUTE),
                |mut peer| {
                    for _ in 0..words {
                        peer.say("much", &vec![7; MOST_BYTES])?;
                    }
                    if hangs_up {
                        return peer.hang_up();
                    }
                    peer.hear("done").map(|_| ())
                },
                |mut peer| {
                    for _ in 0..words {
                        sleep(work);
                        peer.hear("much")?;
                    }
                    if hangs_up {
                        return peer.hear("nothing").map(|_| ());
                    }
                    peer.say("done", b"")
                },
            );
            let end = if hangs_up {
                Err(CallError::HungUp)
            } else {
                Ok(())
            };
            let outcome = (ours, theirs, lost_bytes);
            assert_eq!(outcome, (Ok(()), end, 0), "{words}, {work:?}, {hangs_up}");
        }
    }
}

/// A program that hears as fast as the line carries, on a line that is far: it is asked now and then whether it still does, and not for each word.
#[test]
fn neutral_a_program_that_hears_at_once_is_seldom_waited_for() {
    const WORDS: usize = 40;
    let mut setting = Setting::near(MINUTE);
    setting.route.trip = Duration::from_millis(200);
    let (took, ..) = call_of(
        setting,
        |mut peer| {
            let begins = Instant::now();
            for _ in 0..WORDS {
                peer.say("much", &vec![7; MOST_BYTES]).unwrap();
            }
            begins.elapsed()
        },
        |mut peer| {
            for _ in 0..WORDS {
                peer.hear("much").unwrap();
            }
        },
    );
    let bytes_a_millisecond = setting.route.bytes_a_second / 1_000;
    let crosses_in = Duration::from_millis(count_of(WORDS * MOST_BYTES) / bytes_a_millisecond);
    assert!(
        took < crosses_in + setting.route.trip * 4,
        "{took:?}, {crosses_in:?}"
    );
}

/// Their program needs longer for what waits there than anybody waits for it. `say` comes back before the answer, and the peer is let go at once; or somebody hangs
/// up, and is told that not all was heard. The answers that their line owes still would take away what was not read: it is told that nobody waits for them any more.
#[test]
fn neutral_who_leaves_a_very_slow_program_takes_nothing_away() {
    let is_let_go: fn(KnownPeer) -> _ = |peer| {
        drop(peer);
        Ok(())
    };
    let piece = vec![7; MOST_BYTES / 16];
    for (pieces, work, ends) in [
        (49, MINUTE / 4, is_let_go),
        (49, MINUTE * 9 / 20, is_let_go),
        (40, MINUTE / 4, KnownPeer::hang_up),
        (40, MINUTE * 9 / 20, KnownPeer::hang_up),
    ] {
        let ((took, outcome), heard, _) = call_of(
            Setting::near(MINUTE),
            |mut peer| {
                let begins = Instant::now();
                for _ in 0..pieces {
                    peer.say("piece", &piece).unwrap();
                }
                let outcome = ends(peer);
                (begins.elapsed(), outcome)
            },
            |mut stays| {
                let hears_one = || {
                    sleep(work);
                    stays.hear("piece").ok()
                };
                std::iter::from_fn(hears_one).count()
            },
        );
        assert_eq!(heard, pieces, "{work:?}, {outcome:?}");
        assert!(took <= MINUTE * 9, "{pieces}, {work:?}: {took:?}");
        let is_told = matches!(outcome, Err(CallError::NotAllHeard { messages }) if messages < 40);
        assert!(is_told || pieces > 40, "{work:?}: {outcome:?}");
    }
}

/// Their program hears nothing for a long time. Whoever speaks waits once for a sign of it, then goes on.
#[test]
fn breaking_a_program_that_never_hears_does_not_hold_who_speaks() {
    let (took, ..) = call_of(
        Setting::near(MINUTE),
        |mut peer| {
            let begins = Instant::now();
            for _ in 0..4 {
                peer.say("much", &vec![7; MOST_BYTES]).unwrap();
            }
            begins.elapsed()
        },
        |_peer| sleep(MINUTE * 10),
    );
    assert!(took < MINUTE * 3 / 2, "{took:?}");
}

/// Each of two programs says more than what a line keeps, all at once, before it hears anything: none of them waits for an answer that it cannot read, nor for
/// the other program, that waits for it.
#[test]
fn inverse_two_who_say_more_than_a_line_keeps_do_not_wait_for_each_other() {
    for (words, bytes, bytes_a_second) in
        [(8, MOST_BYTES, 200_000), (60, MOST_BYTES / 16, 1_000_000)]
    {
        let talks = |mut peer: KnownPeer| {
            let begins = Instant::now();
            for _ in 0..words {
                peer.say("much", &vec![7; bytes]).unwrap();
            }
            for _ in 0..words {
                assert_eq!(peer.hear("much").unwrap().len(), bytes);
            }
            begins.elapsed()
        };
        let (ours, theirs, lost_bytes) = call_of(slow(bytes_a_second, MINUTE), talks, talks);
        let longest = ours.max(theirs);
        let crosses_in = Duration::from_secs(count_of(words * bytes) / bytes_a_second);
        assert!(
            longest < crosses_in + MINUTE / 4,
            "{longest:?}, {crosses_in:?}"
        );
        assert_eq!(lost_bytes, 0);
    }
}

/// One of two programs has much to hear, says some words, hears everything, and leaves without a goodbye. The other one works before each word that it hears.
/// What was lost of what the first one said, if anything was.
fn what_is_lost_after_much_was_heard(number: u64) -> Option<String> {
    let mut chance = Chance::new(number);
    let patience = Duration::from_secs(chance.one_of(&[2, 6, 60]));
    let setting = Setting {
        route: Route {
            bytes_a_second: 6_000_000 / patience.as_secs() * chance.one_of(&[1, 2, 4, 40, 400]),
            trip: Duration::from_millis(chance.one_of(&[0, 40, 200])),
            late_welcome: Duration::ZERO,
            system_bytes: chance.one_of(&[4 << 20, 8 << 20]),
        },
        patience,
        stops: None,
    };
    let much_bytes: usize = chance.one_of(&[MOST_BYTES, MOST_BYTES / 16, 300_000]);
    let much_words = chance.one_of(&[3, 5, 7, 9]) * MOST_BYTES / much_bytes;
    let photo_bytes = chance.one_of(&[MOST_BYTES, 300_000, 40]);
    let photos = chance.one_of(&[1, 3, 6, 12]);
    let speaks_again_after = patience * work_at_random(&mut chance, 1_000) / 1_000;
    let works: Vec<_> = (0..photos)
        .map(|_| patience * work_at_random(&mut chance, 500) / 1_000)
        .collect();
    let waits_for = |peer: &mut KnownPeer, word| loop {
        match peer.hear(word) {
            Err(CallError::Silence) => {}
            outcome => return outcome.map(|_| ()),
        }
    };
    let (said, heard, _) = call_of(
        setting,
        |mut leaves| {
            leaves.say("photo", &vec![7; photo_bytes])?;
            sleep(speaks_again_after);
            for _ in 1..photos {
                leaves.say("photo", &vec![7; photo_bytes])?;
            }
            (0..much_words).try_for_each(|_| waits_for(&mut leaves, "much"))
        },
        |mut stays| {
            for _ in 0..much_words {
                stays.say("much", &vec![7; much_bytes])?;
            }
            works.iter().try_for_each(|work| {
                sleep(*work);
                waits_for(&mut stays, "photo")
            })
        },
    );
    let is_whole = said.is_ok() && heard.is_ok();
    (!is_whole).then(|| {
        format!("{number}: {said:?} {heard:?}, {much_words} of {much_bytes}, {photos} of {photo_bytes}, {setting:?}")
    })
}

/// It may have asked something that it did not wait for, and the other one asks when it waits: nothing of that finds nobody. The numbers that lose words when
/// whoever leaves does not stay for the one, and for the other, come first.
#[test]
fn neutral_nothing_is_lost_when_somebody_leaves_after_it_has_heard_much() {
    let numbers = [1_340, 3_005, 3_273, 1_469, 1_853, 6_163].into_iter();
    let lost: Vec<_> = numbers
        .chain(0..60)
        .filter_map(what_is_lost_after_much_was_heard)
        .collect();
    assert!(lost.is_empty(), "{lost:#?}");
}

#[test]
#[ignore = "it takes minutes: cargo test --lib -- --ignored who_has_heard_much_thousands"]
fn neutral_nothing_is_lost_when_who_has_heard_much_thousands_of_times_leaves() {
    let lost: Vec<_> = (1_000..11_000)
        .filter_map(what_is_lost_after_much_was_heard)
        .collect();
    let shown = lost.iter().take(5).collect::<Vec<_>>();
    assert!(lost.is_empty(), "{} went wrong: {shown:#?}", lost.len());
}

const PATIENCE_WITH_WORK: Duration = Duration::from_millis(1_500);

/// This many bytes a second, almost at once, as the line of a radio that is near.
fn slow(bytes_a_second: u64, patience: Duration) -> Setting {
    let mut setting = Setting::near(patience);
    setting.route.bytes_a_second = bytes_a_second;
    setting
}

/// The one who calls says words of these sizes, and the other one works for a part of a hundred of the patience before it hears each of them.
fn says_words(peer: &mut KnownPeer, sizes: &[usize]) {
    for bytes in sizes {
        peer.say("word", &vec![7; *bytes]).unwrap();
    }
}

fn works_and_hears(peer: &mut KnownPeer, works: &[u32], patience: Duration) {
    for percent in works {
        sleep(patience * *percent / 100);
        peer.hear("word").unwrap();
    }
}

/// Who waits for an answer, and who hangs up, is told each time that the program at the other end has heard a word. It works before each of them, and before it
/// says its own: a part of the patience each time, and longer than the patience all together.
#[test]
fn passing_a_program_that_works_before_each_word_is_not_taken_for_gone() {
    let talks: [(&[usize], u32); 4] = [
        (&[60_000, 0, 0, 0, 17_000, 38_000], 40),
        (&[0, 0, 0, 0], 45),
        (&[60_000, 0, 0, 0, 0, 0, 0], 25),
        (&[120_000, 120_000], 40),
    ];
    for (sizes, percent) in talks {
        let works = vec![percent; sizes.len()];
        let (hung_up, end, _) = call_of(
            slow(50_000, PATIENCE_WITH_WORK),
            |mut server| {
                says_words(&mut server, sizes);
                assert_eq!(server.hear("seen").unwrap(), b"");
                says_words(&mut server, sizes);
                server.hang_up()
            },
            |mut ana| {
                works_and_hears(&mut ana, &works, PATIENCE_WITH_WORK);
                sleep(PATIENCE_WITH_WORK * percent / 100);
                ana.say("seen", b"").unwrap();
                works_and_hears(&mut ana, &works, PATIENCE_WITH_WORK);
                sleep(PATIENCE_WITH_WORK * percent / 100);
                ana.hear_any()
            },
        );
        assert_eq!(
            (hung_up, end),
            (Ok(()), Err(CallError::HungUp)),
            "{sizes:?}"
        );
    }
}

/// Each message takes twice as long as the patience, and the line never stops: we wait for it. The system of the one who speaks has room for little.
#[test]
fn passing_a_large_message_on_a_slow_line_is_waited_for_as_long_as_it_comes() {
    const PATIENCE: Duration = Duration::from_secs(1);
    let mut setting = slow(524_288, PATIENCE);
    setting.route.system_bytes = 64 << 10;
    let (hung_up, end, _) = call_of(
        setting,
        |mut server| {
            says_words(&mut server, &[MOST_BYTES; 3]);
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &[0; 3], PATIENCE);
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// Long messages in a row, for a program that works for a quarter of the patience before each. The question about the last one waits behind
/// the end of the one before, and is answered all the same.
#[test]
fn passing_two_long_messages_for_a_program_that_works_between_them_are_followed() {
    const BYTES_OF_EACH: [usize; 5] = [119_569, 28, 218_750, 225_447, 2];
    let (hung_up, end, _) = call_of(
        slow(60_000, PATIENCE_WITH_WORK),
        |mut server| {
            says_words(&mut server, &BYTES_OF_EACH);
            assert_eq!(server.hear("seen").unwrap(), b"");
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &[25; BYTES_OF_EACH.len()], PATIENCE_WITH_WORK);
            sleep(PATIENCE_WITH_WORK / 4);
            ana.say("seen", b"").unwrap();
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// A photo comes on a slow line while their program is at work, and is read all at once after that. The line is slow all the same: the
/// next photo is waited for as long as it comes, much longer than the patience.
#[test]
fn neutral_a_program_at_work_does_not_make_a_slow_line_look_fast() {
    const PATIENCE: Duration = Duration::from_secs(2);
    let (hung_up, end, _) = call_of(
        slow(50_000, PATIENCE),
        |mut server| {
            says_words(&mut server, &[30_000, 200_000]);
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &[50, 0], PATIENCE);
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// She works a little before one word, and longer before the next ones. Nobody is told twice in a quarter of the patience that something comes, and what
/// she takes just after an answer is told all the same, before she goes to work.
#[test]
fn passing_a_program_that_works_now_a_little_and_now_longer_is_not_taken_for_gone() {
    const WORKS: [u32; 5] = [45, 20, 45, 45, 45];
    let (hung_up, end, _) = call_of(
        Setting::near(PATIENCE_WITH_WORK),
        |mut server| {
            says_words(&mut server, &[0; WORKS.len()]);
            assert_eq!(server.hear("seen").unwrap(), b"");
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &WORKS, PATIENCE_WITH_WORK);
            ana.say("seen", b"").unwrap();
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// She takes a second word six seconds after the first one, then works for half a minute. That she has it is said before the work, and not after it: the
/// other end knows it at that hour.
#[test]
fn derived_a_word_is_told_before_the_work_that_follows_it() {
    let setting = Setting::near(MINUTE);
    let (told_after, (), _) = two_programs(
        setting.route,
        setting.stops,
        |socket| {
            let mut server = who_calls(socket, setting);
            server.listens_while_it_speaks();
            server.stream.allow(Limit::Patience(MINUTE));
            server.gives_for_each_word(Some(MINUTE));
            for _ in 0..3 {
                server.say("word", b"").unwrap();
            }
            server.asks_what_was_heard(server.said, 0);
            server.answer();
            [1, 2].map(|words| {
                let begins = Instant::now();
                while server.known_heard < words {
                    server.wait_and_listen(MINUTE).unwrap();
                }
                begins.elapsed()
            })
        },
        |socket| {
            let mut ana = answers(socket, setting);
            for work in [MINUTE / 3, MINUTE / 10, MINUTE / 2] {
                sleep(work);
                ana.hear("word").unwrap();
            }
        },
    );
    let [first, second] = told_after;
    assert_eq!((first.as_secs(), second.as_secs()), (20, 6));
}

/// The caller knows the clock of the server by its welcome, that came late: it thinks that this clock shows less than it does. The program at the other end
/// works for less than half of the patience before each word, and has the time to say so all the same.
#[test]
fn passing_a_late_welcome_takes_no_time_from_a_program_at_work() {
    const PATIENCE: Duration = Duration::from_secs(2);
    let mut setting = Setting::near(PATIENCE);
    setting.route.late_welcome = PATIENCE / 5;
    let (hung_up, end, _) = call_of(
        setting,
        |mut server| {
            says_words(&mut server, &[0; 3]);
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &[45; 3], PATIENCE);
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// The one who answers tells the caller until when an answer may leave, by the clock of the caller. It knows that clock by the first byte of the request: the
/// last one comes much later on a slow line, and all of that time would be taken from a program at work.
#[test]
fn derived_who_answers_knows_since_when_the_caller_counts() {
    let setting = slow(300, MINUTE);
    let begun = |clock_shows: Duration| Instant::now().checked_sub(clock_shows).unwrap();
    let (has_begun, is_thought_to_have_begun, _) = two_programs(
        setting.route,
        setting.stops,
        |socket| begun(who_calls(socket, setting).our_time()),
        |socket| {
            let line = sides().door.let_in_on(stream_of(socket)).unwrap();
            begun(line.their_clock.shows_in(Duration::ZERO))
        },
    );
    let late_by = is_thought_to_have_begun.saturating_duration_since(has_begun);
    assert!(late_by < Duration::from_secs(1), "{late_by:?}");
}

/// A line that is new and looks fast is asked for hardly more than some trips when a word leaves. Whoever hangs up behind some words has all of the
/// patience still: the program at the other end works for less than half of it.
#[test]
fn passing_who_hangs_up_on_a_new_line_waits_for_a_program_at_work() {
    let (hung_up, end, _) = call_of(
        slow(1_000_000, MINUTE),
        |mut server| {
            says_words(&mut server, &[250_000; 5]);
            server.hang_up()
        },
        |mut ana| {
            works_and_hears(&mut ana, &[45; 5], MINUTE);
            ana.hear_any()
        },
    );
    assert_eq!((hung_up, end), (Ok(()), Err(CallError::HungUp)));
}

/// She works for so long that her line gives its answer at the last moment when it may, and it needs a third of the patience to come back. It finds somebody:
/// one that found nobody would cut the line, and she would lose the word that she has not heard yet.
#[test]
fn neutral_the_last_answer_still_finds_who_asked() {
    const PATIENCE: Duration = Duration::from_secs(3);
    let mut setting = Setting::near(PATIENCE);
    setting.route.trip = PATIENCE * 35 / 100;
    let (seen, end, lost_bytes) = call_of(
        setting,
        |mut server| {
            says_words(&mut server, &[0; 2]);
            server.hear("seen") // and leaves at once
        },
        |mut ana| {
            sleep(PATIENCE * 60 / 100);
            works_and_hears(&mut ana, &[0; 2], PATIENCE);
            ana.say("seen", b"").unwrap();
            ana.hear_any()
        },
    );
    assert_eq!((seen, end), (Ok(vec![]), Err(CallError::Cut)));
    assert_eq!(lost_bytes, 0);
}

/// The server speaks on a slow line, and stays until most of it has come. She works before she takes the last photo: the server is not kept waiting
/// for an answer that would come too late, while she waits for what it says next.
#[test]
fn passing_who_works_after_a_long_word_hears_the_next_one() {
    let (ordered, end, _) = call_of(
        slow(16_000, PATIENCE_WITH_WORK),
        |mut server| {
            says_words(&mut server, &[23_400, 30_500, 4_000, 1_700]);
            assert_eq!(server.hear("order").unwrap(), b"");
            server.hang_up()
        },
        |mut ana| {
            ana.say("order", b"").unwrap(); // the server has not heard it when she waits: her line asks for a sign of its program
            works_and_hears(&mut ana, &[0, 0, 0, 45], PATIENCE_WITH_WORK);
            ana.hear_any()
        },
    );
    assert_eq!((ordered, end), (Ok(()), Err(CallError::HungUp)));
}

/// Its computer went away with words of ours that it had not heard: the silence is known a quarter of the patience after the patience, and no later.
#[test]
fn breaking_a_program_that_hears_no_more_does_not_hold_who_waits_for_it() {
    let ((outcome, waited), (), _) = call_of(
        Setting::near(MINUTE),
        |mut server| {
            says_words(&mut server, &[0; 3]);
            let waits = Instant::now();
            (server.hear_any(), waits.elapsed())
        },
        |ana| {
            sleep(MINUTE * 10);
            drop(ana);
        },
    );
    assert_eq!(outcome, Err(CallError::Silence));
    assert!(
        (MINUTE * 5 / 4..MINUTE * 3 / 2).contains(&waited),
        "{waited:?}"
    );
}

/// Somebody who works for a long time says so now and then. Whoever waits for them needs no patience for the whole
/// work.
#[test]
fn neutral_who_is_at_work_says_so_and_is_waited_for() {
    const PATIENCE: Duration = Duration::from_millis(600);
    let ((heard, end, waited), (), _) = call_of(
        Setting::near(PATIENCE),
        |mut server| {
            let begins = Instant::now();
            let heard = server.hear("done");
            assert!(begins.elapsed() >= PATIENCE * 2);
            // The line is dead now, and that shows soon.
            let waits = Instant::now();
            (heard, server.hear("done"), waits.elapsed())
        },
        |mut ana| {
            for _ in 0..12 {
                sleep(PATIENCE / 6);
                ana.still_here().unwrap();
            }
            ana.say("done", b"").unwrap();
            sleep(MINUTE);
        },
    );
    assert_eq!((heard, end), (Ok(vec![]), Err(CallError::Silence)));
    assert_eq!(waited, PATIENCE);
}

/// Who listens in short turns hears the goodbye when the turn is over. Its own goodbye leaves all the same: without
/// it, the other end would believe that the call was cut.
#[test]
fn derived_a_goodbye_heard_at_the_last_moment_is_answered() {
    let (heard, hung_up, _) = call_of(
        Setting::near(MINUTE),
        |mut server| {
            sleep(MINUTE / 300); // both messages are here: one read takes them
            let order = server.hear("order");
            (order, server.hear_within(Duration::ZERO))
        },
        |mut ana| {
            ana.say("order", b"ten lamps").unwrap();
            ana.hang_up()
        },
    );
    assert_eq!(heard, (Ok(b"ten lamps".to_vec()), Err(CallError::HungUp)));
    assert_eq!(hung_up, Ok(()));
}

/// Two words that are one too many together: her line asks before the second one, and stays until both have come.
#[test]
fn derived_the_question_comes_before_a_word_that_follows_a_lot() {
    /// The hello crossed the line in this time: 12,000 bytes would cross such a line in half of the patience, and no more leave at once.
    const SLOW_HELLO: (usize, Duration) = (1_225, Duration::from_secs(2));
    const HER_PATIENCE: Duration = Duration::from_secs(40);
    const FILM: [u8; 8_000] = [7; 8_000];
    let (said_in, kinds, _) = two_programs(
        Setting::near(HER_PATIENCE).route,
        None,
        |socket| {
            let mut ana = end(1, stream_of(socket));
            ana.crossing = Crossing::new(SLOW_HELLO.0, SLOW_HELLO.1);
            let mut ana = KnownPeer::new(ana);
            ana.set_patience(HER_PATIENCE);
            ana.say("film", &FILM).unwrap();
            let asked = Instant::now();
            ana.say("film", &FILM).unwrap();
            asked.elapsed()
        },
        |socket| {
            let mut server = end(2, stream_of(socket));
            [(); 2].map(|()| kinds_of(&messages_until_a_word(&mut server)))
        },
    );
    let (asks, said) = (Kind::Asks as u8, Kind::Said as u8);
    assert_eq!(kinds, [vec![said], vec![asks, said]]);
    assert!(said_in < HER_PATIENCE / 2, "{said_in:?}");
}
