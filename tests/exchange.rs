// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The beginning of a call: everything that somebody on the way can do to it, and everybody who is not who they say.

mod support;

use std::sync::{LazyLock, Mutex};
use std::thread;

use bitcoin2050_private_line::{
    BYTES_OF_AN_EXCHANGE, CallError, Caller, Cipher, Door, Line, OwnKey, Person, PublicKey,
    SecretKey,
};
use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};

use support::by_hand::{
    self, ANSWER, ANSWER_PARTS, Answerer, Calls, HELLO, Pair, REQUEST, SECRETS, Seal,
};
use support::pipe::{Arrives, Change, End, as_it_is, only, pipe, pipe_with};
use support::{HOUR, PURPOSE, now, refusal};

/// A server, Ana whom it knows, and keys for them that last for the whole test.
struct Ends {
    door: Door,
    server_key: SecretKey,
    server: Person,
    ana: Caller,
    ana_key: SecretKey,
}

/// The keys of a day take a signature each: they are made once.
static ENDS: LazyLock<Ends> = LazyLock::new(|| {
    let (server_key, ana_key) = (key_of(1), key_of(2));
    let server = Person {
        name: "server".to_owned(),
        key: server_key.public_key(),
    };
    let ana = Person {
        name: "ana".to_owned(),
        key: ana_key.public_key(),
    };
    Ends {
        door: Door::new(PURPOSE, OwnKey::in_memory(key_of(1)), vec![ana]).unwrap(),
        ana: Caller::new(PURPOSE, OwnKey::in_memory(key_of(2))),
        server_key,
        server,
        ana_key,
    }
});

fn key_of(person: u8) -> SecretKey {
    generate_keys(
        &[person; 48],
        FxmssStructure::new(TreeShape::Unbalanced, 255).unwrap(),
    )
}

type Outcome = Result<(), CallError>;

/// Ana calls the server, and somebody on the way changes what each of them says. What each end makes of it.
fn call_with(of_ana: Change<'_>, of_the_server: Change<'_>) -> (Outcome, Outcome) {
    let (ana_end, server_end) = pipe_with(of_ana, of_the_server);
    thread::scope(|scope| {
        let server = scope.spawn(|| ENDS.door.let_in_on(server_end).map(|_| ()));
        let ana = ENDS.ana.call_on(ana_end, &ENDS.server).map(|_| ());
        (ana, server.join().unwrap())
    })
}

/// Which message of a call: the first two of Ana are the hello and the request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Which {
    Hello,
    Answer,
    Request,
}

const MESSAGES: [(Which, usize); 3] = [
    (Which::Hello, HELLO),
    (Which::Answer, ANSWER),
    (Which::Request, REQUEST),
];

fn call_changing(which: Which, change: impl FnMut(&[u8]) -> Arrives + Send) -> (Outcome, Outcome) {
    match which {
        Which::Hello => call_with(only(0, change), as_it_is()),
        Which::Request => call_with(only(1, change), as_it_is()),
        Which::Answer => call_with(as_it_is(), only(0, change)),
    }
}

/// Runs `work` for all these numbers, on several threads.
fn on_all_threads(numbers: std::ops::Range<usize>, work: impl Fn(usize) + Sync) {
    let next = Mutex::new(numbers);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while let Some(number) = { next.lock().unwrap().next() } {
                    work(number);
                }
            });
        }
    });
}

#[test]
fn passing_both_ends_know_who_is_there() {
    let (ana_end, server_end) = pipe();
    let (mut to_server, mut to_ana) = thread::scope(|scope| {
        let server = scope.spawn(|| ENDS.door.let_in_on(server_end).unwrap());
        (
            ENDS.ana.call_on(ana_end, &ENDS.server).unwrap(),
            server.join().unwrap(),
        )
    });
    assert_eq!(
        (
            to_server.person().name.as_str(),
            to_ana.person().name.as_str()
        ),
        ("server", "ana")
    );
    assert_eq!(to_ana.person().key, ENDS.ana_key.public_key());
    to_server.say("question", b"how many").unwrap();
    assert_eq!(to_ana.hear("question").unwrap(), b"how many");
    to_ana.say("answer", b"twelve").unwrap();
    assert_eq!(to_server.hear("answer").unwrap(), b"twelve");
}

/// One bit of each of the 18,853 bytes, one after the other: nobody comes in, and the end that sees it says what it
/// saw.
#[test]
fn breaking_one_bit_changed_anywhere_ends_the_call() {
    for (which, length) in MESSAGES {
        on_all_threads(0..length, |place| {
            let flip = |message: &[u8]| {
                assert_eq!(message.len(), length);
                Arrives::Bytes(with_a_bit_changed(message, place, 1 << (place % 8)))
            };
            let (ana, server) = call_changing(which, flip);
            check_what_they_saw(which, place, 1 << (place % 8), &ana, &server);
        });
    }
}

fn with_a_bit_changed(message: &[u8], place: usize, bit: u8) -> Vec<u8> {
    let mut changed = message.to_vec();
    changed[place] ^= bit;
    changed
}

/// Whoever sees it stops the call; the other end sees a line that ends.
fn check_what_they_saw(which: Which, place: usize, bit: u8, ana: &Outcome, server: &Outcome) {
    let gone =
        |outcome: &Outcome| matches!(outcome, Err(CallError::HungUpAtTheDoor | CallError::Cut));
    let [choice, secret, new, day, ..] = ANSWER_PARTS;
    let place_in = format!("{which:?} {place}: {ana:?}, {server:?}");
    match (which, place) {
        (Which::Hello, 0..7) => assert!(
            *server == Err(CallError::NotOurs) && gone(ana),
            "{place_in}"
        ),
        (Which::Hello, 7) => {
            assert!(
                *server == Err(CallError::AnotherVersion(1 ^ bit)) && gone(ana),
                "{place_in}"
            );
        }
        // On a processor without AES, this bit is that of the one cipher that Ana has.
        (Which::Hello, 8) if best_cipher() == by_hand::CHACHA => {
            assert!(
                *server == Err(CallError::NotOurs) && gone(ana),
                "{place_in}"
            );
        }
        (Which::Hello | Which::Request, _) => {
            assert!(
                *server == Err(CallError::Changed) && gone(ana),
                "{place_in}"
            );
        }
        (Which::Answer, 0..7) => assert!(
            *ana == Err(CallError::NotOurs) && gone(server),
            "{place_in}"
        ),
        (Which::Answer, 7) => {
            assert!(
                *ana == Err(CallError::AnotherVersion(1 ^ bit)) && gone(server),
                "{place_in}"
            );
        }
        (Which::Answer, _) if place == choice => {
            assert!(
                *ana == Err(CallError::Changed) && gone(server),
                "{place_in}"
            );
        }
        (Which::Answer, _) if place >= day => {
            assert!(
                *ana == Err(CallError::SomebodyElse) && gone(server),
                "{place_in}"
            );
        }
        (Which::Answer, _) => {
            // A new key that is no key is seen by Ana already. Any other change gives her other secrets.
            let is_seen_by_ana = *ana == Err(CallError::Changed) && gone(server);
            let is_seen_by_the_server = *server == Err(CallError::Changed) && gone(ana);
            assert!(
                is_seen_by_the_server || (place >= new && is_seen_by_ana),
                "{place_in}"
            );
            assert!(place >= secret);
        }
    }
}

/// X25519 does not look at the last bit of a point: the secret is the same without it. The call sees it all the same.
#[test]
fn breaking_the_bit_that_the_curve_does_not_look_at_counts_too() {
    for (which, place) in [
        (Which::Hello, HELLO - 1),
        (Which::Answer, ANSWER_PARTS[3] - 1),
        (Which::Request, SECRETS - 1),
    ] {
        let flip = |message: &[u8]| Arrives::Bytes(with_a_bit_changed(message, place, 0x80));
        let (ana, server) = call_changing(which, flip);
        check_what_they_saw(which, place, 0x80, &ana, &server);
        assert_eq!(server, Err(CallError::Changed), "{which:?}");
    }
}

/// The line is cut after any number of bytes of any message.
#[test]
fn breaking_a_message_that_is_cut_opens_nothing() {
    for (which, length) in MESSAGES {
        let around = |part: usize| part.saturating_sub(1)..=(part + 1).min(length - 1);
        let limits = [
            0,
            7,
            8,
            9,
            1_097,
            2_208,
            2_313,
            3_529,
            3_537,
            length / 2,
            length - 1,
        ];
        let mut cuts: Vec<usize> = limits
            .into_iter()
            .filter(|cut| *cut < length)
            .flat_map(around)
            .collect();
        cuts.dedup();
        on_all_threads(0..cuts.len(), |number| {
            let cut = cuts[number];
            let (ana, server) =
                call_changing(which, |message| Arrives::TheEnd(message[..cut].to_vec()));
            for outcome in [ana, server] {
                let is_cut = matches!(outcome, Err(CallError::Cut | CallError::HungUpAtTheDoor));
                assert!(is_cut, "{which:?} {cut}: {outcome:?}");
            }
        });
    }
}

/// Said twice, a message takes the place of what comes next.
#[test]
fn breaking_a_message_that_comes_twice_is_not_taken_for_the_next_one() {
    let twice = |message: &[u8]| Arrives::Bytes([message, message].concat());
    let (ana, server) = call_changing(Which::Hello, twice);
    assert_eq!(
        (ana, server),
        (Err(CallError::HungUpAtTheDoor), Err(CallError::Changed))
    );
    // The second answer comes where Ana waits for the welcome.
    assert_eq!(
        call_changing(Which::Answer, twice).0,
        Err(CallError::SomebodyElse)
    );

    // Ana is in, and the server takes nothing of hers after that.
    let (ana_end, server_end) = pipe_with(only(1, twice), as_it_is());
    thread::scope(|scope| {
        let heard = scope.spawn(|| ENDS.door.let_in_on(server_end).unwrap().hear("open"));
        let mut to_server = ENDS.ana.call_on(ana_end, &ENDS.server).unwrap();
        to_server.say("open", b"the door").ok();
        assert_eq!(heard.join().unwrap(), Err(CallError::Changed));
    });
}

/// What Ana and the server said in a call that went well.
fn recorded_call() -> [Vec<Vec<u8>>; 2] {
    let said = [Mutex::new(Vec::new()), Mutex::new(Vec::new())];
    let record = |who: usize| -> Change<'_> {
        let said = &said[who];
        Box::new(move |_, message| {
            said.lock().unwrap().push(message.to_vec());
            Arrives::Bytes(message.to_vec())
        })
    };
    assert_eq!(call_with(record(0), record(1)), (Ok(()), Ok(())));
    said.map(|said| said.into_inner().unwrap())
}

/// Each message of a call was good once. In another call, it is worth nothing.
#[test]
fn breaking_a_message_of_another_call_opens_nothing() {
    let [of_ana, of_the_server] = recorded_call();
    for (which, other) in [
        (Which::Hello, &of_ana[0]),
        (Which::Answer, &of_the_server[0]),
        (Which::Request, &of_ana[1]),
    ] {
        let (ana, server) = call_changing(which, |_| Arrives::Bytes(other.clone()));
        assert_eq!(
            (ana, server),
            (Err(CallError::HungUpAtTheDoor), Err(CallError::Changed)),
            "{which:?}"
        );
    }
}

/// Everything that Ana said, played again by somebody who has a copy of it.
#[test]
fn breaking_a_whole_call_played_again_lets_nobody_in() {
    let [of_ana, _] = recorded_call();
    let (mut thief, server_end) = pipe();
    thread::scope(|scope| {
        let server = scope.spawn(|| refusal(ENDS.door.let_in_on(server_end)));
        std::io::Write::write_all(&mut thief, &of_ana.concat()).unwrap();
        assert_eq!(server.join().unwrap(), CallError::Changed);
        assert_eq!(by_hand::read::<ANSWER>(&mut thief).len(), ANSWER);
        assert_eq!(rest_of(&mut thief), b"", "they learn nothing");
    });
}

fn rest_of(stream: &mut End<'_>) -> Vec<u8> {
    let mut rest = Vec::new();
    std::io::Read::read_to_end(stream, &mut rest).unwrap();
    rest
}

fn say(stream: &mut End<'_>, message: &[u8]) {
    std::io::Write::write_all(stream, message).unwrap();
}

/// Somebody calls the door by hand. `request` makes the third message from the first two. What the server makes of
/// it, and what it said after its answer.
fn by_hand_at_the_door(
    hello: &[u8],
    request: impl FnOnce(&[u8]) -> Vec<u8>,
) -> (Result<PublicKey, CallError>, Vec<u8>) {
    let (mut caller, server_end) = pipe();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            ENDS.door
                .let_in_on(server_end)
                .map(|line| line.person().key)
        });
        say(&mut caller, hello);
        let answer = by_hand::read::<ANSWER>(&mut caller);
        say(&mut caller, &request(&answer));
        (server.join().unwrap(), rest_of(&mut caller))
    })
}

fn key_of_the_server() -> [u8; 48] {
    ENDS.server.key.to_bytes()
}

/// A second program, written from the description, calls the door and talks with it. Both ciphers, and enough
/// messages for the keys to change twice.
#[test]
fn derived_a_caller_written_from_the_description_is_understood() {
    let ana = Calls::new(&ENDS.ana_key, PURPOSE, now() + 20 * HOUR);
    for (ciphers, expected) in [
        (by_hand::CHACHA, by_hand::CHACHA),
        (by_hand::CHACHA | by_hand::AES, best_cipher()),
    ] {
        let (mut stream, server_end) = pipe();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut to_ana = ENDS.door.let_in_on(server_end).unwrap();
                while let Ok(heard) = to_ana.hear("say") {
                    to_ana.say("said", &heard).unwrap();
                }
                to_ana.cipher()
            });
            let hello = ana.hello(ciphers);
            say(&mut stream, &hello);
            let answer = by_hand::read::<ANSWER>(&mut stream);
            let (request, [mut ours, mut theirs]) =
                ana.request(&key_of_the_server(), &hello, &answer);
            say(&mut stream, &request);
            let welcome = theirs.read(&mut stream).unwrap();
            assert_eq!(
                (welcome.len(), welcome[0], welcome[9]),
                (10, 0, by_hand::WELCOME)
            );
            for number in 0..2_100_u32 {
                say(
                    &mut stream,
                    &ours.message(by_hand::SAID, "say", &number.to_be_bytes(), 0),
                );
                let heard = theirs.read(&mut stream).unwrap();
                assert_eq!(
                    heard[..9],
                    [&number.to_be_bytes()[..], b"said", &[4]].concat()
                );
            }
            assert_eq!(answer[ANSWER_PARTS[0]], expected);
            drop(stream);
            assert_eq!(server.join().unwrap() as u8, expected);
        });
    }
}

/// What this processor does best.
fn best_cipher() -> u8 {
    let (ana_end, server_end) = pipe();
    let line: Line<End<'_>> = thread::scope(|scope| {
        scope.spawn(|| ENDS.door.let_in_on(server_end).map(drop));
        ENDS.ana.call_on(ana_end, &ENDS.server).unwrap()
    });
    line.cipher() as u8
}

/// Ana calls somebody who answers by hand. `after` is given the request, and says what comes next on the line. What
/// Ana makes of it.
fn ana_calls(
    by_hand_server: &Answerer,
    after: impl FnOnce(&[u8], &by_hand::Answered, &[u8], &mut End<'_>) + Send,
) -> Outcome {
    let (ana_end, mut stream) = pipe();
    thread::scope(|scope| {
        scope.spawn(move || {
            let hello = by_hand::read::<HELLO>(&mut stream);
            let answered = by_hand_server.answer(by_hand::CHACHA, &hello);
            say(&mut stream, &answered.message);
            let mut request = vec![0; REQUEST];
            if std::io::Read::read_exact(&mut stream, &mut request).is_ok() {
                after(&hello, &answered, &request, &mut stream);
            }
        });
        ENDS.ana.call_on(ana_end, &ENDS.server).map(|_| ())
    })
}

#[test]
fn derived_an_answerer_written_from_the_description_is_understood() {
    let server = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    let outcome = ana_calls(&server, |hello, answered, request, stream| {
        let secrets = server.secrets(hello, answered, request);
        let (who, [_, mut ours]) = server.who(hello, answered, request, &secrets).unwrap();
        assert_eq!(who[..48], ENDS.ana_key.public_key().to_bytes());
        say(stream, &ours.message(by_hand::WELCOME, "", b"", 0));
    });
    assert_eq!(outcome, Ok(()));
}

/// The server has let nobody in yet when it says something else than its welcome: whatever it is, the call has not begun.
#[test]
fn breaking_another_word_in_the_place_of_the_welcome_begins_nothing() {
    let server = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    for (kind, bytes) in [
        (by_hand::SAID, &b"come in"[..]),
        (3, b"not today"), // a no to a question that nobody asked
        (by_hand::GOODBYE, &[0; 8]),
        (5, b""), // a sign of life
    ] {
        let outcome = ana_calls(&server, |hello, answered, request, stream| {
            let secrets = server.secrets(hello, answered, request);
            let (_, [_, mut ours]) = server.who(hello, answered, request, &secrets).unwrap();
            say(stream, &ours.message(kind, "", bytes, 0));
        });
        assert_eq!(outcome, Err(CallError::SomebodyElse), "{kind}");
    }
}

/// Ana calls Mallory, whom she knows too, and Mallory passes the call on to the server while it lasts. He shows her the
/// keys of the day of the server under a signature of his own: she takes them for his, and what she seals for them says
/// that she calls Mallory. The server opens nothing of it, and he does not either.
#[test]
fn breaking_the_keys_of_the_day_of_another_server_signed_by_ours_open_nothing() {
    let mallory_key = key_of(6);
    let mallory = Person {
        name: "mallory".to_owned(),
        key: mallory_key.public_key(),
    };
    let end = now() + 20 * HOUR;
    let (keys_at, end_at) = (ANSWER_PARTS[3], ANSWER_PARTS[4]);
    let signs_himself = |answer: &[u8]| {
        let own = Answerer::with_keys_of(&mallory_key, PURPOSE, &answer[keys_at..end_at], end);
        Arrives::Bytes([&answer[..keys_at], &own].concat())
    };
    let (ana_end, server_end) = pipe_with(as_it_is(), only(0, signs_himself));
    thread::scope(|scope| {
        let server = scope.spawn(|| ENDS.door.let_in_on(server_end).map(drop));
        let of_ana = ENDS.ana.call_on(ana_end, &mallory).map(drop);
        assert_eq!(of_ana, Err(CallError::HungUpAtTheDoor));
        assert_eq!(server.join().unwrap(), Err(CallError::Changed));
    });
}

/// The table of the six secrets: who lacks any of them reads nothing of what Ana says, not even who she is.
#[test]
fn breaking_each_of_the_six_secrets_is_needed_to_read() {
    let server = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    for lacking in 0..6 {
        let outcome = ana_calls(&server, |hello, answered, request, stream| {
            let mut secrets = server.secrets(hello, answered, request);
            assert!(server.who(hello, answered, request, &secrets).is_some());
            secrets[lacking] = [0; 32];
            assert!(
                server.who(hello, answered, request, &secrets).is_none(),
                "{lacking}"
            );
            say(
                stream,
                &Seal::new(by_hand::CHACHA, [0; 32]).message(by_hand::WELCOME, "", b"", 0),
            );
        });
        assert_eq!(outcome, Err(CallError::SomebodyElse), "{lacking}");
    }
}

/// The same from the other side: a caller who lacks one of them is let go without a word.
#[test]
fn breaking_each_of_the_six_secrets_is_needed_to_speak() {
    let ana = Calls::new(&ENDS.ana_key, PURPOSE, now() + 20 * HOUR);
    let hello = ana.hello(by_hand::CHACHA);
    for lacking in 0..6 {
        let outcome = by_hand_at_the_door(&hello, |answer| {
            let (start, mut secrets) = ana.secrets(&by_hand::random(), answer);
            secrets[lacking] = [0; 32];
            ana.request_with(&key_of_the_server(), [&hello, answer], start, &secrets)
                .0
        });
        assert_eq!(outcome, (Err(CallError::Changed), Vec::new()), "{lacking}");
    }
}

/// The keys of the day of the server show in every call, with their signature. Whoever shows them and does not have
/// them goes no further, and Ana says nothing that they can read.
#[test]
fn breaking_who_shows_the_keys_of_the_server_without_having_them_learns_nothing() {
    let mut thief = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    thief.day = Pair::new();
    let outcome = ana_calls(&thief, |hello, answered, request, stream| {
        let secrets = thief.secrets(hello, answered, request);
        assert!(thief.who(hello, answered, request, &secrets).is_none());
        say(stream, &[7; 64]);
    });
    assert_eq!(outcome, Err(CallError::SomebodyElse));
}

/// Another program answers with keys of its own, that it has signed itself; or somebody puts their keys under the
/// signature of the server.
#[test]
fn breaking_the_keys_of_somebody_else_stop_ana_before_she_says_who_she_is() {
    let good = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    let other = Answerer::new(&key_of(3), PURPOSE, now() + 20 * HOUR);
    let for_another_program = Answerer::new(&ENDS.server_key, "another program", now() + 20 * HOUR);
    let mut swapped = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    swapped.proof = [&other.proof[..1_216], &good.proof[1_216..]].concat();
    let mut later = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    later.proof[1_216..1_224].copy_from_slice(&(now() + 21 * HOUR).to_be_bytes());
    for false_server in [other, for_another_program, swapped, later] {
        let outcome = ana_calls(&false_server, |_, _, _, _| panic!("Ana has spoken"));
        assert_eq!(outcome, Err(CallError::SomebodyElse));
    }
}

/// Somebody read the keys of the day in the memory of the server. They are worth nothing after their end; and before
/// the day of a clock that is right, nobody has any.
#[test]
fn breaking_keys_of_another_day_are_refused_on_both_sides() {
    let today = now();
    for (end, is_good) in [
        (0, false),
        (today - HOUR, false),
        (today - 1, false),
        (today + 60, true),
        (today + 35 * HOUR, true),
        (today + 37 * HOUR, false),
        (u64::MAX, false),
    ] {
        let server = Answerer::new(&ENDS.server_key, PURPOSE, end);
        let outcome = ana_calls(&server, |_, _, _, _| {
            assert!(is_good, "Ana has spoken: {end}");
        });
        let expected = if is_good {
            CallError::HungUpAtTheDoor
        } else {
            CallError::AnotherDay
        };
        assert_eq!(outcome, Err(expected), "{end}");

        let ana = Calls::new(&ENDS.ana_key, PURPOSE, end);
        let hello = ana.hello(by_hand::CHACHA);
        let mut seals = None;
        let (of_the_server, said) = by_hand_at_the_door(&hello, |answer| {
            let (request, [_, theirs]) = ana.request(&key_of_the_server(), &hello, answer);
            seals = Some(theirs);
            request
        });
        let verdict = seals.unwrap().read(&mut said.as_slice()).unwrap()[9];
        let is_refused = (Err(CallError::AnotherDay), by_hand::REFUSED);
        let is_welcome = (Ok(ENDS.ana_key.public_key()), by_hand::WELCOME);
        assert_eq!(
            (of_the_server, verdict),
            if is_good { is_welcome } else { is_refused },
            "{end}"
        );
    }
}

/// Their papers are sound, and they are not in the list; or they are not sound. All of them hear the same word.
#[test]
fn breaking_whoever_is_not_let_in_hears_that_and_no_more() {
    let end = now() + 20 * HOUR;
    let stranger = Calls::new(&key_of(4), PURPOSE, end);
    // The papers of Ana, for another pair than hers: whoever has talked with her has seen them.
    let mut thief = Calls::new(&ENDS.ana_key, PURPOSE, end);
    thief.pair = Pair::new();
    let mut other_program = Calls::new(&ENDS.ana_key, "another program", end);
    PURPOSE.clone_into(&mut other_program.purpose);
    // The server signs keys too. Its signature does not make it a caller.
    let mut in_another_role = Calls::new(&ENDS.server_key, PURPOSE, end);
    let of_the_server = Answerer::new(&ENDS.server_key, PURPOSE, end)
        .proof
        .split_off(1_224);
    in_another_role.who.splice(313.., of_the_server);

    let (ana, server) = (ENDS.ana_key.public_key(), ENDS.server_key.public_key());
    let mut heard = Vec::new();
    for (caller, reason) in [
        (stranger, CallError::NotInTheList(key_of(4).public_key())),
        (thief, CallError::NotSigned(ana)),
        (other_program, CallError::NotSigned(ana)),
        (in_another_role, CallError::NotSigned(server)),
    ] {
        let hello = caller.hello(by_hand::CHACHA);
        let mut seals = None;
        let (outcome, said) = by_hand_at_the_door(&hello, |answer| {
            let (request, [_, theirs]) = caller.request(&key_of_the_server(), &hello, answer);
            seals = Some(theirs);
            request
        });
        assert_eq!(outcome, Err(reason));
        let word = seals.unwrap().read(&mut said.as_slice()).unwrap();
        heard.push((word[0], word[9], said.len()));
    }
    assert_eq!(heard, [(0, by_hand::REFUSED, 30); 4]);
}

/// Somebody who has talked with Ana has seen her papers, and the public pair that goes with them. They show both to
/// the server, to know whether she is in its list. What they hear is the same for somebody who is not.
#[test]
fn breaking_the_papers_of_another_do_not_say_who_is_in_the_list() {
    let mut heard = Vec::new();
    for key in [&ENDS.ana_key, &key_of(5)] {
        let papers = Calls::new(key, PURPOSE, now() + 20 * HOUR);
        let hello = papers.hello(by_hand::CHACHA);
        heard.push(by_hand_at_the_door(&hello, |answer| {
            // They do not have the pair: the first secret and the fourth are not for them.
            let (start, mut secrets) = papers.secrets(&by_hand::random(), answer);
            (secrets[0], secrets[3]) = ([0; 32], [0; 32]);
            papers
                .request_with(&key_of_the_server(), [&hello, answer], start, &secrets)
                .0
        }));
    }
    assert_eq!(heard, vec![(Err(CallError::Changed), Vec::new()); 2]);
}

/// Somebody has stolen the keys of the day of the server. They answer in its place until these end, and they do not
/// call it in the place of Ana.
#[test]
fn breaking_the_keys_of_one_end_do_not_make_others_of_the_other() {
    let end = now() + 20 * HOUR;
    let ana = Calls::new(&ENDS.ana_key, PURPOSE, end);
    // Everything of the server, and what everybody has seen of Ana.
    let thief = Calls {
        purpose: PURPOSE.to_owned(),
        pair: Pair::new(),
        who: ana.who.clone(),
    };
    let hello = ana.hello(by_hand::CHACHA);
    let outcome = by_hand_at_the_door(&hello, |answer| {
        let (start, secrets) = thief.secrets(&by_hand::random(), answer);
        thief
            .request_with(&key_of_the_server(), [&hello, answer], start, &secrets)
            .0
    });
    assert_eq!(outcome, (Err(CallError::Changed), Vec::new()));

    // Somebody has stolen those of Ana, and answers her in the place of the server: they lack its keys of the day.
    let mut false_server = Answerer::new(&ENDS.server_key, PURPOSE, end);
    false_server.day = Pair::new();
    let of_ana = ana_calls(&false_server, |hers, answered, request, _| {
        let secrets = false_server.secrets(hers, answered, request);
        assert!(
            false_server
                .who(hers, answered, request, &secrets)
                .is_none()
        );
    });
    assert_eq!(of_ana, Err(CallError::HungUpAtTheDoor));
}

/// Whoever stole the keys of the day of both ends has the secrets 1, 3, 4 and 5 of every call of that day. It takes
/// ML-KEM broken for the second, and X25519 broken for the last, to have the rest.
#[test]
fn inverse_the_keys_of_the_day_of_both_ends_open_no_call_that_was_recorded() {
    let server = Answerer::new(&ENDS.server_key, PURPOSE, now() + 20 * HOUR);
    let outcome = ana_calls(&server, |hello, answered, request, _| {
        let secrets = server.secrets(hello, answered, request);
        for (kem_is_broken, curve_is_broken, opens) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let mut stolen = secrets;
            if !kem_is_broken {
                stolen[1] = [0; 32];
            }
            if !curve_is_broken {
                stolen[5] = [0; 32];
            }
            let read = server.who(hello, answered, request, &stolen);
            assert_eq!(read.is_some(), opens, "{kem_is_broken} {curve_is_broken}");
        }
    });
    assert_eq!(outcome, Err(CallError::HungUpAtTheDoor));
}

/// Points that give zeros whatever the key is (RFC 7748, 6.1): 0, 1, two of order 8, and the first ones once more,
/// written with the prime added.
fn points_that_give_nothing() -> Vec<[u8; 32]> {
    let around_the_prime = [0xec, 0xed, 0xee].map(|first| {
        let mut point = [0xff; 32];
        (point[0], point[31]) = (first, 0x7f);
        point
    });
    let mut one = [0; 32];
    one[0] = 1;
    let of_order_8 = [
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ];
    let of_order_8 = of_order_8.map(|digits| {
        bitcoin2050_primitives::hex::decode(digits)
            .unwrap()
            .try_into()
            .unwrap()
    });
    [&[[0; 32], one][..], &of_order_8, &around_the_prime].concat()
}

/// Whoever sends one would know this part of the secret.
#[test]
fn breaking_a_point_that_gives_nothing_is_refused_wherever_it_comes() {
    let end = now() + 20 * HOUR;
    let ana = Calls::new(&ENDS.ana_key, PURPOSE, end);
    for false_point in points_that_give_nothing() {
        let mut false_hello = ana.hello(by_hand::CHACHA);
        false_hello[HELLO - 32..].copy_from_slice(&false_point);
        let outcome = by_hand_at_the_door(&false_hello, |answer| {
            let (start, mut secrets) = ana.secrets(&by_hand::random(), answer);
            secrets[3] = [0; 32];
            ana.request_with(
                &key_of_the_server(),
                [&false_hello, answer],
                start,
                &secrets,
            )
            .0
        });
        assert_eq!(outcome, (Err(CallError::Changed), Vec::new()));

        let hello = ana.hello(by_hand::CHACHA);
        let of_the_own_point = by_hand_at_the_door(&hello, |answer| {
            let (mut start, mut secrets) = ana.secrets(&by_hand::random(), answer);
            start[SECRETS - 32..].copy_from_slice(&false_point);
            (secrets[4], secrets[5]) = ([0; 32], [0; 32]);
            ana.request_with(&key_of_the_server(), [&hello, answer], start, &secrets)
                .0
        });
        assert_eq!(of_the_own_point, (Err(CallError::Changed), Vec::new()));

        // In the place of the new point of the server: nobody signs that one.
        let put_it = |message: &[u8]| {
            let mut message = message.to_vec();
            message[ANSWER_PARTS[3] - 32..ANSWER_PARTS[3]].copy_from_slice(&false_point);
            Arrives::Bytes(message)
        };
        assert_eq!(
            call_changing(Which::Answer, put_it).0,
            Err(CallError::Changed)
        );
    }
}

/// Somebody on the way says that one end has no AES, or that the other chose without it.
#[test]
fn breaking_nobody_makes_them_take_another_cipher() {
    if best_cipher() == by_hand::CHACHA {
        return; // there is nothing to take away on this processor
    }
    let without_aes = |place: usize| {
        move |message: &[u8]| {
            let mut message = message.to_vec();
            message[place] = by_hand::CHACHA;
            Arrives::Bytes(message)
        }
    };
    for (which, place) in [(Which::Hello, 8), (Which::Answer, ANSWER_PARTS[0])] {
        let (ana, server) = call_changing(which, without_aes(place));
        assert_eq!(
            (ana, server),
            (Err(CallError::HungUpAtTheDoor), Err(CallError::Changed))
        );
    }
    // Ana says that she has ChaCha20 alone, and somebody chooses AES for her.
    let chacha_alone = Caller::new(PURPOSE, OwnKey::in_memory(key_of(2))).with_chacha_alone();
    let choose_aes = |message: &[u8]| {
        let mut message = message.to_vec();
        message[ANSWER_PARTS[0]] = by_hand::AES;
        Arrives::Bytes(message)
    };
    let (ana_end, server_end) = pipe_with(as_it_is(), only(0, choose_aes));
    thread::scope(|scope| {
        scope.spawn(|| ENDS.door.let_in_on(server_end).map(drop));
        assert_eq!(
            refusal(chacha_alone.call_on(ana_end, &ENDS.server)),
            CallError::Changed
        );
    });
}

#[test]
fn neutral_a_processor_without_aes_talks_with_the_others() {
    let chacha_alone = Caller::new(PURPOSE, OwnKey::in_memory(key_of(2))).with_chacha_alone();
    let (ana_end, server_end) = pipe();
    thread::scope(|scope| {
        let server = scope.spawn(|| ENDS.door.let_in_on(server_end).unwrap());
        let mut to_server = chacha_alone.call_on(ana_end, &ENDS.server).unwrap();
        let mut to_ana = server.join().unwrap();
        assert_eq!(
            (to_server.cipher(), to_ana.cipher()),
            (Cipher::ChaCha20Poly1305, Cipher::ChaCha20Poly1305)
        );
        to_server.say("open", b"the door").unwrap();
        assert_eq!(to_ana.hear("open").unwrap(), b"the door");
    });
}

/// Another version, an empty set of ciphers, and programs of other kinds.
#[test]
fn breaking_another_protocol_is_told_as_such() {
    let first_bytes = |message: Vec<u8>| {
        let (mut stream, server_end) = pipe();
        thread::scope(|scope| {
            let server = scope.spawn(|| refusal(ENDS.door.let_in_on(server_end)));
            say(&mut stream, &message);
            (server.join().unwrap(), rest_of(&mut stream))
        })
    };
    assert_eq!(
        first_bytes(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        (CallError::NotOurs, Vec::new())
    );
    assert_eq!(
        first_bytes([&[0x16, 3, 1, 2, 0, 1, 0, 1][..], &[0; 9]].concat()),
        (CallError::NotOurs, Vec::new())
    );
    let ours = by_hand::GREETING.to_vec();
    assert_eq!(
        first_bytes(b"private\x02".to_vec()),
        (CallError::AnotherVersion(2), ours)
    );
    let ana = Calls::new(&ENDS.ana_key, PURPOSE, now() + 20 * HOUR);
    for no_cipher_of_ours in [0, 4, 0xfc] {
        assert_eq!(
            first_bytes(ana.hello(no_cipher_of_ours)),
            (CallError::NotOurs, Vec::new())
        );
    }

    for (said, expected) in [
        (&b"HTTP/1.1 400 Bad Request\r\n\r\n"[..], CallError::NotOurs),
        (b"private\x03", CallError::AnotherVersion(3)),
        (b"", CallError::HungUpAtTheDoor),
        (b"private", CallError::HungUpAtTheDoor),
    ] {
        let (ana_end, mut stream) = pipe();
        say(&mut stream, said);
        // It says no more, and hangs up.
        thread::scope(|scope| {
            scope.spawn(move || by_hand::read::<HELLO>(&mut stream));
            assert_eq!(refusal(ENDS.ana.call_on(ana_end, &ENDS.server)), expected);
        });
    }
}

/// Somebody who listens finds neither key, nor the words, nor anything that two calls of Ana have in common, but the
/// keys of the day of the server.
#[test]
fn derived_what_is_on_the_line_says_nothing_of_who_calls() {
    let [first, second] = [recorded_call(), recorded_call()];
    let ana = ENDS.ana_key.public_key().to_bytes();
    let whole = first.concat().concat();
    let shows = |part: &[u8]| whole.windows(part.len()).any(|window| window == part);
    assert!(!shows(&ana[..8]) && !shows(&key_of_the_server()[..8]) && !shows(PURPOSE.as_bytes()));

    let [of_ana, of_the_server] = &first;
    let exchanged = of_ana[0].len() + of_the_server[0].len() + of_ana[1].len();
    assert_eq!(exchanged, BYTES_OF_AN_EXCHANGE);
    let in_common = |one: &[u8], other: &[u8]| {
        let seen: std::collections::HashSet<&[u8]> = one.windows(8).collect();
        other
            .windows(8)
            .filter(|window| seen.contains(window))
            .count()
    };
    let hello = |call: &[Vec<Vec<u8>>; 2]| call[0][0][9..].to_vec();
    assert_eq!(in_common(&hello(&first), &hello(&second)), 0);
    assert_eq!(in_common(&first[0][1], &second[0][1]), 0);
    let proof = ANSWER_PARTS[3];
    assert_eq!(
        in_common(&first[1][0][9..proof], &second[1][0][9..proof]),
        0
    );
    assert_eq!(
        first[1][0][proof..],
        second[1][0][proof..],
        "the same for all, all day"
    );
}

/// Many call at once with the keys of one day: none takes the pair of another, until all have been used.
#[test]
fn neutral_calls_at_the_same_time_do_not_take_the_same_pair() {
    let ana = Caller::new(PURPOSE, OwnKey::in_memory(key_of(2)));
    let hellos = Mutex::new(Vec::new());
    on_all_threads(0..256, |number| {
        let record: Change<'_> = Box::new(|which, message| {
            if which == 0 {
                hellos.lock().unwrap().push(message.to_vec());
            }
            Arrives::Bytes(message.to_vec())
        });
        let (ana_end, server_end) = pipe_with(record, as_it_is());
        thread::scope(|scope| {
            let server = scope.spawn(|| ENDS.door.let_in_on(server_end).map(drop));
            let of_ana = ana.call_on(ana_end, &ENDS.server).map(drop);
            assert_eq!(
                (of_ana, server.join().unwrap()),
                (Ok(()), Ok(())),
                "{number}"
            );
        });
    });
    let mut hellos = hellos.into_inner().unwrap();
    hellos.sort();
    hellos.dedup();
    assert_eq!(hellos.len(), 256);
}
