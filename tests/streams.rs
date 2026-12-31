// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A call over any stream, once it has begun: what somebody on the way can do to a message, and streams that stop
//! anywhere.

mod support;

use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;

use bitcoin2050_private_line::{CallError, Caller, Door, Line, MOST_BYTES, OwnKey, Person};
use bitcoin2050_shrincs::{FxmssStructure, SecretKey, TreeShape, generate_keys};
use proptest::prelude::*;

use support::by_hand::{self, Answerer, Calls, HELLO, REQUEST, Seal};
use support::pipe::{Arrives, Change, End, as_it_is, only, pipe, pipe_with};
use support::{HOUR, PURPOSE, now};

fn key_of(person: u8) -> SecretKey {
    generate_keys(
        &[person; 48],
        FxmssStructure::new(TreeShape::Unbalanced, 255).unwrap(),
    )
}

fn person(name: &str, key: &SecretKey) -> Person {
    Person {
        name: name.to_owned(),
        key: key.public_key(),
    }
}

static DOOR: LazyLock<Door> = LazyLock::new(|| {
    Door::new(
        PURPOSE,
        OwnKey::in_memory(key_of(1)),
        vec![person("ana", &key_of(2))],
    )
    .unwrap()
});
static ANA: LazyLock<Caller> = LazyLock::new(|| Caller::new(PURPOSE, OwnKey::in_memory(key_of(2))));

/// Ana and the server, in a call over these two ends.
fn talk<OfAna, OfTheServer>(ana: OfAna, server: OfTheServer) -> (Line<OfAna>, Line<OfTheServer>)
where
    OfAna: Read + Write + Send,
    OfTheServer: Read + Write + Send,
{
    thread::scope(|scope| {
        let to_ana = scope.spawn(|| DOOR.let_in_on(server).unwrap());
        (
            ANA.call_on(ana, &person("server", &key_of(1))).unwrap(),
            to_ana.join().unwrap(),
        )
    })
}

/// Ana says "one", "two" and "three", and somebody changes these messages on the way. What the server hears.
fn heard_through(change: Change<'_>) -> Vec<Heard> {
    let (ana, server) = pipe_with(change, as_it_is());
    let (mut to_server, mut to_ana) = talk(ana, server);
    for word in ["one", "two", "three"] {
        to_server.say(word, word.as_bytes()).unwrap();
    }
    drop(to_server);
    (0..4).map(|_| to_ana.hear_any()).collect()
}

/// Of Ana's messages, the first two are those of the exchange.
const FIRST_WORD: usize = 2;

type Heard = Result<(String, Vec<u8>), CallError>;

/// What a line shows of itself is who is there.
#[test]
fn derived_a_line_shows_who_is_there() {
    let (ana, server) = pipe();
    let (to_server, to_ana) = talk(ana, server);
    assert!(
        format!("{to_server:?}").contains("\"server\""),
        "{to_server:?}"
    );
    assert!(format!("{to_ana:?}").contains("\"ana\""), "{to_ana:?}");
}

fn word(word: &str) -> (String, Vec<u8>) {
    (word.to_owned(), word.as_bytes().to_vec())
}

/// Not one bit of a sealed message can be changed, its length included, and nothing is heard after it.
#[test]
fn breaking_a_sealed_message_that_was_changed_is_refused() {
    let whole = 4 + 3 + 3 + 10 + 16;
    for place in 0..whole {
        let flip = |message: &[u8]| {
            assert_eq!(message.len(), whole);
            let mut changed = message.to_vec();
            changed[place] ^= 1 << (place % 8);
            Arrives::Bytes(changed)
        };
        let heard = heard_through(only(FIRST_WORD + 1, flip));
        assert_eq!(heard[0], Ok(word("one")));
        // A length that is false takes bytes of the next message, or waits for more than there is.
        let is_cut = place < 4 && heard[1] == Err(CallError::Cut);
        assert!(
            is_cut || heard[1] == Err(CallError::Changed),
            "{place}: {heard:?}"
        );
        assert!(
            heard[2] == heard[1] && heard[3] == heard[1],
            "{place}: {heard:?}"
        );
    }
}

/// The orders of Ana are worth nothing the second time, later, or without those before them.
#[test]
fn breaking_a_message_repeated_dropped_or_moved_is_refused() {
    let twice = only(FIRST_WORD, |message| {
        Arrives::Bytes([message, message].concat())
    });
    assert_eq!(
        heard_through(twice)[..2],
        [Ok(word("one")), Err(CallError::Changed)]
    );

    let dropped = only(FIRST_WORD, |_| Arrives::Bytes(Vec::new()));
    assert_eq!(heard_through(dropped)[0], Err(CallError::Changed));

    let kept = Mutex::new(Vec::new());
    let swapped: Change<'_> = Box::new(|number, message| match number {
        FIRST_WORD => {
            *kept.lock().unwrap() = message.to_vec();
            Arrives::Bytes(Vec::new())
        }
        3 => Arrives::Bytes([message, kept.lock().unwrap().as_slice()].concat()),
        _ => Arrives::Bytes(message.to_vec()),
    });
    assert_eq!(heard_through(swapped)[0], Err(CallError::Changed));
}

/// The line ends in the middle of a message, or between two: that is no goodbye.
#[test]
fn breaking_a_line_cut_anywhere_in_a_message_is_a_cut() {
    for cut in 0..36 {
        let cut_there = |message: &[u8]| Arrives::TheEnd(message[..cut].to_vec());
        let (ana, server) = pipe_with(only(FIRST_WORD + 1, cut_there), as_it_is());
        let (mut to_server, mut to_ana) = talk(ana, server);
        to_server.say("one", b"one").unwrap();
        to_server.say("two", b"two").unwrap();
        assert_eq!(to_server.say("three", b""), Err(CallError::Cut));
        assert_eq!(to_ana.hear_any(), Ok(word("one")));
        assert_eq!(to_ana.hear_any(), Err(CallError::Cut), "{cut}");
    }
}

/// Each end has a key of its own to speak: what Ana said, sent back to her at the right moment, is not taken for an
/// answer.
#[test]
fn breaking_her_own_words_sent_back_to_her_are_refused() {
    let (ana, mut server) = pipe();
    let by_hand_server = Answerer::new(&key_of(1), PURPOSE, now() + 20 * HOUR);
    thread::scope(|scope| {
        scope.spawn(move || {
            let hello = by_hand::read::<HELLO>(&mut server);
            let answered = by_hand_server.answer(by_hand::CHACHA, &hello);
            server.write_all(&answered.message).unwrap();
            let request = by_hand::read::<REQUEST>(&mut server);
            let secrets = by_hand_server.secrets(&hello, &answered, &request);
            let (_, [_, mut ours]) = by_hand_server
                .who(&hello, &answered, &request, &secrets)
                .unwrap();
            server
                .write_all(&ours.message(by_hand::WELCOME, "", b"", 0))
                .unwrap();
            // One message has gone each way: the second of hers has the number of the second that she waits for.
            let hers = [
                by_hand::read::<30>(&mut server),
                by_hand::read::<30>(&mut server),
            ];
            server.write_all(&hers[1]).unwrap();
        });
        let mut to_server = ANA.call_on(ana, &person("server", &key_of(1))).unwrap();
        to_server.say("", b"").unwrap();
        to_server.say("", b"").unwrap();
        assert_eq!(to_server.hear(""), Err(CallError::Changed));
    });
}

/// Ana is somebody that the server knows, and her program says things that make no sense. `message` is given her
/// seal.
fn after(message: impl FnOnce(&mut Seal) -> Vec<u8>) -> Heard {
    static PAPERS: LazyLock<Calls> =
        LazyLock::new(|| Calls::new(&key_of(2), PURPOSE, now() + 20 * HOUR));
    let (mut stream, server) = pipe();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut to_ana = DOOR.let_in_on(server).unwrap();
            let heard = to_ana.hear_any();
            if heard.is_err() {
                assert_eq!(to_ana.hear_any(), heard, "it has ended for good");
            }
            heard
        });
        let hello = PAPERS.hello(by_hand::CHACHA);
        stream.write_all(&hello).unwrap();
        let answer = by_hand::read::<{ by_hand::ANSWER }>(&mut stream);
        let key = key_of(1).public_key().to_bytes();
        let (request, [mut ours, _]) = PAPERS.request(&key, &hello, &answer);
        stream.write_all(&request).unwrap();
        by_hand::read::<30>(&mut stream); // the welcome
        stream.write_all(&message(&mut ours)).unwrap();
        drop(stream);
        server.join().unwrap()
    })
}

#[test]
fn breaking_a_sealed_message_that_makes_no_sense_ends_the_call() {
    let end = |word_length: u8, kind: u8| [&[word_length], &[0; 8][..], &[kind]].concat();
    let too_many = vec![0; MOST_BYTES + 1];
    for (name, message) in [
        ("no end", vec![0; 9]),
        (
            "a word longer than all there is",
            [&b"abc"[..], &end(4, 0)].concat(),
        ),
        (
            "a word that is no text",
            [&[0xff, 0xfe][..], &end(2, 0)].concat(),
        ),
        ("a kind that does not exist", end(0, 6)),
        ("another one", end(0, 255)),
        ("the first one that does not exist", end(0, 9)),
        ("a second welcome", end(0, by_hand::WELCOME)),
        ("a refusal after the welcome", end(0, by_hand::REFUSED)),
        ("too many bytes", [&too_many[..], &end(0, 0)].concat()),
    ] {
        assert_eq!(
            after(|seal| seal.raw_message(&message)),
            Err(CallError::Changed),
            "{name}"
        );
    }
    let most = vec![1; MOST_BYTES];
    let longest_word = "w".repeat(255);
    let longest = after(|seal| seal.message(by_hand::SAID, &longest_word, &most, 0));
    assert_eq!(longest, Ok((longest_word, most)));
}

/// A goodbye tells how many messages were heard before it, on eight bytes.
#[test]
fn breaking_a_goodbye_that_makes_no_sense_is_no_goodbye() {
    let goodbye = |bytes: &[u8]| after(|seal| seal.message(by_hand::GOODBYE, "", bytes, 0));
    for bytes in [&[][..], &[0; 7], &[0; 9]] {
        assert_eq!(goodbye(bytes), Err(CallError::Changed), "{bytes:?}");
    }
    assert_eq!(goodbye(&[0; 8]), Err(CallError::HungUp));
}

/// The server has said one word. A goodbye that has heard two is one of somebody who does not count as we do.
#[test]
fn derived_a_goodbye_is_compared_with_what_was_said() {
    let papers = Calls::new(&key_of(2), PURPOSE, now() + 20 * HOUR);
    for (they_heard, expected) in [
        (0, Err(CallError::NotAllHeard { messages: 1 })),
        (1, Ok(())),
        (2, Err(CallError::Changed)),
    ] {
        let (mut stream, server) = pipe();
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut to_ana = DOOR.let_in_on(server).unwrap();
                to_ana.say("sold", b"the lamps").unwrap();
                to_ana.hang_up().map(drop)
            });
            let hello = papers.hello(by_hand::CHACHA);
            stream.write_all(&hello).unwrap();
            let answer = by_hand::read::<{ by_hand::ANSWER }>(&mut stream);
            let key = key_of(1).public_key().to_bytes();
            let (request, [mut ours, _]) = papers.request(&key, &hello, &answer);
            stream.write_all(&request).unwrap();
            let goodbye = ours.message(by_hand::GOODBYE, "", &u64::to_le_bytes(they_heard), 0);
            stream.write_all(&goodbye).unwrap();
            assert_eq!(server.join().unwrap(), expected, "{they_heard}");
        });
    }
}

/// The four bytes in front of a message come from anybody. A length that no message has is refused before anything is
/// reserved for it.
#[test]
fn breaking_a_length_that_no_message_has_is_refused_at_once() {
    let most = u32::try_from(MOST_BYTES).unwrap() + 255 + 26;
    for length in [0, 1, 25, most + 1, 1 << 24, u32::MAX] {
        assert_eq!(
            after(|_| length.to_le_bytes().to_vec()),
            Err(CallError::Changed),
            "{length}"
        );
    }
    for length in [26, most] {
        assert_eq!(
            after(|_| length.to_le_bytes().to_vec()),
            Err(CallError::Cut),
            "{length}"
        );
    }
}

/// Once both have said goodbye, the stream is free for something else.
#[test]
fn inverse_the_stream_comes_back_after_the_goodbye() {
    let (to_server, to_ana) = {
        let (ana, server) = pipe();
        talk(ana, server)
    };
    let (mut ana, mut server): (End<'_>, End<'_>) = thread::scope(|scope| {
        let leaves = scope.spawn(|| to_server.hang_up().unwrap());
        (to_ana.hang_up().unwrap(), leaves.join().unwrap())
    });
    ana.write_all(b"plain").unwrap();
    assert_eq!(by_hand::read::<5>(&mut server), b"plain");
}

/// A stream that gives a few bytes at a time, and says now and then that it has none, as one with a timeout does.
struct Slow<Stream> {
    stream: Stream,
    /// How many bytes each read gives: with 0, it says that the time is over, and with 1, that it was interrupted. As
    /// many as there are, without any.
    steps: Arc<Mutex<VecDeque<usize>>>,
}

impl<Stream: Read> Read for Slow<Stream> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let step = self.steps.lock().unwrap().pop_front();
        match step {
            Some(0) => Err(ErrorKind::WouldBlock.into()),
            Some(1) => Err(ErrorKind::Interrupted.into()),
            Some(most) => {
                let most = most.min(room.len());
                self.stream.read(&mut room[..most])
            }
            None => self.stream.read(room),
        }
    }
}

impl<Stream: Write> Write for Slow<Stream> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A signal of the system stops a read, and nothing else: the word is waited for all the same.
#[test]
fn neutral_a_read_that_is_interrupted_is_no_silence() {
    let (ana, server) = pipe();
    let steps = Arc::new(Mutex::new(VecDeque::new()));
    let server = Slow {
        stream: server,
        steps: Arc::clone(&steps),
    };
    let (mut to_server, mut to_ana) = talk(ana, server);
    to_server.say("order", b"ten lamps").unwrap();
    steps.lock().unwrap().push_back(1);
    let heard = to_ana.hear_any();
    assert_eq!(heard, Ok(("order".to_owned(), b"ten lamps".to_vec())));
}

/// Ana has heard their goodbye, and answered it. She may listen again: she hears the same, and says nothing more.
#[test]
fn derived_a_goodbye_is_said_once() {
    let said_by_ana = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&said_by_ana);
    let counted = Box::new(move |_, message: &[u8]| {
        count.fetch_add(1, Ordering::SeqCst);
        Arrives::Bytes(message.to_vec())
    });
    let (ana, server) = pipe_with(counted, as_it_is());
    let (mut to_server, to_ana) = talk(ana, server);
    let leaves = thread::spawn(move || to_ana.hang_up().map(drop));
    for _ in 0..3 {
        assert_eq!(to_server.hear_any(), Err(CallError::HungUp));
    }
    assert_eq!(leaves.join().unwrap(), Ok(()));
    assert_eq!(said_by_ana.load(Ordering::SeqCst), FIRST_WORD + 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever the pieces are, every message comes whole, once, in order, and a silence loses nothing.
    #[test]
    fn neutral_messages_come_whole_through_a_stream_that_stops_anywhere(
        messages in prop::collection::vec(("[a-z]{0,12}", prop::collection::vec(any::<u8>(), 0..20_000)), 1..8),
        steps in prop::collection::vec(0_usize..9_000, 0..400),
    ) {
        let (ana, server) = pipe();
        let steps_of_the_server = Arc::new(Mutex::new(VecDeque::new()));
        let server = Slow { stream: server, steps: Arc::clone(&steps_of_the_server) };
        let (mut to_server, mut to_ana) = talk(ana, server);
        // The exchange is over: from here on, the stream stops when it likes.
        steps_of_the_server.lock().unwrap().extend(steps);
        for (word, bytes) in &messages {
            to_server.say(word, bytes).unwrap();
        }
        for message in &messages {
            let heard = std::iter::repeat_with(|| to_ana.hear_any())
                .find(|heard| *heard != Err(CallError::Silence));
            prop_assert_eq!(heard, Some(Ok(message.clone())));
        }
    }
}
