// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A word on its way: in one place of the memory until it leaves, and in pieces on a slow line, each of them asked for.

use std::io::Cursor;
use std::net::{TcpListener, TcpStream};
use std::sync::OnceLock;
use std::thread;

use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};

use super::*;
use crate::clock::simulated::{Route, two_programs};
use crate::clock::sleep;
use crate::known_peer::KnownPeer;
use crate::moment::Moment;
use crate::own_key::OwnKey;
use crate::secrets::Secret;
use crate::timed_stream::Limit;

const PATIENCE: Duration = Duration::from_secs(1);
/// Far more than anything here takes, far less than for ever.
const ANSWER: Duration = Duration::from_secs(20);
/// More than any system keeps for a line, both ends together.
const MESSAGES_THAT_FILL_A_LINE: usize = 20;
/// Of a line that carries two thousand bytes a second.
const SLOW: (usize, Duration) = (2_000, Duration::from_secs(1));

/// The end `number` of a line, 1 or 2, over this stream.
fn end<Stream: Read + Write>(number: u8, stream: Stream) -> Line<Stream> {
    let clock = Clock {
        we_count_from: Moment::now(),
        they_count_from: Moment::now(),
    };
    let their_clock = TheirClock::begun_by(Instant::now());
    end_of_a_call(
        number,
        stream,
        clock,
        Crossing::of_a_fast_line(),
        their_clock,
    )
}

/// The same, with what the exchange of a call has measured.
fn end_of_a_call<Stream: Read + Write>(
    number: u8,
    stream: Stream,
    clock: Clock,
    crossing: Crossing,
    their_clock: TheirClock,
) -> Line<Stream> {
    static ANA: OnceLock<OwnKey> = OnceLock::new();
    let ana = ANA.get_or_init(|| {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, u8::MAX).unwrap();
        OwnKey::in_memory(generate_keys(&[7; 48], structure))
    });
    let person = Person {
        name: "ana".to_owned(),
        key: *ana.public_key(),
    };
    let seal = |byte| Seal::new(Cipher::ChaCha20Poly1305, Secret::copy_of(&[byte; 32]));
    let seals = Seals {
        ours: seal(number),
        theirs: seal(3 - number),
        clock,
        crossing,
        their_clock,
    };
    Line::new(stream, person, seals)
}

/// Our end of a call, that listens while it speaks, and theirs, that a test drives by hand.
fn call() -> (Line<TimedStream>, Line<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let theirs = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    theirs.set_nodelay(true).unwrap();
    let limit = Limit::Patience(PATIENCE);
    let ours = TimedStream::new(listener.accept().unwrap().0, limit).unwrap();
    let mut ours = end(1, ours);
    ours.listens_while_it_speaks();
    let theirs = end(2, theirs);
    ours.their_clock = TheirClock::begun_by(Instant::now()); // it had begun by now, as after an exchange
    (ours, theirs)
}

/// The same, on a line that has been slow until now.
fn slow_call() -> (Line<TimedStream>, Line<TcpStream>) {
    let (mut ours, theirs) = call();
    ours.crossing = Crossing::new(SLOW.0, SLOW.1);
    ours.stream.allow(Limit::Patience(PATIENCE));
    (ours, theirs)
}

/// The same, and both ends listen while they speak.
fn slow_call_of_two() -> [Line<TimedStream>; 2] {
    let (ours, theirs) = slow_call();
    let Line { stream, clock, .. } = theirs;
    let mut other = end(
        2,
        TimedStream::new(stream, Limit::Patience(PATIENCE)).unwrap(),
    );
    other.clock = clock;
    other.listens_while_it_speaks();
    [ours, other]
}

fn kinds_of(messages: &[Message]) -> Vec<u8> {
    messages.iter().map(|message| message.kind as u8).collect()
}

/// The two ends of `slow_call`, each in a thread of its own, by a clock that no loaded computer changes: see `src/simulated_tests.rs`.
fn by_their_own_clock<Ours: Send, Theirs: Send>(
    ours: impl FnOnce(Line<TimedStream>) -> Ours + Send,
    theirs: impl FnOnce(Line<TimedStream>) -> Theirs + Send,
) -> (Ours, Theirs) {
    let route = Route {
        bytes_a_second: 100_000_000,
        trip: Duration::ZERO,
        late_welcome: Duration::ZERO,
        system_bytes: 4 << 20,
    };
    let stream_of = |socket, patience| TimedStream::new(socket, Limit::Patience(patience)).unwrap();
    let (did, they_did, _) = two_programs(
        route,
        None,
        |socket| {
            let mut line = end(1, stream_of(socket, PATIENCE));
            line.listens_while_it_speaks();
            line.crossing = Crossing::new(SLOW.0, SLOW.1);
            ours(line)
        },
        |socket| theirs(end(2, stream_of(socket, ANSWER))),
    );
    (did, they_did)
}

/// Every message that comes to this end, until a word is whole.
fn messages_until_a_word<Stream: Read + Write>(theirs: &mut Line<Stream>) -> Vec<Message> {
    let mut messages = Vec::new();
    while messages
        .last()
        .is_none_or(|message: &Message| message.kind != Kind::Said)
    {
        messages.push(theirs.next_message().unwrap());
    }
    messages
}

/// The room of a message is what it takes, sealed: it never grew while it was in the clear.
#[test]
fn derived_a_message_is_written_in_one_place() {
    for size_bytes in [0, 1, 100, 5_000, MOST_BYTES] {
        let mut line = end(1, Cursor::new(Vec::new()));

        line.say("letter", &vec![9; size_bytes]).unwrap();

        let sent = line.stream.get_ref().len();
        assert_eq!(
            (line.outgoing.len(), line.outgoing.capacity()),
            (sent, sent)
        );
    }
}

/// Most of it is asked about, and the end of it is not. The word is whole at the other end, once.
#[test]
fn passing_a_long_word_crosses_a_slow_line_behind_a_question() {
    let (mut ours, mut theirs) = slow_call();
    let photo: Vec<u8> = (0..=u8::MAX).cycle().take(3_500).collect();
    let expected = photo.clone();
    let hears = thread::spawn(move || messages_until_a_word(&mut theirs));

    assert_eq!(ours.say("photo", &photo), Ok(()));

    let messages = hears.join().unwrap();
    let kinds = kinds_of(&messages);
    let (piece, asks, said) = (Kind::Piece as u8, Kind::Asks as u8, Kind::Said as u8);
    assert_eq!(kinds, [asks, piece, said]);
    let last = messages.last().unwrap();
    assert_eq!(last.word, "photo");
    assert!(
        last.bytes == expected,
        "the bytes are not those that were said"
    );
    // We wait for no answer when it returns: whoever leaves now is never answered.
    assert!(ours.asked_until <= ours.came_bytes);
}

/// The trip takes a tenth of our patience. An answer that is late still finds us: none leaves in the last part of our time.
#[test]
fn derived_the_last_answer_leaves_long_before_we_stop_listening() {
    let (mut ours, mut theirs) = slow_call();
    ours.crossing = Crossing::new(200, PATIENCE / 10);
    let hears = thread::spawn(move || {
        let question = theirs.next_message().unwrap();
        let came_at = theirs.our_time();
        messages_until_a_word(&mut theirs);
        (question.bytes.clone(), came_at)
    });

    ours.say("photo", &[7; 3_500]).unwrap();

    let (question, came_at) = hears.join().unwrap();
    let (_, answered_by) = question.split_last_chunk().unwrap();
    let answered_by = Duration::from_millis(u64::from_le_bytes(*answered_by));
    let last = came_at + PATIENCE * 5 / 6;
    assert!(answered_by < last, "{answered_by:?}, {last:?}");
}

/// Much is on its way when we ask what their program has heard, as far as we know. We stay for it as well, and long after the last answer: one that
/// came after we have left would cut the line of somebody who has not read everything.
#[test]
fn breaking_the_last_answer_behind_much_leaves_long_before_we_do() {
    let ((end_of_the_wait, stayed), ()) = by_their_own_clock(
        |mut ours| {
            ours.gives_for_each_word(Some(PATIENCE));
            ours.say("photo", &[7; 900]).unwrap();
            ours.crossing = Crossing::new(90, PATIENCE / 10); // the photo would take longer than the patience
            let asked = Instant::now();
            ours.asks_what_was_heard(ours.said, 0);
            ours.answer();
            (ours.hear_any(), asked.elapsed())
        },
        |mut theirs| {
            messages_until_a_word(&mut theirs);
            let waits = theirs.next_message().unwrap();
            let came_at = theirs.our_time();
            assert!(waits.kind == Kind::Waits);
            let wait = TheirWait::read(&waits.bytes, None, Duration::ZERO).unwrap();
            assert!(!wait.question.is_over(came_at + PATIENCE));
            assert!(wait.question.is_over(came_at + PATIENCE * 2));
            sleep(ANSWER);
        },
    );
    assert_eq!(end_of_the_wait, Err(CallError::Silence));
    assert_eq!(stayed, PATIENCE * 9 / 4);
}

/// A word of ours was stopped in the middle, so nothing more can be said, not even a question. What they say is still heard, and a silence is still known.
#[test]
fn breaking_who_can_ask_nothing_more_does_not_wait_for_ever() {
    let (mut ours, mut theirs) = call();
    ours.gives_for_each_word(Some(PATIENCE));
    ours.say("word", b"").unwrap();
    ours.say_ended = Some(CallError::Silence);
    theirs.say("seen", b"").unwrap();
    let (tells, ends) = std::sync::mpsc::channel();
    let _theirs = theirs;

    thread::spawn(move || tells.send((ours.hear("seen"), ours.hear_any().map(|_| ()))));

    let heard = ends.recv_timeout(PATIENCE * 5).unwrap();
    assert_eq!(heard, (Ok(vec![]), Err(CallError::Silence)));
}

/// A line that carries everything in no time: the word is one message, as if nobody listened.
#[test]
fn neutral_a_word_is_not_cut_on_a_fast_line() {
    let (mut ours, mut theirs) = call();
    ours.stream.allow(Limit::Patience(Duration::from_secs(60)));
    let hears = thread::spawn(move || {
        for _ in 0..3 {
            assert_eq!(kinds_of(&messages_until_a_word(&mut theirs)), [0]);
        }
    });
    for _ in 0..3 {
        ours.say("photo", &vec![7; MOST_BYTES]).unwrap();
    }
    hears.join().unwrap();
}

/// The first word has crossed the line while nobody spoke. Right behind it, the second one would be asked about.
#[test]
fn neutral_a_word_after_a_rest_is_not_asked_about() {
    let (mut ours, mut theirs) = slow_call();
    ours.crossing = Crossing::new(200, PATIENCE / 10);
    let hears = thread::spawn(move || {
        for _ in 0..2 {
            let kinds = kinds_of(&messages_until_a_word(&mut theirs));
            assert_eq!(kinds, [Kind::Said as u8]);
        }
    });

    ours.say("photo", &[7; 900]).unwrap();
    thread::sleep(PATIENCE);
    ours.say("photo", &[7; 900]).unwrap();

    hears.join().unwrap();
}

/// What somebody says over a stream of their own is what it was, on a slow line too: nobody could hear an answer there.
#[test]
fn neutral_who_does_not_listen_is_not_asked_to() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    speaks.crossing = Crossing::new(SLOW.0, SLOW.1);

    speaks.say("photo", &vec![7; 100_000]).unwrap();

    let written = speaks.stream.into_inner();
    let mut hears = end(2, Cursor::new(written));
    assert_eq!(hears.hear("photo").unwrap().len(), 100_000);
}

/// Nobody answers: their program is at work, or the line is dead. A word that the system has room for has left all the same,
/// after the patience, and those that follow do not wait each for as long.
#[test]
fn breaking_a_word_without_an_answer_leaves_all_the_same() {
    let (mut ours, mut theirs) = slow_call();
    let started = Instant::now();

    let photo = vec![7; 20_000];

    assert_eq!(ours.say("photo", &photo), Ok(()));

    let took = started.elapsed();
    let most = PATIENCE + Duration::from_secs(2);
    assert!(took >= PATIENCE && took < most, "{took:?}");
    let more = Instant::now();
    for _ in 0..20 {
        ours.stream.allow(Limit::Patience(PATIENCE));
        assert_eq!(ours.say("more", b""), Ok(()));
    }
    assert!(more.elapsed() < most, "{:?}", more.elapsed());
    assert_eq!(theirs.hear("photo").unwrap(), photo);
}

/// The system takes our word slowly. The time for an answer runs from the question on, and not from the end of the word: the other end has counted it
/// so, and may be waiting for our next word meanwhile.
#[test]
fn derived_the_time_of_an_answer_counts_from_the_question() {
    let takes_it_slowly: fn(&mut Line<TimedStream>) -> io::Result<()> = |line| {
        sleep(PATIENCE * 2 / 5);
        line.send_and_listen()
    };
    let ((said, took), ()) = by_their_own_clock(
        |mut ours| {
            ours.ways.as_mut().unwrap().send = takes_it_slowly;
            let started = Instant::now();
            (ours.say("photo", &[7; 5_000]), started.elapsed())
        },
        |theirs| {
            sleep(ANSWER);
            drop(theirs);
        },
    );
    assert_eq!((said, took), (Ok(()), listened_for(PATIENCE)));
}

/// Their program is at work and says so, on a line that looks fast, or that was fast a while ago. A long word that the system has room for is
/// not kept back until that work ends.
#[test]
fn neutral_somebody_at_work_does_not_hold_a_long_word() {
    let looks_fast = Crossing::new(1_225, Duration::from_millis(3));
    for crossing in [looks_fast, Crossing::of_a_fast_line_to_check()] {
        let (mut ours, mut theirs) = call();
        ours.crossing = crossing;
        ours.stream.allow(Limit::Patience(ANSWER));
        let works = thread::spawn(move || {
            let ends = Instant::now() + 2 * ANSWER;
            while Instant::now() < ends && theirs.still_here().is_ok() {
                thread::sleep(PATIENCE / 4);
            }
        });
        let started = Instant::now();

        assert_eq!(ours.say("photo", &vec![7; 300_000]), Ok(()));

        assert!(started.elapsed() < ANSWER / 2, "{:?}", started.elapsed());
        drop(ours);
        works.join().unwrap();
    }
}

/// This computer stands still for longer than we listen, as a loaded one or one that sleeps does, and the answer comes
/// meanwhile. It is counted: whoever left without it would cut the line of somebody who answered in time.
#[test]
fn passing_an_answer_that_came_while_this_computer_stood_still_counts() {
    let (mut ours, mut theirs) = slow_call();
    let stands_still: fn(&mut Line<TimedStream>, Duration) -> io::Result<()> = |_, time| {
        thread::sleep(time + PATIENCE / 4);
        Err(ErrorKind::TimedOut.into())
    };
    ours.ways.as_mut().unwrap().wait = stands_still;
    ours.say("photo", &[7; 900]).unwrap();
    ours.ask(ours.sealed_bytes, 900, PATIENCE).unwrap();
    ours.answer(); // the question leaves
    let hears = thread::spawn(move || {
        theirs.hear("photo").unwrap();
        assert_eq!(theirs.hear_any(), Err(CallError::Cut));
    });

    assert_eq!(ours.waits_until_it_came(ours.asked_until), Ok(true));

    drop(ours);
    hears.join().unwrap();
}

/// The question left behind much that was on its way, and its answer comes long after the patience: it is waited for.
#[test]
fn passing_the_first_answer_has_the_time_of_what_left_before_the_question() {
    let (has_come, ()) = by_their_own_clock(
        |mut ours| {
            ours.say("photo", &[7; 900]).unwrap();
            ours.crossing = Crossing::new(900, PATIENCE);
            ours.ask(ours.sealed_bytes, 900, PATIENCE).unwrap();
            assert_eq!(ours.leaves_behind, PATIENCE);
            ours.waits_until_it_came(ours.asked_until)
        },
        |mut theirs| {
            sleep(PATIENCE * 7 / 5);
            let all = u64::MAX.to_le_bytes();
            theirs.say_as(Kind::Comes, "", &all).unwrap();
            sleep(ANSWER);
        },
    );
    assert_eq!(has_come, Ok(true));
}

/// Most of the long word has come, and they have said so: a short one behind it is behind the end of it alone.
#[test]
fn neutral_what_has_come_is_not_asked_about_again() {
    let (mut ours, mut theirs) = slow_call();
    let hears = thread::spawn(move || {
        [(); 2].map(|()| {
            let messages = messages_until_a_word(&mut theirs);
            kinds_of(&messages)
        })
    });

    ours.say("photo", &[7; 3_500]).unwrap();
    ours.crossing = Crossing::new(400, PATIENCE / 10); // the end of it may be on its way, and not the whole of it
    ours.say("seen", &[7; 100]).unwrap();

    let [photo, seen] = hears.join().unwrap();
    assert_eq!(photo.len(), 3, "{photo:?}");
    assert_eq!(seen, [Kind::Said as u8]);
}

/// Their line answers until a time. What it says at that time, or after, comes behind the last answer: nobody waits for another one.
#[test]
fn breaking_what_is_said_after_the_last_answer_ends_the_wait() {
    let (mut ours, _theirs) = slow_call();
    let a_moment = Duration::from_millis(1);
    ours.answered_by = PATIENCE + a_moment;
    for (they_said_at, is_waited_for) in [
        (PATIENCE, true),
        (PATIENCE + a_moment, false),
        (PATIENCE + 2 * a_moment, false),
    ] {
        ours.they_said_at = they_said_at;
        assert_eq!(ours.may_be_answered(), is_waited_for, "{they_said_at:?}");
    }
}

/// They say that it comes, one byte after the other: whoever takes our time on purpose gets no more than what we give.
#[test]
fn breaking_who_takes_our_bytes_one_by_one_does_not_hold_us() {
    let (mut ours, mut theirs) = slow_call();
    ours.stream.allow(Limit::InAll(PATIENCE));
    let drips = thread::spawn(move || {
        let mut came = 0_u64;
        while theirs.say_as(Kind::Comes, "", &came.to_le_bytes()) == Ok(()) {
            thread::sleep(PATIENCE / 20);
            came += 1;
        }
    });
    let started = Instant::now();

    assert_eq!(ours.say("photo", &[7; 5_000]), Err(CallError::Silence));

    let took = started.elapsed();
    assert!(took < PATIENCE + Duration::from_secs(2), "{took:?}");
    drop(ours);
    drips.join().unwrap();
}

/// They take nothing: once the line is full, it is left in the time that was promised.
#[test]
fn breaking_who_takes_nothing_is_left_after_the_patience() {
    let (mut ours, _theirs) = call();
    let much = vec![7; MOST_BYTES];
    for _ in 0..MESSAGES_THAT_FILL_A_LINE {
        ours.stream.allow(Limit::Patience(PATIENCE));
        let started = Instant::now();

        let outcome = ours.say("much", &much);

        let took = started.elapsed();
        assert!(took < PATIENCE + Duration::from_secs(2), "{took:?}");
        if outcome != Ok(()) {
            assert_eq!(outcome, Err(CallError::Silence));
            assert!(took >= PATIENCE, "{took:?}");
            return;
        }
    }
    panic!("no line holds that much");
}

/// The end of what was said crosses a slow line for a while. The time of a goodbye counts from when it has come.
#[test]
fn derived_a_goodbye_waits_for_what_is_on_its_way() {
    let ([first, second], end) = by_their_own_clock(
        |mut ours| {
            ours.say("photo", &[7; 900]).unwrap();
            [(); 2].map(|()| {
                let begins = Instant::now();
                let has_left = ours.waits_for_what_has_left();
                (has_left, begins.elapsed())
            })
        },
        |mut theirs| {
            sleep(PATIENCE / 4);
            theirs.hear("photo").unwrap();
            theirs.hear_any()
        },
    );
    assert_eq!(first.0, Ok(()));
    assert!(first.1 >= PATIENCE / 4, "{:?}", first.1);
    assert_eq!(second, (Ok(()), Duration::ZERO), "nothing is left");
    assert_eq!(end, Err(CallError::Cut));
}

/// They are in the middle of a long word too, and can say nothing else: its bytes show that the line works.
#[test]
fn passing_two_long_words_that_cross_each_other_wait_for_each_other() {
    let (mut ours, mut theirs) = call();
    let mut long_word = end(2, Cursor::new(Vec::new()));
    long_word.say("much", &vec![9; MOST_BYTES]).unwrap();
    let long_word = long_word.stream.into_inner();
    let speaks_slowly = thread::spawn(move || {
        let (slow, rest) = long_word.split_at(200_000);
        for piece in slow.chunks(10_000) {
            theirs.stream.write_all(piece).unwrap();
            thread::sleep(PATIENCE / 4);
        }
        theirs.stream.write_all(rest).unwrap();
        theirs.say_ended = Some(CallError::Silence); // it has said its word by another way
        for _ in 0..MESSAGES_THAT_FILL_A_LINE {
            theirs.hear("much").unwrap();
        }
    });
    let much = vec![7; MOST_BYTES];
    for _ in 0..MESSAGES_THAT_FILL_A_LINE {
        ours.crossing = Crossing::of_a_fast_line(); // the system alone holds us here
        ours.stream.allow(Limit::Patience(PATIENCE));
        assert_eq!(ours.say("much", &much), Ok(()));
    }
    speaks_slowly.join().unwrap();
}

/// Both ask, each behind two of its longest words: the answer of one leaves while it waits for that of the other.
#[test]
fn neutral_two_who_wait_for_an_answer_do_not_wait_for_each_other() {
    let ends = slow_call_of_two();
    let waits = ends.map(|mut line| {
        thread::spawn(move || {
            line.stream.allow(Limit::Patience(ANSWER));
            for _ in 0..2 {
                line.say_as(Kind::Said, "much", &vec![9; MOST_BYTES / 4])
                    .unwrap();
            }
            let started = Instant::now();
            line.ask(line.sealed_bytes, 0, ANSWER).unwrap();
            assert_eq!(line.waits_until_it_came(line.asked_until), Ok(true));
            assert!(started.elapsed() < ANSWER / 2);
            line.say_as(Kind::Said, "end", b"").unwrap();
            for _ in 0..2 {
                assert_eq!(line.hear("much").unwrap().len(), MOST_BYTES / 4);
            }
            line.hear("end").unwrap();
        })
    });
    for end in waits {
        end.join().unwrap();
    }
}

/// They speak while we do. Each word is heard after, once, in its order, and what the lines say between them is no word.
#[test]
fn inverse_words_that_came_while_we_spoke_are_heard_in_their_order() {
    let (mut ours, mut theirs) = call();
    ours.stream.allow(Limit::Patience(ANSWER));
    theirs.say("one", b"1").unwrap();
    theirs.say_as(Kind::Piece, "", b"2 and").unwrap();
    theirs.say("two", b" a half").unwrap();
    ours.stream.wait_for_a_word(ANSWER).unwrap();
    thread::sleep(PATIENCE / 4);

    ours.take_in_what_came();
    theirs.say("three", b"3").unwrap();

    for (word, bytes) in [
        ("one", &b"1"[..]),
        ("two", b"2 and a half"),
        ("three", b"3"),
    ] {
        assert_eq!(ours.hear(word).unwrap(), bytes);
    }
    assert_eq!(ours.waiting.bytes, 0);
}

/// Asks how much has come until this much has, and listens for this time.
fn asks_for<Stream: Read + Write>(line: &mut Line<Stream>, until: u64, time: Duration) {
    let question = Question::to_bytes(until, time, line.their_clock.shows_in(time / 2));
    line.say_as(Kind::Asks, "", &question).unwrap();
}

/// What an end has written over a stream of the memory after it has heard this, `waited` later.
fn written_after(says: impl Fn(&mut Line<Cursor<Vec<u8>>>), waited: Duration) -> Vec<Message> {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    says(&mut speaks);
    let said = speaks.stream.into_inner();
    let mut hears = end(2, Apart::new(said));
    thread::sleep(waited);
    while hears.next_heard().is_ok() {}
    let mut reads = end(1, Cursor::new(hears.stream.written));
    let mut messages = Vec::new();
    while let Ok(message) = reads.next_message() {
        messages.push(message);
    }
    messages
}

/// The one who asks waits: it is answered at once, with all that has come.
#[test]
fn derived_a_question_is_answered_with_what_has_come() {
    let says = |line: &mut Line<_>| {
        line.say("one", b"1").unwrap();
        asks_for(line, 1, ANSWER);
        line.say("two", &vec![2; 20_000]).unwrap();
        asks_for(line, line.sealed_bytes, ANSWER);
    };
    let answers = written_after(says, Duration::ZERO);
    assert_eq!(kinds_of(&answers), [Kind::Comes as u8; 2]);
    let came = |answer: &Message| u64::from_le_bytes(answer.bytes[..].try_into().unwrap());
    let until_the_first = line_bytes(4) + line_bytes(Question::BYTES);
    assert!(came(&answers[0]) >= until_the_first);
    let after_it = line_bytes(20_003) + line_bytes(Question::BYTES);
    assert_eq!(came(&answers[1]), until_the_first + after_it);
}

/// The next message takes several times their patience to come, and they learn all the time that it does: more than at the
/// beginning and at the end.
#[test]
fn passing_who_speaks_learns_that_a_long_message_comes() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    let photo_bytes = 20 * AHEAD_BYTES;
    asks_for(&mut speaks, line_bytes(photo_bytes), 2 * PATIENCE);
    speaks.say("photo", &vec![7; photo_bytes]).unwrap();
    let mut stream = Apart::new(speaks.stream.into_inner());
    stream.pause = PATIENCE / 5;
    let mut hears = end(2, stream);

    hears.hear("photo").unwrap();

    let mut reads = end(1, Cursor::new(hears.stream.written));
    let answers = std::iter::from_fn(|| reads.next_message().ok());
    let came = answers.map(|answer| u64::from_le_bytes(answer.bytes[..].try_into().unwrap()));
    let came: Vec<_> = came.collect();
    assert!(came.is_sorted() && came.len() > 3, "{came:?}");
}

/// Whoever comes to it late says nothing: the other end may have left, and its system would throw away what it had said.
#[test]
fn breaking_a_question_that_comes_late_is_not_answered() {
    let says = |line: &mut Line<_>| {
        line.say("photo", &vec![7; MOST_BYTES]).unwrap();
        asks_for(line, line.sealed_bytes, PATIENCE);
        line.say("last", b"").unwrap();
    };
    assert_eq!(kinds_of(&written_after(says, PATIENCE)), [0; 0]);
}

/// The answer to a question says that all has come, up to the next question too. Whoever asked goes on, and may leave: that next
/// question, read after, is not answered.
#[test]
fn breaking_a_question_that_has_its_answer_is_not_answered_again() {
    let says = |line: &mut Line<_>| {
        asks_for(line, 1, ANSWER);
        asks_for(line, line.sealed_bytes, ANSWER);
        line.say("last", b"").unwrap();
    };
    let answers = written_after(says, Duration::ZERO);
    assert_eq!(kinds_of(&answers), [Kind::Comes as u8]);
}

/// Our program has said its last word, and theirs is in the middle of a long one: it learns all the same that it comes.
#[test]
fn inverse_a_question_is_answered_after_our_goodbye_too() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    asks_for(&mut speaks, 1, ANSWER);
    speaks.say("photo", b"").unwrap();
    speaks.say_as(Kind::Goodbye, "", &[0; 8]).unwrap();
    let mut hears = end(2, Apart::new(speaks.stream.into_inner()));

    hears.say_goodbye().unwrap();

    let mut reads = end(1, Cursor::new(hears.stream.written));
    let said = [(); 2].map(|()| reads.next_message().unwrap().kind as u8);
    assert_eq!(said, [Kind::Goodbye as u8, Kind::Comes as u8]);
}

/// Only the last question counts. The first one wanted to know until all has come; the second one is content with what has.
#[test]
fn derived_a_question_takes_the_place_of_the_one_before() {
    let answers_to = |questions: &[u64]| {
        let mut speaks = end(1, Cursor::new(Vec::new()));
        for until in questions {
            asks_for(&mut speaks, *until, 2 * PATIENCE);
        }
        speaks.say("photo", &vec![7; 20 * AHEAD_BYTES]).unwrap();
        let mut stream = Apart::new(speaks.stream.into_inner());
        stream.pause = PATIENCE / 10;
        let mut hears = end(2, stream);
        hears.hear("photo").unwrap();
        let mut reads = end(1, Cursor::new(hears.stream.written));
        std::iter::from_fn(|| reads.next_message().ok()).count()
    };
    assert!(answers_to(&[u64::MAX]) > 2);
    assert_eq!(answers_to(&[u64::MAX, 1]), 1);
}

/// Nothing is written to somebody who asks nothing, however long what they say is.
#[test]
fn neutral_who_asks_nothing_is_told_nothing() {
    let says = |line: &mut Line<_>| {
        for _ in 0..3 {
            line.say_as(Kind::Piece, "", &vec![7; MOST_BYTES / 2])
                .unwrap();
            line.say("photo", &vec![7; MOST_BYTES / 2]).unwrap();
        }
    };
    assert_eq!(kinds_of(&written_after(says, Duration::ZERO)), [0; 0]);
}

/// Pieces without end, a question that is none, an answer that is none: whoever says this does not follow the protocol.
#[test]
fn breaking_what_two_lines_do_not_say_to_each_other_ends_the_call() {
    let half = vec![7; MOST_BYTES / 2 + 1];
    for messages in [
        vec![(Kind::Piece, &half[..]), (Kind::Piece, &half)],
        vec![(Kind::Piece, &half), (Kind::Said, &half)],
        vec![(Kind::Piece, &b""[..])],
        vec![(Kind::Asks, b"what")],
        vec![(Kind::Asks, &[1; 25])],
        vec![(Kind::Comes, &[1; 7])],
    ] {
        let mut speaks = end(1, Cursor::new(Vec::new()));
        let first_kind = messages[0].0 as u8;
        for (kind, bytes) in messages {
            speaks.say_as(kind, "", bytes).unwrap();
        }
        let mut hears = end(2, Cursor::new(speaks.stream.into_inner()));
        let end = std::iter::repeat_with(|| hears.next_heard()).find_map(Result::err);
        assert_eq!(end, Some(CallError::Changed), "{first_kind}");
        assert_eq!(hears.say("word", b""), Err(CallError::Changed));
    }
}

/// Words of two letters, each in two pieces, come while we speak: they hold what they are, and not the room of the longest word
/// each. What is kept for our program has a limit, and it is in bytes of the memory.
#[test]
fn breaking_short_words_in_pieces_do_not_hold_the_room_of_long_ones() {
    const WORDS: usize = 200;
    let (mut ours, mut theirs) = call();
    ours.stream.allow(Limit::Patience(ANSWER));
    for _ in 0..WORDS {
        theirs.say_as(Kind::Piece, "", b"o").unwrap();
        theirs.say("w", b"k").unwrap();
    }
    while ours.waiting.messages.len() < WORDS {
        ours.wait_and_listen(ANSWER).unwrap();
    }

    let held = ours.waiting.messages.iter();
    let held: usize = held.map(|message| message.bytes.capacity()).sum();
    assert!(held <= ours.waiting.bytes, "{held} bytes for {WORDS} words");
    for _ in 0..WORDS {
        assert_eq!(ours.hear("w").unwrap(), b"ok");
    }
}

/// More of the longest words than what our line keeps, said at once by the other end.
const MORE_THAN_WE_KEEP: usize = 6;

fn says_more_than_we_keep(theirs: &mut Line<TimedStream>) {
    for _ in 0..MORE_THAN_WE_KEEP {
        theirs.say("much", &vec![7; MOST_BYTES]).unwrap();
    }
}

/// The answer that we ask for comes behind their words, and our line reads no more of them before our program has heard one: it is no use to wait for it,
/// nor to ask when they are there already. The line is not taken for a slower one, and nothing is lost.
#[test]
fn passing_who_has_much_to_hear_speaks_all_the_same() {
    let (piece, asks, said) = (Kind::Piece as u8, Kind::Asks as u8, Kind::Said as u8);
    let there_when_we_speak = (PATIENCE / 2, vec![said]);
    let come_meanwhile = (Duration::ZERO, vec![asks, piece, said]);
    for (we_speak_after, expected) in [there_when_we_speak, come_meanwhile] {
        let (took, kinds) = by_their_own_clock(
            |mut ours| {
                sleep(we_speak_after);
                ours.looks_ahead();
                let (begins, spare) = (Instant::now(), ours.crossing.time_to_spare(PATIENCE));
                ours.say("photo", &[7; 3_500]).unwrap();
                let took = begins.elapsed();
                assert_eq!(ours.crossing.time_to_spare(PATIENCE), spare);
                assert!(
                    ours.unsettled_bytes() > 3_500,
                    "nobody has said that it came"
                );
                for _ in 0..MORE_THAN_WE_KEEP {
                    assert_eq!(ours.hear("much").unwrap().len(), MOST_BYTES);
                }
                took
            },
            |mut theirs| {
                says_more_than_we_keep(&mut theirs);
                kinds_of(&messages_until_a_word(&mut theirs))
            },
        );
        assert!(took < PATIENCE / 2, "{took:?}");
        assert_eq!(kinds, expected);
    }
}

/// Whoever hangs up hears no more words. Those that the line keeps since it said a long one, and those that come after a short one, do not hide the answers
/// behind them.
#[test]
fn inverse_who_has_much_to_hear_hangs_up_all_the_same() {
    for photo_bytes in [3_500, 700] {
        let ((outcome, took), end) = by_their_own_clock(
            |ours| {
                let mut ours = KnownPeer::new(ours);
                ours.set_patience(PATIENCE);
                ours.say("photo", &vec![7; photo_bytes]).unwrap();
                let begins = Instant::now();
                (ours.hang_up(), begins.elapsed())
            },
            |mut theirs| {
                says_more_than_we_keep(&mut theirs);
                assert_eq!(theirs.hear("photo").unwrap().len(), photo_bytes);
                theirs.hear("nothing")
            },
        );
        assert_eq!(outcome, Ok(()), "{photo_bytes}");
        assert!(took < PATIENCE / 2, "{photo_bytes}: {took:?}");
        assert_eq!(end, Err(CallError::HungUp));
    }
}

/// They ask all the time and read no answer: one waits for the line to have room, and no more. A word that asks nothing comes at
/// the end.
#[test]
fn breaking_who_asks_and_reads_nothing_fills_no_memory() {
    const QUESTIONS: usize = 1_000;
    let mut speaks = end(1, Cursor::new(Vec::new()));
    for _ in 0..QUESTIONS {
        asks_for(&mut speaks, u64::MAX, ANSWER);
    }
    speaks.say("photo", b"").unwrap();
    let mut stream = Apart::new(speaks.stream.into_inner());
    stream.room = 0;
    let mut hears = end(2, stream);

    hears.hear("photo").unwrap();

    let an_answer = usize::try_from(line_bytes(8)).unwrap();
    assert!(hears.unsent.len() <= an_answer, "{}", hears.unsent.len());
}

/// The messages of `written`, each with its length.
fn frames(written: &[u8]) -> Vec<Vec<u8>> {
    let (mut frames, mut rest) = (Vec::new(), written);
    while let Some((length, _)) = rest.split_first_chunk() {
        let length = LENGTH_BYTES + usize::try_from(u32::from_le_bytes(*length)).unwrap();
        let (frame, after) = rest.split_at(length);
        frames.push(frame.to_vec());
        rest = after;
    }
    frames
}

/// Somebody who holds the line takes away a question, a piece or an answer, says it twice, or changes the order of two: the end that
/// hears knows it at once, whichever it is.
#[test]
fn breaking_what_two_lines_say_to_each_other_cannot_be_taken_away_nor_said_again() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    asks_for(&mut speaks, 1, ANSWER);
    speaks.say_as(Kind::Piece, "", b"open").unwrap();
    speaks.say_as(Kind::Comes, "", &[0; 8]).unwrap();
    asks_for(&mut speaks, 1, ANSWER);
    speaks.say("order", b" the door").unwrap();
    speaks.say("end", b"").unwrap();
    let said = frames(speaks.stream.get_ref());
    let heard = |came: Vec<Vec<u8>>| {
        let mut hears = end(2, Cursor::new(came.concat()));
        let mut words = 0;
        loop {
            match hears.next_heard() {
                Ok(Heard::Word(..)) => words += 1,
                Ok(Heard::StillHere) => {}
                Err(reason) => return (words, reason),
            }
        }
    };

    assert_eq!(heard(said.clone()), (2, CallError::Cut), "as it was said");
    for place in 0..said.len() - 1 {
        let [mut without, mut twice, mut swapped] = [(); 3].map(|()| said.clone());
        without.remove(place);
        twice.insert(place, said[place].clone());
        swapped.swap(place, place + 1);
        let words_before = usize::from(place > 4);
        for (name, came) in [("without", without), ("twice", twice), ("swapped", swapped)] {
            let words = if name == "twice" && place == 4 {
                1
            } else {
                words_before
            };
            assert_eq!(heard(came), (words, CallError::Changed), "{name} {place}");
        }
    }
}

/// Every message has its number, those between the two lines too: the keys of both ends change together, however few words there are.
#[test]
fn derived_questions_and_answers_count_for_the_keys_as_words_do() {
    const QUESTIONS: usize = 1_100;
    let mut speaks = end(1, Cursor::new(Vec::new()));
    for number in 0..QUESTIONS {
        asks_for(&mut speaks, u64::MAX, Duration::from_millis(1));
        speaks.say("count", &number.to_le_bytes()).unwrap();
    }
    let clock = speaks.clock;
    let mut hears = end(2, Apart::new(speaks.stream.into_inner()));
    hears.clock = clock;
    for number in 0..QUESTIONS {
        assert_eq!(hears.hear("count").unwrap(), number.to_le_bytes());
    }

    hears.say("seen", b"").unwrap();

    let mut reads = end(1, Cursor::new(hears.stream.written));
    reads.hear("seen").unwrap();
}

/// The line falls in the middle of a word, and the program goes on holding it: the pieces that came are not kept until it lets go.
#[test]
fn breaking_the_pieces_of_a_word_that_never_ends_are_not_kept() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    speaks.say_as(Kind::Piece, "", &[7; 5_000]).unwrap();
    let mut hears = end(2, Cursor::new(speaks.stream.into_inner()));

    assert_eq!(hears.hear("photo"), Err(CallError::Cut));

    assert_eq!(hears.pieces.capacity(), 0);
}

/// A word is as old as its first piece: the last one may leave an hour after.
#[test]
fn derived_a_word_in_pieces_is_as_old_as_the_first_one() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    speaks.say_as(Kind::Piece, "", b"open").unwrap();
    thread::sleep(PATIENCE);
    speaks.say("order", b" the door").unwrap();
    let clock = speaks.clock;
    let mut hears = end(2, Cursor::new(speaks.stream.into_inner()));
    hears.clock = clock;

    assert_eq!(hears.hear("order").unwrap(), b"open the door");

    assert!(hears.said_ago() >= PATIENCE, "{:?}", hears.said_ago());
}

/// The word after it is younger, in pieces too.
#[test]
fn derived_the_age_of_a_word_does_not_go_to_the_next_one() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    let begun = Instant::now();
    speaks.say_as(Kind::Piece, "", b"open").unwrap();
    speaks.say("order", b" the door").unwrap();
    thread::sleep(PATIENCE);
    speaks.say_as(Kind::Piece, "", b"close").unwrap();
    speaks.say("order", b" it").unwrap();
    let clock = speaks.clock;
    let mut hears = end(2, Cursor::new(speaks.stream.into_inner()));
    hears.clock = clock;

    hears.hear("order").unwrap();
    assert_eq!(hears.hear("order").unwrap(), b"close it");

    let age = hears.said_ago();
    assert!(age + PATIENCE / 2 < begun.elapsed(), "{age:?}");
}

/// This computer slept with the question unread: the time of the sleep counts, and whoever asked may have left.
#[test]
fn breaking_a_question_from_before_a_sleep_is_not_answered() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    asks_for(&mut speaks, 1, ANSWER);
    let mut hears = end(2, Apart::new(speaks.stream.into_inner()));
    hears.clock.we_count_from = Moment::before_a_sleep_of(2 * ANSWER);

    assert_eq!(hears.hear("word"), Err(CallError::Cut));

    assert_eq!(hears.stream.written, [0; 0]);
}

/// The one who calls cannot know when the clock of the other end began, until the first message says so.
#[test]
fn derived_their_clock_begins_with_the_welcome() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    speaks.welcome().unwrap();
    let mut hears = end(2, Cursor::new(speaks.stream.into_inner()));
    hears.their_clock.hears(ANSWER);

    hears.wait_for_the_welcome().unwrap();

    assert!(hears.their_clock.shows_in(Duration::ZERO) < ANSWER / 2);
}

/// The line has room for a part of an answer alone. The rest leaves before the next word, and the hearing goes on meanwhile.
#[test]
fn derived_an_answer_that_was_cut_leaves_whole_before_the_next_word() {
    let mut speaks = end(1, Cursor::new(Vec::new()));
    asks_for(&mut speaks, 1, ANSWER);
    speaks.say("photo", &[7; 5_000]).unwrap();
    let mut stream = Apart::new(speaks.stream.into_inner());
    stream.room = 10;
    let mut hears = end(2, stream);
    hears.hear("photo").unwrap();
    assert_eq!(hears.stream.written.len(), 10);
    hears.stream.room = usize::MAX;

    hears.say("seen", b"").unwrap();

    let mut reads = end(1, Cursor::new(hears.stream.written));
    let kinds =
        [reads.next_message(), reads.next_message()].map(|message| message.unwrap().kind as u8);
    assert_eq!(kinds, [Kind::Comes as u8, Kind::Said as u8]);
}

/// A stream that gives what it was made with, and keeps what is written to it apart, up to `room`.
struct Apart {
    gives: Cursor<Vec<u8>>,
    written: Vec<u8>,
    room: usize,
    /// What it gives at once, and how long it waits before.
    piece_bytes: usize,
    pause: Duration,
}

impl Apart {
    fn new(gives: Vec<u8>) -> Self {
        Self {
            gives: Cursor::new(gives),
            written: Vec::new(),
            room: usize::MAX,
            piece_bytes: AHEAD_BYTES,
            pause: Duration::ZERO,
        }
    }
}

impl Read for Apart {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        thread::sleep(self.pause);
        let count = room.len().min(self.piece_bytes);
        self.gives.read(&mut room[..count])
    }
}

impl Write for Apart {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(self.room - self.written.len());
        if count == 0 {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.written.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[path = "liars_tests.rs"]
mod liars;

#[path = "hours_tests.rs"]
mod hours;
