// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Records a call with every secret key of it, for `tests/second_calculation.py`, which opens it in another language.

mod support;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_primitives::{Sha256, hex};
use bitcoin2050_private_line::{CallError, Caller};

use support::by_hand::{self, Answered, Answerer, HELLO, Pair, REQUEST, Seal};
use support::pipe::{End, pipe};
use support::{HOUR, House, PURPOSE, next_call, now, open_port};

/// The hello of Ana waits for its answer as long as on a slow line: 12,000 bytes would cross such a line in half of her
/// patience, and no more leave at once.
const SLOW: Duration = Duration::from_secs(2);
/// It leaves in two pieces.
static PHOTO: [u8; 30_000] = [7; 30_000];
/// Two of these are too many together.
const FILM: [u8; 8_000] = [7; 8_000];
const HER_PATIENCE: Duration = Duration::from_secs(40);
/// One message more than a key seals, and another one.
const MESSAGES: u32 = 1_026;

fn seed_of(pair: &Pair) -> Vec<u8> {
    [&pair.kem.to_seed().unwrap()[..], &pair.curve].concat()
}

/// Which pair of the day this hello shows.
fn place_of(file: &[u8], hello: &[u8]) -> u8 {
    let hash = Sha256::digest(&[&[0], &hello[9..]].concat());
    let place = file[5_847..]
        .chunks(32)
        .position(|other| other == hash)
        .unwrap();
    u8::try_from(place).unwrap()
}

/// A server by hand, once a call to it has begun: everything that was said until then, and the seals of the two ends.
struct ByHand {
    server: Answerer,
    hello: Vec<u8>,
    answered: Answered,
    request: Vec<u8>,
    hers: Seal,
    ours: Seal,
}

impl ByHand {
    fn answer(
        server: Answerer,
        cipher: u8,
        waits: Duration,
        stream: &mut (impl Read + Write),
    ) -> Self {
        let hello = by_hand::read::<HELLO>(stream);
        thread::sleep(waits);
        let answered = server.answer(cipher, &hello);
        stream.write_all(&answered.message).unwrap();
        let request = by_hand::read::<REQUEST>(stream);
        let secrets = server.secrets(&hello, &answered, &request);
        let (_, [hers, ours]) = server.who(&hello, &answered, &request, &secrets).unwrap();
        Self {
            server,
            hello,
            answered,
            request,
            hers,
            ours,
        }
    }

    /// The call as the file has it. `file` is that of the keys of the day of Ana.
    fn record(&self, house: &House, file: &[u8], said: &[u8], said_by_the_caller: &[u8]) -> String {
        let mut lines = String::from("call\n");
        for (name, value) in [
            ("purpose", PURPOSE.as_bytes()),
            ("answerer", &self.server.key),
            ("caller", &house.person("ana").key.to_bytes()),
            ("file_of_the_day", file),
            ("place", &[place_of(file, &self.hello)]),
            ("day_seed", &seed_of(&self.server.day)),
            ("new_seed", &seed_of(&self.answered.new)),
            ("hello", &self.hello),
            ("answer", &self.answered.message),
            ("request", &self.request),
            ("said_by_the_answerer", said),
            ("said_by_the_caller", said_by_the_caller),
        ] {
            writeln!(lines, "{name} {}", hex::encode(value)).unwrap();
        }
        lines
    }
}

fn server_of(house: &House) -> Answerer {
    Answerer::new(&house.secret_key("server"), PURPOSE, now() + 20 * HOUR)
}

fn file_of_the_day_of(caller: &Caller) -> Vec<u8> {
    caller.prepare().unwrap();
    std::fs::read(caller.file_of_the_day().unwrap()).unwrap()
}

/// Ana, as this crate is, calls a server by hand: all its secret keys are known. Hers are in the file of the day.
fn record(house: &House, caller: &Caller, cipher: u8) -> String {
    let (ana, mut stream) = pipe();
    let file = file_of_the_day_of(caller);
    thread::scope(|scope| {
        let by_hand_server = scope.spawn(move || {
            let mut call = ByHand::answer(server_of(house), cipher, Duration::ZERO, &mut stream);
            let welcome = call.ours.message(by_hand::WELCOME, "", b"", 0);
            stream.write_all(&welcome).unwrap();
            let said = rest_of(stream);
            call.record(house, &file, &welcome, &said)
        });
        let mut line = caller.call_on(ana, &house.server).unwrap();
        for number in 0..MESSAGES {
            line.say("count", &number.to_le_bytes()).unwrap();
        }
        drop(line);
        by_hand_server.join().unwrap()
    })
}

/// Reads a message of Ana as it comes, and keeps it: its bytes and its word, then its kind.
fn hears(stream: &mut TcpStream, hers: &mut Seal, heard: &mut Vec<u8>) -> (Vec<u8>, u8) {
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let mut sealed = vec![0; u32::from_le_bytes(length) as usize];
    stream.read_exact(&mut sealed).unwrap();
    heard.extend([&length[..], &sealed].concat());
    let mut opened = hers.open(&length, &sealed).unwrap();
    let kind = opened.pop().unwrap();
    opened.truncate(opened.len() - 9);
    (opened, kind)
}

/// A question: until how many bytes, and with which patience.
fn question(until: usize, patience_ms: u64, answered_by_ms: u64) -> Vec<u8> {
    let until = u64::try_from(until).unwrap();
    [until, patience_ms, answered_by_ms]
        .map(u64::to_le_bytes)
        .concat()
}

fn number(value: usize) -> Vec<u8> {
    u64::try_from(value).unwrap().to_le_bytes().to_vec()
}

/// The same over TCP, where the two lines say more than the words of the programs: a photo in two pieces, how much has come, and
/// the question of it. The server by hand says each of these, and Ana as her line does.
fn record_over_tcp(house: &House, cipher: u8) -> String {
    let ana = house.caller("ana");
    let file = file_of_the_day_of(&ana);
    let (listener, address) = open_port();
    thread::scope(|scope| {
        let by_hand_server = scope.spawn(move || {
            let mut stream = next_call(&listener);
            let mut call = ByHand::answer(server_of(house), cipher, SLOW, &mut stream);
            let (mut said, mut heard) = (Vec::new(), Vec::new());
            let mut says = |line: &mut TcpStream, kind, word: &str, bytes: &[u8]| {
                let message = call.ours.message(kind, word, bytes, 0);
                line.write_all(&message).unwrap();
                said.extend(message);
                said.len()
            };
            let mut hers = |line: &mut TcpStream| hears(line, &mut call.hers, &mut heard);

            says(&mut stream, by_hand::WELCOME, "", b"");
            let (asked, asks) = hers(&mut stream);
            let question_ends = by_hand::BESIDE + asked.len();
            says(&mut stream, by_hand::COMES, "", &number(question_ends));
            let (mut photo, piece) = hers(&mut stream);
            let piece_ends = question_ends + by_hand::BESIDE + photo.len();
            assert_eq!(asked[..16], question(piece_ends, 40_000, 0)[..16]);
            says(&mut stream, by_hand::COMES, "", &number(piece_ends));
            let (rest, said_whole) = hers(&mut stream);
            photo.extend(rest);
            let expected = [by_hand::ASKS, by_hand::PIECE, by_hand::SAID];
            assert_eq!([asks, piece, said_whole], expected);
            assert_eq!(photo, [&PHOTO[..], b"photo"].concat());

            let before = says(&mut stream, by_hand::SAID, "order", b"lamps");
            let asked_by = before + by_hand::BESIDE + 24;
            let last_ends = asked_by + by_hand::BESIDE + "last".len();
            let until_the_last = question(last_ends, 60_000, 60_000);
            says(&mut stream, by_hand::ASKS, "", &until_the_last);
            assert_eq!(hers(&mut stream), (number(asked_by), by_hand::COMES));
            says(&mut stream, by_hand::SAID, "last", b"");
            assert_eq!(hers(&mut stream), (number(last_ends), by_hand::COMES));
            says(&mut stream, by_hand::GOODBYE, "", &number(1));
            let (waits, kind) = hers(&mut stream);
            assert_eq!(kind, by_hand::WAITS);
            assert_eq!(waits[..16], question(1, 40_000, 0)[..16]);
            assert_eq!(waits[24..], u64::MAX.to_le_bytes());
            assert_eq!(hers(&mut stream), (number(2), by_hand::GOODBYE));
            call.record(house, &file, &said, &heard)
        });
        let mut server = ana.call(&address.to_string(), &house.server).unwrap();
        server.set_patience(HER_PATIENCE);
        server.say("photo", &PHOTO).unwrap();
        assert_eq!(server.hear("order").unwrap(), b"lamps");
        assert_eq!(server.hear("last").unwrap(), b"");
        assert_eq!(server.hang_up(), Ok(()));
        by_hand_server.join().unwrap()
    })
}

#[test]
fn derived_what_the_two_lines_say_to_each_other_is_as_described() {
    record_over_tcp(&House::new(), by_hand::AES);
}

/// A server by hand waits for Ana to hear its words, until she has said more than `ends_after`. What her line says of it, before it hangs up.
fn told_to_who_waits(ends_after: u64) -> Vec<(Vec<u8>, u8)> {
    let house = House::new();
    let (listener, address) = open_port();
    thread::scope(|scope| {
        let by_hand_server = scope.spawn(|| {
            let mut stream = next_call(&listener);
            let mut call =
                ByHand::answer(server_of(&house), by_hand::AES, Duration::ZERO, &mut stream);
            let mut heard = Vec::new();
            let welcome = call.ours.message(by_hand::WELCOME, "", b"", 0);
            stream.write_all(&welcome).unwrap();
            assert_eq!(
                hears(&mut stream, &mut call.hers, &mut heard).1,
                by_hand::SAID
            );
            let mut waits = question(1, 60_000, 60_000);
            waits.extend(ends_after.to_le_bytes());
            let mut told = Vec::new();
            for (kind, word, bytes) in [
                (by_hand::WAITS, "", &waits[..]),
                (by_hand::SAID, "last", b""),
                (by_hand::GOODBYE, "", &number(1)),
            ] {
                let message = call.ours.message(kind, word, bytes, 0);
                stream.write_all(&message).unwrap();
                if kind == by_hand::WAITS && ends_after > 0 {
                    // All at once, they would have one answer.
                    told.push(hears(&mut stream, &mut call.hers, &mut heard));
                }
            }
            loop {
                let (bytes, kind) = hears(&mut stream, &mut call.hers, &mut heard);
                if kind == by_hand::WAITS {
                    return told;
                }
                told.push((bytes, kind));
            }
        });
        let mut server = house.call(address, "ana").unwrap();
        server.say("order", b"lamps").unwrap();
        assert_eq!(server.hear("last").unwrap(), b"");
        server.hang_up().ok(); // the server by hand has left
        by_hand_server.join().unwrap()
    })
}

#[test]
fn passing_who_waits_is_told_what_was_heard() {
    let that_it_is_there = (number(0), by_hand::HEARS);
    let that_it_has_heard = (number(1), by_hand::HEARS);
    assert_eq!(told_to_who_waits(1), [that_it_is_there, that_it_has_heard]);
}

/// It has a word of ours that it had not counted: it may have left with it, and would cut the line for what we say then.
#[test]
fn breaking_who_has_a_word_to_hear_is_told_nothing() {
    assert_eq!(told_to_who_waits(0), []);
}

/// A server that Ana knows makes the line look slow, and says all the time that one byte has come. She hangs up behind a word, and is not held for longer
/// than by somebody who says nothing: what is on its way has its time to come, and so has the answer.
#[test]
fn breaking_who_says_all_the_time_that_a_byte_has_come_does_not_hold_who_hangs_up() {
    const SHORT_PATIENCE: Duration = Duration::from_secs(2);
    const LIE_LASTS: Duration = Duration::from_secs(20);
    let house = House::new();
    let (listener, address) = open_port();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut stream = next_call(&listener);
            let mut call = ByHand::answer(server_of(&house), by_hand::AES, SLOW, &mut stream);
            let welcome = call.ours.message(by_hand::WELCOME, "", b"", 0);
            stream.write_all(&welcome).unwrap();
            let begins = Instant::now();
            while begins.elapsed() < LIE_LASTS {
                let a_byte = call.ours.message(by_hand::COMES, "", &number(1), 0);
                let Ok(()) = stream.write_all(&a_byte) else {
                    break; // she has left
                };
                thread::sleep(Duration::from_millis(100));
            }
        });
        let mut server = house.call(address, "ana").unwrap();
        server.set_patience(SHORT_PATIENCE);
        server.say("film", &FILM[..900]).unwrap();
        let hangs_up = Instant::now();

        assert_eq!(server.hang_up(), Err(CallError::Silence));

        let held = hangs_up.elapsed();
        assert!(held < SHORT_PATIENCE * 3, "{held:?}");
    });
}

fn rest_of(mut stream: End<'_>) -> Vec<u8> {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    rest
}

/// `PRIVATE_LINE_RECORD=<file> cargo test --test recorded_call -- --ignored`, then `python3
/// tests/second_calculation.py <file> --write`.
#[test]
#[ignore = "it writes a file for tests/second_calculation.py"]
fn derived_a_call_is_recorded_for_the_second_calculation() {
    let file =
        std::env::var_os("PRIVATE_LINE_RECORD").expect("PRIVATE_LINE_RECORD: where to write");
    let house = House::new();
    let calls = [
        record(&house, &house.caller("ana"), by_hand::AES),
        record(
            &house,
            &house.caller("ana").with_chacha_alone(),
            by_hand::CHACHA,
        ),
        record_over_tcp(&house, by_hand::AES),
    ];
    std::fs::write(file, calls.concat()).unwrap();
}

/// The calls of `tests/data/recorded_call.txt`. Everything in it was said by this crate, but the last nine lines of
/// each call, that the program in the other language has found.
fn recorded_calls() -> Vec<HashMap<String, Vec<u8>>> {
    let mut calls = Vec::new();
    for line in include_str!("data/recorded_call.txt").lines() {
        if line == "call" {
            calls.push(HashMap::new());
            continue;
        }
        let (name, digits) = line.split_once(' ').unwrap();
        calls
            .last_mut()
            .unwrap()
            .insert(name.to_owned(), hex::decode(digits).unwrap());
    }
    calls
}

#[test]
fn derived_a_program_in_another_language_finds_the_same_keys() {
    let calls = recorded_calls();
    assert_eq!(calls.len(), 3);
    for call in calls {
        let [hello, answer, request] =
            ["hello", "answer", "request"].map(|name| call[name].as_slice());
        let one_call = Pair::of_the_day(&call["file_of_the_day"][38..70], call["place"][0]);
        let (day, new) = (
            Pair::from_seed(&call["day_seed"]),
            Pair::from_seed(&call["new_seed"]),
        );
        let (start, sealed_who) = request.split_at(by_hand::SECRETS);
        let own_point = &start[2_176..];
        let secrets = [
            one_call.opens(&answer[9..1_097]),
            new.opens(&start[..1_088]),
            day.opens(&start[1_088..2_176]),
            by_hand::shared(&one_call.curve, by_hand::point_of(&new.public())),
            by_hand::shared(&day.curve, own_point),
            by_hand::shared(&new.curve, own_point),
        ];
        for (number, secret) in secrets.iter().enumerate() {
            assert_eq!(call[&format!("secret_{}", number + 1)], secret, "{number}");
        }
        let answerer = call["answerer"].as_slice().try_into().unwrap();
        let purpose = std::str::from_utf8(&call["purpose"]).unwrap();
        let said = by_hand::said(purpose, answerer, &[hello, answer, start]);
        assert_eq!(
            call["key_who_calls"],
            by_hand::key(&secrets, &said, "who calls")
        );
        let said_after = Sha256::digest(&[&said, sealed_who].concat());
        let of_the_caller = by_hand::key(&secrets, &said_after, "from the one who calls");
        assert_eq!(call["key_from_the_caller"], of_the_caller);
        let of_the_answerer = by_hand::key(&secrets, &said_after, "from the one who answers");
        assert_eq!(call["key_from_the_answerer"], of_the_answerer);
    }
}
