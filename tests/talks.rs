// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Two programs that talk at random, both at once, over lines of all kinds. Each word is heard once, whole and in its order, and
//! nobody who hears, or who works for a while before, is taken for gone.

mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_private_line::{CallError, KnownPeer, MOST_BYTES};

use support::{House, open_port};

const PATIENCE: Duration = Duration::from_secs(2);
/// A program that works for more than half of the patience says nothing of what comes: these work for less.
const LONGEST_WORK: Duration = Duration::from_millis(500);
const TURNS: usize = 2;
const MOST_WORDS_IN_A_TURN: usize = 3;
/// The longest word takes this many times the patience to cross the line.
const PATIENCES_OF_A_LONG_WORD: usize = 3;
const BYTES_A_SECOND: [usize; 5] = [8_000, 30_000, 120_000, 1_000_000, 8_000_000];
const TRIPS_MS: [u64; 3] = [0, 100, 600];

/// The same numbers each time: a talk that goes wrong does so again.
struct Chance(u64);

impl Chance {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 8).unwrap() % limit
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }
}

/// How many bytes each word has that the two say in one turn. Both say theirs, then hear those of the other.
type Turn = [Vec<usize>; 2];

#[derive(Debug)]
struct Talk {
    number: u64,
    bytes_a_second: usize,
    trip: Duration,
    turns: Vec<Turn>,
}

impl Talk {
    fn at_random(number: u64) -> Self {
        let mut chance = Chance(number * 7_919 + 1);
        for _ in 0..8 {
            chance.below(2); // the first ones are hardly at random
        }
        let bytes_a_second = chance.one_of(&BYTES_A_SECOND);
        let trip = Duration::from_millis(chance.one_of(&TRIPS_MS));
        let in_a_patience = bytes_a_second * usize::try_from(PATIENCE.as_secs()).unwrap();
        let longest = (in_a_patience * PATIENCES_OF_A_LONG_WORD).min(MOST_BYTES);
        let mut words = || -> Vec<usize> {
            let count = chance.below(MOST_WORDS_IN_A_TURN + 1);
            let mut length = |_| {
                let limit = chance.one_of(&[longest, longest / 8, 40]);
                chance.below(limit) + 1
            };
            (0..count).map(&mut length).collect()
        };
        Self {
            number,
            bytes_a_second,
            trip,
            turns: (0..TURNS).map(|_| [words(), words()]).collect(),
        }
    }

    /// What went wrong at each end.
    fn takes_place(&self) -> [Result<(), String>; 2] {
        let house = House::new();
        let (address, comes) = house.answers_one();
        let line = line_to(address, self.bytes_a_second, self.trip);
        let mut peers = [
            house.call(line, "ana").unwrap(),
            comes.join().unwrap().unwrap(),
        ];
        for peer in &mut peers {
            peer.set_patience(PATIENCE);
        }
        let [ana, server] = peers;
        thread::scope(|scope| {
            let hers = scope.spawn(|| self.is_held_by(0, ana));
            let theirs = self.is_held_by(1, server);
            [hers.join().unwrap(), theirs]
        })
    }

    fn is_held_by(&self, side: usize, mut peer: KnownPeer) -> Result<(), String> {
        let mut chance = Chance(self.number * 104_729 + u64::try_from(side).unwrap() + 1);
        for (number, turn) in self.turns.iter().enumerate() {
            let named = |what: &str, bytes: usize, error: CallError| {
                format!("turn {number}, {what} {bytes} bytes: {error:?}")
            };
            for (place, bytes) in turn[side].iter().enumerate() {
                peer.say("word", &word(side, place, *bytes))
                    .map_err(|error| named("says", *bytes, error))?;
            }
            if chance.below(2) == 0 {
                thread::sleep(LONGEST_WORK * u32::try_from(chance.below(5)).unwrap() / 4);
            }
            for (place, bytes) in turn[1 - side].iter().enumerate() {
                let heard = peer
                    .hear("word")
                    .map_err(|error| named("hears", *bytes, error))?;
                assert!(heard == word(1 - side, place, *bytes), "{self:?}");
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
}

/// Bytes that no other word has.
fn word(side: usize, place: usize, length: usize) -> Vec<u8> {
    let first = side * 64 + place * 16;
    (first..first + length)
        .map(|value| (value % 251).to_le_bytes()[0])
        .collect()
}

/// Passes on what comes, so many bytes a second each way, and each of them half a trip after it left.
fn line_to(server: SocketAddr, bytes_a_second: usize, trip: Duration) -> SocketAddr {
    const PACKETS_A_SECOND: usize = 25;
    let (listener, address) = open_port();
    let pass_on = move |mut source: TcpStream, mut target: TcpStream| {
        let (leaves, arrives) = channel::<(Instant, Vec<u8>)>();
        let far_end = thread::spawn(move || {
            for (moment, bytes) in arrives {
                thread::sleep(moment.saturating_duration_since(Instant::now()));
                if target.write_all(&bytes).is_err() {
                    return;
                }
            }
            target.shutdown(Shutdown::Write).ok();
        });
        let mut packet = vec![0; bytes_a_second / PACKETS_A_SECOND];
        while let Ok(count @ 1..) = source.read(&mut packet) {
            let crosses_in = Duration::from_secs(1) * u32::try_from(count).unwrap()
                / u32::try_from(bytes_a_second).unwrap();
            thread::sleep(crosses_in);
            let arrival = Instant::now() + trip / 2;
            if leaves.send((arrival, packet[..count].to_vec())).is_err() {
                break;
            }
        }
        drop(leaves);
        far_end.join().unwrap();
    };
    thread::spawn(move || {
        let (caller, _) = listener.accept().unwrap();
        let server = TcpStream::connect(server).unwrap();
        let (to_caller, to_server) = (caller.try_clone().unwrap(), server.try_clone().unwrap());
        thread::spawn(move || pass_on(server, to_caller));
        pass_on(caller, to_server);
    });
    address
}

/// All of them at once. Gives each that goes wrong, with what it takes to have it again.
fn that_go_wrong(numbers: impl IntoIterator<Item = u64>) -> Vec<String> {
    let talks: Vec<_> = numbers
        .into_iter()
        .map(|number| {
            thread::spawn(move || {
                let talk = Talk::at_random(number);
                let ends = talk.takes_place();
                (talk, ends)
            })
        })
        .collect();
    let mut wrong = Vec::new();
    for talk in talks {
        let (talk, ends) = talk.join().unwrap();
        if ends.iter().any(Result::is_err) {
            wrong.push(format!("{ends:?} in {talk:?}"));
        }
    }
    wrong
}

/// Among hundreds, those that an end of a call once took for a silence: the end of a long word was believed to have come while it
/// waited behind the rest of it, a line to be as fast as one packet, and an answer to be missing while it waited behind a word.
const ONCE_WRONG: [u64; 10] = [100, 102, 178, 298, 311, 385, 421, 424, 429, 433];

#[test]
fn passing_talks_at_random_are_heard_to_the_end() {
    let wrong = that_go_wrong((0..8).chain(ONCE_WRONG));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
#[ignore = "it takes five minutes: cargo test --test talks -- --ignored"]
fn passing_hundreds_of_talks_at_random_are_heard_to_the_end() {
    const AT_ONCE: usize = 40;
    let firsts = (100..500).step_by(AT_ONCE);
    let wrong: Vec<String> = firsts
        .flat_map(|first| that_go_wrong(first..first + 40))
        .collect();
    assert!(wrong.is_empty(), "{} went wrong: {wrong:#?}", wrong.len());
}
