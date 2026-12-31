// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a call leaves on the stack of the thread that did it, and what a secret key leaves in the memory. Linux shows the
//! memory of a program to itself, as a file: there alone, this needs no `unsafe` code.

#![cfg(target_os = "linux")]

mod support;
#[path = "../src/whole_memory.rs"]
mod whole_memory;

use std::fs;
use std::hint;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use bitcoin2050_private_line::{CallError, Door, Line, OwnKey, Person, new_key_files};
use bitcoin2050_shrincs::wipe;

use support::pipe::{End, pipe};
use support::{House, PURPOSE, new_folder};
use whole_memory::{Sought, places_of};

/// What the crate wipes after a work on keys.
const WIPED: usize = 256 * 1024;
/// The last bytes are those of the functions that are still running: they hold addresses.
const STILL_RUNNING: usize = 16 * 1024;

const NOISE: u8 = 0xC3;

#[inline(never)]
#[expect(clippy::large_stack_arrays, reason = "the stack is what this fills")]
fn fill_with_noise() {
    hint::black_box(&mut [NOISE; WIPED + 64 * 1024]);
}

/// Runs `work` in a thread whose stack is full of noise, and gives what its stack holds after that.
fn left_on_the_stack<T: Send>(work: impl FnOnce() -> T + Send) -> (T, Vec<u8>) {
    let (top, is_done, is_read) = (
        AtomicUsize::new(0),
        AtomicBool::new(false),
        AtomicBool::new(false),
    );
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let first = 0_u8;
            top.store(
                std::ptr::from_ref(hint::black_box(&first)).addr(),
                Ordering::Relaxed,
            );
            fill_with_noise();
            let done = work();
            is_done.store(true, Ordering::Release);
            // Nothing is called here: that would write over what is to be read.
            while !is_read.load(Ordering::Acquire) {
                hint::spin_loop();
            }
            done
        });
        while !is_done.load(Ordering::Acquire) && !worker.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }
        let mut stack = vec![0; WIPED];
        let lowest = top.load(Ordering::Relaxed) - stack.len();
        let mut memory = fs::File::open("/proc/self/mem").unwrap();
        memory
            .seek(SeekFrom::Start(u64::try_from(lowest).unwrap()))
            .unwrap();
        memory.read_exact(&mut stack).unwrap();
        is_read.store(true, Ordering::Release);
        (worker.join().unwrap(), stack)
    })
}

/// The keys of a day on both sides, then a call: nothing that they put on the stack is there after them.
#[test]
fn derived_nothing_of_the_keys_stays_on_the_stack() {
    let house = House::new();
    let own_key = || OwnKey::from_file(house.folder.join("server.secret")).unwrap();
    let people: Vec<Person> = vec![house.person("ana")];
    let (door, of_a_door) = left_on_the_stack(|| Door::new(PURPOSE, own_key(), people).unwrap());
    let caller = house.caller("ana");
    let ((), of_a_day) = left_on_the_stack(|| caller.prepare().unwrap());
    let (ana, server) = pipe();
    let (of_who_calls, of_who_answers) = thread::scope(|scope| {
        let answers =
            scope.spawn(|| left_on_the_stack(|| Box::new(door.let_in_on(server).unwrap())).1);
        let calls = left_on_the_stack(|| Box::new(caller.call_on(ana, &house.server).unwrap()));
        (calls.1, answers.join().unwrap())
    });
    for (name, stack) in [
        ("a door", of_a_door),
        ("the keys of a day", of_a_day),
        ("who calls", of_who_calls),
        ("who answers", of_who_answers),
    ] {
        let left = stack[..WIPED - STILL_RUNNING]
            .iter()
            .filter(|byte| **byte != 0)
            .count();
        assert_eq!(left, 0, "{name}");
    }
}

/// What is wiped after each message, and a little less: the first of these bytes are under the functions that run.
const WIPED_AFTER_A_MESSAGE: usize = if cfg!(debug_assertions) { 30 } else { 7 } * 1024;

/// The place where a function returns to is on the stack of an x86-64 processor, and has this many bytes that are not zero:
/// the one that wipes leaves its own at the bottom. A secret has many more in a row.
const BYTES_OF_AN_ADDRESS: usize = 6;

/// A message is sealed, and opened at the other end. From the deepest place where that work went, there are zeros and
/// no more than an address, for as long as what is wiped: it went less deep than that.
#[test]
fn derived_nothing_of_a_message_stays_on_the_stack() {
    let house = House::new();
    let callers = [house.caller("ana"), house.caller("ana").with_chacha_alone()];
    for caller in callers {
        let (ana, server) = pipe();
        let (mut to_server, mut to_ana): (Line<End<'_>>, Line<End<'_>>) = thread::scope(|scope| {
            let answers = scope.spawn(|| house.door.let_in_on(server).unwrap());
            (
                caller.call_on(ana, &house.server).unwrap(),
                answers.join().unwrap(),
            )
        });
        for size in [0, 5, 1_000, 100_000] {
            let bytes = vec![7; size];
            let ((), after_saying) = left_on_the_stack(|| to_server.say("word", &bytes).unwrap());
            let (_, after_hearing) = left_on_the_stack(|| to_ana.hear("word").unwrap());
            for (name, stack) in [("say", after_saying), ("hear", after_hearing)] {
                let deepest = stack.iter().position(|byte| *byte != NOISE).unwrap();
                let wiped = &stack[deepest..deepest + WIPED_AFTER_A_MESSAGE];
                let in_a_row = wiped.split(|byte| *byte == 0).map(<[u8]>::len).max();
                assert!(
                    in_a_row <= Some(BYTES_OF_AN_ADDRESS),
                    "{name} {size} {:?}: {in_a_row:?}",
                    to_ana.cipher()
                );
            }
        }
    }
}

/// Whoever searches the memory has copies of it for a while: two searches at once would find each other's.
static ONE_SEARCH_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A letter of this many bytes, that nobody has written before, and what is looked for in it: a part of each thousand.
fn letter(size: usize) -> (Vec<u8>, Vec<Sought>) {
    let write_and_forget = || {
        let mut start = [0; 8];
        getrandom::fill(&mut start).unwrap();
        let mut number = u64::from_le_bytes(start) | 1;
        let mut text = Vec::with_capacity(size);
        while text.len() < size {
            number = number.wrapping_mul(0x5851_F42D_4C95_7F2D).rotate_left(23) | 1;
            text.extend_from_slice(&number.to_le_bytes());
        }
        let sought = text.chunks(1_000);
        let sought = sought
            .map(|part| Sought::end_of("the letter", part))
            .collect();
        fill_with_noise();
        (text, sought)
    };
    thread::scope(|scope| scope.spawn(write_and_forget).join().unwrap())
}

/// A long letter leaves in pieces, and another one comes meanwhile that nobody reads. Once the programs have wiped what is
/// theirs, nothing of either is left: a copy of ours would be out of their reach.
#[test]
fn derived_nothing_of_a_message_in_pieces_stays_in_the_memory() {
    let _alone = ONE_SEARCH_AT_A_TIME.lock();
    // The end of the first one is short enough for the heap. The system takes back the room of a longer one, with what it holds.
    for size in [370_000, 1_000_000] {
        let house = House::new();
        let (mut server, mut ana) = house.talk();
        let (long, mut sought) = letter(size);
        let (never_read, more) = letter(10_000);
        sought.extend(more);
        assert_eq!(
            places_of(&sought).len(),
            sought.len(),
            "the search finds them"
        );

        ana.say("unread", &never_read).unwrap();
        let says = thread::spawn(move || {
            server.say("letter", &long).unwrap();
            drop(wiped(long));
        });
        let heard = ana.hear("letter").unwrap();
        says.join().unwrap();

        drop((wiped(heard), wiped(never_read)));
        assert_eq!(places_of(&sought), Vec::<String>::new(), "{size}");
    }
}

/// Letters that no program gets: one comes before the goodbye that ends the call, another one in the place of the word that was waited
/// for. Nobody but us can wipe them.
#[test]
fn derived_nothing_of_a_message_that_is_thrown_away_stays_in_the_memory() {
    let _alone = ONE_SEARCH_AT_A_TIME.lock();
    let house = House::new();
    let (mut server, mut ana) = house.talk();
    let (another_word, mut sought) = letter(10_000);
    let (too_late, more) = letter(10_000);
    sought.extend(more);

    ana.say("another word", &another_word).unwrap();
    ana.say("too late", &too_late).unwrap();
    drop((wiped(another_word), wiped(too_late)));
    let heard = server.hear("the word").unwrap_err();
    let leaves = thread::spawn(move || ana.hang_up());
    let hung_up = server.hang_up();

    assert!(matches!(heard, CallError::AnotherWord { .. }), "{heard}");
    assert_eq!(hung_up, Ok(()));
    let not_heard = Err(CallError::NotAllHeard { messages: 1 });
    assert_eq!(leaves.join().unwrap(), not_heard);
    assert_eq!(places_of(&sought), Vec::<String>::new());
}

/// The two secret halves of a key, in each way that a program may hold them: the digits of the file, their values, and
/// the bytes. This is done in a thread of its own, that covers its traces.
fn halves_of(secret_key: &Path) -> Vec<Sought> {
    let read_and_forget = || {
        let halves = read_halves(secret_key);
        fill_with_noise();
        halves
    };
    thread::scope(|scope| scope.spawn(read_and_forget).join().unwrap())
}

fn read_halves(secret_key: &Path) -> Vec<Sought> {
    const DIGITS_OF_A_HALF: usize = 32;
    let mut digits = fs::read(secret_key).unwrap();
    let value = |digit: u8| u8::try_from(char::from(digit).to_digit(16).unwrap()).unwrap();
    let mut halves = Vec::new();
    for half in digits.chunks(DIGITS_OF_A_HALF).take(2) {
        halves.push(Sought::end_of("the digits", half));
        let mut values: Vec<u8> = half.iter().map(|digit| value(*digit)).collect();
        halves.push(Sought::end_of("the values of the digits", &values));
        let pairs = values.chunks(2).map(|pair| pair[0] << 4 | pair[1]);
        let mut bytes: Vec<u8> = pairs.collect();
        halves.push(Sought::end_of("the bytes", &bytes));
        wipe(&mut values);
        wipe(&mut bytes);
    }
    wipe(&mut digits);
    halves
}

/// A server and a caller run, with keys in files. Their secret keys are in the files, and nowhere else.
#[test]
fn derived_nothing_of_a_secret_key_stays_in_the_memory() {
    let _alone = ONE_SEARCH_AT_A_TIME.lock();
    let folder = new_folder();
    let secret = |name: &str| folder.join(format!("{name}.secret"));
    let nothing = Vec::<String>::new();

    new_key_files(folder.join("ana")).unwrap();
    assert_eq!(places_of(&halves_of(&secret("ana"))), nothing, "made");
    let read_by_somebody = fs::read(secret("ana")).unwrap();
    assert_eq!(
        places_of(&halves_of(&secret("ana"))).len(),
        2,
        "the search finds it"
    );
    drop(wiped(read_by_somebody));

    let own_key = OwnKey::from_file(secret("ana")).unwrap();
    assert_eq!(places_of(&halves_of(&secret("ana"))), nothing, "read");
    let caller = bitcoin2050_private_line::Caller::new(PURPOSE, own_key);
    caller.prepare().unwrap();
    assert_eq!(places_of(&halves_of(&secret("ana"))), nothing, "a caller");
    new_key_files(folder.join("server")).unwrap();
    let key_of_the_server = OwnKey::from_file(secret("server")).unwrap();
    let _door = Door::new(PURPOSE, key_of_the_server, Vec::<Person>::new()).unwrap();
    assert_eq!(places_of(&halves_of(&secret("server"))), nothing, "a door");
    fs::remove_dir_all(folder).unwrap();
}

fn wiped(mut bytes: Vec<u8>) -> Vec<u8> {
    wipe(&mut bytes);
    bytes
}
