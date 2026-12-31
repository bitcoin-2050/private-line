// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys of the day of the one who calls, as the days go by.

use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use super::{CallKeys, Caller, HEAD_START_OF_AN_ADDRESS, KEYS_LAST_SECONDS, OwnKey, now};
use crate::call_keys::end_of_a_file;
use crate::error::CallError;
use crate::files::new_key_files;
use crate::private_file::replace_private_file;

const HOUR: u64 = 3_600;

fn folder_of(test: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("private-line-{}-{test}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    new_key_files(folder.join("ana")).unwrap();
    folder
}

/// Those that end too soon are made again, and so are those that a clock that was wrong made for later.
#[test]
fn inverse_new_keys_are_made_when_half_a_day_is_left() {
    let folder = folder_of("caller-days");
    let own_key = || OwnKey::from_file(folder.join("ana.secret")).unwrap();
    for (end, is_kept) in [
        (now().unwrap() - 1, false),
        (now().unwrap() + 11 * HOUR, false),
        (now().unwrap() + 13 * HOUR, true),
        (now().unwrap() + 24 * HOUR, true),
        (now().unwrap() + 25 * HOUR, false),
        (u64::MAX, false),
    ] {
        let caller = Caller::new("tests", own_key());
        let keys = CallKeys::signed(caller.own_key(), "tests", end).unwrap();
        let path = caller.file_of_the_day().unwrap();
        replace_private_file(&path, &keys.to_file()).unwrap();
        caller.prepare().unwrap();
        assert_eq!(
            fs::read(&path).unwrap() == *keys.to_file(),
            is_kept,
            "{end}"
        );
        let new_end = caller.side.keys_of_the_day().unwrap().end;
        assert!(
            (now().unwrap() + 12 * HOUR..=now().unwrap() + KEYS_LAST_SECONDS).contains(&new_end)
        );
    }
    fs::remove_dir_all(folder).unwrap();
}

/// A program that runs for days: the keys that it holds end, and it makes others without its file.
#[test]
fn derived_a_program_that_never_stops_changes_its_keys_too() {
    let folder = folder_of("caller-long");
    let key = crate::files::read_secret_key(&folder.join("ana.secret")).unwrap();
    let caller = Caller::new("tests", OwnKey::in_memory(*key));
    let first = caller.side.keys_of_the_day().unwrap();
    assert_eq!(
        caller
            .side
            .keys_of_the_day()
            .unwrap()
            .who(&first.pair_of_a_call().unwrap())
            .len(),
        6_090
    );
    let same = caller.side.keys_of_the_day().unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &same));
    let old = CallKeys::signed(caller.own_key(), "tests", now().unwrap() + 11 * HOUR).unwrap();
    caller.side.keys.lock().unwrap().as_mut().unwrap().keys = std::sync::Arc::new(old);
    assert!(caller.side.keys_of_the_day().unwrap().end >= now().unwrap() + 23 * HOUR);
    fs::remove_dir_all(folder).unwrap();
}

/// 256 pairs, each once, then the first one again.
#[test]
fn neutral_the_pairs_of_a_day_go_round() {
    let folder = folder_of("caller-round");
    let caller = Caller::new(
        "tests",
        OwnKey::from_file(folder.join("ana.secret")).unwrap(),
    );
    let keys = caller.side.keys_of_the_day().unwrap();
    let mut seen: Vec<_> = (0..256)
        .map(|_| keys.pair_of_a_call().unwrap().public)
        .collect();
    assert_eq!(keys.pair_of_a_call().unwrap().public, seen[0]);
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 256);
    fs::remove_dir_all(folder).unwrap();
}

/// A name has two addresses, and the first one is dead: it takes no call, and says nothing. The second one is called
/// soon enough, whether the caller has said how long is too long or not.
#[test]
fn breaking_an_address_that_is_dead_leaves_time_for_the_next_one() {
    // A listener whose queue is full does not answer any more.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_address = dead.local_addr().unwrap();
    let mut queue = Vec::new();
    while let Ok(line) = TcpStream::connect_timeout(&dead_address, Duration::from_millis(300)) {
        queue.push(line);
        assert!(queue.len() < 5_000);
    }
    let alive = TcpListener::bind("127.0.0.1:0").unwrap();
    let addresses = [dead_address, alive.local_addr().unwrap()];
    for end in [None, Some(Instant::now() + Duration::from_secs(20))] {
        let started = Instant::now();
        let line = super::connect(&addresses, end).unwrap();
        assert_eq!(line.peer_addr().unwrap(), addresses[1]);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

/// Without anybody at any address, the last one says why, and it takes no longer than what was said.
#[test]
fn neutral_every_address_is_tried_before_we_give_up() {
    let nobody = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let addresses = [nobody(), nobody(), nobody()];
    let end = Instant::now() + Duration::from_secs(20);
    let failure = super::connect(&addresses, Some(end)).unwrap_err();
    assert!(
        matches!(&failure, CallError::NoAddress { address, .. } if *address == addresses[2].to_string()),
        "{failure:?}"
    );
    assert_eq!(
        super::connect(&[], Some(Instant::now())).unwrap_err(),
        CallError::Silence
    );
}

/// The last address of a name answers after its head start, as one at the other end of the world does: it is waited for.
#[test]
fn passing_the_last_address_may_take_longer_than_its_head_start() {
    let answers = |address: SocketAddr, _| {
        if address.port() == 1 {
            return Err(CallError::Silence);
        }
        thread::sleep(2 * HEAD_START_OF_AN_ADDRESS);
        Ok(address.port())
    };
    let addresses = [1, 2].map(|port| SocketAddr::from(([203, 0, 113, 5], port)));
    let end = Instant::now() + Duration::from_secs(20);
    assert_eq!(super::first_that_answers(&addresses, end, answers), Ok(2));
}

/// The time that a call has is over, and the work that it waited for goes on: the next call finds it done.
#[test]
fn derived_a_work_that_takes_too_long_is_not_lost() {
    let (lets_it_end, may_end) = channel::<()>();
    let (sender, done) = channel();
    let slow_work = move || {
        may_end.recv().unwrap();
        sender.send(()).unwrap();
        Ok(7)
    };
    let end = Instant::now() + Duration::from_millis(50);
    assert_eq!(
        super::in_time(Some(end), CallError::KeysNotReady, slow_work),
        Err(CallError::KeysNotReady)
    );
    lets_it_end.send(()).unwrap(); // it is still at work
    done.recv_timeout(Duration::from_secs(20)).unwrap();
    let outcome = super::in_time(None, CallError::KeysNotReady, || Ok(7));
    assert_eq!(outcome, Ok(7));
}

/// The name of a house whose address was not found in time: nobody was called, and it is not a silence of theirs. The
/// search may end in no time at all, so it is asked for again.
#[test]
fn breaking_a_search_that_takes_too_long_says_which_address() {
    let is_told = (0..50).any(|_| {
        let outcome = super::addresses_of("localhost:7100", Some(Instant::now()));
        let too_late = CallError::NoAddress {
            address: "localhost:7100".to_owned(),
            kind: ErrorKind::TimedOut,
        };
        outcome == Err(too_late)
    });
    assert!(is_told);
}

/// A name that this computer knows gives its addresses, each with the port.
#[test]
fn passing_a_name_gives_its_addresses() {
    let addresses = super::addresses_of("localhost:7100", None).unwrap();
    assert_ne!(addresses, []);
    let is_here = |address: &SocketAddr| address.ip().is_loopback() && address.port() == 7100;
    assert!(addresses.iter().all(is_here), "{addresses:?}");
}

/// Those who found the door full together come back one by one, and none before half of the pause.
#[test]
fn derived_a_pause_is_not_the_same_for_everybody() {
    let pause = Duration::from_secs(1);
    let parts: Vec<_> = (0..64).map(|_| super::a_part_of(pause)).collect();
    let is_long_enough = |part: &Duration| (pause / 2..=pause).contains(part);
    assert!(parts.iter().all(is_long_enough), "{parts:?}");
    assert!(parts.iter().any(|part| *part != parts[0]));
}

/// The end of the keys is read from the start of their file, whatever comes after it. What the fuzzing asks about a file
/// is answered too: one byte that has changed, and it is no longer sound.
#[test]
fn inverse_a_file_of_the_day_tells_its_end() {
    let folder = folder_of("caller-file");
    let own_key = OwnKey::from_file(folder.join("ana.secret")).unwrap();
    let end = now().unwrap() + 13 * HOUR;
    let mut file = CallKeys::signed(&own_key, "tests", end)
        .unwrap()
        .to_file()
        .to_vec();
    let path = folder.join("start");
    let end_in_the_first = |length: usize| {
        fs::write(&path, &file[..length]).unwrap();
        end_of_a_file(&path)
    };
    let shortest = (0..file.len()).find(|length| end_in_the_first(*length).is_some());
    let shortest = shortest.unwrap();
    assert_eq!(end_in_the_first(shortest), Some(end));
    assert!(file[..shortest].ends_with(&end.to_be_bytes()));

    assert!(super::file_of_the_day_is_sound(&file, &own_key, "tests"));
    *file.last_mut().unwrap() ^= 1;
    assert!(!super::file_of_the_day_is_sound(&file, &own_key, "tests"));
    fs::remove_dir_all(folder).unwrap();
}

/// A port that was forgotten, and a name that nobody has: each says what to look at.
#[test]
fn breaking_an_address_that_leads_nowhere_says_what_is_wrong_with_it() {
    for (address, kind, says) in [
        ("127.0.0.1", ErrorKind::InvalidInput, "it takes a port too"),
        (
            "my-house.example",
            ErrorKind::InvalidInput,
            "it takes a port too",
        ),
        (
            "my-house.invalid:7100",
            ErrorKind::NotFound,
            "no computer was found under this name",
        ),
    ] {
        let error = super::addresses_of(address, None).unwrap_err();
        assert!(
            matches!(&error, CallError::NoAddress { kind: told, .. } if *told == kind),
            "{error:?}"
        );
        assert!(error.to_string().contains(says), "{error}");
    }
}

/// Two programs of Ana that find the same file, and one that starts again and again: they do not begin with the same
/// pair, or whoever listens would know them again at their first call.
#[test]
fn derived_programs_do_not_begin_with_the_same_pair() {
    let folder = folder_of("caller-first-pair");
    let first_pair = |_| {
        let own_key = OwnKey::from_file(folder.join("ana.secret")).unwrap();
        let keys = Caller::new("tests", own_key)
            .side
            .keys_of_the_day()
            .unwrap();
        keys.pair_of_a_call().unwrap().public
    };
    let pairs: std::collections::HashSet<_> = (0..12).map(first_pair).collect();
    assert!(pairs.len() > 6, "{}", pairs.len());
    fs::remove_dir_all(folder).unwrap();
}
