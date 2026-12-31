// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys of the day of the one who answers, as the days go by.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::{DayKeys, Door, OwnKey, Person, Usher, now};
use crate::caller::Caller;
use crate::error::{CallError, KeyFileProblem};
use crate::files::{new_key_files, read_person};

const HOUR: u64 = 3_600;

struct House {
    folder: PathBuf,
}

impl House {
    fn new(test: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("private-line-{}-{test}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        new_key_files(folder.join("server")).unwrap();
        Self { folder }
    }

    /// A door whose keys end at this time.
    fn door_until(&self, end: u64) -> Door {
        let own_key = || OwnKey::from_file(self.folder.join("server.secret")).unwrap();
        let door = Door::new("tests", own_key(), Vec::<Person>::new()).unwrap();
        *door.side.keys.lock().unwrap() =
            Arc::new(DayKeys::signed(&own_key(), "tests", end).unwrap());
        door
    }
}

impl Drop for House {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.folder).ok();
    }
}

fn proof_of(door: &Door) -> Vec<u8> {
    door.side.keys_of_the_day().unwrap().proof.clone()
}

/// How many times somebody at the door was heard.
#[derive(Default)]
struct Counts(AtomicUsize);

impl Usher for Counts {
    fn is_heard(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn gives_a_place_to(&self, _person: &Person) -> Result<(), CallError> {
        Ok(())
    }

    fn has_refused(&self) {}
}

/// Says a sound hello, then what a caller says, or as many bytes that mean nothing.
struct Stranger {
    line: TcpStream,
    is_a_caller: bool,
    has_said_hello: bool,
}

impl Read for Stranger {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        self.line.read(room)
    }
}

impl Write for Stranger {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.is_a_caller || !self.has_said_hello {
            self.line.write(bytes)
        } else {
            self.line.write(&vec![7; bytes.len()])
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.has_said_hello = true;
        Ok(())
    }
}

/// Each time that somebody is heard, their place is theirs for longer. Bytes that mean nothing, after the hello that any
/// program can say, give them no time more.
#[test]
fn breaking_bytes_that_mean_nothing_do_not_keep_a_place() {
    let house = House::new("door-nonsense");
    let ana = new_key_files(house.folder.join("ana")).unwrap();
    let key_of = |name: &str| OwnKey::from_file(house.folder.join(name)).unwrap();
    let door = Door::new("tests", key_of("server.secret"), vec![ana]).unwrap();
    let caller = Caller::new("tests", key_of("ana.secret"));
    let server = read_person(house.folder.join("server.public")).unwrap();
    for (is_a_caller, times_heard, expected) in
        [(true, 2, Ok(())), (false, 1, Err(CallError::Changed))]
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stranger = Stranger {
            line: TcpStream::connect(listener.local_addr().unwrap()).unwrap(),
            is_a_caller,
            has_said_hello: false,
        };
        let (at_the_door, _) = listener.accept().unwrap();
        let heard = Counts::default();
        thread::scope(|scope| {
            scope.spawn(|| caller.call_on(stranger, &server).map(drop));
            let outcome = door.welcome(at_the_door, &heard);
            assert_eq!(outcome.map(drop).map_err(|not_in| not_in.reason), expected);
        });
        assert_eq!(heard.0.load(Ordering::SeqCst), times_heard);
    }
}

/// Twice a day, and nobody waits for it: the caller who comes at that moment is let in with the keys that are there.
#[test]
fn inverse_the_server_makes_new_keys_before_the_old_ones_end() {
    let house = House::new("door-renewed");
    let today = now().unwrap();
    for (end, is_kept) in [(today + 20 * HOUR, true), (today + 11 * HOUR, false)] {
        let door = house.door_until(end);
        let before = door.side.keys.lock().unwrap().proof.clone();
        let asked = Instant::now();
        assert_eq!(proof_of(&door), before, "nobody waits");
        assert!(
            asked.elapsed() < Duration::from_millis(50),
            "{:?}",
            asked.elapsed()
        );
        let is_new = || door.side.keys.lock().unwrap().proof != before;
        let end_of_the_wait = Instant::now() + Duration::from_secs(if is_kept { 1 } else { 20 });
        while !is_new() && Instant::now() < end_of_the_wait {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(is_new(), !is_kept);
    }
}

/// This computer has slept for a day, or its clock was set. It never shows keys that have ended, or that end too
/// late.
#[test]
fn breaking_keys_that_have_ended_are_never_shown() {
    let house = House::new("door-ended");
    for end in [
        now().unwrap() - 1,
        now().unwrap(),
        now().unwrap() + 25 * HOUR,
    ] {
        let door = house.door_until(end);
        let shown = door.side.keys_of_the_day().unwrap().end;
        assert!(
            (now().unwrap() + 23 * HOUR..=now().unwrap() + 24 * HOUR).contains(&shown),
            "{end}"
        );
    }
}

/// A computer wakes up, its keys have ended, and everybody calls at once. One signature serves them all.
#[test]
fn neutral_new_keys_are_signed_once_for_those_who_call_together() {
    let house = House::new("door-together");
    let door = house.door_until(now().unwrap() - 1);
    let mut shown: Vec<_> = thread::scope(|scope| {
        let calls = [(); 8].map(|()| scope.spawn(|| proof_of(&door)));
        calls.into_iter().map(|call| call.join().unwrap()).collect()
    });
    shown.dedup();
    assert_eq!(shown.len(), 1);
}

/// The file of the secret key is on a disk that was taken out. The calls go on until the keys end, then the server
/// says what it lacks.
#[test]
fn neutral_a_secret_key_that_is_gone_stops_nobody_before_the_end_of_the_day() {
    let house = House::new("door-gone");
    let [with_hours_left, ended] =
        [now().unwrap() + 11 * HOUR, now().unwrap() - 1].map(|end| house.door_until(end));
    fs::remove_file(house.folder.join("server.secret")).unwrap();
    let before = proof_of(&with_hours_left);
    assert_eq!(proof_of(&with_hours_left), before);
    let Err(CallError::KeyFile(missing)) = ended.side.keys_of_the_day().map(|_| ()) else {
        panic!("it has signed without its key")
    };
    assert!(missing.path.ends_with("server.secret"), "{missing}");
    assert_eq!(
        missing.problem,
        KeyFileProblem::System(io::ErrorKind::NotFound)
    );
}

/// The same key that is gone, an hour before the end: who comes in needs keys that last longer, and those are all there is.
#[test]
fn neutral_a_secret_key_that_is_gone_stops_nobody_in_the_last_hour_either() {
    let house = House::new("door-last-hour");
    let end = now().unwrap() + HOUR;
    let door = house.door_until(end);
    fs::remove_file(house.folder.join("server.secret")).unwrap();
    assert_eq!(door.side.keys_of_the_day().unwrap().end, end);
}

/// What the thread that looks at the keys now and then does with them, the first time that it looks.
#[test]
fn neutral_keys_that_are_good_for_long_are_left_as_they_are() {
    let house = House::new("door-looks");
    for (hours_left, is_kept) in [(13, true), (24, true), (11, false), (25, false)] {
        let end = now().unwrap() + hours_left * HOUR;
        let door = house.door_until(end);
        door.side.renew_if_it_is_time();
        let end_now = door.side.keys.lock().unwrap().end;
        assert_eq!(end_now == end, is_kept, "{hours_left}");
    }
}

/// Nobody has called since yesterday. The keys are made again all the same, and the one who calls first, whose clock is
/// ahead, finds good ones.
#[test]
fn derived_a_door_that_nobody_calls_makes_new_keys_too() {
    let house = House::new("door-quiet");
    let own_key = || OwnKey::from_file(house.folder.join("server.secret")).unwrap();
    let pause = Duration::from_millis(10);
    let nobody = Vec::<Person>::new();
    let door = Door::looking_every(pause, "tests", own_key(), nobody).unwrap();
    let keys_until = |end| Arc::new(DayKeys::signed(&own_key(), "tests", end).unwrap());
    let end = || door.side.keys.lock().unwrap().end;
    for (old_end, is_kept) in [
        (now().unwrap() + 13 * HOUR, true),
        (now().unwrap() + 11 * HOUR, false),
    ] {
        *door.side.keys.lock().unwrap() = keys_until(old_end);
        let wait_ends = Instant::now() + Duration::from_secs(if is_kept { 1 } else { 20 });
        while end() == old_end && Instant::now() < wait_ends {
            thread::sleep(pause);
        }
        assert_eq!(end() == old_end, is_kept);
    }
}

/// This computer slept, and wakes up with keys that end soon: whoever has a clock that is ahead would refuse them. The
/// one who calls waits for new ones.
#[test]
fn breaking_keys_that_end_soon_are_not_shown() {
    let house = House::new("door-soon");
    for left in [1, 60, 9 * HOUR] {
        let door = house.door_until(now().unwrap() + left);
        let shown = door.side.keys_of_the_day().unwrap().end;
        assert!(shown >= now().unwrap() + 23 * HOUR, "{left}");
    }
}

/// The key is not there when new ones are needed. It is looked for again after ten minutes, and not at each call.
#[test]
fn neutral_a_signature_that_failed_is_not_tried_at_each_call() {
    let house = House::new("door-tries");
    let door = house.door_until(now().unwrap() + 20 * HOUR);
    let first = now().unwrap();
    let tries = |after: u64| door.side.is_the_one_to_sign(first + after);
    assert_eq!(
        [0, 0, 1, 599, 600, 601, 1_199, 1_200].map(tries),
        [true, false, false, false, true, false, false, true]
    );
}

/// The end of the keys goes in plain. It does not tell when the program was started.
#[test]
fn derived_the_end_of_the_keys_does_not_tell_when_they_were_signed() {
    let signed_at = now().unwrap();
    let ends: std::collections::HashSet<u64> = (0..64)
        .map(|_| super::end_of_new_keys(signed_at).unwrap())
        .collect();
    assert!(ends.len() > 32, "{ends:?}");
    let possible = signed_at + 23 * HOUR + 1..=signed_at + 24 * HOUR;
    assert!(ends.iter().all(|end| possible.contains(end)), "{ends:?}");
}
