// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How long a line is waited for: a slow one, a dead one, and one that somebody keeps slow on purpose.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use super::{
    CHUNK_BYTES, FAST_LINE_BYTES_PER_SECOND, Instant, LITTLE_AT_ONCE_BYTES, Limit,
    MORE_AT_ONCE_BYTES, MOST_BYTES_ASIDE, Pace, SLOWEST_LINE_BYTES_PER_SECOND, TimedStream,
};
use crate::clock::simulated::{Route, two_programs};
use crate::clock::sleep;

const PATIENCE: Duration = Duration::from_millis(400);

/// Our end of a line, and the other one.
fn line(limit: Limit) -> (TimedStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let theirs = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    theirs.set_nodelay(true).unwrap();
    (
        TimedStream::new(listener.accept().unwrap().0, limit).unwrap(),
        theirs,
    )
}

/// What was heard before the end, why it ended, and when.
fn heard(ours: &mut TimedStream) -> (usize, ErrorKind, Duration) {
    let (started, mut count, mut room) = (Instant::now(), 0, [0; 4096]);
    loop {
        match ours.read(&mut room) {
            Ok(0) => return (count, ErrorKind::UnexpectedEof, started.elapsed()),
            Ok(more) => count += more,
            Err(error) => return (count, error.kind(), started.elapsed()),
        }
    }
}

/// What we hear within this limit of somebody who says `count` pieces of this many bytes, one every so often, then nothing. The clock is theirs: see
/// `src/simulated_tests.rs`.
fn heard_by_its_own_clock(
    limit: Limit,
    count: usize,
    bytes: usize,
    pause: Duration,
) -> (usize, ErrorKind, Duration) {
    let route = Route {
        bytes_a_second: 100_000_000,
        trip: Duration::ZERO,
        late_welcome: Duration::ZERO,
        system_bytes: 4 << 20,
    };
    let (heard, (), _) = two_programs(
        route,
        None,
        |socket| heard(&mut TimedStream::new(socket, limit).unwrap()),
        |socket| {
            for _ in 0..count {
                if (&socket).write_all(&vec![1; bytes]).is_err() {
                    return;
                }
                sleep(pause);
            }
            sleep(Duration::from_secs(60));
        },
    );
    heard
}

/// A thousand bytes a second for two seconds, with a patience of less than half of one.
#[test]
fn passing_a_slow_line_is_waited_for_as_long_as_it_gives() {
    let every = Duration::from_millis(100);
    let (count, end, took) = heard_by_its_own_clock(Limit::Patience(PATIENCE), 20, 100, every);
    assert_eq!((count, end), (2_000, ErrorKind::TimedOut));
    assert!(took >= Duration::from_secs(2), "{took:?}");
}

/// On Windows, what is given at once is the time that the line then seems dead: a line starts with little.
#[test]
fn derived_a_new_line_is_given_little_at_once_on_windows_and_all_of_it_elsewhere() {
    const WORD_BYTES: usize = 50_000;
    let (mut ours, theirs) = line(Limit::Patience(PATIENCE));
    let given = ours.write(&vec![1; WORD_BYTES]).unwrap();
    let expected = if cfg!(windows) {
        LITTLE_AT_ONCE_BYTES
    } else {
        WORD_BYTES
    };
    assert_eq!(given, expected);
    drop(theirs);
}

/// The silence that this makes on Windows is short beside any patience, on the slowest line that is promised, and on one that
/// was fast and is a hundred times slower.
#[test]
fn neutral_what_is_given_at_once_makes_no_long_silence() {
    const SHORT: Duration = Duration::from_secs(7);
    let silence_of = |bytes: usize, bytes_a_second: u64| {
        Duration::from_secs(u64::try_from(bytes).unwrap() / bytes_a_second)
    };
    assert!(silence_of(LITTLE_AT_ONCE_BYTES, SLOWEST_LINE_BYTES_PER_SECOND) < SHORT);
    let once_fast = u64::try_from(FAST_LINE_BYTES_PER_SECOND / 100).unwrap();
    assert!(silence_of(MORE_AT_ONCE_BYTES, once_fast) < SHORT);
}

/// Little is given to a line of a hundred thousand bytes a second, whatever the time that it has worked.
#[test]
fn breaking_a_slow_line_is_never_given_much_at_once() {
    let start = Instant::now();
    let mut pace = Pace::new(start);
    for second in 1..100 {
        assert_eq!(pace.most_at_once(), LITTLE_AT_ONCE_BYTES);
        pace.note_taken(100_000, start + Duration::from_secs(second));
    }
}

/// A line that shows that it is fast is given more, and little again once it is slow.
#[test]
fn inverse_a_line_that_slows_down_is_given_little_again() {
    let start = Instant::now();
    let after = |milliseconds| start + Duration::from_millis(milliseconds);
    let mut pace = Pace::new(start);
    pace.note_taken(FAST_LINE_BYTES_PER_SECOND - 1, after(10));
    assert_eq!(pace.most_at_once(), LITTLE_AT_ONCE_BYTES);
    pace.note_taken(1, after(1_000));
    assert_eq!(pace.most_at_once(), MORE_AT_ONCE_BYTES);

    pace.note_taken(FAST_LINE_BYTES_PER_SECOND, after(2_001));

    assert_eq!(pace.most_at_once(), LITTLE_AT_ONCE_BYTES);
}

/// A lot has come, and fast. That buys no time once the line is dead.
#[test]
fn breaking_a_line_that_dies_is_known_after_the_patience() {
    let limit = Limit::Patience(PATIENCE);
    let (count, end, took) = heard_by_its_own_clock(limit, 1, 2_000_000, Duration::ZERO);
    assert_eq!((count, end), (2_000_000, ErrorKind::TimedOut));
    let crossed_in = Duration::from_millis(20);
    assert_eq!(took, PATIENCE + crossed_in);
}

/// One letter now and then, for ever.
#[test]
fn breaking_who_gives_a_byte_at_a_time_does_not_keep_us() {
    let every = Duration::from_millis(50);
    let (count, end, took) = heard_by_its_own_clock(Limit::Patience(PATIENCE), 100, 1, every);
    assert_eq!(end, ErrorKind::TimedOut);
    assert!(count < 20 && took < 2 * PATIENCE, "{count} {took:?}");
}

#[test]
fn neutral_a_time_in_all_is_not_longer_for_who_talks() {
    let every = Duration::from_millis(20);
    let (count, end, took) = heard_by_its_own_clock(Limit::InAll(PATIENCE), 100, 1_000, every);
    assert_eq!((end, took), (ErrorKind::TimedOut, PATIENCE));
    assert!(count > 0);
}

/// Without any time, what has come already is given, once: whoever talks without end does not hold us either.
#[test]
fn derived_without_any_time_only_what_has_come_is_given() {
    let (mut ours, mut theirs) = line(Limit::InAll(Duration::ZERO));
    let mut room = [0; 4];
    assert_eq!(
        ours.read(&mut room).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    theirs.write_all(b"12345678").unwrap();
    thread::sleep(Duration::from_millis(100));
    ours.allow(Limit::InAll(Duration::ZERO));
    assert_eq!((ours.read(&mut room).unwrap(), &room), (4, b"1234"));
    assert_eq!(
        ours.read(&mut room).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    ours.allow(Limit::Patience(PATIENCE));
    assert_eq!((ours.read(&mut room).unwrap(), &room), (4, b"5678"));
}

/// A stranger who waits, and whose place is needed.
#[test]
fn inverse_a_line_closed_by_another_thread_wakes_who_waits_for_it() {
    let (mut ours, _theirs) = line(Limit::Patience(Duration::from_secs(20)));
    let shared = ours.shared();
    let closes = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        shared.close();
        shared.close(); // once more is no fault
    });
    let (_, end, took) = heard(&mut ours);
    assert_eq!(end, ErrorKind::ConnectionAborted);
    assert!(took < Duration::from_secs(2), "{took:?}");
    closes.join().unwrap();
}

/// They have left without reading what we said, and the system tells it. It is no silence, whatever time we have.
#[test]
fn breaking_a_line_that_was_cut_is_no_silence() {
    for limit in [Limit::InAll(Duration::ZERO), Limit::Patience(PATIENCE)] {
        let (mut ours, theirs) = line(Limit::Patience(PATIENCE));
        ours.write_all(b"a word").unwrap();
        while theirs.peek(&mut [0]).unwrap() == 0 {}
        drop(theirs);
        let left_at = Instant::now();
        let mut end = ErrorKind::TimedOut;
        while end == ErrorKind::TimedOut && left_at.elapsed() < Duration::from_secs(10) {
            ours.allow(limit);
            end = ours.read(&mut [0]).unwrap_err().kind();
        }
        assert_eq!(end, ErrorKind::ConnectionReset);
    }
}

/// Half of what is aside was read already: there is room for as much again.
#[test]
fn neutral_what_was_read_takes_no_room_aside() {
    let (mut ours, mut theirs) = line(Limit::Patience(PATIENCE));
    ours.aside = vec![7; MOST_BYTES_ASIDE];
    assert!(!ours.hear_meanwhile());
    ours.aside_from = MOST_BYTES_ASIDE / 2;
    theirs.write_all(b"more").unwrap();
    assert!(ours.hear_meanwhile());
    assert!(ours.aside.ends_with(b"more"));
}

/// They have said a lot that nobody read. Our last word reaches them all the same.
#[test]
fn passing_the_last_word_is_read_before_the_line_closes() {
    let (mut ours, mut theirs) = line(Limit::Patience(PATIENCE));
    theirs.write_all(&vec![7; 100_000]).unwrap();
    ours.write_all(b"no").unwrap();
    let started = Instant::now();
    let reads = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        let mut word = Vec::new();
        theirs.read_to_end(&mut word).map(|_| word)
    });
    ours.close_gently();
    assert_eq!(reads.join().unwrap().unwrap(), b"no");
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// Somebody we know sends without end and takes nothing of what we say. What we keep aside meanwhile has a limit, and
/// our word ends with the patience.
#[test]
fn breaking_who_sends_without_end_does_not_fill_the_memory() {
    const WORDS_THAT_NO_LINE_HOLDS: usize = 200;
    let (mut ours, mut theirs) = line(Limit::Patience(Duration::from_secs(20)));
    let flood = thread::spawn(move || {
        let words = vec![7; CHUNK_BYTES];
        let mut sent = 0;
        // Until we close the line.
        while let Ok(count @ 1..) = theirs.write(&words) {
            sent += count;
        }
        sent
    });
    // The system keeps some of our words for them, and the room that it gives them grows: the line is full when a word
    // does not leave, and not as soon as what is aside has reached its limit.
    let word = vec![1; 1 << 20];
    let mut refusal = None;
    for _ in 0..WORDS_THAT_NO_LINE_HOLDS {
        let aside_was_full = ours.aside.len() >= MOST_BYTES_ASIDE;
        ours.allow(Limit::Patience(Duration::from_millis(500)));
        if let Err(error) = ours.write_all(&word)
            && aside_was_full
        {
            refusal = Some(error);
            break;
        }
    }
    assert_eq!(refusal.unwrap().kind(), ErrorKind::TimedOut);
    let aside = ours.aside.len();
    assert!(
        (MOST_BYTES_ASIDE..MOST_BYTES_ASIDE + CHUNK_BYTES).contains(&aside),
        "{aside}"
    );
    drop(ours);
    assert!(flood.join().unwrap() > MOST_BYTES_ASIDE);
}
