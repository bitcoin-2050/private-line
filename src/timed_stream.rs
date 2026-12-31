// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A TCP connection that does not wait for ever.

use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::clock::{self, Instant, Socket, SocketReader};

/// A line this slow carries a call all the same, that of a radio over a long distance or of an old satellite. Whoever
/// is slower than this keeps us on purpose.
const SLOWEST_LINE_BYTES_PER_SECOND: u64 = 300;
/// While what we say is not taken, how long until we try again.
const SHORTEST_PAUSE: Duration = Duration::from_micros(100);
const LONGEST_PAUSE: Duration = Duration::from_millis(10);
/// What the other end says while it does not take what we say is kept aside, up to this. During a call, the line opens it as it
/// comes, and keeps it longer.
const MOST_BYTES_ASIDE: usize = 1 << 20;
const CHUNK_BYTES: usize = 64 * 1024;
/// What is given to the system at once, on Windows: it takes a single write whole, whatever its size, then nothing more
/// until the other end has read as much. A message of a million bytes would then look like a silence of an hour, on a
/// slow line. So little is given to a line, until it has shown that it is fast.
const LITTLE_AT_ONCE_BYTES: usize = 1024;
const MORE_AT_ONCE_BYTES: usize = 64 * 1024;
/// A line is fast when this much passes in a second: many times what the two systems keep for themselves, which passes at
/// once on any line.
const FAST_LINE_BYTES_PER_SECOND: usize = 1 << 20;
/// How long we wait, once we have closed our side, for the other end to read what we said.
const TIME_TO_READ_OUR_LAST_WORD: Duration = Duration::from_secs(1);

/// What may end a wait.
#[derive(Clone, Copy)]
pub(crate) enum Limit {
    /// This time without a byte that passes; and this time in all, with one second more for each 300 bytes.
    Patience(Duration),
    /// This time, whatever passes.
    InAll(Duration),
}

/// How fast a line takes what is written to it.
struct Pace {
    /// Since when `taken_bytes` are counted.
    since: Instant,
    taken_bytes: usize,
    is_fast: bool,
}

impl Pace {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            taken_bytes: 0,
            is_fast: false,
        }
    }

    fn note_taken(&mut self, bytes: usize, now: Instant) {
        self.taken_bytes = self.taken_bytes.saturating_add(bytes);
        if self.taken_bytes >= FAST_LINE_BYTES_PER_SECOND {
            self.is_fast = now.saturating_duration_since(self.since) <= Duration::from_secs(1);
            self.since = now;
            self.taken_bytes = 0;
        }
    }

    fn most_at_once(&self) -> usize {
        if self.is_fast {
            MORE_AT_ONCE_BYTES
        } else {
            LITTLE_AT_ONCE_BYTES
        }
    }
}

pub(crate) struct TimedStream {
    shared: Shared,
    /// The only one that waits for the other end: a read that gives up loses nothing.
    reader: SocketReader,
    /// Since when the time of now runs, and how long it is.
    since: Instant,
    limit: Limit,
    /// How many bytes have passed since then, and when the last ones did.
    passed_bytes: u64,
    last_passed: Instant,
    /// What was added to it.
    more_time: Duration,
    has_read: bool,
    /// Of one that is shorter than the limit.
    end_of_a_wait: Option<Instant>,
    /// After that, nothing gives time any more.
    ends_at: Option<Instant>,
    /// What the system was told last: it is told again only when that changes.
    is_nonblocking: bool,
    pace: Pace,
    aside: Vec<u8>,
    aside_from: usize,
}

/// The connection, for the thread that talks and for the one that may close it.
#[derive(Clone)]
pub(crate) struct Shared {
    tcp: Arc<Socket>,
    is_closed: Arc<AtomicBool>,
}

impl Shared {
    /// Closes the line at once, from any thread. One that is closed already is no fault.
    pub(crate) fn close(&self) {
        self.is_closed.store(true, Ordering::Release);
        close_both_sides(&self.tcp);
    }
}

impl TimedStream {
    pub(crate) fn new(tcp: impl Into<Socket>, limit: Limit) -> io::Result<Self> {
        let tcp = tcp.into();
        // Each message leaves at once. macOS refuses when the other end has gone already: the next read says so.
        tcp.set_nodelay(true).ok();
        tcp.set_nonblocking(false)?;
        let shared = Shared {
            tcp: Arc::new(tcp),
            is_closed: Arc::default(),
        };
        let now = Instant::now();
        Ok(Self {
            reader: SocketReader::new(Arc::clone(&shared.tcp)),
            shared,
            since: now,
            limit,
            passed_bytes: 0,
            more_time: Duration::ZERO,
            last_passed: now,
            has_read: false,
            end_of_a_wait: None,
            ends_at: None,
            is_nonblocking: false,
            pace: Pace::new(now),
            aside: Vec::new(),
            aside_from: 0,
        })
    }

    pub(crate) fn shared(&self) -> Shared {
        self.shared.clone()
    }

    /// The time that the other end was given last.
    pub(crate) fn patience(&self) -> Duration {
        let (Limit::Patience(time) | Limit::InAll(time)) = self.limit;
        time
    }

    /// Counts the time again from now.
    pub(crate) fn allow(&mut self, limit: Limit) {
        self.since = Instant::now();
        self.limit = limit;
        self.passed_bytes = 0;
        self.more_time = Duration::ZERO;
        self.last_passed = self.since;
        self.has_read = false;
    }

    /// These bytes have passed, and were no word: they give no time.
    pub(crate) fn takes_back(&mut self, bytes: u64) {
        self.passed_bytes = self.passed_bytes.saturating_sub(bytes);
    }

    /// These bytes of ours left before the time of now, and have come: they give time as those that pass.
    pub(crate) fn counts(&mut self, bytes: u64) {
        self.passed_bytes = self.passed_bytes.saturating_add(bytes);
    }

    /// The time of now is longer by this much: something that left before it is still on its way.
    pub(crate) fn gives_more_time(&mut self, time: Duration) {
        self.more_time = self.more_time.saturating_add(time);
    }

    /// Whatever passes, and whatever time is given: all that follows lasts no longer than this.
    pub(crate) fn ends_within(&mut self, time: Duration) {
        self.ends_at = Instant::now().checked_add(time);
    }

    /// Closes the line once the other end had the time to read our last word. Closed at once, with something of
    /// theirs that was not read, a connection is cut, and their system may throw away what they had not read.
    pub(crate) fn close_gently(mut self) {
        if self.shared.tcp.shutdown(Shutdown::Write).is_ok() {
            self.allow(Limit::InAll(TIME_TO_READ_OUR_LAST_WORD));
            let mut forgotten = [0; 4096];
            while matches!(self.read(&mut forgotten), Ok(1..)) {}
        }
        self.shared.close();
    }

    /// `None` when the time is over.
    fn time_left(&self) -> Option<Duration> {
        let mut left = self.time_left_in_all();
        if let Some(end) = self.end_of_a_wait {
            // Whoever gives a time to a wait counts the silence too.
            left = left.min(end.saturating_duration_since(Instant::now()));
        } else if let Limit::Patience(patience) = self.limit {
            left = left.min(patience.saturating_sub(self.last_passed.elapsed()));
        }
        (!left.is_zero()).then_some(left)
    }

    fn time_left_in_all(&self) -> Duration {
        let in_all = match self.limit {
            Limit::Patience(patience) => {
                patience.saturating_add(time_on_the_slowest_line(self.passed_bytes))
            }
            Limit::InAll(time) => time,
        };
        let left = in_all
            .saturating_add(self.more_time)
            .saturating_sub(self.since.elapsed());
        self.ends_at.map_or(left, |end| {
            left.min(end.saturating_duration_since(Instant::now()))
        })
    }

    /// The same, if a byte had passed just now. None at all when the whole of it takes too long, whatever passes.
    pub(crate) fn time_left_after_a_byte(&self) -> Duration {
        self.time_left_in_all().min(self.patience())
    }

    fn passed(&mut self, bytes: usize) {
        self.last_passed = Instant::now();
        self.passed_bytes = self
            .passed_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        if self.is_nonblocking != nonblocking {
            self.shared.tcp.set_nonblocking(nonblocking)?;
            self.is_nonblocking = nonblocking;
        }
        Ok(())
    }

    /// Takes what the other end says while it does not take what we say: two programs that send a lot at once would
    /// wait for each other. Whether something came.
    fn hear_meanwhile(&mut self) -> bool {
        if self.aside.len() - self.aside_from >= MOST_BYTES_ASIDE {
            return false;
        }
        let mut chunk = vec![0; CHUNK_BYTES];
        // An end or an error is met again by the write, or by the next read.
        let Ok(count @ 1..) = (&*self.shared.tcp).read(&mut chunk) else {
            return false;
        };
        self.aside
            .extend_from_slice(chunk.get(..count).unwrap_or_default());
        self.passed(count);
        true
    }

    /// The same, for somebody whose time is over.
    pub(crate) fn keep_what_is_there(&mut self) {
        // A stream that takes no such order is met again by the next write.
        if self.set_nonblocking(true).is_ok() {
            self.hear_meanwhile();
        }
    }

    /// Waits until the other end says something, for this time at most, and keeps it aside.
    pub(crate) fn wait_for_a_word(&mut self, time: Duration) -> io::Result<()> {
        self.end_of_a_wait = Instant::now().checked_add(time);
        let outcome = self.keep_what_comes();
        self.end_of_a_wait = None;
        outcome
    }

    fn keep_what_comes(&mut self) -> io::Result<()> {
        if self.aside.len() - self.aside_from >= MOST_BYTES_ASIDE {
            clock::sleep(LONGEST_PAUSE);
            return self.time_left().map(|_| ()).ok_or_else(time_is_over);
        }
        let mut chunk = vec![0; CHUNK_BYTES];
        let count = self.read_from_the_line(&mut chunk)?;
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.aside
            .extend_from_slice(chunk.get(..count).unwrap_or_default());
        Ok(())
    }

    /// Reads what was kept aside, and waits for nothing.
    pub(crate) fn read_aside(&mut self, room: &mut [u8]) -> io::Result<usize> {
        if self.aside.is_empty() {
            return Err(ErrorKind::WouldBlock.into());
        }
        Ok(self.take_from_aside(room))
    }

    /// Without any time to wait, what has come already is given all the same.
    fn read_what_is_there(&mut self, room: &mut [u8]) -> io::Result<usize> {
        self.set_nonblocking(true)?;
        match (&*self.shared.tcp).read(room) {
            Err(error) if is_a_wait(error.kind()) => Err(time_is_over()),
            outcome => outcome,
        }
    }

    fn take_from_aside(&mut self, room: &mut [u8]) -> usize {
        let waiting = self.aside.get(self.aside_from..).unwrap_or_default();
        let count = waiting.len().min(room.len());
        for (place, byte) in room.iter_mut().zip(waiting) {
            *place = *byte;
        }
        self.aside_from += count;
        if self.aside_from == self.aside.len() {
            self.aside = Vec::new();
            self.aside_from = 0;
        }
        count
    }
}

impl Read for TimedStream {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        if self.aside.is_empty() {
            self.read_from_the_line(room)
        } else {
            Ok(self.take_from_aside(room))
        }
    }
}

impl TimedStream {
    fn read_from_the_line(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let is_the_first = !std::mem::replace(&mut self.has_read, true);
        loop {
            let Some(left) = self.time_left() else {
                return if is_the_first {
                    self.read_what_is_there(room)
                } else {
                    Err(time_is_over())
                };
            };
            self.set_nonblocking(false)?;
            let is_closed = || self.shared.is_closed.load(Ordering::Acquire);
            let outcome = self.reader.read_unless_left(room, left, is_closed);
            if is_closed() {
                return Err(ErrorKind::ConnectionAborted.into());
            }
            match outcome {
                Ok(count) => {
                    self.passed(count);
                    return Ok(count);
                }
                // This wait is over, and not the time that they were given, maybe: `time_left` says it.
                Err(error) if error.kind() == ErrorKind::TimedOut => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// It never blocks, so nothing that the other end does can hold us longer than we want: on some systems, a write that
/// blocks counts its timeout again each time that they take a little.
///
/// While they do not take what we say, it ends with [`ErrorKind::Interrupted`] each time that they have said something:
/// [`TimedStream::read_aside`] gives it, and `write_all` goes on.
impl Write for TimedStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.set_nonblocking(true)?;
        let most_at_once = if cfg!(windows) {
            self.pace.most_at_once()
        } else {
            usize::MAX
        };
        let given = bytes.get(..most_at_once).unwrap_or(bytes);
        let mut pause = SHORTEST_PAUSE;
        loop {
            match (&*self.shared.tcp).write(given) {
                Ok(count) => {
                    self.passed(count);
                    self.pace.note_taken(count, Instant::now());
                    return Ok(count);
                }
                Err(error) if is_a_wait(error.kind()) => {
                    let left = self.time_left().ok_or_else(time_is_over)?;
                    if self.hear_meanwhile() {
                        return Err(ErrorKind::Interrupted.into());
                    }
                    clock::sleep(pause.min(left));
                    pause = pause.saturating_mul(2).min(LONGEST_PAUSE);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What these bytes may take.
pub(crate) fn time_on_the_slowest_line(bytes: u64) -> Duration {
    Duration::from_secs(bytes / SLOWEST_LINE_BYTES_PER_SECOND)
}

fn time_is_over() -> io::Error {
    ErrorKind::TimedOut.into()
}

fn is_a_wait(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// macOS refuses to close both sides once the other end has closed its own, and a write would go on waiting.
fn close_both_sides(tcp: &Socket) {
    if tcp.shutdown(Shutdown::Both).is_err() {
        tcp.shutdown(Shutdown::Write).ok(); // or it is closed already
    }
}

#[cfg(test)]
#[path = "timed_stream_tests.rs"]
mod tests;
