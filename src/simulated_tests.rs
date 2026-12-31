// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A world of two threads, for tests that judge hours. Its clock goes on when both of them wait, to the first thing that one of them waits for: a second of it
//! takes some millionths of one, and a loaded computer changes nothing to it. The connection between the two carries so many bytes a second, and
//! each byte arrives half a trip after it left.
//!
//! A thread that is in no world has the clocks and the connections of the system.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::ops::{Add, Sub};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTimeError};

use bitcoin2050_timed_stream::TimedReader;

thread_local! {
    /// The world of this thread, and the end of the line that its program has.
    static HERE: RefCell<Option<(Arc<World>, usize)>> = const { RefCell::new(None) };
}

fn here() -> Option<(Arc<World>, usize)> {
    HERE.with_borrow(Clone::clone)
}

fn world() -> Option<Arc<World>> {
    here().map(|(world, _)| world)
}

/// The beginning of every world, for the clock of the system.
fn beginning() -> std::time::Instant {
    static BEGINNING: OnceLock<std::time::Instant> = OnceLock::new();
    *BEGINNING.get_or_init(std::time::Instant::now)
}

/// That of the system, or that of the world of this thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Instant(std::time::Instant);

impl Instant {
    pub(crate) fn now() -> Self {
        Self(world().map_or_else(std::time::Instant::now, |world| {
            beginning() + world.state().now
        }))
    }

    pub(crate) fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }

    pub(crate) fn saturating_duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_duration_since(earlier.0)
    }

    pub(crate) fn checked_add(&self, time: Duration) -> Option<Self> {
        self.0.checked_add(time).map(Self)
    }

    pub(crate) fn checked_sub(&self, time: Duration) -> Option<Self> {
        self.0.checked_sub(time).map(Self)
    }
}

impl Add<Duration> for Instant {
    type Output = Self;

    fn add(self, time: Duration) -> Self {
        Self(self.0 + time)
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;

    fn sub(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

/// The same for the clock of the wall, that nobody sets in a world.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SystemTime(std::time::SystemTime);

impl SystemTime {
    pub(crate) fn now() -> Self {
        Self(world().map_or_else(std::time::SystemTime::now, |world| {
            std::time::UNIX_EPOCH + world.state().now
        }))
    }

    pub(crate) fn elapsed(self) -> Result<Duration, SystemTimeError> {
        Self::now().0.duration_since(self.0)
    }
}

impl Add<Duration> for SystemTime {
    type Output = Self;

    fn add(self, time: Duration) -> Self {
        Self(self.0 + time)
    }
}

impl Sub<Duration> for SystemTime {
    type Output = Self;

    fn sub(self, time: Duration) -> Self {
        Self(self.0 - time)
    }
}

pub(crate) fn sleep(time: Duration) {
    match here() {
        Some((world, end)) => world.wait(end, Some(time), None),
        None => std::thread::sleep(time),
    }
}

/// How the connection carries what is said, both ways alike.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Route {
    pub(crate) bytes_a_second: u64,
    /// There and back.
    pub(crate) trip: Duration,
    /// How much later the welcome comes, and all that the one who answers says after it.
    pub(crate) late_welcome: Duration,
    /// What is not on its way yet waits in the system of the one who speaks, that takes no more than this.
    pub(crate) system_bytes: usize,
}

/// The one who answers has said this much when their welcome leaves.
const BYTES_BEFORE_THE_WELCOME: usize = 9_314;
/// The end that is called.
const WHO_ANSWERS: usize = 1;

/// Far more often than the longest talk of these tests looks at its clock.
const MOST_LOOKS: u64 = 50_000_000;
/// The line is not carried further than this at once: long words arrive little by little.
const PIECES_A_SECOND: u64 = 200;
/// A system that is full takes nothing more before it has room for this much.
const LEAST_ROOM_BYTES: usize = 2_048;

/// One of the two ways: when each piece arrives, and what it holds.
#[derive(Default)]
struct Way {
    pieces: VecDeque<(Duration, Vec<u8>)>,
    /// When the last piece has left the system, and how many bytes have been said.
    is_free_at: Duration,
    said_bytes: usize,
    /// How much longer than the trip everything takes from now on, and when the last piece arrives.
    late_by: Duration,
    last_arrives: Duration,
    /// Nothing follows the pieces.
    is_ended: bool,
    /// Whoever reads here has left: what arrives now is refused.
    is_left: bool,
    /// The refusal of the other way arrives here then, and takes away what was not read.
    is_cut_at: Option<Duration>,
}

impl Way {
    /// When there is something to read: bytes, the end, or that it was cut.
    fn has_something_at(&self) -> Option<Duration> {
        let next = match self.pieces.front() {
            Some((arrives, _)) => Some(*arrives),
            None if self.is_ended => Some(self.last_arrives),
            None => None,
        };
        match (next, self.is_cut_at) {
            (Some(next), Some(cut)) => Some(next.min(cut)),
            (next, cut) => next.or(cut),
        }
    }
}

struct Wait {
    until: Option<Duration>,
    /// Or until there is something to read at this end.
    reads: Option<usize>,
}

#[derive(Default)]
struct State {
    now: Duration,
    /// How many threads are in this world, and what each of those that wait is waiting for.
    threads: usize,
    waits: Vec<(usize, Wait)>,
    next_wait: usize,
    /// What the end 0 reads, then what the end 1 does.
    ways: [Way; 2],
    /// How many bytes were taken away before somebody had read them.
    lost_bytes: usize,
    /// How many times somebody has looked at the clock or at the line.
    looks: u64,
    /// The numbers that say when each of the two programs stands still, and for how long at most.
    stops: Option<([u64; 2], Duration)>,
}

impl State {
    fn is_over(&self, wait: &Wait) -> bool {
        let is_late = wait.until.is_some_and(|until| until <= self.now);
        is_late || self.arrives_at(wait).is_some_and(|hour| hour <= self.now)
    }

    fn arrives_at(&self, wait: &Wait) -> Option<Duration> {
        self.ways[wait.reads?].has_something_at()
    }

    /// Everybody waits: the hour of the first thing that somebody waits for. `None` as long as somebody has something to do.
    fn next_hour(&self) -> Option<Duration> {
        let somebody_works = self.waits.len() < self.threads;
        if somebody_works || self.waits.iter().any(|(_, wait)| self.is_over(wait)) {
            return None;
        }
        let hours = self
            .waits
            .iter()
            .flat_map(|(_, wait)| [wait.until, self.arrives_at(wait)]);
        Some(hours.flatten().min().expect("both ends wait for ever"))
    }

    /// One wait out of eight ends late, as on a loaded computer. An exchange has its own time: nobody stands still before the welcome.
    fn next_stop(&mut self, end: usize) -> Option<Duration> {
        let [to_who_calls, _] = &self.ways;
        if to_who_calls.said_bytes <= BYTES_BEFORE_THE_WELCOME {
            return None;
        }
        let (chances, longest) = self.stops.as_mut()?;
        let chance = &mut chances[end];
        *chance ^= *chance << 13;
        *chance ^= *chance >> 7;
        *chance ^= *chance << 17;
        let drawn = *chance >> 8;
        (drawn % 8 == 0).then(|| {
            longest.mul_f64(f64::from(u32::try_from(drawn / 8 % 1_000).unwrap()) / 1_000.0)
        })
    }
}

struct World {
    state: Mutex<State>,
    changes: Condvar,
    route: Route,
}

impl World {
    /// A line that turns in a circle fails here: nothing in a world lasts by itself.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap();
        state.looks += 1;
        assert!(state.looks < MOST_LOOKS, "this talk never ends");
        state
    }

    /// Until this time has passed, or there is something to read at this end.
    fn wait(&self, end: usize, time: Option<Duration>, reads: Option<usize>) {
        let mut state = self.state();
        let until = time.map(|time| state.now.saturating_add(time));
        state = self.waits_until(state, Wait { until, reads });
        if let Some(stop) = state.next_stop(end) {
            let later = Wait {
                until: Some(state.now + stop),
                reads: None,
            };
            drop(self.waits_until(state, later));
        }
    }

    fn waits_until<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        wait: Wait,
    ) -> MutexGuard<'a, State> {
        let number = state.next_wait;
        state.next_wait += 1;
        state.waits.push((number, wait));
        loop {
            let place = state
                .waits
                .iter()
                .position(|(other, _)| *other == number)
                .unwrap();
            if state.is_over(&state.waits[place].1) {
                state.waits.swap_remove(place);
                return state;
            }
            if let Some(hour) = state.next_hour() {
                state.now = hour;
                self.changes.notify_all();
            } else {
                self.changes.notify_all(); // the one whose wait is over may not know it yet
                state = self.changes.wait(state).unwrap();
            }
        }
    }

    fn say(&self, end: usize, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.state();
        let now = state.now;
        if state.ways[end].is_cut_at.is_some_and(|cut| cut <= now) {
            return Err(ErrorKind::ConnectionReset.into());
        }
        let speed = self.route.bytes_a_second;
        let half_a_trip = self.route.trip / 2;
        let way = &mut state.ways[1 - end];
        let waits_for = way.is_free_at.saturating_sub(now);
        let in_the_system = waits_for.as_secs_f64() * f64::from(u32::try_from(speed).unwrap());
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "some millions of bytes"
        )]
        let room = self
            .route
            .system_bytes
            .saturating_sub(in_the_system as usize);
        if room < bytes.len().min(LEAST_ROOM_BYTES) {
            return Err(ErrorKind::WouldBlock.into());
        }
        let taken = &bytes[..bytes.len().min(room)];
        way.is_free_at = way.is_free_at.max(now);
        if end == WHO_ANSWERS && way.said_bytes == BYTES_BEFORE_THE_WELCOME {
            way.late_by = self.route.late_welcome;
        }
        way.said_bytes += taken.len();
        for piece in taken.chunks(usize::try_from(speed.div_ceil(PIECES_A_SECOND)).unwrap()) {
            let length = u64::try_from(piece.len()).unwrap();
            way.is_free_at += Duration::from_nanos(length * 1_000_000_000 / speed);
            way.last_arrives = way.is_free_at + half_a_trip + way.late_by;
            way.pieces.push_back((way.last_arrives, piece.to_vec()));
        }
        if way.is_left {
            let refused_at = now.max(way.is_free_at) + self.route.trip;
            state.ways[end].is_cut_at.get_or_insert(refused_at);
        }
        Ok(taken.len()) // whoever waits for it is told once this end waits too: no hour passes before that
    }

    fn hear(&self, end: usize, room: &mut [u8]) -> io::Result<usize> {
        let mut state = self.state();
        let now = state.now;
        let way = &mut state.ways[end];
        if way.is_cut_at.is_some_and(|cut| cut <= now) {
            let unread = way.pieces.drain(..);
            state.lost_bytes += unread.map(|(_, piece)| piece.len()).sum::<usize>();
            return Err(ErrorKind::ConnectionReset.into());
        }
        let mut heard = 0;
        while let Some((arrives, piece)) = way.pieces.front_mut() {
            if *arrives > now || heard == room.len() {
                break;
            }
            let count = piece.len().min(room.len() - heard);
            room[heard..heard + count].copy_from_slice(&piece[..count]);
            piece.drain(..count);
            heard += count;
            if piece.is_empty() {
                way.pieces.pop_front();
            }
        }
        let is_the_end = way.is_ended && way.pieces.is_empty() && way.last_arrives <= now;
        if heard > 0 || is_the_end {
            Ok(heard)
        } else {
            Err(ErrorKind::WouldBlock.into())
        }
    }

    /// Nothing more is said by this end. Once it hears nothing more either, what comes finds nobody: what has come and was not read too.
    fn leaves(&self, end: usize, how: Shutdown) {
        let mut state = self.state();
        let now = state.now;
        if how != Shutdown::Read {
            let way = &mut state.ways[1 - end];
            way.is_ended = true;
            way.last_arrives = way.last_arrives.max(now + self.route.trip / 2);
        }
        if how == Shutdown::Both && !state.ways[end].is_left {
            state.ways[end].is_left = true;
            let next = state.ways[end].pieces.front().map(|(arrives, _)| *arrives);
            if let Some(arrives) = next {
                let refused_at = now.max(arrives) + self.route.trip / 2;
                state.ways[1 - end].is_cut_at.get_or_insert(refused_at);
            }
        }
        self.changes.notify_all();
    }
}

/// A thread of this world, until it ends.
struct Citizen(Arc<World>);

impl Citizen {
    fn enters(world: &Arc<World>, end: usize) -> Self {
        HERE.set(Some((Arc::clone(world), end)));
        Self(Arc::clone(world))
    }
}

impl Drop for Citizen {
    fn drop(&mut self) {
        HERE.set(None);
        // A test that fails leaves a lock that nobody may take: the other thread fails too then, and nobody waits.
        if let Ok(mut state) = self.0.state.lock() {
            state.threads -= 1;
        }
        self.0.changes.notify_all();
    }
}

/// Two programs at the two ends of a line, each in a thread of its own. `stops` is a number and the longest time that this computer stands still, now and then.
///
/// Gives what each of them does, and how many bytes were lost. A system throws away what a program has not read yet when something that it says finds
/// nobody: not every system does, and this one always does.
pub(crate) fn two_programs<Ours: Send, Theirs: Send>(
    route: Route,
    stops: Option<(u64, Duration)>,
    ours: impl FnOnce(Socket) -> Ours + Send,
    theirs: impl FnOnce(Socket) -> Theirs + Send,
) -> (Ours, Theirs, usize) {
    let state = State {
        threads: 2,
        stops: stops.map(|(number, longest)| ([2 * number + 1, (2 * number + 1) << 20], longest)),
        ..State::default()
    };
    let world = Arc::new(World {
        state: Mutex::new(state),
        changes: Condvar::new(),
        route,
    });
    let socket = |end| {
        Socket::Simulated(End {
            world: Arc::clone(&world),
            end,
        })
    };
    let [our_socket, their_socket] = [0, 1].map(socket);
    let (did, they_did) = std::thread::scope(|scope| {
        let ours = scope.spawn(|| {
            let _citizen = Citizen::enters(&world, 0);
            ours(our_socket)
        });
        let theirs = scope.spawn(|| {
            let _citizen = Citizen::enters(&world, 1);
            theirs(their_socket)
        });
        (ours.join().unwrap(), theirs.join().unwrap())
    });
    let lost_bytes = world.state().lost_bytes;
    (did, they_did, lost_bytes)
}

/// One of the two ends of the connection of a world.
pub(crate) struct End {
    world: Arc<World>,
    end: usize,
}

impl Drop for End {
    fn drop(&mut self) {
        self.world.leaves(self.end, Shutdown::Both);
    }
}

/// A connection of the system, or one of a world.
pub(crate) enum Socket {
    Tcp(Arc<TcpStream>),
    Simulated(End),
}

impl From<TcpStream> for Socket {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(Arc::new(stream))
    }
}

impl Socket {
    pub(crate) fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nodelay(nodelay),
            Self::Simulated(_) => Ok(()),
        }
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nonblocking(nonblocking),
            Self::Simulated(_) => Ok(()),
        }
    }

    pub(crate) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(how),
            Self::Simulated(end) => {
                end.world.leaves(end.end, how);
                Ok(())
            }
        }
    }
}

impl Read for &Socket {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        match self {
            Socket::Tcp(stream) => (&**stream).read(room),
            Socket::Simulated(end) => end.world.hear(end.end, room),
        }
    }
}

impl Write for &Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Socket::Tcp(stream) => (&**stream).write(bytes),
            Socket::Simulated(end) => end.world.say(end.end, bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads for a limited time, as [`TimedReader`] does.
pub(crate) enum SocketReader {
    Tcp(TimedReader<Arc<TcpStream>>),
    Simulated(Arc<Socket>),
}

impl SocketReader {
    pub(crate) fn new(socket: Arc<Socket>) -> Self {
        match &*socket {
            Socket::Tcp(stream) => Self::Tcp(TimedReader::new(Arc::clone(stream))),
            Socket::Simulated(_) => Self::Simulated(socket),
        }
    }

    pub(crate) fn read_unless_left(
        &mut self,
        room: &mut [u8],
        longest: Duration,
        is_left: impl Fn() -> bool,
    ) -> io::Result<usize> {
        let socket = match self {
            Self::Tcp(reader) => return reader.read_unless_left(room, longest, is_left),
            Self::Simulated(socket) => socket,
        };
        if let Socket::Simulated(end) = &**socket {
            end.world.wait(end.end, Some(longest), Some(end.end));
        }
        match (&**socket).read(room) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => Err(ErrorKind::TimedOut.into()),
            outcome => outcome,
        }
    }
}
