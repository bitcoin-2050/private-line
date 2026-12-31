// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A door that many can call at once: who gets a thread, and how many.

use std::cell::Cell;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_shrincs::PublicKey;
use bitcoin2050_shrincs::params::PUBLIC_KEY_SIZE_BYTES;

use crate::caller::TIME_TO_BEGIN;
use crate::door::{Door, Usher};
use crate::error::CallError;
use crate::known_peer::KnownPeer;
use crate::people::Person;
use crate::secrets::Secret;
use crate::timed_stream::{Limit, TimedStream};
use crate::waiting_room::{Seat, WaitingRoom};

/// How many calls a [`Server`] has open at once, those of all the people together, unless [`Server::most_calls`] says
/// otherwise.
pub const MOST_CALLS: usize = 256;
/// How many of these calls one person may have at once, unless [`Server::most_calls_of_one`] says otherwise. So nobody
/// takes all the places alone, and neither does somebody who has stolen their keys of the day: with these numbers, that
/// takes four people.
pub const MOST_CALLS_OF_ONE: usize = 64;
/// How many callers may be at the door who have not said who they are yet, unless [`Server::most_strangers`] says
/// otherwise.
pub const MOST_STRANGERS: usize = 64;
/// When the system has nothing left for a call, or fails, how long until the next one is taken.
const PAUSE_AFTER_A_FAILURE: Duration = Duration::from_millis(10);
/// A listener that fails this many times in a row, for a second, is broken.
const FAILURES_OF_A_BROKEN_LISTENER: u32 = 100;
/// How long a server that is stopped may take to answer its own call.
const TIME_TO_WAKE_UP: Duration = Duration::from_secs(1);

/// Takes calls until the listener fails, a thread for each: a [`Server`] with the ordinary number of places, that nobody
/// stops. `work` is given those who are let in, and why the others are not.
///
/// # Errors
///
/// The listener is broken: no call comes any more.
pub fn serve(
    listener: &TcpListener,
    door: &Arc<Door>,
    work: impl Fn(SocketAddr, Result<KnownPeer, CallError>) + Send + Sync + 'static,
) -> io::Result<()> {
    Server::new(Arc::clone(door)).run(listener, work)
}

/// A door that many can call at once, how many of them, and when it stops. Once it is stopped, it stays so: to take calls
/// again, make another one with the same door.
///
/// Whoever says nothing keeps nobody waiting: strangers have their own places, shared between the networks that they come
/// from, and one of them gives theirs up to the next when all are taken.
///
/// Each call takes a thread and a file of the system: for more calls, give your program more files (`ulimit -n`, or
/// `LimitNOFILE` in a service).
///
/// ```no_run
/// use std::net::TcpListener;
/// use std::sync::Arc;
///
/// use bitcoin2050_private_line::{Door, OwnKey, PeopleInFolder, Server};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let own_key = OwnKey::from_file("warehouse.secret")?;
/// let door = Door::new("stock v1", own_key, PeopleInFolder::new("may-call")?)?;
/// let server = Server::new(Arc::new(door)).most_calls(1_000).most_calls_of_one(4);
///
/// let stop = server.stop_handle();
/// std::thread::spawn(move || {
///     std::io::stdin().read_line(&mut String::new()).ok(); // whatever tells your program to end
///     stop.stop();
/// });
/// server.run(&TcpListener::bind("0.0.0.0:7100")?, |_address, _caller| { /* talk */ })?;
/// while server.calls_open() > 0 {
///     std::thread::sleep(std::time::Duration::from_millis(100)); // those who were in finish
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Server {
    door: Arc<Door>,
    house: Arc<House>,
    most_strangers: usize,
    stop: Stop,
}

impl Server {
    /// With [`MOST_CALLS`], [`MOST_CALLS_OF_ONE`] and [`MOST_STRANGERS`].
    #[must_use]
    pub fn new(door: Arc<Door>) -> Self {
        Self {
            door,
            house: Arc::new(House::with_places(MOST_CALLS, MOST_CALLS_OF_ONE)),
            most_strangers: MOST_STRANGERS,
            stop: Stop::default(),
        }
    }

    /// How many calls it has open at once, one at least: those of all the people together. Somebody who calls twice counts
    /// for two.
    #[must_use]
    pub fn most_calls(self, count: usize) -> Self {
        let of_one = self.house.most_of_one;
        Self {
            house: Arc::new(House::with_places(count.max(1), of_one)),
            ..self
        }
    }

    /// How many calls one person may have at once, one at least. Count the threads and the programs that share a key.
    #[must_use]
    pub fn most_calls_of_one(self, count: usize) -> Self {
        let in_all = self.house.places;
        Self {
            house: Arc::new(House::with_places(in_all, count.max(1))),
            ..self
        }
    }

    /// How many callers may be at the door at once who have not said who they are, one at least. On the open Internet,
    /// more of them make a flood of false calls harder: each takes a thread for less than a second, most often.
    #[must_use]
    pub fn most_strangers(self, count: usize) -> Self {
        Self {
            most_strangers: count.max(1),
            ..self
        }
    }

    /// What stops it, from any thread.
    #[must_use]
    pub fn stop_handle(&self) -> Stop {
        self.stop.clone()
    }

    /// How many calls are open: those of the people who were let in, until `work` returns.
    #[must_use]
    pub fn calls_open(&self) -> usize {
        self.house.lock().in_all
    }

    /// Takes calls until it is stopped. `work` is given those who are let in, and why the others are not. It runs in a
    /// thread for each call, and the calls that are open when this returns go on. A server that was stopped does not start
    /// again: this returns at once, and another [`Server`] takes the calls.
    ///
    /// Tell quickly why somebody was refused: as many of these threads may run at once as there are places for strangers.
    /// Beyond that, callers are counted, and [`CallError::OthersRefused`] says how many.
    ///
    /// # Errors
    ///
    /// The listener is broken: no call comes any more.
    pub fn run(
        &self,
        listener: &TcpListener,
        work: impl Fn(SocketAddr, Result<KnownPeer, CallError>) + Send + Sync + 'static,
    ) -> io::Result<()> {
        listener.set_nonblocking(false)?;
        let _known = self.stop.knows(listener.local_addr()?);
        let desk = Arc::new(Desk {
            door: Arc::clone(&self.door),
            house: Arc::clone(&self.house),
            refusals: Refusals::with_places(self.most_strangers),
            work,
        });
        let strangers = WaitingRoom::with_seats(self.most_strangers);
        // Those whose place was taken count until their thread has ended.
        let (at_the_door, most_at_the_door) = (Arc::new(()), 2 * self.most_strangers);
        let mut failures = 0;
        while !self.stop.is_asked() {
            let accepted = listener.accept();
            if self.stop.is_asked() {
                break; // this call may be the one that wakes us up
            }
            let (connection, address) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    failures = after_a_failure(error, failures, &strangers)?;
                    continue;
                }
            };
            failures = 0;
            let has_no_place =
                self.house.is_full() || Arc::strong_count(&at_the_door) > most_at_the_door;
            if has_no_place {
                continue; // this one calls again later
            }
            let Ok(stream) = TimedStream::new(connection, Limit::Patience(TIME_TO_BEGIN)) else {
                continue; // they have gone
            };
            let Some(seat) = seat_for(&stream, address.ip(), &strangers) else {
                continue;
            };
            let (desk, is_at_the_door) = (Arc::clone(&desk), Arc::clone(&at_the_door));
            let thread = thread::Builder::new()
                .spawn(move || desk.receives(stream, address, seat, is_at_the_door));
            if thread.is_err() {
                thread::sleep(PAUSE_AFTER_A_FAILURE); // the system has no thread left: this one is let go too
            }
        }
        Ok(())
    }
}

fn seat_for(stream: &TimedStream, address: IpAddr, strangers: &WaitingRoom) -> Option<Seat> {
    let send_away = |shared: crate::timed_stream::Shared| move || shared.close();
    let now = Instant::now();
    strangers
        .enter(address, now, send_away(stream.shared()))
        .or_else(|| {
            let lot = usize::from(u16::from_le_bytes(*Secret::fresh().ok()?));
            strangers.enter_by_lot(address, now, lot, send_away(stream.shared()))
        })
}

/// What a call that could not be taken says of the ones to come. Gives how many failures there were in a row, or the
/// last one when the listener is broken.
fn after_a_failure(error: io::Error, failures: u32, strangers: &WaitingRoom) -> io::Result<u32> {
    const THE_CALLER_HAS_GONE: [ErrorKind; 3] = [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::Interrupted,
    ];
    if THE_CALLER_HAS_GONE.contains(&error.kind()) {
        return Ok(failures);
    }
    if says_that_no_room_is_left(&error) {
        strangers.keep_files_free(Instant::now());
        strangers.send_one_away(Instant::now());
        thread::sleep(PAUSE_AFTER_A_FAILURE);
        return Ok(0);
    }
    if failures + 1 >= FAILURES_OF_A_BROKEN_LISTENER {
        return Err(error);
    }
    thread::sleep(PAUSE_AFTER_A_FAILURE);
    Ok(failures + 1)
}

/// No file left for this program, or for the whole system, or no memory for one more line. The standard library has no
/// name for most of these.
fn says_that_no_room_is_left(error: &io::Error) -> bool {
    /// ENFILE, EMFILE, and ENOBUFS where it is that.
    #[cfg(target_os = "linux")]
    const NO_ROOM: [i32; 3] = [23, 24, 105];
    #[cfg(all(unix, not(target_os = "linux")))]
    const NO_ROOM: [i32; 3] = [23, 24, 55];
    /// WSAEMFILE and WSAENOBUFS.
    #[cfg(not(unix))]
    const NO_ROOM: [i32; 2] = [10_024, 10_055];
    let is_one_of_them = |code| NO_ROOM.contains(&code);
    error.kind() == ErrorKind::OutOfMemory || error.raw_os_error().is_some_and(is_one_of_them)
}

/// What the thread of each call needs.
struct Desk<Work> {
    door: Arc<Door>,
    house: Arc<House>,
    refusals: Refusals,
    work: Work,
}

impl<Work: Fn(SocketAddr, Result<KnownPeer, CallError>)> Desk<Work> {
    fn receives(&self, stream: TimedStream, address: SocketAddr, seat: Seat, at_the_door: Arc<()>) {
        let caller = AtTheDoor {
            seat,
            house: &self.house,
            place: Cell::default(),
        };
        let outcome = self.door.let_in_with(stream, &caller);
        let _place_in_the_house = caller.place.take();
        // No longer a stranger.
        drop(caller);
        drop(at_the_door);
        match outcome {
            Ok(peer) => (self.work)(address, Ok(peer)),
            Err(reason) => self.tells_why(address, reason.of_a_stranger()),
        }
    }

    fn tells_why(&self, address: SocketAddr, reason: CallError) {
        let Some(_place) = self.refusals.take_a_place() else {
            self.refusals.untold.fetch_add(1, Ordering::Relaxed);
            return;
        };
        (self.work)(address, Err(reason));
        let callers = self.refusals.untold.swap(0, Ordering::Relaxed);
        if callers > 0 {
            (self.work)(address, Err(CallError::OthersRefused { callers }));
        }
    }
}

/// The threads that say why somebody was refused. A program may write it far away, and strangers may come by thousands.
struct Refusals {
    places: usize,
    taken: AtomicUsize,
    /// How many callers were refused while every place was taken.
    untold: AtomicU64,
}

impl Refusals {
    fn with_places(places: usize) -> Self {
        Self {
            places,
            taken: AtomicUsize::new(0),
            untold: AtomicU64::new(0),
        }
    }

    fn take_a_place(&self) -> Option<PlaceForARefusal<'_>> {
        let place = PlaceForARefusal(self); // given back at once when it is one too many
        (self.taken.fetch_add(1, Ordering::Relaxed) < self.places).then_some(place)
    }
}

/// It is free once this goes, even when the program stops this thread.
struct PlaceForARefusal<'a>(&'a Refusals);

impl Drop for PlaceForARefusal<'_> {
    fn drop(&mut self) {
        self.0.taken.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Somebody who comes in.
struct AtTheDoor<'a> {
    seat: Seat,
    house: &'a Arc<House>,
    place: Cell<Option<PlaceInTheHouse>>,
}

impl Usher for AtTheDoor<'_> {
    fn is_heard(&self) {
        self.seat.is_heard(Instant::now());
    }

    fn gives_a_place_to(&self, person: &Person) -> Result<(), CallError> {
        let place = House::take_a_place(self.house, &person.key);
        self.place
            .set(Some(place.ok_or(CallError::NoPlaceFor(person.key))?));
        Ok(())
    }

    fn has_refused(&self) {
        self.seat.is_refused();
    }
}

type KeyBytes = [u8; PUBLIC_KEY_SIZE_BYTES];

/// Those who were let in, and how many calls each of them has.
#[derive(Debug)]
struct House {
    places: usize,
    most_of_one: usize,
    calls: Mutex<Calls>,
}

#[derive(Debug, Default)]
struct Calls {
    in_all: usize,
    of_each: HashMap<KeyBytes, usize>,
}

impl House {
    fn with_places(places: usize, most_of_one: usize) -> Self {
        Self {
            places,
            most_of_one,
            calls: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_full(&self) -> bool {
        self.lock().in_all >= self.places
    }

    fn take_a_place(house: &Arc<Self>, key: &PublicKey) -> Option<PlaceInTheHouse> {
        let (key, mut calls) = (key.to_bytes(), house.lock());
        let of_this_one = calls.of_each.get(&key).copied().unwrap_or_default();
        if calls.in_all >= house.places || of_this_one >= house.most_of_one {
            return None;
        }
        calls.of_each.insert(key, of_this_one + 1);
        calls.in_all += 1;
        Some(PlaceInTheHouse {
            house: Arc::clone(house),
            key,
        })
    }
}

/// It is free once this goes.
struct PlaceInTheHouse {
    house: Arc<House>,
    key: KeyBytes,
}

impl Drop for PlaceInTheHouse {
    fn drop(&mut self) {
        let mut calls = self.house.lock();
        calls.in_all -= 1;
        if let Some(count) = calls.of_each.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                calls.of_each.remove(&self.key);
            }
        }
    }
}

/// Stops a [`Server`], from any thread.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<Stopping>);

#[derive(Debug, Default)]
struct Stopping {
    is_asked: AtomicBool,
    /// Where the server waits for calls: one of ours wakes it up.
    addresses: Mutex<Vec<SocketAddr>>,
}

impl Stop {
    /// The server takes no call any more, and [`Server::run`] returns. The calls that are open go on.
    pub fn stop(&self) {
        self.0.is_asked.store(true, Ordering::SeqCst);
        let addresses = self.addresses().clone();
        for address in addresses {
            // When this one does not come through, the next caller wakes the server up.
            TcpStream::connect_timeout(&from_here(address), TIME_TO_WAKE_UP).ok();
        }
    }

    fn is_asked(&self) -> bool {
        self.0.is_asked.load(Ordering::SeqCst)
    }

    fn addresses(&self) -> MutexGuard<'_, Vec<SocketAddr>> {
        self.0
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn knows(&self, address: SocketAddr) -> KnownAddress<'_> {
        self.addresses().push(address);
        KnownAddress(self, address)
    }
}

/// Nobody waits there any more once this goes.
struct KnownAddress<'a>(&'a Stop, SocketAddr);

impl Drop for KnownAddress<'_> {
    fn drop(&mut self) {
        let mut addresses = self.0.addresses();
        if let Some(place) = addresses.iter().position(|address| *address == self.1) {
            addresses.swap_remove(place);
        }
    }
}

/// How this computer calls itself: `0.0.0.0` is where a server listens, and not where one calls.
fn from_here(address: SocketAddr) -> SocketAddr {
    let host = if address.ip() == Ipv4Addr::UNSPECIFIED {
        Ipv4Addr::LOCALHOST.into()
    } else if address.ip() == Ipv6Addr::UNSPECIFIED {
        Ipv6Addr::LOCALHOST.into()
    } else {
        address.ip()
    };
    SocketAddr::new(host, address.port())
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
