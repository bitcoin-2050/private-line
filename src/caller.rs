// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The one who calls.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::call_keys::{CallKeys, OneCallPair};
use crate::day::{KEYS_LAST_SECONDS, SECONDS_LEFT_FOR_NEW_KEYS, end_of_new_keys, now};
use crate::error::{CallError, KeyFileError};
use crate::exchange::{self, Calling};
use crate::known_peer::KnownPeer;
use crate::line::Line;
use crate::own_key::OwnKey;
use crate::people::Person;
use crate::private_file::{read_private_file, replace_private_file};
use crate::seal::CipherSet;
use crate::secrets::{STACK_OF_THE_KEYS, Secret, leaving_nothing};
use crate::seen_signatures::SeenSignatures;
use crate::timed_stream::{Limit, TimedStream};

/// How long the line may stay without a byte while a call begins. The longest message, 9,314 bytes, takes 31 seconds
/// to cross a line of 300 bytes a second, and its answer comes after it.
pub(crate) const TIME_TO_BEGIN: Duration = Duration::from_secs(45);
/// When there is no place at the door, how long until we call again, each time.
const PAUSES_BETWEEN_CALLS_MS: [u64; 8] = [100, 200, 400, 800, 1_000, 1_000, 1_000, 1_000];

/// A name may have several addresses, and the first one may be dead, that of IPv6 most often. The next one is called too
/// when nobody has answered after this time (RFC 8305, 5).
const HEAD_START_OF_AN_ADDRESS: Duration = Duration::from_millis(250);

/// The side that calls: who we are, and the program that we call for.
///
/// It makes its keys of the day at the first call, and keeps them for the next ones: keep it too, and share it
/// between your threads. A clone shares these keys: `caller.clone().within(time)` is for one call that has its own time.
/// A call needs a thread with 512 KiB of stack at least, and those that Rust makes have more.
#[derive(Clone)]
pub struct Caller {
    side: Arc<Side>,
    ciphers: CipherSet,
    /// How long a call may take to begin, when it was said.
    time: Option<Duration>,
}

/// What a thread that signs needs too.
struct Side {
    purpose: String,
    own_key: OwnKey,
    keys: Mutex<Option<KeptKeys>>,
    /// Those of the servers that were called.
    seen: SeenSignatures,
}

/// What one call shows of us, however many times it is tried: whoever hangs up at the door does not make us use a pair
/// each time.
struct OneCall {
    keys: Arc<CallKeys>,
    /// In a place of its own: it leaves no copy behind.
    pair: Box<OneCallPair>,
}

/// Why one try of a call failed.
struct Failed {
    why: CallError,
    /// Our first word had left with this call. It is not said a second time, and no other error hides this one.
    word_has_left: bool,
}

impl From<CallError> for Failed {
    fn from(why: CallError) -> Self {
        Self {
            why,
            word_has_left: false,
        }
    }
}

/// The keys of the day, and whether they are in their file too.
struct KeptKeys {
    keys: Arc<CallKeys>,
    in_a_file: Result<(), KeyFileError>,
}

impl Caller {
    /// `purpose` is the name of your program, `shop v1` for example. Both ends give the same, so that keys made for
    /// one program are worth nothing in another. Put nothing private in it: see [`Door::new`](crate::Door::new).
    #[must_use]
    pub fn new(purpose: &str, own_key: OwnKey) -> Self {
        let side = Side {
            purpose: purpose.to_owned(),
            own_key,
            keys: Mutex::new(None),
            seen: SeenSignatures::default(),
        };
        Self {
            side: Arc::new(side),
            ciphers: CipherSet::of_this_processor(),
            time: None,
        }
    }

    /// The same for somebody who waits in front of a door: past this time, a call that has not begun has failed. All of
    /// it counts, to find the address of a name and to sign the keys of the day too. Sign them before the first call, with
    /// [`Caller::prepare`]: a signature that takes the whole time gives [`CallError::KeysNotReady`], and nobody is
    /// called. It goes on meanwhile, and the next call finds it done. Without this, a silence of forty-five seconds
    /// ends a call that begins.
    #[must_use]
    pub fn within(self, time: Duration) -> Self {
        Self {
            time: Some(time),
            ..self
        }
    }

    /// Never takes AES, whatever the processors have.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_chacha_alone(self) -> Self {
        Self {
            ciphers: CipherSet::CHACHA_ALONE,
            ..self
        }
    }

    /// Our key.
    #[must_use]
    pub fn own_key(&self) -> &OwnKey {
        &self.side.own_key
    }

    /// Where our keys of the day are kept, beside the file of our key. They are a secret for as long as they last:
    /// keep them out of your copies. `None` for a key in memory.
    #[must_use]
    pub fn file_of_the_day(&self) -> Option<PathBuf> {
        self.side.file_of_the_day()
    }

    /// Makes the keys of the day now, if there are none: the first call does not wait for a signature then. That
    /// takes a tenth of a second on a recent processor, and a second or more on another one.
    ///
    /// # Errors
    ///
    /// Our key cannot be used; or the keys of the day could not be kept in their file. Calls work in the last case,
    /// but each run of the program will sign again.
    pub fn prepare(&self) -> Result<(), CallError> {
        self.side.with_keys(|kept| kept.in_a_file.clone())??;
        Ok(())
    }

    /// Calls the program at `address`, `203.0.113.7:7100` or `my-house.example:7100`, and goes no further unless
    /// `expected` answers. When it returns, both ends know who is there.
    ///
    /// When too many call at the same time, it calls again, for some seconds.
    ///
    /// # Errors
    ///
    /// [`CallError::SomebodyElse`], [`CallError::Refused`], [`CallError::AnotherDay`], [`CallError::NoAddress`],
    /// [`CallError::KeysNotReady`] with [`Caller::within`], or the line failed.
    pub fn call(&self, address: &str, expected: &Person) -> Result<KnownPeer, CallError> {
        self.call_again_and_again(address, |one_call, addresses, end| {
            let mut line = self.begin(one_call, addresses, expected, end)?;
            // Nothing that counts was said yet: nothing is lost.
            line.wait_for_the_welcome()
                .map_err(CallError::at_the_door)?;
            Ok(KnownPeer::new(line))
        })
    }

    /// The same, and the first word leaves with the call. Far away, this saves a whole trip there and back: the
    /// answer comes as soon as with TLS 1.3. Nobody but `expected` can read this word. When this returns, they are
    /// there and we are let in; that they have heard the word, their answer says.
    ///
    /// # Errors
    ///
    /// Those of [`Caller::call`]. [`CallError::Cut`], [`CallError::Silence`], [`CallError::Stream`] and
    /// [`CallError::WelcomeChanged`] do not say whether the word was heard: call again only if it may be heard twice.
    /// After any other one, nobody has heard it. [`CallError::may_have_been_heard`] tells them apart.
    pub fn call_and_say(
        &self,
        address: &str,
        expected: &Person,
        word: &str,
        bytes: &[u8],
    ) -> Result<KnownPeer, CallError> {
        self.call_again_and_again(address, |one_call, addresses, end| {
            let mut line = self.begin(one_call, addresses, expected, end)?;
            let welcome = line
                .say(word, bytes)
                .and_then(|()| line.wait_for_the_welcome());
            welcome.map_err(|error| Failed {
                why: error.after_the_first_word(),
                word_has_left: true,
            })?;
            Ok(KnownPeer::new(line))
        })
    }

    /// Calls over a stream that is open already, whatever it is: a socket of yours, a serial line, a tunnel. It waits
    /// as long as the stream does: give it a timeout before.
    ///
    /// # Errors
    ///
    /// Those of [`Caller::call`].
    pub fn call_on<Stream: Read + Write>(
        &self,
        stream: Stream,
        expected: &Person,
    ) -> Result<Line<Stream>, CallError> {
        let one_call = OneCall::with(self.side.keys_of_the_day()?)?;
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let mut line = self
                .exchange_on(stream, &one_call, expected)
                .map_err(CallError::at_the_door)?;
            line.wait_for_the_welcome()
                .map_err(CallError::at_the_door)?;
            Ok(line)
        })
    }

    /// `call_once` is given what we show, the addresses, and when everything must be over.
    fn call_again_and_again(
        &self,
        address: &str,
        call_once: impl Fn(&OneCall, &[SocketAddr], Option<Instant>) -> Result<KnownPeer, Failed>,
    ) -> Result<KnownPeer, CallError> {
        let end = self.time.and_then(|time| Instant::now().checked_add(time));
        let addresses = addresses_of(address, end)?;
        let one_call = OneCall::with(self.keys_before(end)?)?;
        let last_try = end.unwrap_or_else(|| Instant::now() + TIME_TO_BEGIN);
        let call =
            || leaving_nothing::<STACK_OF_THE_KEYS, _>(|| call_once(&one_call, &addresses, end));

        let mut outcome = call();
        for pause in PAUSES_BETWEEN_CALLS_MS {
            let pause = a_part_of(Duration::from_millis(pause));
            let is_full = |failed: &Failed| failed.why == CallError::HungUpAtTheDoor;
            if !outcome.as_ref().is_err_and(is_full) || Instant::now() + pause >= last_try {
                break;
            }
            thread::sleep(pause);
            outcome = match call() {
                // Nobody answers any more: how they hung up says more about it.
                Err(Failed {
                    why: CallError::NoAddress { .. } | CallError::Silence,
                    word_has_left: false,
                }) => break,
                next => next,
            };
        }
        outcome.map_err(|failed| failed.why)
    }

    /// The first two messages, and what we say in the third.
    fn begin(
        &self,
        one_call: &OneCall,
        addresses: &[SocketAddr],
        expected: &Person,
        end: Option<Instant>,
    ) -> Result<Line<TimedStream>, CallError> {
        let connects = Instant::now();
        let tcp = connect(addresses, end)?;
        let connected_in = connects.elapsed();
        let limit = end.map_or(Limit::Patience(TIME_TO_BEGIN), |end| {
            Limit::InAll(end.saturating_duration_since(Instant::now()))
        });
        let stream = TimedStream::new(tcp, limit)?;
        let mut line = self
            .exchange_on(stream, one_call, expected)
            .map_err(CallError::at_the_door)?;
        line.listens_while_it_speaks();
        line.knows_the_connection(connected_in);
        Ok(line)
    }

    fn exchange_on<Stream: Read + Write>(
        &self,
        mut stream: Stream,
        one_call: &OneCall,
        expected: &Person,
    ) -> Result<Line<Stream>, CallError> {
        let calling = Calling {
            purpose: &self.side.purpose,
            keys: &one_call.keys,
            one_call: &one_call.pair,
            ciphers: self.ciphers,
            expected: &expected.key,
            seen: &self.side.seen,
        };
        let seals = exchange::call(&mut stream, &calling)?;
        Ok(Line::new(stream, expected.clone(), seals))
    }

    /// Those of now, or why there are none when the time is over.
    fn keys_before(&self, end: Option<Instant>) -> Result<Arc<CallKeys>, CallError> {
        if let Some(keys) = self.side.keys_at_hand() {
            return Ok(keys);
        }
        let side = Arc::clone(&self.side);
        in_time(end, CallError::KeysNotReady, move || side.keys_of_the_day())
    }
}

impl OneCall {
    fn with(keys: Arc<CallKeys>) -> Result<Self, CallError> {
        let pair = leaving_nothing::<STACK_OF_THE_KEYS, _>(|| keys.pair_of_a_call().map(Box::new));
        Ok(Self {
            pair: pair.ok_or(CallError::BadSignature)?,
            keys,
        })
    }
}

impl Side {
    fn file_of_the_day(&self) -> Option<PathBuf> {
        self.own_key.file_of_the_day(&self.purpose)
    }

    /// Those that are there already. `None` when somebody must make them, or is making them.
    fn keys_at_hand(&self) -> Option<Arc<CallKeys>> {
        let kept = self.keys.try_lock().ok()?;
        let keys = &kept.as_ref()?.keys;
        are_good(keys, now().ok()?).then(|| Arc::clone(keys))
    }

    fn keys_of_the_day(&self) -> Result<Arc<CallKeys>, CallError> {
        self.with_keys(|kept| Arc::clone(&kept.keys))
    }

    /// Those of now. When they end, one thread makes others, and those that call at the same time wait for it.
    fn with_keys<T>(&self, work: impl FnOnce(&KeptKeys) -> T) -> Result<T, CallError> {
        let now = now()?;
        let mut current = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = current.as_ref().filter(|kept| are_good(&kept.keys, now)) {
            return Ok(work(kept));
        }
        let kept = match self.keys_in_their_file(now) {
            Some(keys) => KeptKeys {
                keys: Arc::new(keys),
                in_a_file: Ok(()),
            },
            None => self.new_keys(now)?,
        };
        Ok(work(current.insert(kept)))
    }

    /// A file that is damaged, that has ended or that is for another key is the same as none: new keys take its
    /// place.
    fn keys_in_their_file(&self, now: u64) -> Option<CallKeys> {
        let path = self.file_of_the_day()?;
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let file = Zeroizing::new(read_private_file(&path).ok()?);
            let keys = CallKeys::from_file(&file, &self.own_key, &self.purpose)?;
            // The seed was changed when it does not give the pairs that were signed.
            (are_good(&keys, now) && keys.pair_of_a_call().is_some()).then_some(keys)
        })
    }

    fn new_keys(&self, now: u64) -> Result<KeptKeys, CallError> {
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let keys = CallKeys::signed(&self.own_key, &self.purpose, end_of_new_keys(now)?)?;
            let in_a_file = match self.file_of_the_day() {
                Some(path) => {
                    self.own_key.forget_the_days_before(now);
                    replace_private_file(&path, &keys.to_file())
                }
                None => Ok(()),
            };
            Ok(KeptKeys {
                keys: Arc::new(keys),
                in_a_file,
            })
        })
    }
}

/// Whether a program would take this file as the keys of the day of `own_key`: for the fuzzing.
#[cfg(feature = "test-support")]
#[must_use]
pub fn file_of_the_day_is_sound(file: &[u8], own_key: &OwnKey, purpose: &str) -> bool {
    CallKeys::from_file(file, own_key, purpose).is_some_and(|keys| keys.pair_of_a_call().is_some())
}

/// Keys whose end is too far were made by a clock that was wrong.
fn are_good(keys: &CallKeys, now: u64) -> bool {
    (SECONDS_LEFT_FOR_NEW_KEYS..=KEYS_LAST_SECONDS).contains(&keys.end.saturating_sub(now))
}

/// Those who found the door full together do not come back together: from half of the pause to the whole of it.
fn a_part_of(pause: Duration) -> Duration {
    // Without a random byte, this is a pause all the same.
    let [random] = Secret::fresh().map_or([0], |bytes| *bytes);
    let share = f32::from(random) / f32::from(u8::MAX);
    pause.mul_f32(f32::midpoint(share, 1.0))
}

/// Does a work that nothing stops, and waits for it until `end`. Past that, it goes on in its thread, and this gives
/// `too_late`: which work took the time is for the caller of this to say.
fn in_time<T: Send + 'static>(
    end: Option<Instant>,
    too_late: CallError,
    work: impl FnOnce() -> Result<T, CallError> + Send + 'static,
) -> Result<T, CallError> {
    let Some(end) = end else {
        return work();
    };
    let (sender, outcome) = channel();
    thread::Builder::new()
        .spawn(move || sender.send(work()).ok()) // nobody may be waiting any more
        .map_err(|error| CallError::Stream(error.kind()))?;
    outcome
        .recv_timeout(end.saturating_duration_since(Instant::now()))
        .unwrap_or(Err(too_late))
}

/// `203.0.113.7:7100`, or a name: `my-house.example:7100`.
fn addresses_of(address: &str, end: Option<Instant>) -> Result<Vec<SocketAddr>, CallError> {
    if let Ok(numbers) = address.parse() {
        return Ok(vec![numbers]);
    }
    let name = address.to_owned();
    let too_late = CallError::NoAddress {
        address: name.clone(),
        kind: ErrorKind::TimedOut,
    };
    in_time(end, too_late, move || {
        let found = name.to_socket_addrs();
        let found: io::Result<Vec<_>> = found.map(Iterator::collect);
        let kind = match found {
            Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
            Err(error) if error.kind() == ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            // For a name that leads nowhere, the standard library gives an error that has no name.
            Ok(_) | Err(_) => ErrorKind::NotFound,
        };
        Err(CallError::NoAddress {
            address: name,
            kind,
        })
    })
}

fn connect(addresses: &[SocketAddr], end: Option<Instant>) -> Result<TcpStream, CallError> {
    let end = end.unwrap_or_else(|| Instant::now() + TIME_TO_BEGIN);
    first_that_answers(addresses, end, connect_to)
}

/// The first address that answers: each has a head start, then the next one is called too. Without any, why the last one
/// did not.
fn first_that_answers<Connection: Send + 'static>(
    addresses: &[SocketAddr],
    end: Instant,
    connect_to: fn(SocketAddr, Instant) -> Result<Connection, CallError>,
) -> Result<Connection, CallError> {
    if let [address] = addresses {
        return connect_to(*address, end);
    }
    let (sender, outcomes) = channel();
    let mut last_failure = CallError::Silence;
    for address in addresses.iter().copied() {
        let sender = sender.clone();
        // A line that is no longer wanted closes when its thread ends.
        let call = move || sender.send(connect_to(address, end)).ok();
        thread::Builder::new()
            .spawn(call)
            .map_err(|error| CallError::Stream(error.kind()))?;
        let head_start =
            HEAD_START_OF_AN_ADDRESS.min(end.saturating_duration_since(Instant::now()));
        match outcomes.recv_timeout(head_start) {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(failure)) => last_failure = failure,
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }
    drop(sender);
    // Until the last of their threads has ended, and each of them knows when the time is over.
    for outcome in outcomes {
        match outcome {
            Ok(connection) => return Ok(connection),
            Err(failure) => last_failure = failure,
        }
    }
    Err(last_failure)
}

fn connect_to(address: SocketAddr, end: Instant) -> Result<TcpStream, CallError> {
    let time = end.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(CallError::Silence);
    }
    TcpStream::connect_timeout(&address, time).map_err(|error| {
        if error.kind() == ErrorKind::TimedOut {
            return CallError::Silence;
        }
        CallError::NoAddress {
            address: address.to_string(),
            kind: error.kind(),
        }
    })
}

/// Shows whose side it is, and nothing secret.
impl fmt::Debug for Caller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Caller")
            .field("purpose", &self.side.purpose)
            .field("own_key", &self.side.own_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "caller_tests.rs"]
mod tests;
