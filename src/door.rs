// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The side that is called.

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use bitcoin2050_shrincs::PublicKey;

use crate::caller::TIME_TO_BEGIN;
use crate::day::{
    KEYS_LAST_SECONDS, LEAST_SECONDS_SHOWN, SECONDS_LEFT_FOR_NEW_KEYS, end_of_new_keys, now,
};
use crate::day_keys::DayKeys;
use crate::error::{CallError, list_not_read};
use crate::exchange::{self, Answering, Seals, Shown};
use crate::known_peer::KnownPeer;
use crate::line::Line;
use crate::own_key::OwnKey;
use crate::people::{People, Person};
use crate::seal::CipherSet;
use crate::secrets::{STACK_OF_THE_KEYS, leaving_nothing};
use crate::seen_signatures::SeenSignatures;
use crate::timed_stream::{Limit, TimedStream};

/// After new keys could not be signed, how long until the next try.
const TIME_BETWEEN_TRIES_SECONDS: u64 = 600;
/// How often a door looks whether its keys need new ones. A computer that slept is seen this way too.
const TIME_BETWEEN_LOOKS: Duration = Duration::from_secs(60);

/// The side that is called: who may come in, and what proves that it is the right one.
pub struct Door {
    side: Arc<Side>,
    people: Box<dyn People>,
    /// The thread that makes new keys ends when this goes.
    _is_open: Sender<()>,
}

/// What the thread that signs needs too.
struct Side {
    purpose: String,
    own_key: OwnKey,
    keys: Mutex<Arc<DayKeys>>,
    /// When new keys were asked for the last time, in seconds since 1970.
    last_try: AtomicU64,
    /// Those of the callers.
    seen: SeenSignatures,
}

impl Door {
    /// `purpose` is the name of your program, the same as that of its [`Caller`](crate::Caller)s, and `people` those
    /// who may come in. It signs its keys of the day now, which takes a tenth of a second on a recent processor, and
    /// a second or more on another one; then twice a day, in a thread of its own, whether somebody calls or not.
    ///
    /// Put nothing private in this name: whoever has the public key of the server can check whether a name that they
    /// think of is the right one.
    ///
    /// # Errors
    ///
    /// Our key cannot be used.
    pub fn new(
        purpose: &str,
        own_key: OwnKey,
        people: impl People + 'static,
    ) -> Result<Self, CallError> {
        Self::looking_every(TIME_BETWEEN_LOOKS, purpose, own_key, people)
    }

    fn looking_every(
        pause: Duration,
        purpose: &str,
        own_key: OwnKey,
        people: impl People + 'static,
    ) -> Result<Self, CallError> {
        let keys = DayKeys::signed(&own_key, purpose, end_of_new_keys(now()?)?)?;
        let side = Arc::new(Side {
            purpose: purpose.to_owned(),
            own_key,
            keys: Mutex::new(Arc::new(keys)),
            last_try: AtomicU64::new(0),
            seen: SeenSignatures::default(),
        });
        let (is_open, door) = channel();
        let of_the_thread = Arc::downgrade(&side);
        // Without a thread left for this, the calls themselves ask for new keys.
        thread::Builder::new()
            .spawn(move || renew_while_it_is_open(&of_the_thread, &door, pause))
            .ok();
        Ok(Self {
            side,
            people: Box::new(people),
            _is_open: is_open,
        })
    }

    /// Our key.
    #[must_use]
    pub fn own_key(&self) -> &OwnKey {
        &self.side.own_key
    }

    /// Lets the caller in if they are in the list. Nothing of what they ask is heard before the last line of this. A
    /// thread of yours that does it needs 512 KiB of stack at least.
    /// [`serve`](crate::serve) does it for many callers at once, and one who says nothing keeps this one for forty-five
    /// seconds.
    ///
    /// # Errors
    ///
    /// Why they are not let in, [`CallError::NotInTheList`] or [`CallError::NotSigned`] for example, or the line
    /// failed.
    pub fn let_in(&self, connection: TcpStream) -> Result<KnownPeer, CallError> {
        let stream = TimedStream::new(connection, Limit::Patience(TIME_TO_BEGIN))?;
        self.let_in_with(stream, &Nobody)
    }

    /// The same, over a stream that is open already, whatever it is. It waits as long as the stream does: give it a
    /// timeout before, or a stranger who says nothing keeps you. With `&mut stream`, you still have it when they are
    /// not let in: closed at once, some lines take away what was on its way, and they would not read that they are
    /// refused.
    ///
    /// # Errors
    ///
    /// Those of [`Door::let_in`].
    pub fn let_in_on<Stream: Read + Write>(
        &self,
        stream: Stream,
    ) -> Result<Line<Stream>, CallError> {
        self.welcome(stream, &Nobody)
            .map_err(|not_in| not_in.reason)
    }

    /// Whether this person may still come in. Ask it now and then when a call lasts for hours: their key may be gone
    /// since.
    ///
    /// # Errors
    ///
    /// The list cannot be read now.
    pub fn still_lets_in(&self, person: &Person) -> Result<bool, CallError> {
        let found = self.people.who_has(&person.key);
        found
            .map(|found| found.is_some())
            .map_err(|error| list_not_read(&error))
    }

    pub(crate) fn let_in_with(
        &self,
        stream: TimedStream,
        usher: &dyn Usher,
    ) -> Result<KnownPeer, CallError> {
        match self.welcome(stream, usher) {
            Ok(line) => Ok(KnownPeer::new(line)),
            Err(not_in) => {
                if let Some(told) = not_in.told {
                    usher.has_refused();
                    told.close_gently();
                }
                Err(not_in.reason)
            }
        }
    }

    fn welcome<Stream: Read + Write>(
        &self,
        mut stream: Stream,
        usher: &dyn Usher,
    ) -> Result<Line<Stream>, NotIn<Stream>> {
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let (seals, shown) = self.side.answer(&mut stream, usher)?;
            let person = shown.verdict.and_then(|()| self.who_has(&shown.key));
            match person.and_then(|person| usher.gives_a_place_to(&person).map(|()| person)) {
                Ok(person) => {
                    let mut line = Line::new(stream, person, seals);
                    line.welcome()?;
                    Ok(line)
                }
                // That is no verdict on them: they are hung up on, and call again.
                Err(reason) if reason.is_our_own_trouble() => Err(reason.into()),
                Err(reason) => {
                    let nameless = Person {
                        name: String::new(),
                        key: shown.key,
                    };
                    let told = Line::new(stream, nameless, seals).refuse()?;
                    Err(NotIn {
                        reason,
                        told: Some(told),
                    })
                }
            }
        })
    }

    fn who_has(&self, key: &PublicKey) -> Result<Person, CallError> {
        let found = self.people.who_has(key);
        let person = found.map_err(|error| list_not_read(&error))?;
        person.ok_or(CallError::NotInTheList(*key))
    }
}

/// Who looks after the callers while they come in: a server has places for them.
pub(crate) trait Usher {
    /// They have shown a little more of who they are.
    fn is_heard(&self);

    /// They are in the list. An error leaves them out, and they call again.
    fn gives_a_place_to(&self, person: &Person) -> Result<(), CallError>;

    /// They were told that they are refused, and may still be reading it.
    fn has_refused(&self);
}

/// For a call that is let in alone.
struct Nobody;

impl Usher for Nobody {
    fn is_heard(&self) {}

    fn gives_a_place_to(&self, _person: &Person) -> Result<(), CallError> {
        Ok(())
    }

    fn has_refused(&self) {}
}

/// Somebody who is not let in.
struct NotIn<Stream> {
    reason: CallError,
    /// Their line, when they were told that they are refused: it is still on its way to them.
    told: Option<Stream>,
}

impl<Stream> From<CallError> for NotIn<Stream> {
    fn from(reason: CallError) -> Self {
        Self { reason, told: None }
    }
}

impl Side {
    fn answer(
        self: &Arc<Self>,
        stream: &mut (impl Read + Write),
        usher: &dyn Usher,
    ) -> Result<(Seals, Shown), CallError> {
        let keys = self.keys_of_the_day()?;
        let answering = Answering {
            purpose: &self.purpose,
            keys: &keys,
            ciphers: CipherSet::of_this_processor(),
            is_heard: &|| usher.is_heard(),
            seen: &self.seen,
        };
        exchange::answer(stream, &answering)
    }

    /// Those of now, for the whole of a call. New ones are made by another thread, long before: nobody waits for a
    /// signature, but after a night when this computer slept, or when its clock was set. Then one call signs, and those
    /// that come at the same time wait for it.
    fn keys_of_the_day(self: &Arc<Self>) -> Result<Arc<DayKeys>, CallError> {
        let now = now()?;
        let mut current = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let left = current.end.saturating_sub(now);
        let have_ended = !(1..=KEYS_LAST_SECONDS).contains(&left);
        let end_soon = left < LEAST_SECONDS_SHOWN;
        if have_ended || (end_soon && self.is_the_one_to_sign(now)) {
            match self.new_keys(now) {
                Ok(keys) => *current = Arc::new(keys),
                Err(error) if have_ended => return Err(error),
                Err(_) => {} // these are still good for whoever has the same time as we do
            }
        }
        let keys = Arc::clone(&current);
        drop(current);
        if keys.end.saturating_sub(now) < SECONDS_LEFT_FOR_NEW_KEYS && self.is_the_one_to_sign(now)
        {
            let side = Arc::clone(self);
            // When there is no thread left, or no key, the calls go on until these end, and another one tries before
            // that.
            thread::Builder::new()
                .spawn(move || side.take_new_keys(now))
                .ok();
        }
        Ok(keys)
    }

    /// Without a clock, or without the key, nothing changes: the calls say what is wrong once the keys have ended.
    fn renew_if_it_is_time(&self) {
        let Ok(now) = now() else { return };
        let end = self.keys.lock().unwrap_or_else(PoisonError::into_inner).end;
        let are_good =
            (SECONDS_LEFT_FOR_NEW_KEYS..=KEYS_LAST_SECONDS).contains(&end.saturating_sub(now));
        if !are_good && self.is_the_one_to_sign(now) {
            self.take_new_keys(now);
        }
    }

    fn is_the_one_to_sign(&self, now: u64) -> bool {
        let last_try = self.last_try.load(Ordering::Relaxed);
        now.saturating_sub(last_try) >= TIME_BETWEEN_TRIES_SECONDS
            && self
                .last_try
                .compare_exchange(last_try, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    fn take_new_keys(&self, now: u64) {
        if let Ok(keys) = self.new_keys(now) {
            *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
        }
    }

    fn new_keys(&self, now: u64) -> Result<DayKeys, CallError> {
        DayKeys::signed(&self.own_key, &self.purpose, end_of_new_keys(now)?)
    }
}

/// Makes new keys in time, whether somebody calls or not: the first who calls after a quiet day finds keys that are good
/// for long.
fn renew_while_it_is_open(side: &Weak<Side>, door: &Receiver<()>, pause: Duration) {
    while door.recv_timeout(pause) == Err(RecvTimeoutError::Timeout) {
        let Some(side) = side.upgrade() else { return };
        side.renew_if_it_is_time();
    }
}

/// Shows whose side it is, and nothing secret.
impl fmt::Debug for Door {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Door")
            .field("purpose", &self.side.purpose)
            .field("own_key", &self.side.own_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;
