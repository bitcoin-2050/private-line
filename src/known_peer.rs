// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A call over TCP that nobody can make last for ever.

use std::fmt;
use std::time::Duration;

use crate::error::CallError;
use crate::line::{Heard, Line, only_if};
use crate::people::Person;
use crate::seal::Cipher;
use crate::timed_stream::{Limit, TimedStream};

/// How long the other end may stay silent, unless [`KnownPeer::set_patience`] says otherwise.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long our goodbye may take to leave, when we answer theirs.
const TIME_FOR_A_GOODBYE: Duration = Duration::from_secs(5);

/// A call over TCP to somebody whose key was checked: [`Caller::call`](crate::Caller::call) and
/// [`Door::let_in`](crate::Door::let_in) give one.
///
/// Let go without a goodbye, it stays for what may be on its way to it: what the other end says to a line that is closed would take
/// away what it has not read yet. That is two trips there and back, most often, and eight patiences at most. Let it go before your
/// program ends.
pub struct KnownPeer {
    line: Line<TimedStream>,
    patience: Duration,
}

impl KnownPeer {
    pub(crate) fn new(mut line: Line<TimedStream>) -> Self {
        line.listens_while_it_speaks();
        Self {
            line,
            patience: PATIENCE,
        }
    }

    /// Who is at the other end.
    #[must_use]
    pub fn person(&self) -> &Person {
        self.line.person()
    }

    /// What seals this call.
    #[must_use]
    pub fn cipher(&self) -> Cipher {
        self.line.cipher()
    }

    /// How long the line may stay without a byte that passes, from now on: a minute, unless you say otherwise. A
    /// message that is on its way is waited for as long as it comes, over a line of 300 bytes a second too.
    ///
    /// With no patience at all, `hear` gives a word that has come already, and answers [`CallError::Silence`] when there
    /// is none. It looks once at what has come: a word of more than 8,000 bytes may take several calls, and nothing of it
    /// is lost.
    pub fn set_patience(&mut self, patience: Duration) {
        self.patience = patience;
    }

    /// Sends a word, `question` for example, and bytes. Both ends may speak at the same time. When each has more than
    /// four million bytes to say, `hear` something in between: what comes meanwhile must go somewhere. Once as much waits
    /// for your `hear`, this waits for no answer.
    ///
    /// Once more than three million bytes of yours may wait for a program that is slow, it comes back when that one has heard
    /// about half of them, when it has heard none for a quarter longer than the patience, or after eight patiences.
    ///
    /// On a slow line, it comes back when what is still on its way needs half of the patience at most, or when the other end
    /// has answered nothing for a quarter longer than the patience: its program may be at work. What has left arrives, even when this
    /// program ends right after. [`KnownPeer::hang_up`] says that it was heard.
    ///
    /// # Errors
    ///
    /// [`CallError::TooLong`], and nothing has left then. After any other one, nothing more can be said.
    pub fn say(&mut self, word: &str, bytes: &[u8]) -> Result<(), CallError> {
        self.be_patient();
        self.line.say(word, bytes)
    }

    /// Waits for this word, and gives the bytes that came with it.
    ///
    /// # Errors
    ///
    /// [`CallError::Declined`] when the other end says no, [`CallError::HungUp`] when it has said goodbye,
    /// [`CallError::AnotherWord`], [`CallError::Silence`] when nothing whole came in time: the call goes on after
    /// these. It has ended after the others.
    pub fn hear(&mut self, expected: &str) -> Result<Vec<u8>, CallError> {
        let (heard, bytes) = self.hear_any()?;
        only_if(expected, heard, bytes)
    }

    /// The next word, whatever it is, and its bytes.
    ///
    /// # Errors
    ///
    /// Those of [`KnownPeer::hear`].
    pub fn hear_any(&mut self) -> Result<(String, Vec<u8>), CallError> {
        loop {
            self.be_patient();
            if let Heard::Word(word, bytes) = self.next_heard()? {
                return Ok((word, bytes));
            }
        }
    }

    /// The next word, if it comes in this time. `None` when nothing whole came: what has begun to come is kept for
    /// the next turn. Without any time, it gives what has come already.
    ///
    /// # Errors
    ///
    /// Those of [`KnownPeer::hear`], but silence.
    pub fn hear_within(&mut self, time: Duration) -> Result<Option<(String, Vec<u8>)>, CallError> {
        self.line.stream_mut().allow(Limit::InAll(time));
        self.line.gives_for_each_word(None);
        loop {
            match self.next_heard() {
                Ok(Heard::Word(word, bytes)) => return Ok(Some((word, bytes))),
                Ok(Heard::StillHere) => {}
                Err(CallError::Silence) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
    }

    /// Says no to what was asked, and why. It ends the `hear` of the other end with these words.
    ///
    /// # Errors
    ///
    /// Those of [`KnownPeer::say`].
    pub fn decline(&mut self, reason: &str) -> Result<(), CallError> {
        self.be_patient();
        self.line.decline(reason)
    }

    /// Tells the other end that the answer takes time and that we are at work: it waits as long again. Say it now and
    /// then during a long work, and a short patience is enough at the other end to know a line that is dead from one
    /// where somebody works.
    ///
    /// # Errors
    ///
    /// Those of [`KnownPeer::say`].
    pub fn still_here(&mut self) -> Result<(), CallError> {
        self.be_patient();
        self.line.still_here()
    }

    /// How long ago the last message that was heard had been said, at most. Somebody who holds the line can keep an
    /// order back and let it go later: ask this before you obey one that is worth nothing an hour after. See
    /// [`Line::said_ago`].
    #[must_use]
    pub fn said_ago(&self) -> Duration {
        self.line.said_ago()
    }

    /// Says goodbye, waits for that of the other end, and hangs up. Their program has heard everything that we said
    /// then: each goodbye tells how much was heard before it. What they were saying meanwhile is not kept: `hear` it
    /// before, if it counts.
    ///
    /// It waits for a patience and a quarter for what is on its way, then as long for their goodbye. Only bytes and words of ours
    /// that come, or are heard, for the first time make either of them longer. Whatever they say, it ends after eight patiences.
    ///
    /// # Errors
    ///
    /// [`CallError::NotAllHeard`] when they hung up without hearing our last messages, or are so slow that they had not after
    /// eight patiences, or [`CallError::Declined`] when they had said no meanwhile, with their words. After any other one, the
    /// call was cut, or their goodbye did not come in time, and these messages may be lost.
    pub fn hang_up(mut self) -> Result<(), CallError> {
        self.be_patient();
        let outcome = self.line.waits_for_what_has_left().and_then(|()| {
            // Whoever goes on talking does not hold us.
            self.line.stream_mut().allow(Limit::InAll(self.patience));
            self.line.say_goodbye()
        });
        self.line.stream_mut().shared().close();
        outcome.map_err(|error| self.line.why_there_is_no_goodbye(error))
    }

    fn be_patient(&mut self) {
        self.line.stream_mut().allow(Limit::Patience(self.patience));
        self.line.gives_for_each_word(Some(self.patience));
    }

    fn next_heard(&mut self) -> Result<Heard, CallError> {
        let heard = self.line.next_heard();
        if self.line.owes_a_goodbye() {
            // Theirs may come at the last moment of a `hear_within`: ours has its own time.
            self.line
                .stream_mut()
                .allow(Limit::InAll(TIME_FOR_A_GOODBYE));
            self.line.answer_their_goodbye();
        }
        heard
    }
}

/// Whoever leaves without a goodbye may have asked something: see `Line::leaves`.
impl Drop for KnownPeer {
    fn drop(&mut self) {
        self.be_patient();
        self.line.leaves();
    }
}

/// Shows who is there, and none of what is said.
impl fmt::Debug for KnownPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KnownPeer")
            .field("person", self.person())
            .finish_non_exhaustive()
    }
}
