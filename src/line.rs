// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A line that has two ends and no more: every word is sealed by one of them, and opened by the other alone.
//!
//! # What gives time
//!
//! Every wait lasts for the patience of our program, and a quarter more when an answer may still come. Without anything else, an honest slow line would never
//! carry a long word. But the other end must not choose for how long it holds us, so nothing else gives time than this:
//!
//! - what is on its way of ours when we ask: the time that it needs to come, the patience at most;
//! - the bytes of a word: a second for each 300 of them. Those of ours count when the system takes them, and when the other end says for the first time that
//!   they came. Those of theirs count while they come, for we keep them until our program hears them, and we keep four of the longest words at most. Whoever
//!   hangs up keeps none, and they give nothing then;
//! - a word of ours that their program has heard: the patience again, once. `say` waits for that too, once much of ours may wait for a program that is slow;
//! - a question of their line, to a program that hears: the patience again, once until it has a word. They go on when they have our answer, a trip later;
//! - `still here`, to a program that hears: the patience again. That is what it is for, and `hear_within` does not listen to it.
//!
//! All of that gives no more than some patiences to one `say` that waits for their program, to one `hang_up`, or to whoever leaves
//! (`MOST_PATIENCES_FOR_THEIR_PROGRAM`): there may be thousands of our words, and somebody may lie about each.
//!
//! An answer that says the same again, or less than before, or more than there is, gives nothing. Nor do the bytes of a message between the two lines,
//! theirs or ours.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::time::Duration;

use zeroize::{Zeroize, Zeroizing};

use crate::clock::Instant;
use crate::crossing::{Asked, Crossing, Departure};
use crate::error::CallError;
use crate::exchange::{Clock, Seals};
use crate::people::Person;
use crate::question::{
    Occasion, Question, TheirWait, Told, in_milliseconds, kept_for_the_way, listened_after,
    listened_for,
};
use crate::seal::{Cipher, Seal, TAG_BYTES};
use crate::their_clock::TheirClock;
use crate::timed_stream::{TimedStream, time_on_the_slowest_line};
use crate::unheard::Unheard;

/// What one message may hold. Cut what is larger in pieces.
pub const MOST_BYTES: usize = 1 << 20;
/// What the word in front of a message may have.
pub const MOST_WORD_BYTES: usize = u8::MAX as usize;

/// In front of each message: how long the sealed part is, tag included. It can be read on the way, and not changed.
const LENGTH_BYTES: usize = 4;
/// After the bytes and their word: how long the word is, when it was said, and what kind of message it is.
const WORD_LENGTH_BYTES: usize = 1;
const TIME_BYTES: usize = 8;
const KIND_BYTES: usize = 1;
const END_BYTES: usize = WORD_LENGTH_BYTES + TIME_BYTES + KIND_BYTES;
const LEAST_SEALED_BYTES: usize = END_BYTES + TAG_BYTES;
const MOST_SEALED_BYTES: usize = MOST_BYTES + MOST_WORD_BYTES + LEAST_SEALED_BYTES;
/// What is read from the stream at once, when a small message is waited for: often the whole of it.
const AHEAD_BYTES: usize = 8 * 1024;
/// What the other end says while we speak is opened, and waits to be heard, up to this.
const MOST_BYTES_WAITING: usize = 4 * MOST_BYTES;
/// A program that hears one word after the other makes its line look at what has come no more often than this: a line that carries a lot is
/// read all the time.
const TIME_BETWEEN_LOOKS: Duration = Duration::from_millis(100);
/// Two programs that answer each other at once never ask: a silence of a sixteenth of the patience comes first.
const PARTS_OF_A_PATIENCE_BEFORE_WE_ASK: u32 = 16;

/// Whoever hangs up, or leaves, is there for no longer than this in all, whatever they say. And whoever speaks waits no longer than this for a program that
/// hears our words: there may be thousands of them, and somebody may lie about each.
const MOST_PATIENCES_FOR_THEIR_PROGRAM: u32 = 8;

/// What a message is. The words of a program never mean something for the call itself.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    /// A word of the program.
    Said = 0,
    Welcome = 1,
    Refused = 2,
    Declined = 3,
    /// Its bytes are a number, on eight bytes, the smallest first: how many words and refusals were heard before it.
    Goodbye = 4,
    StillHere = 5,
    /// The beginning of a word, or what follows it: the rest comes in the next messages, and its end with the word itself.
    Piece = 6,
    /// How much has come? Its bytes are those of a [`Question`].
    Asks = 7,
    /// This many bytes, lengths included, from the first message on. A number like that of the goodbye.
    Comes = 8,
    /// How many words has your program heard? Its bytes are those of [`TheirWait`].
    Waits = 9,
    /// This many words and refusals. A number like that of the goodbye.
    Hears = 10,
}

impl Kind {
    /// It comes from a program, with bytes of it: it may be long.
    fn is_a_word(self) -> bool {
        matches!(self, Self::Said | Self::Declined)
    }

    /// One line says it to the other, and no program hears it.
    fn is_between_lines(self) -> bool {
        matches!(
            self,
            Self::Piece | Self::Asks | Self::Comes | Self::Waits | Self::Hears
        )
    }

    fn from_byte(byte: u8) -> Option<Self> {
        let all = [
            Self::Said,
            Self::Welcome,
            Self::Refused,
            Self::Declined,
            Self::Goodbye,
            Self::StillHere,
            Self::Piece,
            Self::Asks,
            Self::Comes,
            Self::Waits,
            Self::Hears,
        ];
        all.into_iter().find(|kind| *kind as u8 == byte)
    }
}

/// A word that came with its bytes, or a sign of life.
pub(crate) enum Heard {
    Word(String, Vec<u8>),
    StillHere,
}

/// A call over a stream of yours, to somebody whose key was checked: [`Caller::call_on`](crate::Caller::call_on) and
/// [`Door::let_in_on`](crate::Door::let_in_on) give one.
///
/// It waits as long as the stream does. When the stream has a timeout, [`Line::hear`] gives [`CallError::Silence`]
/// and loses nothing: call it again, and it goes on where it stopped, in the middle of a message too. A [`Line::say`]
/// that was stopped in the middle ends the line. On Windows, a `TcpStream` may lose what comes when its timeout ends a read:
/// the `TimedTcpStream` of `bitcoin2050-timed-stream` does not.
pub struct Line<Stream> {
    stream: Stream,
    person: Person,
    ours: Seal,
    theirs: Seal,
    clock: Clock,
    their_clock: TheirClock,
    outgoing: Vec<u8>,
    /// The last question that we have heard, while it is waited for an answer; and what is left of an answer that found no room
    /// on the line: it leaves before the next message. And how many of their bytes they know to have come.
    question: Option<Question>,
    told: Option<Told>,
    /// The same about the words that our program has heard.
    their_wait: Option<TheirWait>,
    told_heard: Option<Told>,
    unsent: Vec<u8>,
    /// An answer is in `unsent`. The next one waits until it has left: whoever asks and reads nothing would fill our memory.
    has_unsent_answer: bool,
    incoming: Incoming,
    /// The pieces of the word that is coming, and when it was begun.
    pieces: Zeroizing<Vec<u8>>,
    begun_at_ms: Option<u64>,
    /// Opened while we were speaking, and not heard yet.
    waiting: Waiting,
    ways: Option<Ways<Stream>>,
    crossing: Crossing,
    /// How many bytes we have sealed, how many of them have come, and until how many we have asked for answers.
    sealed_bytes: u64,
    came_bytes: u64,
    /// How many bytes of what has come were no word.
    no_word_bytes: u64,
    /// Those that nobody has to tell us about any more: they have come, or nobody has answered.
    settled_bytes: u64,
    asked_until: u64,
    /// The last question.
    asked: Asked,
    /// How long we wait for each of these answers, and how much longer for the first one: the question leaves behind what is on its way.
    listens_for: Duration,
    leaves_behind: Duration,
    /// The words that had given us time when we asked.
    gave_time_before: u64,
    /// Until when they may leave, and when the last message that came from there was said, by the clock of who answers.
    answered_by: Duration,
    they_said_at: Duration,
    /// When we took in all that had come.
    looked_at: Instant,
    /// How old the last message is, at most.
    age: Duration,
    /// Words and refusals: how many we have said, and how many of theirs our program has heard.
    said: u64,
    heard: u64,
    /// How many of ours their program has heard, as far as we were told, and how much the others hold there.
    known_heard: u64,
    unheard: Unheard,
    /// While we speak, we have asked to be told until their program has heard this many.
    to_be_heard: u64,
    /// How long our program waits for each word of ours that theirs has to hear; `None` when it waits for a time of its own, whatever they do.
    time_for_each_word: Option<Duration>,
    /// When we asked how many they are, for what our program waits for now; and how much was on its way then.
    asked_what_was_heard: Option<Asked>,
    was_on_its_way: Duration,
    /// A question of theirs has given time to our program, for what it waits for now.
    has_met_a_question: bool,
    /// We have said something else than no.
    has_said_a_word: bool,
    stage: Stage,
    /// When nothing holds us any more, once it no longer talks.
    ends_at: Option<Instant>,
    /// They have said it, and had heard this many of our messages.
    they_heard: Option<u64>,
    /// Why nothing can be said, or heard, any more.
    say_ended: Option<CallError>,
    hear_ended: Option<CallError>,
}

/// What our program does with the line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Talks,
    /// It hears no more words.
    HangsUp,
    HasSaidGoodbye,
    /// Without a goodbye.
    Leaves,
}

/// How a line listens while it speaks, over a stream that can: see [`Line::listens_while_it_speaks`].
struct Ways<Stream> {
    patience: fn(&Stream) -> Duration,
    /// The time that they have still, as long as something passes. None at all: they have kept us for too long.
    time_left: fn(&Stream) -> Duration,
    gives_more_time: fn(&mut Stream, Duration),
    /// All that follows lasts no longer than this.
    ends_within: fn(&mut Stream, Duration),
    /// These bytes were no word, or these ones of an earlier word have come.
    takes_back: fn(&mut Stream, u64),
    counts: fn(&mut Stream, u64),
    send: fn(&mut Line<Stream>) -> io::Result<()>,
    wait: fn(&mut Line<Stream>, Duration) -> io::Result<()>,
    /// Takes in what has come, and waits for nothing.
    look: fn(&mut Line<Stream>),
}

/// Messages that came before their turn, and what they take of the memory.
#[derive(Default)]
struct Waiting {
    messages: VecDeque<Message>,
    bytes: usize,
}

impl Waiting {
    fn push(&mut self, message: Message) {
        self.bytes += message.held_bytes();
        self.messages.push_back(message);
    }

    fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    fn is_full(&self) -> bool {
        self.bytes >= MOST_BYTES_WAITING
    }

    fn keeps_only(&mut self, is_kept: impl Fn(&Message) -> bool) {
        self.messages.retain(is_kept);
        self.bytes = self.messages.iter().map(Message::held_bytes).sum();
    }

    fn pop(&mut self) -> Option<Message> {
        let message = self.messages.pop_front()?;
        self.bytes -= message.held_bytes();
        Some(message)
    }
}

impl<Stream: Read + Write> Line<Stream> {
    pub(crate) fn new(stream: Stream, person: Person, seals: Seals) -> Self {
        Self {
            stream,
            person,
            ours: seals.ours,
            theirs: seals.theirs,
            clock: seals.clock,
            their_clock: seals.their_clock,
            outgoing: Vec::new(),
            question: None,
            told: None,
            their_wait: None,
            told_heard: None,
            unsent: Vec::new(),
            has_unsent_answer: false,
            incoming: Incoming::new(),
            pieces: Zeroizing::default(),
            begun_at_ms: None,
            waiting: Waiting::default(),
            ways: None,
            crossing: seals.crossing,
            sealed_bytes: 0,
            came_bytes: 0,
            no_word_bytes: 0,
            settled_bytes: 0,
            asked_until: 0,
            asked: Asked::about(0),
            listens_for: Duration::ZERO,
            leaves_behind: Duration::ZERO,
            gave_time_before: 0,
            answered_by: Duration::ZERO,
            they_said_at: Duration::ZERO,
            looked_at: Instant::now(),
            age: Duration::ZERO,
            said: 0,
            heard: 0,
            known_heard: 0,
            unheard: Unheard::new(),
            to_be_heard: 0,
            time_for_each_word: None,
            asked_what_was_heard: None,
            was_on_its_way: Duration::ZERO,
            has_met_a_question: false,
            has_said_a_word: false,
            stage: Stage::Talks,
            ends_at: None,
            they_heard: None,
            say_ended: None,
            hear_ended: None,
        }
    }

    /// Who is at the other end.
    #[must_use]
    pub fn person(&self) -> &Person {
        &self.person
    }

    /// What seals this call.
    #[must_use]
    pub fn cipher(&self) -> Cipher {
        self.ours.cipher()
    }

    /// The stream under it, to change its timeouts for example. Whatever you read from it or write to it yourself
    /// ends the line.
    #[must_use]
    pub fn stream(&self) -> &Stream {
        &self.stream
    }

    /// Sends a word, `question` for example, and bytes.
    ///
    /// # Errors
    ///
    /// [`CallError::TooLong`], and nothing has left then. After any other one, nothing more can be said. A line that
    /// `hear` has found cut or changed gives the same error here. `Ok` says that the bytes have left, and not that they
    /// were heard: [`Line::hang_up`] says that.
    pub fn say(&mut self, word: &str, bytes: &[u8]) -> Result<(), CallError> {
        self.has_said_a_word = true; // a part of it may arrive, even when this fails
        self.say_as(Kind::Said, word, bytes)?;
        self.said += 1;
        Ok(())
    }

    /// Says no to what was asked, and why. It ends the `hear` of the other end with these words.
    ///
    /// # Errors
    ///
    /// Those of [`Line::say`].
    pub fn decline(&mut self, reason: &str) -> Result<(), CallError> {
        self.say_as(Kind::Declined, "", reason.as_bytes())?;
        self.said += 1;
        Ok(())
    }

    /// Tells the other end that the answer takes time and that we are at work. It hears nothing of it, and goes on
    /// waiting.
    ///
    /// # Errors
    ///
    /// Those of [`Line::say`].
    pub fn still_here(&mut self) -> Result<(), CallError> {
        self.say_as(Kind::StillHere, "", b"")
    }

    /// Waits for this word, and gives the bytes that came with it.
    ///
    /// # Errors
    ///
    /// [`CallError::Declined`] when the other end says no, [`CallError::HungUp`] when it has said goodbye,
    /// [`CallError::AnotherWord`], [`CallError::Silence`] when the stream has a timeout: the line goes on after
    /// these. It has ended after the others.
    pub fn hear(&mut self, expected: &str) -> Result<Vec<u8>, CallError> {
        let (heard, bytes) = self.hear_any()?;
        only_if(expected, heard, bytes)
    }

    /// The next word, whatever it is, and its bytes.
    ///
    /// # Errors
    ///
    /// Those of [`Line::hear`].
    pub fn hear_any(&mut self) -> Result<(String, Vec<u8>), CallError> {
        loop {
            match self.next_heard() {
                Ok(Heard::Word(word, bytes)) => return Ok((word, bytes)),
                Ok(Heard::StillHere) => {}
                Err(error) => {
                    self.answer_their_goodbye();
                    return Err(error);
                }
            }
        }
    }

    /// How long ago the last message that was heard had been said, at most. Somebody who holds the line can keep an
    /// order back and let it go later: ask this before you obey one that is worth nothing an hour after.
    ///
    /// Each computer counts from the beginning of the call, so it does not matter whether their clocks agree. What the
    /// exchange took to cross the line is counted too, and so is the time during which this computer slept: its clock is
    /// asked for that. When somebody sets this clock forward during a call, orders look older than they are.
    #[must_use]
    pub fn said_ago(&self) -> Duration {
        self.age
    }

    /// Says goodbye, waits for that of the other end, and gives the stream back. Their program has heard everything that
    /// we said then: each goodbye tells how much was heard before it. What they were saying meanwhile is not kept:
    /// `hear` it before, if it counts.
    ///
    /// # Errors
    ///
    /// [`CallError::NotAllHeard`] when they hung up without hearing our last messages, or [`CallError::Declined`] when
    /// they had said no meanwhile, with their words. After any other one, the call was cut, and these messages may be
    /// lost.
    pub fn hang_up(mut self) -> Result<Stream, CallError> {
        self.say_goodbye().map(|()| self.stream)
    }

    pub(crate) fn say_goodbye(&mut self) -> Result<(), CallError> {
        let has_only_said_no = self.said > 0 && !self.has_said_a_word;
        match self.wait_for_their_goodbye() {
            // Who hears no often leaves without a word. If it was lost on the way, nobody takes it for a yes. Anything
            // else that we said may be lost with it, and that counts.
            Err(error) if has_only_said_no && error.is_a_cut() => Ok(()),
            Err(error) => Err(error),
            Ok(their_no) => match (self.check_that_all_was_heard(), their_no) {
                (Err(CallError::NotAllHeard { .. }), Some(reason)) => {
                    Err(CallError::Declined(reason))
                }
                (outcome, _) => outcome,
            },
        }
    }

    fn check_that_all_was_heard(&self) -> Result<(), CallError> {
        let they_heard = self.they_heard.unwrap_or_default();
        match self.said.checked_sub(they_heard) {
            Some(0) => Ok(()),
            Some(messages) => Err(CallError::NotAllHeard { messages }),
            None => Err(CallError::Changed), // more than we said: that makes no sense
        }
    }

    /// Gives the last no that they said before they heard ours, if they said one: it is why they did not hear the rest.
    fn wait_for_their_goodbye(&mut self) -> Result<Option<String>, CallError> {
        if self.they_heard.is_some() {
            return Ok(None);
        }
        // Nothing follows a goodbye: whoever has heard it leaves, and must not leave anything of ours unread.
        self.asks_what_was_heard(self.said, u64::MAX);
        self.say_our_goodbye()?;
        let mut their_no = None;
        loop {
            match self.next_heard() {
                Err(CallError::HungUp) => return Ok(their_no),
                // They had said something more before they heard us.
                Ok(Heard::Word(_, mut bytes)) => bytes.zeroize(), // our program does not get it, to wipe it
                Ok(Heard::StillHere) => {}
                Err(CallError::Declined(reason)) => their_no = Some(reason),
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn welcome(&mut self) -> Result<(), CallError> {
        self.say_as(Kind::Welcome, "", b"")
    }

    /// They learn that they are refused, and not why. That is all: the stream is given back.
    pub(crate) fn refuse(mut self) -> Result<Stream, CallError> {
        self.say_as(Kind::Refused, "", b"").map(|()| self.stream)
    }

    /// The first thing that the one who answers says. It proves who they are: nobody else could seal it.
    ///
    /// It has no bytes. Somebody on the way who said that it is long would keep us for as long as it comes.
    pub(crate) fn wait_for_the_welcome(&mut self) -> Result<(), CallError> {
        self.incoming.most_sealed_bytes = LEAST_SEALED_BYTES;
        let first = self.next_message();
        self.incoming.most_sealed_bytes = MOST_SEALED_BYTES;
        match first {
            Ok(message) if message.kind == Kind::Welcome => Ok(()),
            Ok(message) if message.kind == Kind::Refused => Err(CallError::Refused),
            Ok(_) | Err(CallError::Changed) => Err(CallError::SomebodyElse),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }

    pub(crate) fn next_heard(&mut self) -> Result<Heard, CallError> {
        if self.they_heard.is_some() {
            return Err(CallError::HungUp);
        }
        let mut message = self.next_of_their_program()?;
        match message.kind {
            Kind::Said => {
                self.gives_a_word();
                let word = std::mem::take(&mut message.word);
                Ok(Heard::Word(word, std::mem::take(&mut message.bytes)))
            }
            Kind::StillHere
            | Kind::Piece
            | Kind::Asks
            | Kind::Comes
            | Kind::Waits
            | Kind::Hears => Ok(Heard::StillHere),
            Kind::Declined => {
                self.gives_a_word();
                let reason = String::from_utf8_lossy(&message.bytes).into_owned();
                Err(CallError::Declined(reason))
            }
            Kind::Goodbye => {
                self.they_heard = Some(self.number_of(&message)?);
                Err(CallError::HungUp)
            }
            Kind::Welcome | Kind::Refused => Err(self.makes_no_sense()),
        }
    }

    /// The next message of their program. What the lines say to each other is done with when it is opened, and no reason to wait any longer.
    fn next_of_their_program(&mut self) -> Result<Message, CallError> {
        loop {
            let message = self.next_message()?;
            if !message.kind.is_between_lines() {
                return Ok(message);
            }
        }
    }

    /// Our program has one more word of theirs, and may work for a while now. Whoever waits is told before that what came, and what was heard:
    /// once it is back, they may listen no more.
    fn gives_a_word(&mut self) {
        self.heard += 1;
        self.answer_on(Occasion::BeforeAWork);
    }

    fn number_of(&mut self, message: &Message) -> Result<u64, CallError> {
        let number = message.bytes.as_slice().try_into();
        number
            .map(u64::from_le_bytes)
            .map_err(|_| self.makes_no_sense())
    }

    /// Whoever says this does not follow the protocol: nothing more is heard of them.
    fn makes_no_sense(&mut self) -> CallError {
        self.end(CallError::Changed);
        CallError::Changed
    }

    /// Whether they have said goodbye, and wait for ours.
    pub(crate) fn owes_a_goodbye(&self) -> bool {
        self.they_heard.is_some() && self.stage != Stage::HasSaidGoodbye
    }

    /// If they are gone already, nobody misses it.
    pub(crate) fn answer_their_goodbye(&mut self) {
        if self.owes_a_goodbye() {
            self.say_our_goodbye().ok();
        }
    }

    /// It holds how many of their messages were heard before it. What comes after is thrown away: they know it so.
    fn say_our_goodbye(&mut self) -> Result<(), CallError> {
        self.say_as(Kind::Goodbye, "", &self.heard.to_le_bytes())
    }

    fn say_as(&mut self, kind: Kind, word: &str, bytes: &[u8]) -> Result<(), CallError> {
        if let Some(reason) = &self.say_ended {
            return Err(reason.clone());
        }
        if bytes.len() > MOST_BYTES {
            return Err(CallError::TooLong { bytes: bytes.len() });
        }
        let word_length =
            u8::try_from(word.len()).map_err(|_| CallError::TooLong { bytes: word.len() })?;
        if kind == Kind::Goodbye {
            self.stage = Stage::HasSaidGoodbye;
        }
        let outcome = match &self.ways {
            Some(ways) if kind.is_a_word() => {
                let patience = (ways.patience)(&self.stream);
                self.unheard.says(self.said + 1, word.len(), bytes.len());
                let is_slow = self.asks_a_slow_program();
                let outcome = self.say_a_word(kind, (word, word_length), bytes, patience);
                if is_slow && outcome.is_ok() {
                    self.waits_until_they_heard(patience);
                }
                outcome
            }
            _ => self.say_whole(kind, (word, word_length), bytes),
        };
        if let Err(reason) = &outcome {
            self.say_ended.get_or_insert_with(|| reason.clone());
        }
        self.answer(); // they may have asked something meanwhile
        outcome
    }

    /// On a slow line, a long word leaves behind the question how much of it has come, and we stay until most of it has. So the
    /// other end may say all the time that it comes. Nothing is asked about the end of the word: whoever leaves then listens no
    /// more. When what left before is long behind us, a short word is asked about whole. So is a long one on a fast line, now and then.
    ///
    /// Without an answer in time, we go on all the same: their program may be at work, and the system has room for a lot. Nothing is asked when no answer
    /// can be heard: our program must take a word of theirs first. What leaves then is asked about with a later word.
    fn say_a_word(
        &mut self,
        kind: Kind,
        word: (&str, u8),
        bytes: &[u8],
        patience: Duration,
    ) -> Result<(), CallError> {
        if self.waiting.is_full() {
            return self.say_whole(kind, word, bytes);
        }
        let on_its_way = self.on_its_way(patience);
        let departure = self
            .crossing
            .departure_of(bytes.len(), on_its_way, patience);
        let (beginning, time) = match departure {
            Departure::AsItIs => return self.say_whole(kind, word, bytes),
            Departure::Checked => (None, self.crossing.time_for_a_check(patience)),
            Departure::Asked => (None, self.crossing.time_for_an_answer(patience)),
            Departure::InTwo(first_bytes) => (
                bytes.split_at_checked(first_bytes),
                self.crossing.time_for_an_answer(patience),
            ),
        };
        let asked_bytes = beginning.map_or(word.0.len() + bytes.len(), |(piece, _)| piece.len());
        let asked_line_bytes = line_bytes(Question::BYTES) + line_bytes(asked_bytes);
        self.ask(self.sealed_bytes + asked_line_bytes, asked_line_bytes, time)?;
        if let Some((piece, rest)) = beginning {
            self.say_whole(Kind::Piece, ("", 0), piece)?;
            self.say_whole(kind, word, rest)?;
        } else {
            self.say_whole(kind, word, bytes)?;
        }
        self.waits_for_the_answer().map(|_| ())
    }

    /// How much is on its way that nobody was asked about.
    fn on_its_way(&mut self, patience: Duration) -> usize {
        if self.crossing.is_at_rest(patience) {
            self.settled_bytes = self.sealed_bytes;
        }
        usize::try_from(self.unsettled_bytes()).unwrap_or(usize::MAX)
    }

    /// What nobody has told us about: it may be on its way.
    fn unsettled_bytes(&self) -> u64 {
        self.sealed_bytes.saturating_sub(self.settled_bytes)
    }

    /// Whether all that was asked about has come, as far as we know.
    fn waits_for_the_answer(&mut self) -> Result<bool, CallError> {
        let has_come = self.waits_until_it_came(self.asked_until)?;
        if !has_come && self.waiting.is_full() {
            return Ok(false); // the answer may be there, behind their words: the line is no slower for that
        }
        if has_come {
            self.crossing.is_answered(self.asked);
        } else {
            self.crossing.is_not_answered(self.asked, self.listens_for);
        }
        self.settled_bytes = self.asked_until;
        Ok(has_come)
    }

    /// Asks how much has come, until this much has: these last bytes. We listen for this time once the question may have come. It leaves
    /// with the next message, and not in a packet of its own.
    fn ask(&mut self, until: u64, bytes: u64, listens_for: Duration) -> Result<(), CallError> {
        self.listens_for = listens_for;
        let behind = self.crossing.time_to_cross(self.unsettled_bytes());
        self.leaves_behind = behind.min(listens_for);
        let time_left = self.ways.as_ref().map(|ways| {
            (ways.gives_more_time)(&mut self.stream, self.leaves_behind);
            let time_left = (ways.time_left)(&self.stream);
            (ways.gives_more_time)(&mut self.stream, listened_after(listens_for));
            time_left
        });
        let stays = self.listens_for.min(time_left.unwrap_or_default());
        self.answered_by = self.last_answer_leaves_by(self.listens_for, stays, self.leaves_behind);
        let question = Question::to_bytes(until, self.listens_for, self.answered_by);
        self.asked_until = until;
        self.gave_time_before = self.gives_time();
        self.asked = Asked::about(bytes);
        self.seal_before_the_next(Kind::Asks, &question)
    }

    /// What their clock shows when an answer may still leave, for somebody who listens for this time, stays for that one, and asks behind what is on
    /// its way.
    ///
    /// Their clock is known by what it showed when a message left, so the way back of an answer is counted. In the part that is left out, it may be
    /// late.
    fn last_answer_leaves_by(
        &self,
        listens_for: Duration,
        stays: Duration,
        leaves_behind: Duration,
    ) -> Duration {
        let spare = self.crossing.time_to_spare(listens_for);
        let answered_in = stays
            .saturating_add(leaves_behind)
            .saturating_sub(kept_for_the_way(listens_for, spare));
        self.their_clock.shows_in(answered_in)
    }

    /// Whether this much came. If not, they have said nothing at all for as long as we listen, or something that was said too late for
    /// an answer, or the line is cut: the next message says so, or the next `hear`. Whoever takes our bytes one by one keeps us on
    /// purpose.
    ///
    /// Anything that comes counts: an answer waits behind a long word of theirs, for as long as that one crosses the line. Whoever left
    /// meanwhile would cut it. But once we keep as many of their words as we can, the answer stays behind them until our program hears one.
    fn waits_until_it_came(&mut self, until: u64) -> Result<bool, CallError> {
        let Some(ways) = &self.ways else {
            return Ok(false);
        };
        let (wait, look, time_left) = (ways.wait, ways.look, ways.time_left);
        let had_come = self.came_bytes;
        while self.came_bytes < until && self.may_be_answered() && !self.waiting.is_full() {
            let left = self.time_until_the_next_answer();
            if !left.is_zero() && wait(self, left).is_ok() {
                continue;
            }
            // This computer may have stood still meanwhile, and an answer have come: our time is over only
            // when nothing has.
            let came = self.incoming.came_bytes;
            look(self);
            if self.incoming.came_bytes == came || self.time_for_all_answers().is_zero() {
                break;
            }
        }
        let is_there = self.came_bytes >= until;
        if !is_there && self.came_bytes > had_come && time_left(&self.stream).is_zero() {
            return Err(CallError::Silence);
        }
        Ok(is_there)
    }

    /// How long we wait for the next answer: for as long as we listen after the last thing that came, and from our question on for what left before it too.
    fn time_until_the_next_answer(&self) -> Duration {
        let silence = self.incoming.last_came.elapsed();
        let after_that = listened_for(self.listens_for).saturating_sub(silence);
        let for_the_first = listened_for(self.listens_for).saturating_add(self.leaves_behind);
        after_that
            .max(for_the_first.saturating_sub(self.asked.elapsed()))
            .min(self.time_for_all_answers())
    }

    /// And in all, whatever comes: words alone give more.
    fn time_for_all_answers(&self) -> Duration {
        let bytes = self.gives_time().saturating_sub(self.gave_time_before);
        let left = listened_for(self.listens_for)
            .saturating_add(self.leaves_behind)
            .saturating_add(time_on_the_slowest_line(bytes))
            .saturating_sub(self.asked.elapsed());
        self.ends_at.map_or(left, |end| {
            left.min(end.saturating_duration_since(Instant::now()))
        })
    }

    /// The bytes that give time: those of ours that have come, and those of their words, for a program that hears them later.
    fn gives_time(&self) -> u64 {
        let their_words = match self.stage {
            Stage::Talks => self.their_word_bytes(),
            Stage::HangsUp | Stage::HasSaidGoodbye | Stage::Leaves => 0,
        };
        self.ours_that_came().saturating_add(their_words)
    }

    fn their_word_bytes(&self) -> u64 {
        self.incoming.came_bytes.saturating_sub(self.no_word_bytes)
    }

    /// Nobody can say that more has come than what we have said.
    fn ours_that_came(&self) -> u64 {
        self.came_bytes.min(self.sealed_bytes)
    }

    /// What was said after the last answer comes behind it. At the time of that one, none leaves any more.
    fn may_be_answered(&self) -> bool {
        self.hear_ended.is_none() && self.they_said_at < self.answered_by
    }

    /// A message between the two lines waits in `unsent`.
    fn seal_before_the_next(&mut self, kind: Kind, bytes: &[u8]) -> Result<(), CallError> {
        self.write_message(kind, ("", 0), bytes);
        self.seal_outgoing()?;
        self.unsent.append(&mut self.outgoing);
        Ok(())
    }

    fn say_whole(&mut self, kind: Kind, word: (&str, u8), bytes: &[u8]) -> Result<(), CallError> {
        self.prepare_an_answer(Occasion::OnTheLine);
        self.write_message(kind, word, bytes);
        self.seal_outgoing()?;
        if !self.unsent.is_empty() {
            self.outgoing.splice(0..0, self.unsent.drain(..));
            self.has_unsent_answer = false;
        }
        match self.ways.as_ref().map(|ways| ways.send) {
            Some(send) => send(self)?,
            None => self.stream.write_all(&self.outgoing)?,
        }
        self.stream.flush()?;
        self.crossing.has_left();
        Ok(())
    }

    /// Leaves the message in `outgoing`, in the clear, after the room for its length.
    fn write_message(&mut self, kind: Kind, (word, word_length): (&str, u8), bytes: &[u8]) {
        let said_at_ms = in_milliseconds(self.clock.we_count_from.elapsed_without_sleep());
        self.outgoing.clear();
        // All its room at once: a message that grew would leave pieces of itself behind, not sealed yet.
        let message_bytes = bytes.len() + word.len() + END_BYTES;
        self.outgoing
            .reserve_exact(LENGTH_BYTES + message_bytes + TAG_BYTES);
        self.outgoing.extend_from_slice(&[0; LENGTH_BYTES]);
        for part in [
            bytes,
            word.as_bytes(),
            &[word_length],
            &said_at_ms.to_le_bytes(),
            &[kind as u8],
        ] {
            self.outgoing.extend_from_slice(part);
        }
    }

    /// `outgoing` holds the room for the length, then the message.
    fn seal_outgoing(&mut self) -> Result<(), CallError> {
        let (length, message) = self
            .outgoing
            .split_first_chunk_mut::<LENGTH_BYTES>()
            .ok_or(CallError::Changed)?;
        let sealed_bytes = message.len() + TAG_BYTES;
        *length = u32::try_from(sealed_bytes)
            .map_err(|_| CallError::TooLong {
                bytes: sealed_bytes,
            })?
            .to_le_bytes();
        let tag = self.ours.close(&*length, message)?;
        self.outgoing.extend_from_slice(&tag);
        self.sealed_bytes += count_of(self.outgoing.len());
        Ok(())
    }

    /// Answers the question that we have heard, when it is time: never in the middle of a message of ours. Nothing else is ever
    /// written to the one who speaks.
    fn prepare_an_answer(&mut self, occasion: Occasion) {
        if let Some(mut question) = self.question.take() {
            let (came, now) = (self.incoming.came_bytes, self.our_time());
            let may_say = self.say_ended.is_none() && !self.has_unsent_answer;
            if may_say && question.is_answered_with(came, now, occasion) {
                // A seal that has served too much says so at the next message.
                self.seal_before_the_next(Kind::Comes, &came.to_le_bytes())
                    .ok();
                let told = Told {
                    bytes: came,
                    told_at: now,
                };
                question.was_answered(told);
                self.told = Some(told);
                self.has_unsent_answer = true;
            }
            self.question = Some(question).filter(|question| !question.is_over(now));
        }
        self.prepare_a_sign_of_our_program(occasion);
    }

    /// The same for a program that waits for ours: it is told each time that ours has heard something. A word of ours ends its wait, and so does
    /// our goodbye: it may have left since.
    fn prepare_a_sign_of_our_program(&mut self, occasion: Occasion) {
        let Some(mut wait) = self.their_wait.take() else {
            return;
        };
        if self.stage == Stage::HasSaidGoodbye || self.said > wait.ends_after {
            return;
        }
        let (heard, now) = (self.heard, self.our_time());
        let may_say = self.say_ended.is_none() && !self.has_unsent_answer;
        if may_say && wait.question.is_answered_with(heard, now, occasion) {
            self.seal_before_the_next(Kind::Hears, &heard.to_le_bytes())
                .ok();
            let told = Told {
                bytes: heard,
                told_at: now,
            };
            wait.question.was_answered(told);
            self.told_heard = Some(told);
            self.has_unsent_answer = true;
        }
        self.their_wait = Some(wait).filter(|wait| !wait.question.is_over(now));
    }

    fn answer(&mut self) {
        self.answer_on(Occasion::OnTheLine);
    }

    fn answer_on(&mut self, occasion: Occasion) {
        self.prepare_an_answer(occasion);
        // Nobody waits for them to leave: the line may have no room, and what it does not take now leaves later. One that is
        // cut says so at the next read, or at the next message.
        while !self.unsent.is_empty() && self.say_ended.is_none() {
            let Ok(count @ 1..) = self.stream.write(&self.unsent) else {
                return;
            };
            self.unsent.drain(..count);
            self.gives_no_time(count_of(count)); // or whoever asks all the time would hold us by our own answers
            if self.unsent.is_empty() {
                self.has_unsent_answer = false;
                self.prepare_an_answer(occasion); // more may have come while this one waited
            }
        }
    }

    /// A piece goes with those before it, and the end of a word takes them all.
    fn gather(&mut self, message: &mut Message) -> Result<(), CallError> {
        let is_a_piece = message.kind == Kind::Piece;
        if !is_a_piece && (self.pieces.is_empty() || !message.kind.is_a_word()) {
            return Ok(());
        }
        let is_too_long = self.pieces.len() + message.bytes.len() > MOST_BYTES;
        if is_too_long || (is_a_piece && message.bytes.is_empty()) {
            return Err(self.makes_no_sense());
        }
        let begun_at_ms = *self.begun_at_ms.get_or_insert(message.said_at_ms);
        if is_a_piece {
            append(&mut self.pieces, &message.bytes);
            return Ok(());
        }
        // A program may keep a thousand short words: each has the room that it needs, and no more.
        let mut whole = Vec::with_capacity(self.pieces.len() + message.bytes.len());
        whole.extend_from_slice(&self.pieces);
        whole.extend_from_slice(&message.bytes);
        message.bytes.zeroize(); // no program gets this copy, to wipe it
        message.bytes = whole;
        message.said_at_ms = begun_at_ms;
        self.pieces = Zeroizing::default();
        self.begun_at_ms = None;
        Ok(())
    }

    /// A program may work for a while before each word that it hears, and a question waits behind the words that it has not heard yet. We
    /// take it in here, and answer when the next word is given: only one work at a time keeps the other end waiting.
    fn looks_ahead(&mut self) {
        let Some(ways) = &self.ways else {
            return;
        };
        let (look, time_left) = (ways.look, ways.time_left);
        if self.looked_at.elapsed() < TIME_BETWEEN_LOOKS {
            return;
        }
        loop {
            let came = self.incoming.came_bytes;
            look(self);
            if self.incoming.came_bytes == came || time_left(&self.stream).is_zero() {
                break;
            }
        }
        self.looked_at = Instant::now();
    }

    /// Our program waits for as long as theirs hears a word of ours in each of these times. With `None`, it waits for a time of its own.
    pub(crate) fn gives_for_each_word(&mut self, time: Option<Duration>) {
        self.time_for_each_word = time;
        self.asked_what_was_heard = None;
        self.has_met_a_question = false;
    }

    /// Their program may work for a while before each of our words that wait there: longer than our patience, all together. After a short silence, we
    /// ask once to be told each time that it has heard one, and wait as long again then. It holds us no longer than that for each word that we said.
    ///
    /// It comes back when a message is there, when all of ours were heard, or when nothing comes any more: the read that follows says which.
    fn follows_their_program(&mut self) {
        let (Some(ways), Some(patience)) = (&self.ways, self.time_for_each_word) else {
            return;
        };
        let (wait, look, time_left) = (ways.wait, ways.look, ways.time_left);
        let begins = Instant::now();
        while self.known_heard < self.said && self.waiting.is_empty() && self.hear_ended.is_none() {
            let came = self.incoming.came_bytes;
            let silence = begins.elapsed().min(self.incoming.last_came.elapsed());
            let left = match &self.asked_what_was_heard {
                Some(_) => self.time_until_a_sign(begins, patience),
                None => (patience / PARTS_OF_A_PATIENCE_BEFORE_WE_ASK).saturating_sub(silence),
            };
            if left.is_zero() || wait(self, left).is_err() {
                look(self); // this computer may have stood still meanwhile
            }
            let is_over = self.incoming.came_bytes == came || time_left(&self.stream).is_zero();
            if is_over && self.asked_what_was_heard.is_some() {
                break;
            }
            if is_over {
                // Any word of theirs ends our wait: this program may leave then.
                self.asks_what_was_heard(self.said, self.heard);
                if self.asked_what_was_heard.is_none() {
                    break; // nothing more can be said
                }
                self.answer();
            }
        }
    }

    /// Our program leaves without a goodbye. What their line says to somebody who has left would take away what they have not read yet, and it may be on its
    /// way: an answer, when we have asked something, or a question, when their program waits for ours. So we ask no more, stay until their line has found that,
    /// and for a question that left before our last word was there. Their words are not kept: all of that may be behind them.
    pub(crate) fn leaves(&mut self) {
        let is_over = self.stage != Stage::Talks || self.hear_ended.is_some();
        let Some(ways) = self.ways.as_ref().filter(|_| !is_over) else {
            return;
        };
        let (patience, wait) = ((ways.patience)(&self.stream), ways.wait);
        self.ends_the_talk(Stage::Leaves, patience);
        if self.known_heard < self.to_be_heard {
            self.asks_nothing_more(patience).ok(); // nobody can be told that the line is cut
        }
        self.waits_until_it_came(self.asked_until).ok();
        if self.heard > self.told_heard.map_or(0, |told| told.bytes) {
            let begins = Instant::now();
            let crosses_in = self.crossing.time_for_a_question(patience);
            while let Some(left) = crosses_in.checked_sub(begins.elapsed()) {
                if wait(self, left).is_err() {
                    break;
                }
            }
        }
    }

    /// Our program hears no more words: those that wait for it are thrown away, and those that come. What they say does not hold us for ever.
    fn ends_the_talk(&mut self, stage: Stage, patience: Duration) {
        self.stage = stage;
        self.waiting.keeps_only(Message::counts_for_who_hangs_up);
        if patience.is_zero() {
            return; // it waits for nothing
        }
        let most = patience.saturating_mul(MOST_PATIENCES_FOR_THEIR_PROGRAM);
        self.ends_at = Instant::now().checked_add(most);
        if let Some(ends_within) = self.ways.as_ref().map(|ways| ways.ends_within) {
            ends_within(&mut self.stream, most);
        }
    }

    /// A question about no word takes the place of the one about many. The one about all that has left says when their line has found it.
    fn asks_nothing_more(&mut self, patience: Duration) -> Result<(), CallError> {
        let about_nothing = TheirWait::to_bytes(0, patience, Duration::ZERO, 0);
        self.seal_before_the_next(Kind::Waits, &about_nothing)?;
        self.ask(self.sealed_bytes, 0, patience)
    }

    /// Whether too much may wait for their program, behind which their line would not find a question of ours: it is asked in front of the word that we say
    /// now. How many words it must have heard then, before we go on.
    ///
    /// Not when their program waits for ours: the two would wait for each other. Nor when no answer can be heard.
    fn asks_a_slow_program(&mut self) -> bool {
        if self.their_wait.is_some() || self.waiting.is_full() {
            return false;
        }
        let Some(words) = self.unheard.is_to_be_heard() else {
            return false;
        };
        self.asked_what_was_heard = None;
        self.asks_what_was_heard(words, u64::MAX);
        let has_asked = self.asked_what_was_heard.is_some();
        if has_asked {
            self.to_be_heard = words;
        }
        has_asked
    }

    /// Stays for as long as their program hears a word in each patience, and for some patiences in all. Without a sign of it, we go on all the same: the system
    /// has room for a lot.
    fn waits_until_they_heard(&mut self, patience: Duration) {
        let Some((wait, look, time_left)) = self
            .ways
            .as_ref()
            .map(|ways| (ways.wait, ways.look, ways.time_left))
        else {
            return;
        };
        let begins = Instant::now();
        let words = self.to_be_heard;
        let their_bytes = self.their_word_bytes();
        while self.known_heard < words && self.may_hear_a_sign() {
            let came = self.incoming.came_bytes;
            let in_all = patience
                .saturating_mul(MOST_PATIENCES_FOR_THEIR_PROGRAM)
                .saturating_add(time_on_the_slowest_line(
                    self.their_word_bytes().saturating_sub(their_bytes),
                ))
                .saturating_sub(begins.elapsed());
            if in_all.is_zero() {
                break; // they may answer still: see `leaves`
            }
            let until_a_silence = self.time_until_a_sign(begins, patience);
            let left = until_a_silence.min(in_all);
            if !left.is_zero() && wait(self, left).is_ok() {
                continue;
            }
            look(self); // this computer may have stood still meanwhile
            if self.incoming.came_bytes == came && until_a_silence <= in_all {
                self.to_be_heard = 0; // none leaves any more
                break;
            }
            if time_left(&self.stream).is_zero() {
                break;
            }
        }
        let took = (self.known_heard >= words).then(|| begins.elapsed());
        self.unheard.was_checked(took, patience);
    }

    fn may_hear_a_sign(&self) -> bool {
        self.hear_ended.is_none() && self.their_wait.is_none() && !self.waiting.is_full()
    }

    /// For as long as we listen after the last thing that came, and from our question on for what left before it too.
    fn time_until_a_sign(&self, begins: Instant, patience: Duration) -> Duration {
        let silence = begins.elapsed().min(self.incoming.last_came.elapsed());
        let after_that = listened_for(patience).saturating_sub(silence);
        let for_the_first = listened_for(patience).saturating_add(self.was_on_its_way);
        let asked = self.asked_what_was_heard.as_ref();
        let since_we_asked = asked.map_or(Duration::MAX, Asked::elapsed);
        after_that.max(for_the_first.saturating_sub(since_we_asked))
    }

    /// Asks to be told each time that their program has heard a word, until it has heard so many of ours, or has said more than `ends_after` words. It
    /// leaves with what we say next. A seal that has served too much says so then.
    fn asks_what_was_heard(&mut self, until: u64, ends_after: u64) {
        let Some(patience) = self.time_for_each_word else {
            return;
        };
        if self.ways.is_none() || self.known_heard >= self.said || self.say_ended.is_some() {
            return;
        }
        self.prepare_an_answer(Occasion::OnTheLine); // they asked first
        self.gives_a_whole_patience();
        let behind = self.crossing.time_to_cross(self.unsettled_bytes());
        self.was_on_its_way = behind.min(patience);
        self.asked_what_was_heard = Some(Asked::about(0));
        if let Some(gives_more_time) = self.ways.as_ref().map(|ways| ways.gives_more_time) {
            gives_more_time(&mut self.stream, self.was_on_its_way);
        }
        let answered_by = self.last_answer_leaves_by(patience, patience, self.was_on_its_way);
        let wait = TheirWait::to_bytes(until, patience, answered_by, ends_after);
        self.seal_before_the_next(Kind::Waits, &wait).ok();
    }

    /// Whoever asks goes on once our answer is there, a trip later. Another question for the same wait of our program gives it no more time, and
    /// none does once it hangs up: it hears nothing that they could go on with.
    fn meets_a_question(&mut self) {
        if !self.has_met_a_question && self.stage == Stage::Talks {
            self.has_met_a_question = true;
            self.gives_a_whole_patience();
        }
    }

    /// The time of now is over once we have listened again for as long as we do for an answer. A program that waits for a time of its own waits no longer.
    fn gives_a_whole_patience(&mut self) {
        if let (Some(ways), Some(_)) = (&self.ways, self.time_for_each_word) {
            let patience = (ways.patience)(&self.stream);
            let left = (ways.time_left)(&self.stream);
            let more = listened_for(patience).saturating_sub(left);
            (ways.gives_more_time)(&mut self.stream, more);
        }
    }

    fn next_message(&mut self) -> Result<Message, CallError> {
        self.looks_ahead();
        self.follows_their_program();
        let message = match self.waiting.pop() {
            Some(message) => message,
            None => self.next_of_the_stream()?,
        };
        if !message.kind.is_between_lines() {
            self.age = self.age_of(message.said_at_ms);
        }
        Ok(message)
    }

    fn our_time(&self) -> Duration {
        self.clock.we_count_from.elapsed_at_most()
    }

    /// How long ago something was said, at most.
    fn age_of(&self, said_at_ms: u64) -> Duration {
        let said_at = Duration::from_millis(said_at_ms);
        self.clock
            .they_count_from
            .elapsed_at_most()
            .saturating_sub(said_at)
    }

    fn next_of_the_stream(&mut self) -> Result<Message, CallError> {
        if let Some(reason) = &self.hear_ended {
            return Err(reason.clone());
        }
        let outcome = self.receive();
        // After a silence, what has begun to come is still there. After anything else, nothing that follows can be
        // opened.
        let reason = outcome.as_ref().err();
        if let Some(reason) = reason.filter(|error| **error != CallError::Silence) {
            self.end(reason.clone());
        }
        outcome
    }

    /// Nothing more is heard, nor said: the system takes what is said on a line that was cut, and nobody hears it.
    fn end(&mut self, reason: CallError) {
        self.pieces = Zeroizing::default(); // the end of this word never comes
        self.say_ended.get_or_insert_with(|| reason.clone());
        self.hear_ended = Some(reason);
    }

    fn receive(&mut self) -> Result<Message, CallError> {
        loop {
            self.answer();
            let read = self.incoming.read_once(|room| self.stream.read(room));
            if let Some(sealed) = read? {
                return self.open(sealed);
            }
        }
    }

    fn open(&mut self, (length, mut sealed): Sealed) -> Result<Message, CallError> {
        let on_the_line = count_of(LENGTH_BYTES + sealed.len());
        let tag_at = sealed.len().saturating_sub(TAG_BYTES);
        let (sealed_message, tag) = sealed.split_at_mut(tag_at);
        let tag = <[u8; TAG_BYTES]>::try_from(&*tag).map_err(|_| CallError::Changed)?;
        self.theirs.open(&length, sealed_message, tag)?;
        sealed.truncate(tag_at);
        let mut message = Message::take_apart(sealed).ok_or(CallError::Changed)?;
        let said_at = Duration::from_millis(message.said_at_ms);
        if message.kind == Kind::Welcome {
            self.their_clock.begins_with(said_at);
        } else {
            self.their_clock.hears(said_at);
        }
        self.they_said_at = said_at;
        self.takes_back_what_is_no_word(&message, on_the_line);
        self.gather(&mut message)?;
        match message.kind {
            Kind::Asks => {
                let question = Question::read(&message.bytes, self.told, self.our_time());
                self.question = Some(question.ok_or_else(|| self.makes_no_sense())?);
                self.meets_a_question();
            }
            Kind::Waits => {
                let wait = TheirWait::read(&message.bytes, self.told_heard, self.our_time());
                self.their_wait = Some(wait.ok_or_else(|| self.makes_no_sense())?);
                self.meets_a_question();
            }
            Kind::Hears => {
                let heard = self.number_of(&message)?.min(self.said);
                if heard > self.known_heard {
                    self.known_heard = heard;
                    self.unheard.were_heard(heard);
                    self.gives_a_whole_patience();
                }
            }
            // Whoever says more than what came is not waited for: that is their loss.
            Kind::Comes => {
                let came_before = self.ours_that_came();
                self.came_bytes = self.came_bytes.max(self.number_of(&message)?);
                let came_now = self.ours_that_came().saturating_sub(came_before);
                if let Some(counts) = self.ways.as_ref().map(|ways| ways.counts) {
                    counts(&mut self.stream, came_now);
                }
                let last = Question::last_answer_after(said_at, self.listens_for);
                self.answered_by = self.answered_by.max(last);
            }
            Kind::Said
            | Kind::Welcome
            | Kind::Refused
            | Kind::Declined
            | Kind::Goodbye
            | Kind::StillHere
            | Kind::Piece => {}
        }
        Ok(message)
    }

    /// Of a piece, its bytes are a part of a word. Of the messages of a program, all is.
    fn takes_back_what_is_no_word(&mut self, message: &Message, on_the_line: u64) {
        let bytes = match message.kind {
            Kind::Said | Kind::Declined | Kind::Welcome | Kind::Refused | Kind::Goodbye => return,
            Kind::Piece => on_the_line.saturating_sub(count_of(message.bytes.len())),
            Kind::StillHere | Kind::Asks | Kind::Comes | Kind::Waits | Kind::Hears => on_the_line,
        };
        self.no_word_bytes = self.no_word_bytes.saturating_add(bytes);
        self.gives_no_time(bytes);
    }

    /// The stream has counted these bytes as they passed, and they were no word.
    fn gives_no_time(&mut self, bytes: u64) {
        if let Some(takes_back) = self.ways.as_ref().map(|ways| ways.takes_back) {
            takes_back(&mut self.stream, bytes);
        }
    }
}

/// Over a connection of ours, a long word leaves in pieces when the line is slow. The system would take it whole, and say
/// nothing until a good part of it has left: what the other end answers says that the line works.
impl Line<TimedStream> {
    pub(crate) fn listens_while_it_speaks(&mut self) {
        self.ways = Some(Ways {
            patience: TimedStream::patience,
            time_left: TimedStream::time_left_after_a_byte,
            gives_more_time: TimedStream::gives_more_time,
            ends_within: TimedStream::ends_within,
            takes_back: TimedStream::takes_back,
            counts: TimedStream::counts,
            send: Self::send_and_listen,
            wait: Self::wait_and_listen,
            look: Self::look_at_what_came,
        });
    }

    /// How long almost nothing took, there and back, on this line.
    pub(crate) fn knows_the_connection(&mut self, took: Duration) {
        self.crossing.knows_the_connection(took);
    }

    /// Waits for as long as what we have said comes, when much of it is still on its way on a slow line. A silence is the same
    /// here as when nobody hears.
    pub(crate) fn waits_for_what_has_left(&mut self) -> Result<(), CallError> {
        if self.they_heard.is_some() {
            return Ok(()); // they said goodbye, and hear nothing more
        }
        let patience = self.stream.patience();
        self.ends_the_talk(Stage::HangsUp, patience);
        let on_its_way = self.on_its_way(patience);
        if !self.crossing.is_long_behind(on_its_way, patience) {
            return Ok(());
        }
        if let Some(reason) = &self.say_ended {
            return Err(reason.clone());
        }
        // All of the patience, on a line that looks fast too: without this answer, the call ends in a silence.
        self.ask(self.sealed_bytes, count_of(on_its_way), patience)?;
        if self.waits_for_the_answer()? {
            Ok(())
        } else {
            Err(self.hear_ended.clone().unwrap_or(CallError::Silence))
        }
    }

    /// Why we hang up without their goodbye. They were there all the time, when the time was over for that alone: their program was too slow.
    pub(crate) fn why_there_is_no_goodbye(&self, error: CallError) -> CallError {
        let is_over = self.ends_at.is_some_and(|end| Instant::now() >= end);
        match self.said.checked_sub(self.known_heard) {
            Some(messages @ 1..) if is_over && error == CallError::Silence => {
                CallError::NotAllHeard { messages }
            }
            _ => error,
        }
    }

    fn send_and_listen(&mut self) -> io::Result<()> {
        let mut left_from = 0;
        while let Some(left) = self
            .outgoing
            .get(left_from..)
            .filter(|left| !left.is_empty())
        {
            match self.stream.write(left) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(count) => left_from += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => self.take_in_what_came(),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn wait_and_listen(&mut self, time: Duration) -> io::Result<()> {
        self.answer(); // they may be waiting for one too
        self.stream.wait_for_a_word(time)?;
        self.take_in_what_came();
        Ok(())
    }

    /// An end or an error is met again by the next message, or by the next `hear`.
    fn look_at_what_came(&mut self) {
        self.stream.keep_what_is_there();
        self.take_in_what_came();
    }

    fn is_for_our_program(&self, message: &Message) -> bool {
        match self.stage {
            Stage::Talks => !message.kind.is_between_lines(),
            Stage::HangsUp | Stage::HasSaidGoodbye | Stage::Leaves => {
                message.counts_for_who_hangs_up()
            }
        }
    }

    /// Opens what came while we were speaking: the words wait for our program to hear them. What cannot be opened is no fault
    /// of what we say: the next `hear` tells it.
    fn take_in_what_came(&mut self) {
        while self.hear_ended.is_none() && !self.waiting.is_full() {
            let read = self.incoming.read_once(|room| self.stream.read_aside(room));
            let opened = read.and_then(|sealed| sealed.map(|sealed| self.open(sealed)).transpose());
            match opened {
                Ok(Some(message)) if self.is_for_our_program(&message) => {
                    self.waiting.push(message);
                }
                Ok(_) => {}
                Err(CallError::Silence) => return,
                Err(reason) => self.end(reason),
            }
        }
    }
}

/// Adds `more` to the pieces. When that needs another place, it has twice the room, and what was in the first one is wiped.
fn append(pieces: &mut Zeroizing<Vec<u8>>, more: &[u8]) {
    let needed = pieces.len() + more.len();
    if needed > pieces.capacity() {
        let twice = pieces.capacity().saturating_mul(2).min(MOST_BYTES);
        let mut larger = Zeroizing::new(Vec::with_capacity(needed.max(twice)));
        larger.extend_from_slice(pieces);
        *pieces = larger;
    }
    pieces.extend_from_slice(more);
}

fn count_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// What a message without a word takes on the line.
fn line_bytes(bytes: usize) -> u64 {
    count_of(LENGTH_BYTES + bytes + LEAST_SEALED_BYTES)
}

/// Shows who is there, and none of what is said.
impl<Stream> fmt::Debug for Line<Stream> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Line")
            .field("person", &self.person)
            .finish_non_exhaustive()
    }
}

/// The bytes of a word, when it is the one that was waited for.
pub(crate) fn only_if(
    expected: &str,
    heard: String,
    mut bytes: Vec<u8>,
) -> Result<Vec<u8>, CallError> {
    if heard == expected {
        Ok(bytes)
    } else {
        bytes.zeroize(); // our program does not get them, to wipe them
        Err(CallError::AnotherWord {
            heard,
            expected: expected.to_owned(),
        })
    }
}

/// A message that was opened.
struct Message {
    kind: Kind,
    word: String,
    bytes: Vec<u8>,
    said_at_ms: u64,
}

/// What no program has taken is wiped, as nobody else can do it.
impl Drop for Message {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.word.zeroize();
    }
}

impl Message {
    /// What it takes of the memory: the room of its bytes, and not their number.
    fn held_bytes(&self) -> usize {
        size_of::<Self>() + self.bytes.capacity() + self.word.capacity()
    }

    /// Whoever hangs up hears no more words. A no says why ours were not heard, and nothing follows a goodbye.
    fn counts_for_who_hangs_up(&self) -> bool {
        let is_a_word_or_a_sign = matches!(self.kind, Kind::Said | Kind::StillHere);
        !is_a_word_or_a_sign && !self.kind.is_between_lines()
    }

    /// Everything but the bytes is at the end: they stay where they are.
    fn take_apart(opened: Vec<u8>) -> Option<Self> {
        let mut opened = Zeroizing::new(opened); // it may be a message that we do not know
        let (rest, [kind]) = opened.split_last_chunk::<KIND_BYTES>()?;
        let (rest, said_at) = rest.split_last_chunk::<TIME_BYTES>()?;
        let (rest, [word_length]) = rest.split_last_chunk::<WORD_LENGTH_BYTES>()?;
        let bytes = rest.len().checked_sub(usize::from(*word_length))?;
        let word = str::from_utf8(rest.get(bytes..)?).ok()?.to_owned();
        let (kind, said_at_ms) = (Kind::from_byte(*kind)?, u64::from_le_bytes(*said_at));
        opened.truncate(bytes);
        (bytes <= MOST_BYTES).then(|| Self {
            kind,
            word,
            bytes: std::mem::take(&mut *opened),
            said_at_ms,
        })
    }
}

/// What has come of the next message. A stream may stop anywhere, and be asked again.
struct Incoming {
    /// Read from the stream and not looked at yet.
    ahead: Box<[u8; AHEAD_BYTES]>,
    ahead_from: usize,
    ahead_to: usize,
    length: [u8; LENGTH_BYTES],
    length_filled: usize,
    /// The sealed part, once its length is known.
    sealed: Vec<u8>,
    sealed_filled: usize,
    /// How many of their bytes have come, from their first message on, and when the last ones did.
    came_bytes: u64,
    last_came: Instant,
    /// The longest message that makes sense now.
    most_sealed_bytes: usize,
}

/// The length of a message, as it came, and its sealed part.
type Sealed = ([u8; LENGTH_BYTES], Vec<u8>);

impl Incoming {
    fn new() -> Self {
        Self {
            ahead: Box::new([0; AHEAD_BYTES]),
            ahead_from: 0,
            ahead_to: 0,
            length: [0; LENGTH_BYTES],
            length_filled: 0,
            sealed: Vec::new(),
            sealed_filled: 0,
            came_bytes: 0,
            last_came: Instant::now(),
            most_sealed_bytes: MOST_SEALED_BYTES,
        }
    }

    fn has_come(&mut self, count: usize) -> usize {
        self.came_bytes = self.came_bytes.saturating_add(count_of(count));
        self.last_came = Instant::now();
        count
    }

    /// The next message, or `None` when it takes more than one `read` of the stream: ask again.
    fn read_once(
        &mut self,
        mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> Result<Option<Sealed>, CallError> {
        if self.length_filled < LENGTH_BYTES {
            if self.ahead_from == self.ahead_to {
                self.ahead_from = 0;
                self.ahead_to = 0; // even if the read fails
                let count = read_some(&mut read, &mut *self.ahead)?;
                self.ahead_to = self.has_come(count);
            }
            self.length_filled += self.take_from_ahead(Part::Length);
            if self.length_filled < LENGTH_BYTES {
                return Ok(None);
            }
        }
        if self.sealed.is_empty() {
            let length = u32::from_le_bytes(self.length);
            let length = usize::try_from(length).unwrap_or(usize::MAX);
            if !(LEAST_SEALED_BYTES..=self.most_sealed_bytes).contains(&length) {
                return Err(CallError::Changed);
            }
            // The system gives this room only when it is written to: a length alone takes no memory.
            self.sealed = vec![0; length];
            self.sealed_filled = 0;
        }
        self.sealed_filled += self.take_from_ahead(Part::Sealed);
        let room = self.sealed.get_mut(self.sealed_filled..);
        if let Some(room) = room.filter(|room| !room.is_empty()) {
            let count = read_some(&mut read, room)?;
            self.sealed_filled += self.has_come(count);
        }
        if self.sealed_filled < self.sealed.len() {
            return Ok(None);
        }
        self.length_filled = 0;
        Ok(Some((self.length, std::mem::take(&mut self.sealed))))
    }

    /// Moves what is there already where it goes, and gives how many bytes that was.
    fn take_from_ahead(&mut self, part: Part) -> usize {
        let room = match part {
            Part::Length => self.length.get_mut(self.length_filled..),
            Part::Sealed => self.sealed.get_mut(self.sealed_filled..),
        };
        let (Some(room), Some(ahead)) = (room, self.ahead.get(self.ahead_from..self.ahead_to))
        else {
            return 0;
        };
        let count = room.len().min(ahead.len());
        for (place, byte) in room.iter_mut().zip(ahead) {
            *place = *byte;
        }
        self.ahead_from += count;
        count
    }
}

#[derive(Clone, Copy)]
enum Part {
    Length,
    Sealed,
}

fn read_some(
    read: &mut impl FnMut(&mut [u8]) -> io::Result<usize>,
    room: &mut [u8],
) -> io::Result<usize> {
    loop {
        match read(room) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            outcome => return outcome,
        }
    }
}

#[cfg(test)]
#[path = "line_tests.rs"]
mod tests;
