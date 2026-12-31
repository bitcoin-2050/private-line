// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The beginning of a call: three messages, after which both ends have the same two keys and know who is there.
//!
//! ```text
//!     the one who calls                                       the one who answers
//!
//!  1  greeting, ciphers, ONE-CALL keys              ------->
//!  2                                                <-------  greeting, cipher, secret for the ONE-CALL keys,
//!                                                             NEW keys, keys of the DAY and their signature
//!  3  secret for the NEW keys, secret for the DAY keys,
//!     OWN point, sealed: who calls, and what proves
//!     that the ONE-CALL keys are theirs             ------->
//! ```
//!
//! "Keys" are two public keys, of ML-KEM-768 (FIPS 203) and of X25519 (RFC 7748). Every message has a fixed length.
//! After them, everything is sealed: first a "welcome" or a "refused" of the one who answers, and the one who calls
//! may have begun to talk already.
//!
//! Six secrets go in every key, in this order. Beside each, who can have it:
//!
//! | | Made with | What it is for |
//! | --- | --- | --- |
//! | 1 | ML-KEM, for the ONE-CALL keys | only the one who calls opens it: it proves who they are |
//! | 2 | ML-KEM, for the NEW keys | both forget it: who steals the other keys later does not open this call |
//! | 3 | ML-KEM, for the DAY keys | only the one who answers opens it: it proves who they are |
//! | 4 | X25519, ONE-CALL and NEW | the same as 1 |
//! | 5 | X25519, OWN and DAY | the same as 3 |
//! | 6 | X25519, OWN and NEW | the same as 2 |
//!
//! So nobody signs during a call: each end proves who it is because it opens what only it can open. The idea is that
//! of KEMTLS (Schwabe, Stebila, Wiggers, 2020) and of PQNoise (Angel, Dowling, Hülsing, Schwabe, Weber, 2022). The
//! keys of the day are signed once, with SHRINCS.
//!
//! A key is SHA-256 of the six secrets, of all that was said, of the name of the program and of the key of the one
//! who answers: one bit that somebody changes on the way, that of the choice of the cipher too, and nothing opens any
//! more.
//!
//! # The messages after them
//!
//! Each end numbers its own from 0, and changes its key every 1,024 of them (`src/seal.rs`). Every number below has its
//! smallest byte first.
//!
//! ```text
//! length, 4 bytes | sealed: bytes | word | length of the word, 1 | time, 8 | kind, 1 | tag, 16
//! ```
//!
//! The length is that of all that follows it. It is in the clear, and the seal covers it too. The time is in milliseconds,
//! from the moment when the end that speaks had the second message, or the third one, whole.
//!
//! | Kind | Name | Its bytes | Who says it, and when |
//! | --- | --- | --- | --- |
//! | 0 | said | those of the program, with its word | a program |
//! | 1 | welcome | none | the one who answers, first of all |
//! | 2 | refused | none | the same, in its place: nothing follows |
//! | 3 | declined | why | a program that says no |
//! | 4 | goodbye | how many messages of kinds 0 and 3 were heard, on 8 bytes | an end that says nothing more to the other program |
//! | 5 | still here | none | a program at work |
//! | 6 | piece | the beginning of a word, or what follows it | a line, before the end of a long word |
//! | 7 | asks | until how many bytes, for how long it listens, and the time of the last answer, on 8 bytes each | a line that wants to know how much has come |
//! | 8 | comes | how many bytes of the other end have come, lengths included, from its first message on, on 8 bytes | the line that hears |
//! | 9 | waits | until how many words, for how long it listens, the time of the last answer, and after how many words of the other end it waits no more, on 8 bytes each | a line whose program waits for the other one |
//! | 10 | hears | how many messages of kinds 0 and 3 were heard, on 8 bytes | the line whose program hears |
//!
//! Kind 0 alone has a word. The end that hears looks at nothing where this table says "none", nor at the word of another kind.
//!
//! The last five are between the two lines, and no program hears them. The first three are how a long word crosses a slow line. The
//! system of the one who speaks takes all of it at once and says nothing for minutes, and it must know that the line works.
//!
//! - A piece goes together with the message of kind 0 or 3 that ends the word, as any number of them do, and all of it is as old as
//!   the first one. It has 1,048,576 bytes at most, like any other, and each piece has one at least. Other messages may come
//!   between two pieces.
//! - "Asks" leaves in front of a long word: how much has come, until this much has? That is all of it but the end. It leaves in
//!   front of a short word too, or of a goodbye, when much was said just before. Whoever asks says a time, in milliseconds, and
//!   listens for a quarter more than that, and for as long again after anything that comes: an answer may wait behind a long word
//!   of the one who answers. It listens no more, and may leave, once the bytes that it wanted have come, or a message that was said
//!   after the last answer, or when nothing gives it more time (below). The time of the last answer is by the clock of the one who
//!   answers, as its messages have shown it: before whoever asked stops listening, by half of what the trip leaves of the time that
//!   was said. So an answer has that much time to come, and the one who answers may be away for half of the time that was said. The
//!   answer to a question that came just before may give more time. The one who answers counts the time during which its computer
//!   slept too: whoever asked may have left meanwhile. The last question counts alone.
//! - "Comes" answers at once, then each time that a quarter of that time has passed and more has come, in the middle of a message
//!   too, and when the bytes that were wanted have come. The line that hears takes in what has come each time that its program
//!   hears a word, so a question does not wait until the words in front of it are heard. When the program takes a word, the line
//!   says what has come since the last answer, unless that one left less than a sixty-fourth of that time ago: the program may work
//!   for almost half of that time now, and the line says nothing meanwhile. "Comes" never leaves later than the time that the
//!   question says, or than three quarters of that time after the last one if this is later, nor when an earlier one has said
//!   enough, nor without a question: a word to somebody who has left makes a system throw away what they had said, and nobody has
//!   read. A line answers after its own goodbye too: the other program may be in the middle of a long word. An answer that the line
//!   had no room for leaves later, for its number is taken, and the next one waits until it has left.
//! - "Waits" is the same question about the other program, which may work for a while before each word that it hears: how many has
//!   it heard, until it has heard this many? It leaves in front of a goodbye, and nothing follows a goodbye. It leaves after a
//!   silence of a sixteenth of the patience too, when a program waits for a word. Whoever asks waits as for "comes". One that waits
//!   for a word has it, and may leave, once the other program has said one more than the last number; the number in front of a
//!   goodbye is the largest, for only a goodbye ends that wait. It leaves in front of a word too, when more than three of the
//!   longest ones may wait for the other program (`src/unheard.rs`): the line of a program at work keeps four, and would not find
//!   the question behind them. Whoever asked goes on once about half of them were heard, or when the other line asks it the same.
//! - Whoever leaves without a goodbye stays for the answers that it has asked for, and for two trips there and back if it has heard
//!   something that the other end was not told: a "waits" may be on its way to it.
//! - "Hears" answers at once, then each time that the program takes a word, with that one, unless the last answer left less than a
//!   sixty-fourth of that time ago: it is said a quarter of that time after it then. And when all of it was heard. The time of the
//!   last answer, and what the end that has said goodbye still says, are those of "comes": after its own goodbye, it says "hears"
//!   no more.
//! - What the lines say to each other gives time to nobody who waits, or whoever repeats an answer would hold the other end for
//!   ever. A word does, a second for each 300 bytes: those of one's own that the other end says for the first time to have come,
//!   and those of the other end that a program will hear. So does a word of one's own that the other program has heard, the
//!   patience again, and the first question that comes while a program waits. The welcome has no bytes, and one that is longer is
//!   none.
//! - How much of a word is not asked about, each end decides: here, what crosses the line in three eighths of the time that the trip
//!   leaves of the patience (`src/crossing.rs`). The time from a question to its last answer tells how fast the line is, at least.
//!   The first long word of a call is asked about on any line, to learn it, and another one from time to time: a fast line may
//!   become slow. A line over a stream of one's own neither cuts nor asks, and answers.

use std::io::{Read, Write};

use bitcoin2050_primitives::Sha256;
use bitcoin2050_shrincs::PublicKey;

use crate::call_keys::{CallKeys, OneCallPair, WHO_BYTES, Who};
use crate::clock::Instant;
use crate::crossing::Crossing;
use crate::day::{self, END_BYTES, Role, SIGNATURE_BYTES, check_end, text_to_sign};
use crate::day_keys::{DAY_PROOF_BYTES, DayKeys};
use crate::error::CallError;
use crate::moment::Moment;
use crate::seal::{Cipher, CipherSet, Seal, TAG_BYTES};
use crate::secrets::{
    CurveKey, KeyPair, POINT_BYTES, PUBLIC_PAIR_BYTES, PublicPair, SEALED_SECRET_BYTES,
    SharedSecrets,
};
use crate::seen_signatures::SeenSignatures;
use crate::their_clock::TheirClock;

/// What both ends say first: the name of the protocol, and its version.
const NAME: [u8; 7] = *b"private";
const VERSION: u8 = 1;
const GREETING_BYTES: usize = NAME.len() + 1;

const HELLO_BYTES: usize = GREETING_BYTES + 1 + PUBLIC_PAIR_BYTES;
const ANSWER_BYTES: usize =
    GREETING_BYTES + 1 + SEALED_SECRET_BYTES + PUBLIC_PAIR_BYTES + DAY_PROOF_BYTES;
/// The third message, before what is sealed.
const SECRETS_BYTES: usize = 2 * SEALED_SECRET_BYTES + POINT_BYTES;
const SEALED_WHO_BYTES: usize = WHO_BYTES + TAG_BYTES;

/// How many bytes the exchange puts on the line, both ways together.
pub const BYTES_OF_AN_EXCHANGE: usize =
    HELLO_BYTES + ANSWER_BYTES + SECRETS_BYTES + SEALED_WHO_BYTES;

/// What a key is for.
const WHO_CALLS: &[u8] = b"private-line 1, who calls";
const FROM_WHO_CALLS: &[u8] = b"private-line 1, from the one who calls";
const FROM_WHO_ANSWERS: &[u8] = b"private-line 1, from the one who answers";

/// What the one who calls needs.
pub(crate) struct Calling<'a> {
    pub(crate) purpose: &'a str,
    pub(crate) keys: &'a CallKeys,
    /// The pair of this call, one of `keys`.
    pub(crate) one_call: &'a OneCallPair,
    pub(crate) ciphers: CipherSet,
    pub(crate) expected: &'a PublicKey,
    pub(crate) seen: &'a SeenSignatures,
}

/// What the one who answers needs.
pub(crate) struct Answering<'a> {
    pub(crate) purpose: &'a str,
    pub(crate) keys: &'a DayKeys,
    pub(crate) ciphers: CipherSet,
    /// Called when the caller has said a sound hello, then when they have shown that its keys are theirs: bytes that mean
    /// nothing never look like a caller who goes on.
    pub(crate) is_heard: &'a dyn Fn(),
    pub(crate) seen: &'a SeenSignatures,
}

/// The seals of a call that has begun.
pub(crate) struct Seals {
    pub(crate) ours: Seal,
    pub(crate) theirs: Seal,
    pub(crate) clock: Clock,
    pub(crate) crossing: Crossing,
    pub(crate) their_clock: TheirClock,
}

/// Who says that they are there, once the line is sealed.
pub(crate) struct Shown {
    pub(crate) key: PublicKey,
    /// Whether what they say of themselves is true, or why it is not.
    pub(crate) verdict: Result<(), CallError>,
}

/// From when each end counts the time that it writes on its messages. The one who sends counts from a moment that
/// comes after the one from which the other end counts, because it had to hear something of them first. So a message
/// never looks younger than it is. For the same reason, the time during which a computer slept counts for what it hears,
/// and not for what it says.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    pub(crate) we_count_from: Moment,
    pub(crate) they_count_from: Moment,
}

/// The side of the one who calls. When it returns, the other end has not proved yet that it is `expected`: it does so
/// with its first sealed word. Until then, nobody else can read what we say.
pub(crate) fn call(
    stream: &mut (impl Read + Write),
    calling: &Calling<'_>,
) -> Result<Seals, CallError> {
    let one_call = calling.one_call;
    let hello = [
        &greeting()[..],
        &[calling.ciphers.as_byte()],
        &one_call.public,
    ]
    .concat();
    let hello_leaves = Instant::now();
    say(stream, &hello)?;

    let answer = hear_after_the_greeting::<ANSWER_BYTES>(stream)?;
    let (we_count_from, crossed_in) = (Moment::now(), hello_leaves.elapsed());
    let answer = Answer::read(&answer)?;
    let cipher = calling
        .ciphers
        .chosen(answer.cipher)
        .ok_or(CallError::Changed)?;
    answer.check_whose_keys(calling)?;

    let (new, of_the_day) = (
        PublicPair::read(answer.new_keys)?,
        PublicPair::read(answer.day_keys)?,
    );
    let own_point = CurveKey::fresh()?;
    // The six secrets, in the order of the table.
    let mut secrets = SharedSecrets::none_yet();
    one_call.pair.open_secret(answer.secret, &mut secrets);
    let for_the_new = new.seal_secret(&mut secrets)?;
    let for_the_day = of_the_day.seal_secret(&mut secrets)?;
    one_call.pair.share(new.point, &mut secrets)?;
    own_point.share(of_the_day.point, &mut secrets)?;
    own_point.share(new.point, &mut secrets)?;

    let mut request = [&for_the_new[..], &for_the_day, &own_point.point()].concat();
    let said = said_so_far(
        calling.purpose,
        calling.expected,
        [&hello, answer.whole, &request],
    );
    let mut who = calling.keys.who(one_call);
    let tag = Seal::new(cipher, secrets.key_for(WHO_CALLS, &said)).close(b"", &mut who)?;
    let sealed = [&who[..], &tag].concat();
    let (from_us, from_them) = seals_of(cipher, &secrets, &said, &sealed);
    request.extend_from_slice(&sealed);
    let they_count_from = Moment::now();
    say(stream, &request)?;
    Ok(Seals {
        ours: from_us,
        theirs: from_them,
        clock: Clock {
            we_count_from,
            they_count_from,
        },
        crossing: Crossing::new(hello.len(), crossed_in),
        their_clock: TheirClock::begun_by(Instant::now()), // the welcome says more
    })
}

/// The side of the one who answers. When it returns, the caller has opened what only the owner of the ONE-CALL keys
/// can open, and has said whose they are.
pub(crate) fn answer(
    stream: &mut (impl Read + Write),
    answering: &Answering<'_>,
) -> Result<(Seals, Shown), CallError> {
    let hello = hear_hello(stream)?;
    let (ciphers, one_call_keys) = read_hello(&hello)?;
    let cipher = answering
        .ciphers
        .best_with(ciphers)
        .ok_or(CallError::NotOurs)?;

    let one_call = PublicPair::read(one_call_keys)?;
    (answering.is_heard)();
    // The first of the six secrets, in the order of the table. The others come with the request.
    let mut secrets = SharedSecrets::none_yet();
    let for_them = one_call.seal_secret(&mut secrets)?;
    let new = KeyPair::fresh()?;
    let choice = [cipher as u8];
    let parts = [
        &greeting()[..],
        &choice,
        &for_them,
        &new.public(),
        &answering.keys.proof,
    ];
    let answer = parts.concat();
    let they_count_from = Moment::now();
    say(stream, &answer)?;

    let (request, request_comes) = hear_and_when::<SECRETS_BYTES>(stream)?; // their clock began before it left
    let sealed = hear::<SEALED_WHO_BYTES>(stream)?;
    let (we_count_from, crossed_in) = (Moment::now(), they_count_from.elapsed_without_sleep());
    let request_parts = Request::read(&request)?;
    let of_the_day = &answering.keys.pair;
    new.open_secret(request_parts.for_the_new, &mut secrets);
    of_the_day.open_secret(request_parts.for_the_day, &mut secrets);
    new.share(one_call.point, &mut secrets)?;
    of_the_day.share(request_parts.own_point, &mut secrets)?;
    new.share(request_parts.own_point, &mut secrets)?;

    let said = said_so_far(
        answering.purpose,
        &answering.keys.owner,
        [&hello[..], &answer, &request[..]],
    );
    let (who, tag) = sealed
        .split_last_chunk::<TAG_BYTES>()
        .ok_or(CallError::Changed)?;
    let mut who: Box<[u8; WHO_BYTES]> =
        Box::new(*who.first_chunk::<WHO_BYTES>().ok_or(CallError::Changed)?);
    Seal::new(cipher, secrets.key_for(WHO_CALLS, &said)).open(b"", &mut *who, *tag)?;
    (answering.is_heard)();
    let shown = who_calls(&who, one_call_keys, answering)?;
    let (from_them, from_us) = seals_of(cipher, &secrets, &said, &sealed[..]);
    Ok((
        Seals {
            ours: from_us,
            theirs: from_them,
            clock: Clock {
                we_count_from,
                they_count_from,
            },
            crossing: Crossing::new(answer.len(), crossed_in),
            their_clock: TheirClock::begun_by(request_comes),
        },
        shown,
    ))
}

fn hear_hello(stream: &mut (impl Read + Write)) -> Result<Box<[u8; HELLO_BYTES]>, CallError> {
    let hello = hear_after_the_greeting(stream);
    if let Err(CallError::AnotherVersion(_)) = hello {
        say(stream, &greeting()).ok(); // they learn which version we speak, unless they are gone
    }
    hello
}

/// The two keys of the talk: that of the one who calls, then that of the one who answers.
fn seals_of(
    cipher: Cipher,
    secrets: &SharedSecrets,
    said_before: &[u8; 32],
    sealed_who: &[u8],
) -> (Seal, Seal) {
    let said = Sha256::digest(&[said_before, sealed_who].concat());
    let seal_for = |usage| Seal::new(cipher, secrets.key_for(usage, &said));
    (seal_for(FROM_WHO_CALLS), seal_for(FROM_WHO_ANSWERS))
}

/// Everything that both ends must have heard alike. Each part has a fixed length: nobody can move the limit between
/// two of them.
fn said_so_far(purpose: &str, answerer: &PublicKey, messages: [&[u8]; 3]) -> [u8; 32] {
    let mut said = Sha256::new();
    said.update(b"private-line 1, what was said");
    said.update(&Sha256::digest(purpose.as_bytes()));
    said.update(&answerer.to_bytes());
    for message in messages {
        said.update(message);
    }
    said.finalize()
}

/// What they say of themselves is only looked at once it was opened, so once they have proved that they have the
/// keys. The list of those who may come in is asked after this: how long the signature takes says nothing of who is
/// in it, and that of a stranger is remembered as any other.
fn who_calls(
    who: &[u8; WHO_BYTES],
    one_call_keys: &[u8; PUBLIC_PAIR_BYTES],
    answering: &Answering<'_>,
) -> Result<Shown, CallError> {
    let who = Who::read(who).ok_or(CallError::Changed)?;
    let verdict = if who.has_signed(one_call_keys, answering.purpose, answering.seen) {
        check_end(who.end, day::now()?)
    } else {
        Err(CallError::NotSigned(who.key))
    };
    Ok(Shown {
        key: who.key,
        verdict,
    })
}

fn read_hello(
    hello: &[u8; HELLO_BYTES],
) -> Result<(CipherSet, &[u8; PUBLIC_PAIR_BYTES]), CallError> {
    let mut fields = Fields(hello);
    fields.next::<GREETING_BYTES>()?;
    let [ciphers] = *fields.next::<1>()?;
    Ok((CipherSet::from_byte(ciphers), fields.next()?))
}

/// The second message.
struct Answer<'a> {
    whole: &'a [u8],
    cipher: u8,
    secret: &'a [u8; SEALED_SECRET_BYTES],
    new_keys: &'a [u8; PUBLIC_PAIR_BYTES],
    day_keys: &'a [u8; PUBLIC_PAIR_BYTES],
    end: &'a [u8; END_BYTES],
    signature: &'a [u8; SIGNATURE_BYTES],
}

impl<'a> Answer<'a> {
    fn read(whole: &'a [u8; ANSWER_BYTES]) -> Result<Self, CallError> {
        let mut fields = Fields(whole);
        fields.next::<GREETING_BYTES>()?;
        let [cipher] = *fields.next::<1>()?;
        Ok(Self {
            whole,
            cipher,
            secret: fields.next()?,
            new_keys: fields.next()?,
            day_keys: fields.next()?,
            end: fields.next()?,
            signature: fields.next()?,
        })
    }

    fn check_whose_keys(&self, calling: &Calling<'_>) -> Result<(), CallError> {
        let text = text_to_sign(self.day_keys, *self.end, calling.purpose);
        let is_signed =
            calling
                .seen
                .is_signed_by(calling.expected, Role::Answers, &text, self.signature);
        if !is_signed {
            return Err(CallError::SomebodyElse);
        }
        check_end(*self.end, day::now()?)
    }
}

/// The third message, before what is sealed.
struct Request<'a> {
    for_the_new: &'a [u8; SEALED_SECRET_BYTES],
    for_the_day: &'a [u8; SEALED_SECRET_BYTES],
    own_point: &'a [u8; POINT_BYTES],
}

impl<'a> Request<'a> {
    fn read(whole: &'a [u8; SECRETS_BYTES]) -> Result<Self, CallError> {
        let mut fields = Fields(whole);
        Ok(Self {
            for_the_new: fields.next()?,
            for_the_day: fields.next()?,
            own_point: fields.next()?,
        })
    }
}

/// Takes a message apart, one field after the other.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next<const BYTES: usize>(&mut self) -> Result<&'a [u8; BYTES], CallError> {
        let (field, rest) = self.0.split_first_chunk().ok_or(CallError::Changed)?;
        self.0 = rest;
        Ok(field)
    }
}

fn greeting() -> [u8; GREETING_BYTES] {
    let mut greeting = [VERSION; GREETING_BYTES];
    for (place, letter) in greeting.iter_mut().zip(NAME) {
        *place = letter;
    }
    greeting
}

fn say(stream: &mut impl Write, message: &[u8]) -> Result<(), CallError> {
    stream.write_all(message)?;
    Ok(stream.flush()?)
}

fn hear<const BYTES: usize>(stream: &mut impl Read) -> Result<Box<[u8; BYTES]>, CallError> {
    let mut message = Box::new([0; BYTES]);
    stream.read_exact(&mut *message)?;
    Ok(message)
}

/// The same, and when its first byte came. The last one comes much later on a slow line.
fn hear_and_when<const BYTES: usize>(
    stream: &mut impl Read,
) -> Result<(Box<[u8; BYTES]>, Instant), CallError> {
    let mut message = Box::new([0; BYTES]);
    let (first, rest) = message.split_at_mut(1);
    stream.read_exact(first)?;
    let comes = Instant::now();
    stream.read_exact(rest)?;
    Ok((message, comes))
}

/// A whole message, its greeting included. Another program is told by its first bytes: it may never send as many as
/// we wait for.
fn hear_after_the_greeting<const BYTES: usize>(
    stream: &mut impl Read,
) -> Result<Box<[u8; BYTES]>, CallError> {
    let mut message = Box::new([0; BYTES]);
    let (first, rest) = message.split_at_mut(GREETING_BYTES);
    stream.read_exact(first)?;
    match first.split_last() {
        Some((version, name)) if name == NAME => {
            if *version != VERSION {
                return Err(CallError::AnotherVersion(*version));
            }
        }
        _ => return Err(CallError::NotOurs),
    }
    stream.read_exact(rest)?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers that the documentation gives.
    #[test]
    fn derived_the_messages_have_the_lengths_that_the_documentation_says() {
        let lengths = [HELLO_BYTES, ANSWER_BYTES, SECRETS_BYTES + SEALED_WHO_BYTES];
        assert_eq!(lengths, [1_225, 9_314, 8_314]);
        assert_eq!(BYTES_OF_AN_EXCHANGE, 18_853);
    }
}
