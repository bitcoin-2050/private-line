// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Why a call does not begin, or ends.

use std::error::Error;
use std::fmt::{self, Display};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use bitcoin2050_shrincs::PublicKey;

use crate::line::{MOST_BYTES, MOST_WORD_BYTES};

/// Why a call does not begin, or ends.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError {
    /// The one who answers does not have the key that we expect: another program answers there, the two programs do not
    /// give the same name to [`Caller::new`](crate::Caller::new) and [`Door::new`](crate::Door::new), or somebody stands
    /// in the middle. They were told nothing. A public key that was changed on its way to us gives this too: compare its
    /// [`fingerprint`](crate::fingerprint) with that of its owner.
    SomebodyElse,
    /// With [`Caller::call_and_say`](crate::Caller::call_and_say) alone: our first word had left, and what came in the
    /// place of the welcome was changed on the way, or somebody else said it. The one that we expect may have heard the
    /// word: say it again only if it may be heard twice.
    WelcomeChanged,
    /// The keys of the day of the other end begin or end on another day than ours. One of the two clocks is wrong, or
    /// somebody shows keys that they stole long ago.
    AnotherDay,
    /// The other end does not let us in. It does not say why: our key is not in its list, or its clock is wrong.
    Refused,
    /// The other end says no to what was asked, with these words. They come from it as they are: show them with care.
    Declined(String),
    /// The other end has said goodbye: nothing more will come.
    HungUp,
    /// The line ended without a goodbye: a program was stopped, or somebody on the way has cut it. What was said last
    /// may be lost.
    Cut,
    /// The other end has said goodbye without hearing the last things that we said: it hung up at the same time, or
    /// had no more use for them. They came to its computer, and its program did not take them. Or it is slow, and had
    /// not heard them yet when [`KnownPeer::hang_up`](crate::KnownPeer::hang_up) stopped waiting: it may hear them later.
    NotAllHeard {
        /// How many of our messages it did not hear.
        messages: u64,
    },
    /// The line ended before the call began, and nothing was said: the door is full, another program answers there, or
    /// something on the way changes or cuts what passes.
    HungUpAtTheDoor,
    /// Nothing whole came in the time that was given, or what we say is not taken. What was said last may have been heard.
    Silence,
    /// Our own keys of the day were not signed yet, and the time of [`Caller::within`](crate::Caller::within) ended before
    /// the signature: nobody was called. The signature goes on, and the next call finds it.
    /// [`Caller::prepare`](crate::Caller::prepare) makes it before the first call, and the feature `fast-signatures` makes
    /// it five times as fast.
    KeysNotReady,
    /// Something was changed on the way, or was not made for this call. The line is good for nothing any more.
    Changed,
    /// What came first is not of this protocol: another kind of program is at the other end, or one that has no cipher in
    /// common with us.
    NotOurs,
    /// The other end speaks this other version of the protocol.
    AnotherVersion(u8),
    /// For the one who answers: a caller whose key is not in the list. They have proved that it is theirs.
    NotInTheList(PublicKey),
    /// For the one who answers: a caller who shows this key, and whose keys of the day it has not signed for this
    /// program.
    NotSigned(PublicKey),
    /// For the one who answers: somebody of the list who has as many calls as one person may have at once, or who found
    /// the house full. They were told nothing, and call again. When this is no program of theirs that forgets to hang up,
    /// somebody has stolen their keys of the day.
    NoPlaceFor(PublicKey),
    /// For the one who answers: this many callers more were refused while your program was busy with why others were. The
    /// address is that of one of these others.
    OthersRefused {
        /// How many, since the last time that this was said.
        callers: u64,
    },
    /// For the one who answers: a stranger who left before they said who they are, or whose place was needed.
    GoneBeforeTheirName,
    /// Another word came than the one that was waited for.
    AnotherWord {
        /// The word that came.
        heard: String,
        /// The word that `hear` was asked for.
        expected: String,
    },
    /// A message, or a word, has more bytes than one may have: [`MOST_BYTES`], [`MOST_WORD_BYTES`].
    TooLong {
        /// What it has.
        bytes: usize,
    },
    /// No computer was found at this address, or none that answers.
    NoAddress {
        /// The address, as it was given.
        address: String,
        /// What is wrong with it: [`ErrorKind::InvalidInput`] when it is no address, as one without a port,
        /// [`ErrorKind::NotFound`] when its name leads nowhere, and what the system says otherwise.
        kind: ErrorKind,
    },
    /// The system refuses to read or to write on this line. What was said last may have been heard.
    Stream(ErrorKind),
    /// A file of keys cannot be used.
    KeyFile(KeyFileError),
    /// The list of those who may come in could not be read. The caller was told nothing, and calls again.
    ListNotRead {
        /// What the system says of it.
        kind: ErrorKind,
        /// In the words of the list: which file it is, for a folder.
        why: String,
    },
    /// The system gives no random bytes.
    NoRandomness,
    /// The keys of the day are not what they were, or a signature was not computed right: a fault of the memory or of the
    /// processor. Nothing of it was shown.
    BadSignature,
}

impl CallError {
    /// Whether the line has ended without a goodbye.
    #[must_use]
    pub fn is_a_cut(&self) -> bool {
        matches!(
            self,
            Self::Cut | Self::HungUpAtTheDoor | Self::GoneBeforeTheirName
        )
    }

    /// Whether what we said last may have been heard. `false`: it was not, so nothing is done twice when it is said again.
    /// `true`: nobody knows, and the error comes from a line that fails in the same way before and after our words leave.
    ///
    /// ```
    /// use bitcoin2050_private_line::{CallError, Caller, Person};
    ///
    /// /// Whether cell 4 restarts. Without an answer, it is asked once more only when nobody can have heard it.
    /// fn restart(caller: &Caller, station: &Person) -> Result<(), CallError> {
    ///     let ask = || caller.call_and_say("203.0.113.7:7100", station, "restart", b"cell 4");
    ///     let mut line = match ask() {
    ///         Err(error) if !error.may_have_been_heard() => ask()?,
    ///         outcome => outcome?,
    ///     };
    ///     line.hear("it restarts").map(drop)
    /// }
    /// ```
    #[must_use]
    pub fn may_have_been_heard(&self) -> bool {
        match self {
            Self::WelcomeChanged
            | Self::Declined(_)
            | Self::HungUp
            | Self::Cut
            | Self::NotAllHeard { .. }
            | Self::Silence
            | Self::Changed
            | Self::GoneBeforeTheirName
            | Self::AnotherWord { .. }
            | Self::Stream(_) => true,
            Self::SomebodyElse
            | Self::AnotherDay
            | Self::Refused
            | Self::HungUpAtTheDoor
            | Self::KeysNotReady
            | Self::NotOurs
            | Self::AnotherVersion(_)
            | Self::NotInTheList(_)
            | Self::NotSigned(_)
            | Self::NoPlaceFor(_)
            | Self::OthersRefused { .. }
            | Self::TooLong { .. }
            | Self::NoAddress { .. }
            | Self::KeyFile(_)
            | Self::ListNotRead { .. }
            | Self::NoRandomness
            | Self::BadSignature => false,
        }
    }

    /// For the one who answers: a stranger who leaves takes no message away.
    pub(crate) fn of_a_stranger(self) -> Self {
        if self.is_a_cut() {
            Self::GoneBeforeTheirName
        } else {
            self
        }
    }

    /// For the one who calls: nothing that counts was said yet, so nothing is lost.
    pub(crate) fn at_the_door(self) -> Self {
        if self.is_a_cut() {
            Self::HungUpAtTheDoor
        } else {
            self
        }
    }

    /// For the one whose first word has left with the call: whoever changes the welcome does not take the word back.
    pub(crate) fn after_the_first_word(self) -> Self {
        if matches!(self, Self::SomebodyElse | Self::Changed) {
            Self::WelcomeChanged
        } else {
            self
        }
    }

    /// Why this end, and not the other one, stops the call.
    pub(crate) fn is_our_own_trouble(&self) -> bool {
        matches!(
            self,
            Self::KeysNotReady
                | Self::KeyFile(_)
                | Self::ListNotRead { .. }
                | Self::NoPlaceFor(_)
                | Self::NoRandomness
                | Self::BadSignature
        )
    }
}

impl CallError {
    /// What is said of those that hold nothing to show.
    fn text(&self) -> Option<&'static str> {
        match self {
            Self::SomebodyElse => Some(
                "another key answers, or a program of another name, or somebody stands in the middle",
            ),
            Self::WelcomeChanged => Some(
                "our first word may have been heard: what came back was changed on the way, or comes from somebody else",
            ),
            Self::AnotherDay => Some(
                "the keys of the other end are for another day: is one of the two clocks wrong?",
            ),
            Self::Refused => Some(
                "the other end does not let us in: is our public key in its list, and are the two clocks right?",
            ),
            Self::HungUp => Some("the other end has said goodbye"),
            Self::Cut => Some("the call was cut: what came last may be missing"),
            Self::HungUpAtTheDoor => Some(
                "the other end hung up before the call began: it is full, it is another program, or something on the way changes what passes",
            ),
            Self::Silence => Some("the other end says nothing any more"),
            Self::KeysNotReady => Some(
                "nobody was called: signing our own keys of the day took all the time of this call. Call `prepare` before the first call, or add the feature `fast-signatures`",
            ),
            Self::Changed => Some("this was changed on the way, or was not made for this call"),
            Self::NotOurs => Some("the other end does not speak this protocol"),
            Self::NotInTheList(_) => Some("refused: this key is not in the list"),
            Self::NotSigned(_) => Some("refused: this key has not signed the keys of the caller"),
            Self::NoPlaceFor(_) => {
                Some("no place now: this person has too many calls, or the house is full")
            }
            Self::GoneBeforeTheirName => {
                Some("they left without saying who they are, or their place was needed")
            }
            Self::NoRandomness => Some("the system gives no random bytes"),
            Self::BadSignature => {
                Some("our keys were damaged in the memory, or the processor computed them wrong")
            }
            Self::Declined(_)
            | Self::NotAllHeard { .. }
            | Self::AnotherVersion(_)
            | Self::OthersRefused { .. }
            | Self::AnotherWord { .. }
            | Self::TooLong { .. }
            | Self::NoAddress { .. }
            | Self::Stream(_)
            | Self::KeyFile(_)
            | Self::ListNotRead { .. } => None,
        }
    }
}

impl Display for CallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declined(reason) => {
                write!(formatter, "the other end says no: {}", on_a_screen(reason))
            }
            Self::NotAllHeard { messages } => write!(
                formatter,
                "the other end has not heard our last messages: {messages}"
            ),
            Self::AnotherVersion(version) => write!(
                formatter,
                "the other end speaks version {version} of the protocol"
            ),
            Self::OthersRefused { callers } => {
                write!(formatter, "{callers} other callers were refused meanwhile")
            }
            Self::AnotherWord { heard, expected } => write!(
                formatter,
                "the other end said {heard:?} instead of {expected:?}"
            ),
            Self::TooLong { bytes } => write!(
                formatter,
                "{bytes} bytes are too many: {MOST_BYTES} at most for a message, {MOST_WORD_BYTES} for its word"
            ),
            Self::NoAddress { address, kind } => {
                write!(formatter, "{address}: {}", why_nobody_is_there(*kind))
            }
            Self::Stream(kind) => write!(formatter, "the line: {kind}"),
            Self::KeyFile(error) => write!(formatter, "{error}"),
            Self::ListNotRead { why, .. } => {
                write!(formatter, "the list of those who may come in: {why}")
            }
            Self::SomebodyElse
            | Self::WelcomeChanged
            | Self::AnotherDay
            | Self::Refused
            | Self::HungUp
            | Self::Cut
            | Self::HungUpAtTheDoor
            | Self::Silence
            | Self::KeysNotReady
            | Self::Changed
            | Self::NotOurs
            | Self::NotInTheList(_)
            | Self::NotSigned(_)
            | Self::NoPlaceFor(_)
            | Self::GoneBeforeTheirName
            | Self::NoRandomness
            | Self::BadSignature => formatter.write_str(self.text().unwrap_or_default()),
        }
    }
}

impl Error for CallError {}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        // Each system has its own word for it.
        const OF_A_CUT: [ErrorKind; 6] = [
            ErrorKind::UnexpectedEof,
            ErrorKind::WriteZero,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::NotConnected,
        ];
        let kind = error.kind();
        if matches!(kind, ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            Self::Silence
        } else if OF_A_CUT.contains(&kind) {
            Self::Cut
        } else {
            Self::Stream(kind)
        }
    }
}

fn why_nobody_is_there(kind: ErrorKind) -> String {
    if kind == ErrorKind::InvalidInput {
        "this is no address: it takes a port too, as in my-house.example:7100".to_owned()
    } else if kind == ErrorKind::NotFound {
        "no computer was found under this name: is it right, and is this computer on the network?"
            .to_owned()
    } else {
        kind.to_string()
    }
}

/// The words of somebody else, without what moves the cursor or erases a screen. A quotation mark is one.
fn on_a_screen(words: &str) -> String {
    let mut shown = String::with_capacity(words.len());
    for letter in words.chars() {
        if matches!(letter, '"' | '\'' | '\\') {
            shown.push(letter);
        } else {
            shown.extend(letter.escape_debug());
        }
    }
    shown
}

/// Why a list could not be read.
pub(crate) fn list_not_read(error: &io::Error) -> CallError {
    CallError::ListNotRead {
        kind: error.kind(),
        why: error.to_string(),
    }
}

impl From<KeyFileError> for CallError {
    fn from(error: KeyFileError) -> Self {
        Self::KeyFile(error)
    }
}

/// A file of keys that cannot be used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileError {
    /// Which one.
    pub path: PathBuf,
    /// What is wrong with it.
    pub problem: KeyFileProblem,
    /// The number of what the system says, when it is the system that does.
    system_code: Option<i32>,
    /// Its folder is not there either.
    has_no_folder: bool,
}

/// What is wrong with a file of keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFileProblem {
    /// The system does not read it, or does not write it.
    System(ErrorKind),
    /// What it holds is no key.
    NotAKey,
    /// It was changed: its two halves do not go together.
    Damaged,
    /// It holds a public key, and the secret one was asked for.
    PublicInPlaceOfSecret,
    /// It holds a secret key, and the public one was asked for.
    SecretInPlaceOfPublic,
    /// Other people of this computer can read this secret.
    OthersCanRead,
    /// Its folder lets other people of this computer read all that is made there: no secret was written.
    OthersReadTheFolder,
    /// There is a key there already, and it is never written over.
    AlreadyThere,
    /// Keys need a name, as in `ana`.
    NoName,
    /// The name of a key was given with the ending of one of its files, as in `ana.secret`.
    NameWithAnEnding,
}

impl KeyFileError {
    pub(crate) fn new(path: &Path, problem: KeyFileProblem) -> Self {
        Self {
            path: path.to_owned(),
            problem,
            system_code: None,
            has_no_folder: false,
        }
    }

    pub(crate) fn of_the_system(path: &Path, error: &io::Error) -> Self {
        let is_missing = |folder: &Path| {
            let has_a_name = !folder.as_os_str().is_empty(); // none: it is the folder of now
            has_a_name && matches!(folder.try_exists(), Ok(false))
        };
        Self {
            system_code: error.raw_os_error(),
            has_no_folder: error.kind() == ErrorKind::NotFound
                && path.parent().is_some_and(is_missing),
            ..Self::new(path, KeyFileProblem::System(error.kind()))
        }
    }

    /// For a person: a kind of error has the words of a programmer.
    fn says_why_the_system_refuses(
        &self,
        kind: ErrorKind,
        formatter: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        let missing_folder = self.path.parent().filter(|_| self.has_no_folder);
        match (missing_folder, self.system_code) {
            (Some(folder), _) => {
                let folder = folder.display();
                write!(formatter, "the folder {folder} is not there, make it first")
            }
            (None, _) if kind == ErrorKind::NotFound => {
                formatter.write_str("there is no such file or folder")
            }
            (None, Some(code)) => io::Error::from_raw_os_error(code).fmt(formatter),
            (None, None) => kind.fmt(formatter),
        }
    }

    pub(crate) fn kind(&self) -> ErrorKind {
        if let KeyFileProblem::System(kind) = self.problem {
            kind
        } else {
            ErrorKind::InvalidData
        }
    }
}

impl Display for KeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: ", self.path.display())?;
        match self.problem {
            KeyFileProblem::System(kind) => self.says_why_the_system_refuses(kind, formatter),
            KeyFileProblem::NotAKey => formatter.write_str("this is no key"),
            KeyFileProblem::Damaged => formatter.write_str("this key is damaged"),
            KeyFileProblem::PublicInPlaceOfSecret => {
                formatter.write_str("this is a public key, and the secret one is needed")
            }
            KeyFileProblem::SecretInPlaceOfPublic => {
                formatter.write_str("this is a secret key, and the public one is needed")
            }
            KeyFileProblem::OthersCanRead => formatter.write_str("others can read this secret key"),
            KeyFileProblem::OthersReadTheFolder => formatter
                .write_str("others can read what is made in this folder, and this is a secret"),
            KeyFileProblem::AlreadyThere => {
                formatter.write_str("there is a key already, and it is never written over")
            }
            KeyFileProblem::NoName => formatter.write_str("keys need a name"),
            KeyFileProblem::NameWithAnEnding => formatter
                .write_str("give the name of the key alone: ana makes ana.secret and ana.public"),
        }
    }
}

impl Error for KeyFileError {}
