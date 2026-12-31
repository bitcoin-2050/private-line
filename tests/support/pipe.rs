// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A line in memory, on which somebody may stand.

use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::{Arc, Condvar, Mutex};

use super::LONG_ENOUGH;

/// What somebody on the way makes of a message, given its number from this end.
pub(crate) type Change<'a> = Box<dyn FnMut(usize, &[u8]) -> Arrives + Send + 'a>;

pub(crate) enum Arrives {
    /// This, in the place of what was said.
    Bytes(Vec<u8>),
    /// This, and the line is cut.
    TheEnd(Vec<u8>),
}

#[derive(Default)]
struct Half {
    state: Mutex<(VecDeque<u8>, bool)>,
    changed: Condvar,
}

impl Half {
    fn close(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

/// One end of a line. Everything that it said arrives, then the other end hears that it is gone.
pub(crate) struct End<'a> {
    incoming: Arc<Half>,
    outgoing: Arc<Half>,
    change: Change<'a>,
    messages: usize,
}

/// A line on which nobody stands.
pub(crate) fn pipe<'a>() -> (End<'a>, End<'a>) {
    pipe_with(as_it_is(), as_it_is())
}

pub(crate) fn as_it_is<'a>() -> Change<'a> {
    Box::new(|_, message| Arrives::Bytes(message.to_vec()))
}

/// Changes one message, and passes the others on as they are.
pub(crate) fn only<'a>(
    number: usize,
    mut change: impl FnMut(&[u8]) -> Arrives + Send + 'a,
) -> Change<'a> {
    Box::new(move |which, message| {
        if which == number {
            change(message)
        } else {
            Arrives::Bytes(message.to_vec())
        }
    })
}

/// `of_the_first` changes what the first end says, `of_the_second` what the second one says.
pub(crate) fn pipe_with<'a>(
    of_the_first: Change<'a>,
    of_the_second: Change<'a>,
) -> (End<'a>, End<'a>) {
    let halves: [Arc<Half>; 2] = Default::default();
    let end = |from: usize, change| End {
        incoming: Arc::clone(&halves[1 - from]),
        outgoing: Arc::clone(&halves[from]),
        change,
        messages: 0,
    };
    (end(0, of_the_first), end(1, of_the_second))
}

impl Read for End<'_> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let state = self.incoming.state.lock().unwrap();
        let is_waiting = |now: &mut (VecDeque<u8>, bool)| now.0.is_empty() && !now.1;
        let (mut state, waited) = self
            .incoming
            .changed
            .wait_timeout_while(state, LONG_ENOUGH, is_waiting)
            .unwrap();
        if waited.timed_out() {
            return Err(ErrorKind::TimedOut.into());
        }
        state.0.read(room)
    }
}

/// The library writes each message at once.
impl Write for End<'_> {
    fn write(&mut self, message: &[u8]) -> io::Result<usize> {
        let mut state = self.outgoing.state.lock().unwrap();
        if state.1 {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let (arrives, is_the_end) = match (self.change)(self.messages, message) {
            Arrives::Bytes(bytes) => (bytes, false),
            Arrives::TheEnd(bytes) => (bytes, true),
        };
        state.0.extend(arrives);
        state.1 = is_the_end;
        self.messages += 1;
        self.outgoing.changed.notify_all();
        Ok(message.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.outgoing.close();
        self.incoming.close();
    }
}
