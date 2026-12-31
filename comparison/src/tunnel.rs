// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Messages over any stream: their length in four bytes, then what they hold.

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::{Connection, Failure, PATIENCE, PLEASE_ANSWER};

pub(crate) struct Tunnel<Stream> {
    stream: Stream,
    outgoing: Vec<u8>,
    heard: Vec<u8>,
}

impl<Stream: Read + Write> Tunnel<Stream> {
    pub(crate) fn new(stream: Stream) -> Self {
        Self {
            stream,
            outgoing: Vec::new(),
            heard: Vec::new(),
        }
    }

    /// Answers the messages that ask for it, until the other end leaves.
    pub(crate) fn answers(mut self) -> Result<(), Failure> {
        loop {
            self.hear()?;
            if self.heard.first() == Some(&PLEASE_ANSWER) {
                let message = std::mem::take(&mut self.heard);
                self.say(&message)?;
            }
        }
    }
}

impl<Stream: Read + Write> Connection for Tunnel<Stream> {
    fn say(&mut self, message: &[u8]) -> Result<(), Failure> {
        self.outgoing.clear();
        self.outgoing
            .extend_from_slice(&u32::try_from(message.len())?.to_le_bytes());
        self.outgoing.extend_from_slice(message);
        self.stream.write_all(&self.outgoing)?;
        Ok(self.stream.flush()?)
    }

    fn hear(&mut self) -> Result<usize, Failure> {
        let mut length = [0; 4];
        self.stream.read_exact(&mut length)?;
        self.heard
            .resize(usize::try_from(u32::from_le_bytes(length))?, 0);
        self.stream.read_exact(&mut self.heard)?;
        Ok(self.heard.len())
    }
}

/// Each message leaves at once, and nobody waits for ever, as in a call of ours.
pub(crate) fn prepare(stream: &TcpStream) -> Result<(), Failure> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    Ok(stream.set_write_timeout(Some(PATIENCE))?)
}
