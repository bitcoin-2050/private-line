// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Our side.

use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use bitcoin2050_private_line::{
    CallError, Caller, Door, KnownPeer, OwnKey, Person, new_key_files, read_person, serve,
};

use crate::{Connection, Failure, PLEASE_ANSWER, Side};

const PURPOSE: &str = "comparison";

/// A call of `bitcoin2050-private-line`.
pub struct Ours {
    name: &'static str,
    caller: Caller,
    server: Person,
    address: SocketAddr,
    says_with_the_call: bool,
}

impl Ours {
    /// A server with new keys in `folder`, and its caller. Then the same with ChaCha20 alone, then the one whose
    /// first word leaves with the call.
    ///
    /// # Errors
    ///
    /// The keys cannot be written, or no port is free.
    pub fn all(folder: &Path) -> Result<Vec<Self>, Failure> {
        fs::create_dir_all(folder)?;
        let server = new_key_files(folder.join("server"))?;
        let client = new_key_files(folder.join("client"))?;
        let door = Door::new(
            PURPOSE,
            OwnKey::from_file(folder.join("server.secret"))?,
            vec![client],
        )?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        thread::spawn(move || serve(&listener, &Arc::new(door), |_, caller| answer(caller)));

        let new_caller = || Self::caller(&folder.join("client.secret"));
        let side = |name, caller, says_with_the_call| Self {
            name,
            caller,
            server: server.clone(),
            address,
            says_with_the_call,
        };
        Ok(vec![
            side("private-line", new_caller()?, false),
            side(
                "private-line, ChaCha20",
                new_caller()?.with_chacha_alone(),
                false,
            ),
            side("private-line, `call_and_say`", new_caller()?, true),
        ])
    }

    /// The caller whose key is in this file.
    ///
    /// # Errors
    ///
    /// The file holds no key.
    pub fn caller(secret_key: &Path) -> Result<Caller, Failure> {
        let caller = Caller::new(PURPOSE, OwnKey::from_file(secret_key)?);
        caller.prepare()?;
        Ok(caller)
    }

    /// One question from a program that has just started, with the files in `folder`.
    ///
    /// # Errors
    ///
    /// The server is not the one expected, or the line failed.
    pub fn one_question(folder: &Path, address: SocketAddr) -> Result<(), Failure> {
        let caller = Self::caller(&folder.join("client.secret"))?;
        let server = read_person(PathBuf::from(folder).join("server.public"))?;
        let mut peer =
            caller.call_and_say(&address.to_string(), &server, "message", b"question")?;
        peer.hear("message")?;
        Ok(())
    }
}

fn answer(caller: Result<KnownPeer, CallError>) {
    let Ok(mut peer) = caller else { return };
    while let Ok(message) = peer.hear("message") {
        if message.first() == Some(&PLEASE_ANSWER) && peer.say("message", &message).is_err() {
            return;
        }
    }
}

impl Side for Ours {
    fn name(&self) -> String {
        self.name.to_owned()
    }

    fn address(&self) -> SocketAddr {
        self.address
    }

    fn open(&self, address: SocketAddr) -> Result<Box<dyn Connection>, Failure> {
        Ok(Box::new(
            self.caller.call(&address.to_string(), &self.server)?,
        ))
    }

    fn ask(&self, address: SocketAddr, message: &[u8]) -> Result<usize, Failure> {
        let address = address.to_string();
        let mut peer = if self.says_with_the_call {
            self.caller
                .call_and_say(&address, &self.server, "message", message)?
        } else {
            let mut peer = self.caller.call(&address, &self.server)?;
            peer.say("message", message)?;
            peer
        };
        Ok(peer.hear("message")?.len())
    }
}

impl Connection for KnownPeer {
    fn say(&mut self, message: &[u8]) -> Result<(), Failure> {
        Ok(Self::say(self, "message", message)?)
    }

    fn hear(&mut self) -> Result<usize, Failure> {
        Ok(Self::hear(self, "message")?.len())
    }
}
