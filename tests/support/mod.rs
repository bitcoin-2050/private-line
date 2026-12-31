// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the tests share: a house with a door and those who may come in, a line in memory, and a call written by hand.

#![allow(dead_code, reason = "each file of tests takes what it needs")]

pub(crate) mod by_hand;
pub(crate) mod pipe;

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_private_line::{
    CallError, Caller, Door, KnownPeer, OwnKey, PeopleInFolder, Person, SecretKey, new_key_files,
    read_person, serve,
};

pub(crate) const PURPOSE: &str = "tests v1";
/// A test that waits for more than this has failed.
pub(crate) const LONG_ENOUGH: Duration = Duration::from_secs(20);
pub(crate) const HOUR: u64 = 3_600;

pub(crate) type Outcome = Result<KnownPeer, CallError>;

/// A server and those that it knows, `ana` and `ben`; a `stranger` has keys too. The folder goes away at the end.
pub(crate) struct House {
    pub(crate) folder: PathBuf,
    pub(crate) door: Arc<Door>,
    pub(crate) server: Person,
}

static HOUSES: AtomicUsize = AtomicUsize::new(0);

/// An empty folder that no other test has.
pub(crate) fn new_folder() -> PathBuf {
    let number = HOUSES.fetch_add(1, Ordering::Relaxed);
    let folder = std::env::temp_dir().join(format!("private-line-{}-{number}", std::process::id()));
    fs::remove_dir_all(&folder).ok();
    fs::create_dir_all(&folder).unwrap();
    folder
}

impl House {
    pub(crate) fn new() -> Self {
        let folder = new_folder();
        fs::create_dir_all(folder.join("people")).unwrap();
        let server = new_key_files(folder.join("server")).unwrap();
        for name in ["ana", "ben", "stranger"] {
            new_key_files(folder.join(name)).unwrap();
        }
        for name in ["ana.public", "ben.public"] {
            fs::copy(folder.join(name), folder.join("people").join(name)).unwrap();
        }
        let people = PeopleInFolder::new(folder.join("people")).unwrap();
        let own_key = OwnKey::from_file(folder.join("server.secret")).unwrap();
        let door = Arc::new(Door::new(PURPOSE, own_key, people).unwrap());
        Self {
            folder,
            door,
            server,
        }
    }

    pub(crate) fn caller(&self, name: &str) -> Caller {
        Caller::new(
            PURPOSE,
            OwnKey::from_file(self.folder.join(format!("{name}.secret"))).unwrap(),
        )
    }

    pub(crate) fn person(&self, name: &str) -> Person {
        read_person(self.folder.join(format!("{name}.public"))).unwrap()
    }

    /// The key itself, for those who sign by hand.
    pub(crate) fn secret_key(&self, name: &str) -> SecretKey {
        let line = fs::read_to_string(self.folder.join(format!("{name}.secret"))).unwrap();
        SecretKey::from_bytes(&bitcoin2050_primitives::hex::decode(line.trim()).unwrap()).unwrap()
    }

    /// Answers one call, and gives who came in.
    pub(crate) fn answers_one(&self) -> (SocketAddr, JoinHandle<Outcome>) {
        let (listener, address) = open_port();
        let door = Arc::clone(&self.door);
        (
            address,
            thread::spawn(move || door.let_in(next_call(&listener))),
        )
    }

    /// Answers every call: it says back what it hears.
    pub(crate) fn echoes(&self) -> SocketAddr {
        let (listener, address) = open_port();
        let door = Arc::clone(&self.door);
        thread::spawn(move || {
            serve(&listener, &door, |_, caller| {
                let Ok(mut peer) = caller else { return };
                while let Ok(heard) = peer.hear("say") {
                    peer.say("said", &heard).ok();
                }
            })
        });
        address
    }

    pub(crate) fn call(&self, address: SocketAddr, name: &str) -> Outcome {
        self.caller(name).call(&address.to_string(), &self.server)
    }

    /// The server and Ana, in a call.
    pub(crate) fn talk(&self) -> (KnownPeer, KnownPeer) {
        let (address, caller) = self.answers_one();
        let server = self.call(address, "ana").unwrap();
        (server, caller.join().unwrap().unwrap())
    }
}

impl Drop for House {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.folder).ok();
    }
}

pub(crate) fn open_port() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// Whoever was to call may have found no port left, or no file: the test fails then, and does not wait for them for
/// ever.
pub(crate) fn next_call(listener: &TcpListener) -> TcpStream {
    let listener = listener.try_clone().unwrap();
    let (sender, caller) = channel();
    thread::spawn(move || {
        sender.send(listener.accept()).ok(); // the test may have ended
    });
    caller
        .recv_timeout(LONG_ENOUGH)
        .expect("nobody has called")
        .unwrap()
        .0
}

/// In seconds since 1970.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The reason of a refusal.
pub(crate) fn refusal<Opened>(outcome: Result<Opened, CallError>) -> CallError {
    outcome.err().expect("somebody came in")
}
