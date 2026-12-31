// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Every secret of a call is looked for in the whole memory of the program, once it has served.

use std::fs;
use std::io;
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use bitcoin2050_shrincs::params::{HASH_SIZE_BYTES, SEED_SIZE_BYTES};

use crate::secrets::Secret;
use crate::whole_memory::{SOUGHT_BYTES, Sought, places_of};
use crate::{CallError, Caller, Door, OwnKey, Person, new_key_files};

static NOTED: Mutex<Vec<Sought>> = Mutex::new(Vec::new());

/// Each secret is noted where it is made.
pub(crate) fn note(name: &'static str, secret: &[u8]) {
    // The end of the seed of a key is a part of the public one.
    let secret = if secret.len() == SEED_SIZE_BYTES {
        &secret[..SEED_SIZE_BYTES - HASH_SIZE_BYTES]
    } else {
        secret
    };
    if secret.len() >= SOUGHT_BYTES {
        let mut noted = NOTED.lock().unwrap_or_else(PoisonError::into_inner);
        noted.push(Sought::end_of(name, secret));
    }
}

fn noted() -> Vec<Sought> {
    NOTED.lock().unwrap().clone()
}

fn found() -> Vec<String> {
    places_of(&noted())
}

const IS_ALONE: &str = "PRIVATE_LINE_TEST_IS_ALONE";

/// A door and a caller make their keys, talk for as long as the keys of a call change twice, and hang up. Then a
/// stranger is refused.
#[test]
fn derived_nothing_of_a_call_stays_in_the_memory() {
    let test = "memory_tests::derived_nothing_of_a_call_stays_in_the_memory";
    if std::env::var_os(IS_ALONE).is_none() {
        // The other tests of this program have secrets of their own at the same time.
        let mut alone = Command::new(std::env::current_exe().unwrap());
        let output = alone
            .args([test, "--exact"])
            .env(IS_ALONE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let kept = Secret::<32>::fresh().unwrap();
    assert_eq!(found().len(), 1, "the search finds a secret that is there");
    drop(kept);
    assert_eq!(found(), Vec::<String>::new(), "and not one that is gone");

    let folder = std::env::temp_dir().join(format!("private-line-{}-memory", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let [server, key_of_ana, key_of_a_stranger] =
        ["server", "ana", "stranger"].map(|name| new_key_files(folder.join(name)).unwrap());
    assert_ne!(server, key_of_a_stranger);
    let own_key = |name: &str| OwnKey::from_file(folder.join(format!("{name}.secret"))).unwrap();
    let door = Arc::new(Door::new("tests", own_key("server"), vec![key_of_ana]).unwrap());

    let callers = ["ana", "stranger"].map(|name| Caller::new("tests", own_key(name)));
    #[cfg(feature = "test-support")]
    let callers = {
        let [ana, stranger] = callers;
        [
            ana,
            stranger,
            Caller::new("tests", own_key("ana")).with_chacha_alone(),
        ]
    };
    for (caller, is_known) in callers.iter().zip([true, false, true]) {
        caller.prepare().unwrap();
        let of_the_day = noted().len();
        talk(caller, &server, &door, is_known);
        let of_this_call = noted().split_off(of_the_day);
        assert!(of_this_call.len() > 12, "{}", of_this_call.len());
        assert_eq!(places_of(&of_this_call), Vec::<String>::new());
    }
    drop((callers, door));
    assert_eq!(found(), Vec::<String>::new(), "once both ends are gone");
    fs::remove_dir_all(folder).unwrap();
}

fn talk(caller: &Caller, server: &Person, door: &Arc<Door>, is_known: bool) {
    const MESSAGES: u32 = 2_100;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let door = Arc::clone(door);
    let answers = thread::spawn(move || {
        let connection = listener
            .accept()
            .map_err(|error: io::Error| CallError::from(error))?;
        let mut peer = door.let_in(connection.0)?;
        while let Ok(heard) = peer.hear("say") {
            peer.say("said", &heard)?;
        }
        Ok::<(), CallError>(())
    });
    let outcome = caller.call(&address, server).and_then(|mut line| {
        for number in 0..MESSAGES {
            line.say("say", &number.to_le_bytes())?;
            line.hear("said")?;
        }
        line.hang_up()
    });
    assert_eq!(outcome.is_ok(), is_known, "{outcome:?}");
    assert_eq!(answers.join().unwrap().is_ok(), is_known);
}
