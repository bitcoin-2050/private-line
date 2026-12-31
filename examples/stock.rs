// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A warehouse that says how many of a thing it has, to the tills that it knows and to nobody else.
//!
//! ```text
//! stock new-keys warehouse                                      on the computer of the warehouse, once
//! stock new-keys till                                           on that of the till, once
//! stock warehouse 0.0.0.0:7100 warehouse.secret may-call        the folder holds till.public
//! stock ask 203.0.113.7:7100 till.secret warehouse.public lamps
//! ```

use std::error::Error;
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::sync::Arc;

use bitcoin2050_private_line::{
    CallError, Caller, Door, KnownPeer, OwnKey, PeopleInFolder, fingerprint, new_key_files,
    read_person, serve,
};

/// The name of the program: both ends give the same.
const PURPOSE: &str = "stock v1";
const USAGE: &str = "usage: stock new-keys <name>
       stock warehouse <address> <secret key> <folder of those who may ask>
       stock ask <address> <secret key> <public key of the warehouse> <thing>";

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<(), Box<dyn Error>> {
    match words {
        ["new-keys", name] => {
            let person = new_key_files(name)?;
            println!(
                "{name}.secret stays here. {name}.public is for the other end: {}",
                fingerprint(&person.key)
            );
        }
        ["warehouse", address, secret, folder] => {
            let door = Door::new(
                PURPOSE,
                OwnKey::from_file(secret)?,
                PeopleInFolder::new(*folder)?,
            )?;
            let listener = TcpListener::bind(address)?;
            println!("waiting for calls on {address}");
            serve(&listener, &Arc::new(door), |caller, till| match till {
                Ok(till) => print_end(caller, answer(till)),
                Err(reason) => println!("{caller}: {reason}"),
            })?;
        }
        ["ask", address, secret, warehouse, thing] => {
            let caller = Caller::new(PURPOSE, OwnKey::from_file(secret)?);
            let warehouse = read_person(warehouse)?;
            let mut line =
                caller.call_and_say(address, &warehouse, "how many", thing.as_bytes())?;
            println!("{}", String::from_utf8_lossy(&line.hear("count")?));
            line.hang_up()?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Answers until the till says goodbye.
fn answer(mut till: KnownPeer) -> Result<(), CallError> {
    loop {
        match till.hear("how many") {
            Ok(thing) if thing == b"lamps" => till.say("count", b"12")?,
            Ok(thing) => till.decline(&format!("no {} here", String::from_utf8_lossy(&thing)))?,
            Err(CallError::HungUp) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn print_end(address: SocketAddr, end: Result<(), CallError>) {
    if let Err(error) = end {
        println!("{address}: {error}");
    }
}
