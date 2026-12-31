// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Measures both sides in turn, and prints the median: `cargo run --release -- [rounds] [part]`.

use std::env;
use std::hint::black_box;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use bitcoin2050_private_line_comparison::{Failure, Ours, PLEASE_ANSWER, Rustls, Side, Tls};

mod far_line;

const QUESTION: &[u8] = b"question";
const CALLS_IN_A_ROUND: usize = 40;
const PROGRAMS_IN_A_ROUND: usize = 10;
const FAR_CALLS_IN_A_ROUND: usize = 3;
const MANY_BYTES: usize = 1 << 30;
const MESSAGES_THERE_AND_BACK: u32 = 10_000;
const FAR_TRIP: Duration = Duration::from_millis(20);

fn main() -> Result<(), Failure> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments.as_slice() {
        ["one-question", "ours", folder, address] => {
            Ours::one_question(Path::new(folder), address.parse()?)
        }
        ["one-question", "openssl", folder, address] => {
            Tls::one_question(Path::new(folder), address.parse()?)
        }
        ["one-question", "rustls", folder, address] => {
            Rustls::one_question(Path::new(folder), address.parse()?)
        }
        [] => measure(5, ""),
        [rounds] => measure(rounds.parse()?, ""),
        [rounds, part, ..] => measure(rounds.parse()?, part),
    }
}

fn measure(rounds: usize, part: &str) -> Result<(), Failure> {
    let folder = env::temp_dir().join(format!("private-line-comparison-{}", std::process::id()));
    let ours = Ours::all(&folder)?;
    let (tls, rustls) = (Tls::all(&folder)?, Rustls::all(&folder)?);
    let mut sides: Vec<&dyn Side> = Vec::new();
    sides.extend(ours.iter().map(|side| side as &dyn Side));
    sides.extend(tls.iter().map(|side| side as &dyn Side));
    sides.extend(rustls.iter().map(|side| side as &dyn Side));
    if part.is_empty() || part == "open" {
        open(&sides, rounds)?;
    }
    if part.is_empty() || part == "program" {
        start_a_program(&folder, &ours, &tls, &rustls, rounds)?;
    }
    if part.is_empty() || part == "far" {
        open_from_far(&sides, rounds)?;
    }
    if part.is_empty() || part == "many" {
        send_many(&sides, rounds, 64 << 10)?;
        send_many(&sides, rounds, 1 << 20)?;
    }
    if part.is_empty() || part == "small" {
        there_and_back(&sides, rounds)?;
    }
    Ok(std::fs::remove_dir_all(folder)?)
}

fn open(sides: &[&dyn Side], rounds: usize) -> Result<(), Failure> {
    let time = in_turn(sides, rounds * CALLS_IN_A_ROUND, |side| {
        timed(|| side.ask(side.address(), QUESTION))
    })?;
    print("Open, ask, hear", "ms", sides, &time, |seconds| {
        seconds * 1e3
    });
    Ok(())
}

/// The program of each side starts, reads its keys, asks one question, and ends. Each side has the keys that resist.
fn start_a_program(
    folder: &Path,
    ours: &[Ours],
    tls: &[Tls],
    rustls: &[Rustls],
    rounds: usize,
) -> Result<(), Failure> {
    let (Some(ours), Some(tls), Some(rustls)) = (ours.first(), tls.first(), rustls.first()) else {
        return Ok(());
    };
    let program: PathBuf = env::current_exe()?;
    let run = |name: &str, side: &dyn Side| -> Result<f64, Failure> {
        let mut command = Command::new(&program);
        command.args(["one-question", name]).arg(folder);
        command.arg(side.address().to_string());
        timed(|| {
            if command.status()?.success() {
                Ok(())
            } else {
                Err("it has failed".into())
            }
        })
    };
    let sides: [&dyn Side; 3] = [ours, tls, rustls];
    let mut times = vec![Vec::new(); sides.len()];
    for _ in 0..rounds * PROGRAMS_IN_A_ROUND {
        for ((of_a_side, name), side) in times
            .iter_mut()
            .zip(["ours", "openssl", "rustls"])
            .zip(sides)
        {
            of_a_side.push(run(name, side)?);
        }
    }
    let time: Vec<f64> = times.into_iter().map(median).collect();
    print(
        "A program that starts for one question",
        "ms",
        &sides,
        &time,
        |seconds| seconds * 1e3,
    );
    Ok(())
}

fn open_from_far(sides: &[&dyn Side], rounds: usize) -> Result<(), Failure> {
    let relays: Vec<SocketAddr> = sides
        .iter()
        .map(|side| far_line::in_front_of(side.address(), FAR_TRIP / 2))
        .collect::<Result<_, _>>()?;
    let mut times = vec![Vec::new(); sides.len()];
    for _ in 0..rounds * FAR_CALLS_IN_A_ROUND {
        for ((side, relay), of_a_side) in sides.iter().zip(&relays).zip(&mut times) {
            of_a_side.push(timed(|| side.ask(*relay, QUESTION))?);
        }
    }
    let time: Vec<f64> = times.into_iter().map(median).collect();
    let trip = FAR_TRIP.as_millis();
    let what = format!("Open, ask, hear, {trip} ms there and back, without that of TCP itself");
    print(&what, "ms", sides, &time, |seconds| seconds * 1e3);
    Ok(())
}

fn send_many(sides: &[&dyn Side], rounds: usize, message_bytes: usize) -> Result<(), Failure> {
    let message = vec![b'x'; message_bytes];
    let count = MANY_BYTES / message_bytes;
    let time = in_turn(sides, rounds, |side| {
        let mut connection = side.open(side.address())?;
        timed(|| {
            for _ in 0..count {
                connection.say(black_box(&message))?;
            }
            connection.say(QUESTION)?;
            connection.hear()
        })
    })?;
    let megabytes = f64::from(u32::try_from(MANY_BYTES / 1_000)?) / 1e3;
    let what = format!("1 GiB in messages of {} KiB", message_bytes >> 10);
    print(&what, "MB/s", sides, &time, |seconds| megabytes / seconds);
    Ok(())
}

fn there_and_back(sides: &[&dyn Side], rounds: usize) -> Result<(), Failure> {
    let message = [PLEASE_ANSWER; 200];
    let time = in_turn(sides, rounds, |side| {
        let mut connection = side.open(side.address())?;
        let whole = timed(|| {
            for _ in 0..MESSAGES_THERE_AND_BACK {
                connection.say(black_box(&message))?;
                connection.hear()?;
            }
            Ok(())
        })?;
        Ok(whole / f64::from(MESSAGES_THERE_AND_BACK))
    })?;
    print("200 bytes there and back", "µs", sides, &time, |seconds| {
        seconds * 1e6
    });
    Ok(())
}

/// The median time of each side, one after the other in each round: a machine that slows down slows them all.
fn in_turn(
    sides: &[&dyn Side],
    rounds: usize,
    work: impl Fn(&dyn Side) -> Result<f64, Failure>,
) -> Result<Vec<f64>, Failure> {
    let mut times = vec![Vec::new(); sides.len()];
    for _ in 0..rounds {
        for (side, of_a_side) in sides.iter().zip(&mut times) {
            of_a_side.push(work(*side)?);
        }
    }
    Ok(times.into_iter().map(median).collect())
}

fn timed<T>(work: impl FnOnce() -> Result<T, Failure>) -> Result<f64, Failure> {
    let started = Instant::now();
    black_box(work()?);
    Ok(started.elapsed().as_secs_f64())
}

fn median(mut times: Vec<f64>) -> f64 {
    times.sort_by(f64::total_cmp);
    times.get(times.len() / 2).copied().unwrap_or(f64::NAN)
}

fn print(what: &str, unit: &str, sides: &[&dyn Side], time: &[f64], shown: impl Fn(f64) -> f64) {
    println!("\n{what} ({unit})");
    for (side, seconds) in sides.iter().zip(time) {
        println!("  {:<78} {:>9.2}", side.name(), shown(*seconds));
    }
}
