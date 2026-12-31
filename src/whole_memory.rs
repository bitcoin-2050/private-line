// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Looks for secrets in the whole memory of this program: its heap, and the stacks of its threads. Linux shows it to the
//! program itself, as a file, and there alone this needs no `unsafe` code.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};

/// How much of a secret is looked for. A block that was given back to the system loses its first bytes, and not these.
pub(crate) const SOUGHT_BYTES: usize = 16;
/// The room of the search is larger than all that a program on Linux takes from its heap: it comes from the system and goes
/// back to it. In the heap, it would cover what is looked for, and leave copies of it.
const PIECE_BYTES: usize = 32 << 20;
/// The smallest page of a system: what cannot be read is a number of them.
const PAGE_BYTES: usize = 4 << 10;

/// The end of a secret, with every bit turned: the search never finds what it looks for in its own memory.
#[derive(Clone)]
pub(crate) struct Sought {
    name: &'static str,
    turned: [u8; SOUGHT_BYTES],
}

impl Sought {
    /// `secret` has sixteen bytes or more.
    pub(crate) fn end_of(name: &'static str, secret: &[u8]) -> Self {
        let mut turned = [0; SOUGHT_BYTES];
        let end = &secret[secret.len() - SOUGHT_BYTES..];
        for (place, byte) in turned.iter_mut().zip(end) {
            *place = !byte;
        }
        Self { name, turned }
    }
}

/// The name of each secret that is somewhere in the memory, and where.
pub(crate) fn places_of(sought: &[Sought]) -> Vec<String> {
    let names: HashMap<[u8; SOUGHT_BYTES], &str> = sought
        .iter()
        .map(|secret| (secret.turned, secret.name))
        .collect();
    // Most places are told apart by two bytes.
    let mut begins_one = vec![false; 1 << 16];
    for turned in names.keys() {
        begins_one[usize::from(u16::from_le_bytes([turned[0], turned[1]]))] = true;
    }
    let mut memory = File::open("/proc/self/mem").unwrap();
    let mut piece = vec![0; PIECE_BYTES + SOUGHT_BYTES];
    let own = piece.as_ptr().addr()..piece.as_ptr().addr() + piece.len();
    let mut found = Vec::new();
    for (start, end) in regions() {
        let mut address = start;
        while address < end {
            let length = piece.len().min(end - address);
            memory.seek(SeekFrom::Start(address as u64)).unwrap();
            let read_bytes = memory.read(&mut piece[..length]).unwrap_or(0);
            if read_bytes == 0 {
                address += PAGE_BYTES; // the system keeps it for itself, or another thread has just given it back
                continue;
            }
            for (place, window) in piece[..read_bytes].windows(SOUGHT_BYTES).enumerate() {
                let first = u16::from_le_bytes([!window[0], !window[1]]);
                if !begins_one[usize::from(first)] || own.contains(&(address + place)) {
                    continue;
                }
                let turned: [u8; SOUGHT_BYTES] = std::array::from_fn(|byte| !window[byte]);
                if let Some(name) = names.get(&turned) {
                    found.push(format!("{name} at {:#x}", address + place));
                }
            }
            address += read_bytes.min(PIECE_BYTES);
        }
    }
    found.sort();
    found.dedup();
    found
}

/// What this program can write to.
fn regions() -> Vec<(usize, usize)> {
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let writable = maps.lines().filter_map(|line| {
        let (range, rights) = line.split_once(' ')?;
        let (start, end) = range.split_once('-')?;
        let address = |digits| usize::from_str_radix(digits, 16).ok();
        rights
            .starts_with("rw")
            .then_some((address(start)?, address(end)?))
    });
    writable.collect()
}
