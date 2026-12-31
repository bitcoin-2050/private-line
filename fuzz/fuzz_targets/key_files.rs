// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Files that a disk, or somebody, has changed: the keys of the day, a public key, a secret key.

#![no_main]

#[path = "../support/scripted.rs"]
mod scripted;

use std::fs;
use std::sync::LazyLock;

use bitcoin2050_private_line::{OwnKey, file_of_the_day_is_sound, read_person};
use libfuzzer_sys::fuzz_target;

use scripted::{PURPOSE, key_of};

static OWN_KEY: LazyLock<OwnKey> = LazyLock::new(|| OwnKey::in_memory(key_of(2)));

fuzz_target!(|input: &[u8]| {
    let Some((mode, input)) = input.split_first() else {
        return;
    };
    if mode % 4 != 0 {
        // Nobody but the owner of the key signs one.
        assert!(!file_of_the_day_is_sound(input, &OWN_KEY, PURPOSE));
        return;
    }
    let path = std::env::temp_dir().join(format!("private-line-fuzz-{}", std::process::id()));
    if fs::write(&path, input).is_ok() {
        // A key is 48 bytes, or 82, in digits: any other file is refused.
        let is_a_person = read_person(&path).is_ok();
        let is_a_key = OwnKey::from_file(&path).is_ok();
        assert!(!is_a_person || input.trim_ascii().len() == 96);
        assert!(!is_a_key || input.trim_ascii().len() == 164);
        fs::remove_file(&path).ok();
    }
});
