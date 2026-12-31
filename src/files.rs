// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Keys in files, for programs that keep them there. Nothing else in the crate needs a disk.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_shrincs::params::{PUBLIC_KEY_SIZE_BYTES, SECRET_KEY_SIZE_BYTES, SEED_SIZE_BYTES};
use bitcoin2050_shrincs::{
    FxmssStructure, PublicKey, SecretKey, Sha256Engine, TreeShape, generate_keys,
};
use zeroize::Zeroizing;

use crate::error::{CallError, KeyFileError, KeyFileProblem};
use crate::key_text::{bytes_of, digits_of, public_line};
use crate::people::Person;
use crate::private_file::{Readers, take_away_unfinished, write_new};
use crate::rights::mode_lets_others_in;
use crate::secrets::{STACK_OF_THE_KEYS, Secret, leaving_nothing};

/// No more than this is read of a file: a key has 164 digits at most, and what is longer is none.
const MOST_BYTES_OF_A_FILE: usize = 1_024;

/// Makes the two keys of somebody: `<name>.secret`, which stays on their computer and that they alone can read, and
/// `<name>.public`, for the others. It never writes over a file. Each file has its name only once it is whole. A
/// program that is stopped, at any moment, is asked again: it goes on from what is there, and the key that has its name
/// already stays. Programs that make the same key at the same moment have the same one, or hear that it is there. What a
/// stopped program had begun, `ana.unfinished-0c52…secret`, opens nothing: once it is an hour old, it goes away the
/// next time that this key is asked for or signs.
///
/// On macOS and on Windows, a folder may give others a right to read all that is made there. No secret key is written
/// in such a folder: take one of your own, or take this right away (`chmod -N`, `icacls /inheritance:r`).
///
/// # Errors
///
/// There are keys of this name already, the name has the ending of one of these files, others can read what is in the
/// folder, the files cannot be written, or the system gives no random bytes.
pub fn new_key_files(name: impl AsRef<Path>) -> Result<Person, CallError> {
    let name = name.as_ref();
    leaving_nothing::<STACK_OF_THE_KEYS, _>(|| make_key_files(name))
}

fn make_key_files(name: &Path) -> Result<Person, CallError> {
    // `.secret` would be a file that nobody sees, and `.public` a person without a name.
    if name
        .as_os_str()
        .to_string_lossy()
        .ends_with(std::path::is_separator)
        || name.file_name().is_none()
    {
        return Err(KeyFileError::new(name, KeyFileProblem::NoName).into());
    }
    if name
        .extension()
        .is_some_and(|ending| ending == "secret" || ending == "public")
    {
        return Err(KeyFileError::new(name, KeyFileProblem::NameWithAnEnding).into());
    }
    let (secret, public) = (with_ending(name, ".secret"), with_ending(name, ".public"));
    take_away_unfinished(&secret);
    let already_there = |path| KeyFileError::new(path, KeyFileProblem::AlreadyThere);
    let key = match (secret.exists(), public.exists()) {
        (false, false) => match write_secret_key(&secret) {
            // Another program has made it at this very moment.
            Err(error) if says_that_it_is_there(&error) => read_sound_key(&secret)?,
            written => written?,
        },
        (true, false) => read_sound_key(&secret)?,
        (true, true) => return Err(already_there(&secret).into()),
        (false, true) => return Err(already_there(&public).into()),
    };
    let ours = Person {
        name: name_of(&public),
        key: key.public_key(),
    };
    let public_line = public_line(&ours.key.to_bytes());
    match write_new(&public, public_line.as_bytes(), Readers::Everybody).map_err(CallError::from) {
        // Another program has finished the same key.
        Err(error) if says_that_it_is_there(&error) && read_person(&public)? == ours => Ok(ours),
        written => written.map(|()| ours),
    }
}

fn says_that_it_is_there(error: &CallError) -> bool {
    matches!(error, CallError::KeyFile(error) if error.problem == KeyFileProblem::AlreadyThere)
}

fn read_sound_key(path: &Path) -> Result<Box<SecretKey>, KeyFileError> {
    let key = read_secret_key(path)?;
    check_secret_key(path, &key)?;
    Ok(key)
}

/// The person of a file that [`new_key_files`] made: `ana.public` holds the key of `ana`.
///
/// # Errors
///
/// The file cannot be read, or holds no public key.
pub fn read_person(path: impl AsRef<Path>) -> Result<Person, KeyFileError> {
    let path = path.as_ref();
    let digits = read_digits(path).map_err(|error| KeyFileError::of_the_system(path, &error))?;
    let not_a_key = || KeyFileError::new(path, KeyFileProblem::NotAKey);
    let bytes = bytes_of(&digits).ok_or_else(not_a_key)?;
    if bytes.len() == SECRET_KEY_SIZE_BYTES {
        return Err(KeyFileError::new(
            path,
            KeyFileProblem::SecretInPlaceOfPublic,
        ));
    }
    Ok(Person {
        name: name_of(path),
        key: PublicKey::from_bytes(&bytes).map_err(|_| not_a_key())?,
    })
}

/// The key has a place of its own in the memory: it leaves no copy behind when it is passed on.
pub(crate) fn read_secret_key(path: &Path) -> Result<Box<SecretKey>, KeyFileError> {
    leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
        let problem = |problem| KeyFileError::new(path, problem);
        let of_the_system = |error: &io::Error| KeyFileError::of_the_system(path, error);
        let digits = read_digits(path).map_err(|error| of_the_system(&error))?;
        let bytes = bytes_of(&digits).ok_or_else(|| problem(KeyFileProblem::NotAKey))?;
        if bytes.len() == PUBLIC_KEY_SIZE_BYTES {
            return Err(problem(KeyFileProblem::PublicInPlaceOfSecret));
        }
        let key = SecretKey::from_bytes(&bytes).map(Box::new);
        let key = key.map_err(|_| problem(KeyFileProblem::NotAKey))?;
        let metadata = std::fs::metadata(path).map_err(|error| of_the_system(&error))?;
        if mode_lets_others_in(&metadata) {
            return Err(problem(KeyFileProblem::OthersCanRead));
        }
        // The shape that `write_secret_key` gives. Another one could take hours to check.
        if structure_of_keys().is_some_and(|structure| structure == key.structure()) {
            Ok(key)
        } else {
            Err(problem(KeyFileProblem::Damaged))
        }
    })
}

/// What a file of keys holds, up to its limit, in a place that is wiped.
fn read_digits(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    // All its room at once: a vector that grows leaves pieces of the key behind.
    let mut digits = Zeroizing::new(Vec::with_capacity(MOST_BYTES_OF_A_FILE));
    let file = File::open(path)?;
    let most = u64::try_from(MOST_BYTES_OF_A_FILE).unwrap_or(u64::MAX);
    file.take(most).read_to_end(&mut digits)?;
    if digits.len() == MOST_BYTES_OF_A_FILE {
        digits.clear(); // something else follows, whatever this begins with
    }
    Ok(digits)
}

/// Whether the two halves of a key go together. It takes some milliseconds: only before it signs. One change is not
/// seen, that of the bytes 16 to 31: they only make signatures differ, and the public key does not depend on them.
pub(crate) fn check_secret_key(path: &Path, key: &SecretKey) -> Result<(), KeyFileError> {
    if key.is_consistent_with(key.structure(), Sha256Engine::fastest()) {
        Ok(())
    } else {
        Err(KeyFileError::new(path, KeyFileProblem::Damaged))
    }
}

/// The shape counts for the short signatures alone, which need a memory of those before. None is made here.
fn structure_of_keys() -> Option<FxmssStructure> {
    FxmssStructure::new(TreeShape::Unbalanced, u8::MAX).ok()
}

fn write_secret_key(path: &Path) -> Result<Box<SecretKey>, CallError> {
    let seed = Secret::<SEED_SIZE_BYTES>::fresh()?;
    let structure = structure_of_keys().ok_or(CallError::BadSignature)?;
    let key = Box::new(generate_keys(&seed, structure));
    let mut bytes = Zeroizing::new([0; SECRET_KEY_SIZE_BYTES]);
    key.write_to(&mut bytes);
    write_new(path, &digits_of(&*bytes), Readers::ItsOwner)?;
    Ok(key)
}

pub(crate) fn name_of(path: &Path) -> String {
    path.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// `ana.b` with `.secret` is `ana.b.secret`: nothing of the name is taken away.
fn with_ending(name: &Path, ending: &str) -> PathBuf {
    let mut whole = name.as_os_str().to_owned();
    whole.push(ending);
    whole.into()
}
