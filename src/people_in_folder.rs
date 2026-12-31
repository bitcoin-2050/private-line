// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Those who may come in, with a file for each in a folder.
//!
//! Anybody can make a key and come as far as the list. So the folder is kept in memory: a stranger costs a look at the
//! date of the folder, and not all of its files.

use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use bitcoin2050_shrincs::PublicKey;
use bitcoin2050_shrincs::params::PUBLIC_KEY_SIZE_BYTES;

use crate::error::KeyFileError;
use crate::files::read_person;
use crate::people::{People, Person};

/// A file that is written over does not change the date of its folder: all are read again after this time, when
/// somebody comes who is not among them.
const TIME_BETWEEN_READS: Duration = Duration::from_secs(1);
/// Some disks date a folder to within two seconds. What is as young as this may have changed since without a sign.
const DATE_IS_SURE_AFTER: Duration = Duration::from_secs(3);

/// Those who may come in, in a folder with one public key for each, `ana.public` for Ana. A file that is added or
/// removed counts at once, and one that is written over within a second. A file whose name begins with a point is nobody:
/// macOS puts a `._ana.public` beside `ana.public` on a USB key, and some editors a `.#ana.public`.
///
/// The keys are kept in memory. Who is in the list costs the reading of their own file, who is not costs nothing of the
/// others: a folder of ten thousand people is no trouble.
#[derive(Debug, Clone)]
pub struct PeopleInFolder {
    folder: PathBuf,
    /// The clones of a folder share it.
    known: Arc<Mutex<Option<Known>>>,
}

/// The folder as it was read the last time.
#[derive(Debug)]
struct Known {
    files: HashMap<[u8; PUBLIC_KEY_SIZE_BYTES], PathBuf>,
    /// A file that the disk did not give: somebody may be in it.
    unread: Option<KeyFileError>,
    read_at: Instant,
    /// The date of the folder, when it says for sure whether something was added or removed since.
    sure_date: Option<SystemTime>,
}

impl PeopleInFolder {
    /// Reads the folder now, so that a file that is no key is seen today, and not the day when somebody is kept out.
    ///
    /// # Errors
    ///
    /// The folder or one of its keys cannot be read.
    pub fn new(folder: impl Into<PathBuf>) -> Result<Self, KeyFileError> {
        let folder = folder.into();
        let files =
            files_in(&folder).map_err(|error| KeyFileError::of_the_system(&folder, &error))?;
        for path in files {
            read_person(&path)?;
        }
        Ok(Self {
            folder,
            known: Arc::default(),
        })
    }
}

impl People for PeopleInFolder {
    fn who_has(&self, key: &PublicKey) -> io::Result<Option<Person>> {
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = known.as_ref() {
            match kept.who_has(key) {
                Found::Somebody(person) => return Ok(Some(person)),
                Found::Nobody if kept.is_still_good(&self.folder) => return Ok(None),
                Found::Nobody | Found::NoLongerThere => {}
            }
        }
        let read_again = known.insert(Known::read(&self.folder)?);
        if let Found::Somebody(person) = read_again.who_has(key) {
            return Ok(Some(person));
        }
        // They may be in the file that the disk did not give: nobody knows.
        match &read_again.unread {
            Some(unread) => Err(io::Error::new(unread.kind(), unread.clone())),
            None => Ok(None),
        }
    }
}

enum Found {
    Somebody(Person),
    Nobody,
    /// Their file was taken away, or holds something else.
    NoLongerThere,
}

impl Known {
    fn read(folder: &Path) -> io::Result<Self> {
        // The date first: what changes while the files are read makes it another one.
        let date = date_of(folder);
        let mut known = Self {
            files: HashMap::new(),
            unread: None,
            read_at: Instant::now(),
            sure_date: date.filter(|date| is_sure(*date)),
        };
        for path in files_in(folder)? {
            match read_person(&path) {
                Ok(person) => {
                    // Of two files with the same key, the first one counts.
                    known.files.entry(person.key.to_bytes()).or_insert(path);
                }
                Err(error) if says_that_nobody_is_there(&error) => {}
                Err(error) => known.unread = Some(error),
            }
        }
        Ok(known)
    }

    fn is_still_good(&self, folder: &Path) -> bool {
        self.unread.is_none()
            && self.read_at.elapsed() < TIME_BETWEEN_READS
            && self.sure_date.is_some()
            && self.sure_date == date_of(folder)
    }

    /// The file of somebody is read again each time: once it is gone, they do not come in.
    fn who_has(&self, key: &PublicKey) -> Found {
        let Some(path) = self.files.get(&key.to_bytes()) else {
            return Found::Nobody;
        };
        match read_person(path) {
            Ok(person) if person.key == *key => Found::Somebody(person),
            _ => Found::NoLongerThere,
        }
    }
}

/// Taken away just now, or no key at all: a server that runs lets the others in.
fn says_that_nobody_is_there(error: &KeyFileError) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::InvalidData)
}

/// Those that end as a public key does, and that no system or editor has put there for itself, in order of their names.
fn files_in(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let (path, name) = (entry.path(), entry.file_name());
        let is_hidden = name.to_string_lossy().starts_with('.');
        if !is_hidden && path.extension().is_some_and(|ending| ending == "public") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn date_of(folder: &Path) -> Option<SystemTime> {
    fs::metadata(folder)
        .and_then(|metadata| metadata.modified())
        .ok()
}

/// A date of the future, by the clock of another computer, says nothing.
fn is_sure(date: SystemTime) -> bool {
    date.elapsed().is_ok_and(|age| age > DATE_IS_SURE_AFTER)
}

#[cfg(test)]
#[cfg(unix)]
#[path = "people_in_folder_tests.rs"]
mod tests;
