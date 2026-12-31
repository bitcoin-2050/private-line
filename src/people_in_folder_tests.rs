// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a folder of people costs, and how soon a change of it counts.

use std::fs::{self, File};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::{People, PeopleInFolder, PublicKey, TIME_BETWEEN_READS};
use crate::key_text::public_line;

struct Folder(PathBuf);

impl Folder {
    fn new(test: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("private-line-{}-people-{test}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        Self(folder)
    }

    fn put(&self, name: &str, person: u8) {
        let line = public_line(&key_of(person).to_bytes());
        fs::write(self.0.join(format!("{name}.public")), line).unwrap();
    }

    /// Nothing was added or removed for a while.
    fn grows_old(&self) {
        let long_ago = SystemTime::now() - Duration::from_secs(60);
        File::open(&self.0).unwrap().set_modified(long_ago).unwrap();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn key_of(person: u8) -> PublicKey {
    PublicKey::from_bytes(&[person; 48]).unwrap()
}

fn name_of(people: &PeopleInFolder, person: u8) -> Option<String> {
    people
        .who_has(&key_of(person))
        .unwrap()
        .map(|found| found.name)
}

fn last_read(people: &PeopleInFolder) -> Instant {
    people.known.lock().unwrap().as_ref().unwrap().read_at
}

/// Strangers by hundreds make the folder be read once, and those who are in the list do not make it be read again.
#[test]
fn derived_strangers_do_not_make_the_folder_be_read_again() {
    let folder = Folder::new("strangers");
    folder.put("ana", 1);
    folder.grows_old();
    let people = PeopleInFolder::new(&folder.0).unwrap();
    assert_eq!(name_of(&people, 200), None);
    let (started, read_at) = (Instant::now(), last_read(&people));
    for _ in 0..300 {
        assert_eq!(name_of(&people, 201), None);
    }
    // A machine that is slow takes more than a second for this: then, once a second.
    let reads_allowed = started.elapsed().as_secs() > 0;
    assert!(last_read(&people) == read_at || reads_allowed);
    thread::sleep(TIME_BETWEEN_READS);
    let before = last_read(&people);
    assert_eq!(name_of(&people, 1).unwrap(), "ana");
    assert_eq!(last_read(&people), before, "her own file is enough");
}

/// Whoever is added comes in at once, right after the folder was read too, and whoever is removed does not.
#[test]
fn inverse_somebody_added_or_removed_counts_at_once() {
    let folder = Folder::new("at-once");
    folder.put("ana", 1);
    let people = PeopleInFolder::new(&folder.0).unwrap();
    for person in 2..40 {
        assert_eq!(name_of(&people, person), None);
        folder.put("ben", person);
        assert_eq!(name_of(&people, person).unwrap(), "ben");
        fs::remove_file(folder.0.join("ben.public")).unwrap();
        assert_eq!(name_of(&people, person), None);
        assert_eq!(name_of(&people, 1).unwrap(), "ana");
    }
    // The same once the folder has not changed for a while.
    folder.grows_old();
    assert_eq!(name_of(&people, 2), None);
    folder.put("ben", 2);
    assert_eq!(name_of(&people, 2).unwrap(), "ben");
}

/// Some disks date a folder to the second, or to two: Ben is added right after the folder was read, and its date stays the
/// same. He comes in at once.
#[test]
fn neutral_a_disk_with_coarse_dates_hides_nobody() {
    let folder = Folder::new("coarse-dates");
    folder.put("ana", 1);
    let people = PeopleInFolder::new(&folder.0).unwrap();
    assert_eq!(name_of(&people, 2), None);
    let date = fs::metadata(&folder.0).unwrap().modified().unwrap();
    folder.put("ben", 2);
    File::open(&folder.0).unwrap().set_modified(date).unwrap();
    assert_eq!(name_of(&people, 2).unwrap(), "ben");
}

/// Another key is written over that of Ben. The old one is worth nothing at once, and the new one within a second.
#[test]
fn breaking_a_key_that_was_written_over_no_longer_opens() {
    let folder = Folder::new("written-over");
    folder.put("ben", 2);
    folder.grows_old();
    let people = PeopleInFolder::new(&folder.0).unwrap();
    assert_eq!(name_of(&people, 200), None);
    assert_eq!(name_of(&people, 2).unwrap(), "ben");
    folder.put("ben", 3);
    assert_eq!(name_of(&people, 2), None);
    folder.put("ben", 4);
    thread::sleep(TIME_BETWEEN_READS);
    assert_eq!(name_of(&people, 4).unwrap(), "ben");
}

/// A file that the disk does not give says which one it is, each time, and not only the first.
#[test]
fn breaking_a_file_that_cannot_be_read_is_named() {
    let folder = Folder::new("unread");
    folder.put("ana", 1);
    let people = PeopleInFolder::new(&folder.0).unwrap();
    fs::create_dir(folder.0.join("ben.public")).unwrap();
    folder.grows_old();
    for _ in 0..2 {
        let error = people.who_has(&key_of(2)).unwrap_err();
        assert!(error.to_string().contains("ben.public"), "{error}");
        assert_eq!(name_of(&people, 1).unwrap(), "ana");
    }
}

/// A file that is no key, or that leads nowhere, was put there while the server runs. A stranger is a stranger all the same,
/// and the folder is not read again for each of them.
#[test]
fn neutral_a_file_that_holds_nobody_troubles_nobody() {
    let folder = Folder::new("nobody");
    folder.put("ana", 1);
    let people = PeopleInFolder::new(&folder.0).unwrap();
    fs::write(folder.0.join("notes.public"), "call the shop").unwrap();
    std::os::unix::fs::symlink("nowhere", folder.0.join("ben.public")).unwrap();
    folder.grows_old();
    assert_eq!(name_of(&people, 200), None);
    let known = people.known.lock().unwrap();
    assert!(known.as_ref().unwrap().is_still_good(&folder.0));
}
