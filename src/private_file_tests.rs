// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A file that changes while others read it, a disk that is full, and a power that is cut.

use std::cell::RefCell;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use std::path::PathBuf;

use super::{
    Durable, Folder, Readers, TIME_TO_FINISH, name_if_free, read_private_file, rename_if_free,
    replace_private_file, take_away_unfinished, unfinished_name, whole_or_nothing, write_for_good,
    write_new,
};

fn folder_of(test: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("private-line-{}-{test}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    folder
}

/// A program writes its keys of the day while others start. They read the file of before, or the new one, and never a
/// part of one.
#[test]
fn neutral_who_reads_a_file_that_is_replaced_finds_it_whole() {
    const FILE_BYTES: usize = 200_000;
    let folder = std::env::temp_dir().join(format!("private-line-{}-replaced", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let path = folder.join("ana.day.secret");
    replace_private_file(&path, &[0; 16].repeat(FILE_BYTES / 16)).unwrap();
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        let reads = scope.spawn(|| {
            let mut seen = 0;
            while !is_over.load(Ordering::Relaxed) {
                let file = read_private_file(&path).unwrap();
                assert_eq!(file.len(), FILE_BYTES);
                assert!(file.iter().all(|byte| *byte == file[0]));
                seen += 1;
            }
            seen
        });
        for number in 1..=200_u8 {
            replace_private_file(&path, &vec![number; FILE_BYTES]).unwrap();
        }
        is_over.store(true, Ordering::Relaxed);
        assert!(reads.join().unwrap() > 0);
    });
    fs::remove_dir_all(folder).unwrap();
}

/// A disk that writes down what it is asked.
struct Disk<'a> {
    name: &'static str,
    asked: &'a RefCell<Vec<String>>,
}

impl Write for Disk<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let asked = format!("write {} in the {}", bytes.len(), self.name);
        self.asked.borrow_mut().push(asked);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Durable for Disk<'_> {
    fn sync(&self) -> io::Result<()> {
        self.asked
            .borrow_mut()
            .push(format!("wait for the {}", self.name));
        Ok(())
    }
}

/// A key that was given to others must still be there after a cut of power: the file first, then its name.
#[test]
fn derived_a_new_key_is_awaited_on_the_disk_with_its_name() {
    let asked = RefCell::default();
    let disk = |name| Disk {
        name,
        asked: &asked,
    };
    write_for_good(&mut disk("file"), || Ok(()), &disk("folder"), b"key").unwrap();
    assert_eq!(
        *asked.borrow(),
        [
            "write 3 in the file",
            "wait for the file",
            "wait for the folder"
        ]
    );
}

#[test]
fn breaking_a_file_that_the_disk_did_not_take_whole_is_taken_away() {
    let path = std::env::temp_dir().join(format!("private-line-{}-full", std::process::id()));
    let outcome = whole_or_nothing(&path, || {
        fs::write(&path, "half of a k")?;
        Err(ErrorKind::StorageFull.into())
    });
    assert_eq!(outcome.unwrap_err().kind(), ErrorKind::StorageFull);
    assert!(!path.exists());
}

/// What keeps `*.secret` out of a repository or of a copy keeps the unfinished one out too.
#[test]
fn derived_a_file_that_is_not_finished_ends_as_a_secret_does() {
    let name = unfinished_name("keys/ana.day-1f3a.secret".as_ref(), "0c52");
    assert_eq!(
        name,
        std::path::Path::new("keys/ana.day-1f3a.unfinished-0c52.secret")
    );
}

/// Between two of these steps, the program may be stopped or the power cut: what has the name of a key is a whole key.
#[test]
fn derived_a_file_has_its_name_once_the_disk_has_all_of_it() {
    let asked = RefCell::default();
    let disk = |name| Disk {
        name,
        asked: &asked,
    };
    let give_its_name = || {
        asked.borrow_mut().push("give it its name".to_owned());
        Ok(())
    };
    write_for_good(&mut disk("file"), give_its_name, &disk("folder"), b"key").unwrap();
    assert_eq!(
        *asked.borrow(),
        [
            "write 3 in the file",
            "wait for the file",
            "give it its name",
            "wait for the folder"
        ]
    );
}

/// The program that writes may be stopped at any moment: whoever looks at this moment finds no file, or a whole one.
#[test]
fn neutral_who_looks_at_a_new_file_finds_nothing_or_the_whole_of_it() {
    let folder = folder_of("looked-at");
    let path = |number: u8| folder.join(format!("{number}.secret"));
    thread::scope(|scope| {
        let looks = scope.spawn(|| {
            for number in 0..40 {
                let file = loop {
                    if let Ok(file) = read_private_file(&path(number)) {
                        break file;
                    }
                };
                assert_eq!(file, [number; 100], "{number}");
            }
        });
        for number in 0..40 {
            write_new(&path(number), &[number; 100], Readers::ItsOwner).unwrap();
        }
        looks.join().unwrap();
    });
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 40);
    fs::remove_dir_all(folder).unwrap();
}

/// On an ordinary disk, and on one where a file has a single name, as most USB keys: eight programs want the same name at
/// the same moment. One has it, and its file stays.
#[test]
fn breaking_a_name_that_is_taken_is_not_taken_again() {
    let folder = folder_of("same-name");
    let mut ways = vec![("two names", name_if_free as fn(&_, &_, &_) -> _)];
    if cfg!(unix) {
        ways.push(("one name", rename_if_free));
    }
    for (way, give_its_name) in ways {
        for round in 0..20 {
            let path = folder.join(format!("{way} {round}.secret"));
            let outcomes: Vec<io::Result<()>> = thread::scope(|scope| {
                let programs = [0_u8, 1, 2, 3, 4, 5, 6, 7].map(|program| {
                    let path = &path;
                    scope.spawn(move || {
                        let unfinished = unfinished_name(path, &format!("0{program}"));
                        fs::write(&unfinished, [program])?;
                        give_its_name(&unfinished, path, &Folder::that_holds(path)?)
                    })
                });
                programs.map(|program| program.join().unwrap()).into()
            });
            let winner = usize::from(fs::read(&path).unwrap()[0]);
            for (program, outcome) in outcomes.into_iter().enumerate() {
                let kind = outcome.err().map(|error| error.kind());
                let expected = (program != winner).then_some(ErrorKind::AlreadyExists);
                assert_eq!(kind, expected, "{way}, {round}: {program} of {winner}");
            }
        }
    }
    fs::remove_dir_all(folder).unwrap();
}

/// No system gives a second name to a folder: it stands here for a file on a disk where one name is all there is. It has
/// its name all the same.
#[cfg(unix)]
#[test]
fn inverse_what_can_have_one_name_alone_changes_the_one_it_has() {
    let folder = folder_of("one-name");
    let (unfinished, path) = (folder.join("unfinished"), folder.join("finished"));
    fs::create_dir(&unfinished).unwrap();
    assert!(fs::hard_link(&unfinished, &path).is_err());
    name_if_free(&unfinished, &path, &Folder::that_holds(&path).unwrap()).unwrap();
    assert!(path.is_dir() && !unfinished.exists());
    fs::remove_dir_all(folder).unwrap();
}

/// A program that has taken its turn in a folder gives it back at once, and not when it closes the folder.
#[cfg(unix)]
#[test]
fn neutral_a_turn_that_is_over_leaves_the_folder_to_the_next_one() {
    let folder = folder_of("turns");
    let [ours, theirs] = [(); 2].map(|()| Folder::that_holds(&folder.join("ana")).unwrap());
    let next = theirs.0.as_ref().unwrap();
    let our_turn = ours.wait_for_our_turn();
    assert!(our_turn.is_some() && next.try_lock().is_err());
    drop(our_turn);
    assert!(next.try_lock().is_ok());
    fs::remove_dir_all(folder).unwrap();
}

/// What a door takes for somebody ends in `.public`: half of a key does not, and neither does a whole one that is there a
/// second time.
#[test]
fn derived_a_public_key_that_is_not_finished_does_not_end_as_one() {
    let name = unfinished_name("people/ana.public".as_ref(), "0c52");
    assert_eq!(
        name,
        std::path::Path::new("people/ana.public.unfinished-0c52")
    );
}

/// Only what a stopped program had begun goes away, and only once nobody can be writing it. A key keeps its file, whatever
/// it is called.
#[test]
fn neutral_no_key_goes_away_with_what_was_left_unfinished() {
    let folder = folder_of("left");
    let long_ago = std::time::SystemTime::now() - TIME_TO_FINISH * 2;
    let files = [
        ("ana.unfinished-0c52.secret", true, false),
        ("ana.public.unfinished-0c52", true, false),
        ("ana.day-1f3a.unfinished-0c52.secret", true, false),
        ("ana.unfinished-0c53.secret", false, true),
        ("ana.secret", true, true),
        ("ana.public", true, true),
        ("ana.unfinished-business.secret", true, true),
        ("ana.unfinished-.secret", true, true),
        ("ana.unfinished.secret", true, true),
        ("anabel.unfinished-0c52.secret", true, true),
    ];
    for (name, is_old, _) in files {
        let file = fs::File::create(folder.join(name)).unwrap();
        if is_old {
            file.set_modified(long_ago).unwrap();
        }
    }
    take_away_unfinished(&folder.join("ana.secret"));
    for (name, _, stays) in files {
        assert_eq!(folder.join(name).exists(), stays, "{name}");
    }
    fs::remove_dir_all(folder).unwrap();
}
