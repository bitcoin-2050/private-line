// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Keys in files: those of somebody, the folder of those who may come in, and the keys of the day beside a secret
//! key.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::Duration;

use bitcoin2050_primitives::{Sha256, hex};
use bitcoin2050_private_line::{
    CallError, Caller, Door, KeyFileError, KeyFileProblem, OwnKey, People, PeopleInFolder,
    PublicKey, fingerprint, new_key_files, read_person,
};
use bitcoin2050_shrincs::SecretKey;

use support::by_hand::{self, Calls, Pair};
use support::pipe::pipe;
use support::{HOUR, House, PURPOSE, new_folder, now, refusal};

fn problem_of(outcome: Result<impl Sized, KeyFileError>, path: &Path) -> KeyFileProblem {
    let error = outcome.err().expect("this file was taken");
    assert_eq!(error.path, path);
    assert!(
        error
            .to_string()
            .starts_with(&format!("{}: ", path.display())),
        "{error}"
    );
    error.problem
}

fn key_problem(outcome: Result<impl Sized, CallError>, path: &Path) -> KeyFileProblem {
    let error = outcome.err().expect("this key was taken");
    let CallError::KeyFile(error) = error else {
        panic!("{error:?}")
    };
    problem_of(Err::<(), _>(error), path)
}

#[test]
fn passing_new_keys_are_read_back() {
    let folder = new_folder();
    let ana = new_key_files(folder.join("ana")).unwrap();
    assert_eq!(ana.name, "ana");
    assert_eq!(read_person(folder.join("ana.public")).unwrap(), ana);
    assert_eq!(
        *OwnKey::from_file(folder.join("ana.secret"))
            .unwrap()
            .public_key(),
        ana.key
    );
    // A name with a dot is a whole name.
    assert_eq!(new_key_files(folder.join("ana.b")).unwrap().name, "ana.b");
    assert!(folder.join("ana.b.secret").exists());
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn neutral_keys_are_never_written_over() {
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    let (secret, public) = (folder.join("ana.secret"), folder.join("ana.public"));
    let before = (fs::read(&secret).unwrap(), fs::read(&public).unwrap());
    let there = KeyFileProblem::AlreadyThere;
    assert_eq!(
        key_problem(new_key_files(folder.join("ana")), &secret),
        there
    );
    assert_eq!(
        (fs::read(&secret).unwrap(), fs::read(&public).unwrap()),
        before
    );
    // With the public key alone still there, no secret one is made either.
    fs::remove_file(&secret).unwrap();
    assert_eq!(
        key_problem(new_key_files(folder.join("ana")), &public),
        there
    );
    assert!(!secret.exists());
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn breaking_keys_without_a_name_are_not_made() {
    let folder = new_folder();
    for name in [PathBuf::new(), folder.join(""), folder.join("..")] {
        assert_eq!(
            key_problem(new_key_files(&name), &name),
            KeyFileProblem::NoName
        );
    }
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    fs::remove_dir_all(folder).unwrap();
}

/// The computer was cut between the two files of a key, or inside the first one.
#[test]
fn inverse_a_key_half_made_is_finished_when_asked_again() {
    let folder = new_folder();
    let ana = new_key_files(folder.join("ana")).unwrap();
    let (secret, public) = (folder.join("ana.secret"), folder.join("ana.public"));
    let before = (fs::read(&secret).unwrap(), fs::read(&public).unwrap());
    fs::remove_file(&public).unwrap();
    assert_eq!(new_key_files(folder.join("ana")).unwrap(), ana);
    assert_eq!(
        (fs::read(&secret).unwrap(), fs::read(&public).unwrap()),
        before
    );

    fs::remove_file(&public).unwrap();
    for cut_at in [0, 1, before.0.len() / 2, before.0.len() - 2] {
        fs::write(&secret, &before.0[..cut_at]).unwrap();
        let problem = key_problem(new_key_files(folder.join("ana")), &secret);
        assert_eq!(problem, KeyFileProblem::NotAKey, "{cut_at}");
        assert!(!public.exists());
    }
    fs::remove_dir_all(folder).unwrap();
}

/// The program was stopped right after the secret key had its name, and before the other name went away. The next one goes
/// on with this key.
#[test]
fn inverse_a_key_that_still_has_two_names_is_finished_with_the_same_key() {
    let folder = new_folder();
    let ana = new_key_files(folder.join("ana")).unwrap();
    let left = folder.join("ana.unfinished-0123456789abcdef.secret");
    fs::hard_link(folder.join("ana.secret"), &left).unwrap();
    fs::remove_file(folder.join("ana.public")).unwrap();
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(2 * HOUR);
    let file = fs::File::options().write(true).open(&left).unwrap();
    file.set_modified(long_ago).unwrap();
    drop(file);
    assert_eq!(new_key_files(folder.join("ana")).unwrap(), ana);
    let own_key = OwnKey::from_file(folder.join("ana.secret")).unwrap();
    assert_eq!(*own_key.public_key(), ana.key);
    assert!(!left.exists());
    fs::remove_dir_all(folder).unwrap();
}

/// Set for the program that this test starts, and stops: it makes one key after the other.
const MAKES_NEW_KEYS_IN: &str = "PRIVATE_LINE_TEST_MAKES_NEW_KEYS_IN";

/// An antenna whose power is cut while it starts for the first time. It is started again, asks for its key, and has one.
#[test]
fn breaking_a_program_stopped_while_it_makes_a_key_does_not_stop_the_next_one() {
    if let Some(folder) = std::env::var_os(MAKES_NEW_KEYS_IN) {
        for number in 0..u32::MAX {
            new_key_files(PathBuf::from(&folder).join(format!("key-{number}"))).unwrap();
        }
    }
    let this_test = "breaking_a_program_stopped_while_it_makes_a_key_does_not_stop_the_next_one";
    for round in 0..20_u64 {
        let folder = new_folder();
        let mut program: Child = Command::new(std::env::current_exe().unwrap())
            .args([this_test, "--exact"])
            .env(MAKES_NEW_KEYS_IN, &folder)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        while !folder.join("key-0.public").exists() {
            assert_eq!(program.try_wait().unwrap(), None);
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_micros(700 * round));
        program.kill().unwrap();
        program.wait().unwrap();
        // The last key was not finished, or not even begun.
        let last = (0..u32::MAX)
            .map(|number| folder.join(format!("key-{number}")))
            .find(|name| !name.with_extension("public").exists())
            .unwrap();
        let person = new_key_files(&last).unwrap();
        let own_key = OwnKey::from_file(last.with_extension("secret")).unwrap();
        assert_eq!(*own_key.public_key(), person.key, "{round}");
        fs::remove_dir_all(folder).unwrap();
    }
}

/// Ten programs of one computer start together for the first time. They have the same key, and whoever comes too late to
/// make it hears that it is there.
#[test]
fn neutral_programs_that_make_the_same_key_together_have_the_same() {
    const ROUNDS: usize = 10;
    let mut have_it = 0;
    for round in 0..ROUNDS {
        let folder = new_folder();
        let name = folder.join("ana");
        let outcomes = thread::scope(|scope| {
            [(); 10]
                .map(|()| scope.spawn(|| new_key_files(&name)))
                .map(|program| program.join().unwrap())
        });
        let ana = read_person(folder.join("ana.public")).unwrap();
        let own_key = OwnKey::from_file(folder.join("ana.secret")).unwrap();
        assert_eq!(*own_key.public_key(), ana.key);
        for outcome in outcomes {
            if outcome.is_ok() {
                have_it += 1;
                assert_eq!(outcome.as_ref(), Ok(&ana), "{round}");
            } else {
                let problem = key_problem(outcome, &folder.join("ana.secret"));
                assert_eq!(problem, KeyFileProblem::AlreadyThere, "{round}");
            }
        }
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
        fs::remove_dir_all(folder).unwrap();
    }
    // Not only the one that made it.
    assert!(have_it > ROUNDS, "{have_it}");
}

/// The name fits, and that of the file where the key is first written does not. The error tells why the key was not
/// written, and not that it is nowhere.
#[test]
fn breaking_a_key_that_cannot_be_written_says_why() {
    let folder = new_folder();
    let longest_name = 255 - ".secret".len();
    let name = folder.join("a".repeat(longest_name));
    let problem = new_key_files(&name).map(drop).unwrap_err();
    let CallError::KeyFile(error) = &problem else {
        panic!("{problem:?}")
    };
    assert!(
        error.problem != KeyFileProblem::System(std::io::ErrorKind::NotFound),
        "{problem:?}"
    );
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    fs::remove_dir_all(folder).unwrap();
}

/// Keys are asked for in a folder that nobody has made, or read from a file that is not there: what is missing is said, and where.
#[test]
fn breaking_what_is_missing_is_named() {
    let folder = new_folder();
    let nowhere = folder.join("nowhere");
    let no_folder = new_key_files(nowhere.join("ana")).map(drop).unwrap_err();
    let ana = nowhere.join("ana.secret");
    assert_eq!(
        no_folder.to_string(),
        format!(
            "{}: the folder {} is not there, make it first",
            ana.display(),
            nowhere.display()
        )
    );
    assert!(!nowhere.exists());

    let ben = folder.join("ben.public");
    let no_file = read_person(&ben).map(drop).unwrap_err();
    assert_eq!(
        no_file.to_string(),
        format!("{}: there is no such file or folder", ben.display())
    );
    fs::remove_dir_all(folder).unwrap();
}

/// What a file has in the place of its folder is another file. No kind of error has better words for that than the system.
#[cfg(unix)]
#[test]
fn derived_what_the_system_says_of_a_file_is_told() {
    let folder = new_folder();
    let file = folder.join("notes");
    fs::write(&file, "").unwrap();
    let error = read_person(file.join("ben.public")).map(drop).unwrap_err();
    assert!(
        error
            .to_string()
            .ends_with(": Not a directory (os error 20)"),
        "{error}"
    );
    fs::remove_dir_all(folder).unwrap();
}

/// Something has the name of the public key, and it leads nowhere: nothing can be written there, and the key is not
/// said to be made.
#[cfg(unix)]
#[test]
fn breaking_a_public_key_that_could_not_be_written_is_told() {
    let folder = new_folder();
    let public = folder.join("ana.public");
    std::os::unix::fs::symlink(folder.join("nowhere"), &public).unwrap();
    assert_eq!(
        key_problem(new_key_files(folder.join("ana")), &public),
        KeyFileProblem::System(std::io::ErrorKind::NotFound)
    );
    assert!(!public.exists());
    fs::remove_dir_all(folder).unwrap();
}

/// `ana.secret` is a file, and `ana` the name: with the first, there would be an `ana.secret.secret`.
#[test]
fn breaking_a_name_with_the_ending_of_a_file_is_told() {
    let folder = new_folder();
    for name in ["ana.secret", "ana.public"] {
        let name = folder.join(name);
        assert_eq!(
            key_problem(new_key_files(&name), &name),
            KeyFileProblem::NameWithAnEnding
        );
    }
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    fs::remove_dir_all(folder).unwrap();
}

/// The one mistake that everybody makes, and files that hold something else.
#[test]
fn breaking_a_file_that_holds_another_thing_says_which() {
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    let path = |name: &str| folder.join(name);
    let secret = problem_of(read_person(path("ana.secret")), &path("ana.secret"));
    assert_eq!(secret, KeyFileProblem::SecretInPlaceOfPublic);
    let public = problem_of(OwnKey::from_file(path("ana.public")), &path("ana.public"));
    assert_eq!(public, KeyFileProblem::PublicInPlaceOfSecret);
    for content in [&b"0300"[..], b"", b"not digits", &[0xff, 0xfe]] {
        fs::write(path("other"), content).unwrap();
        assert_eq!(
            problem_of(read_person(path("other")), &path("other")),
            KeyFileProblem::NotAKey
        );
        assert_eq!(
            problem_of(OwnKey::from_file(path("other")), &path("other")),
            KeyFileProblem::NotAKey
        );
    }
    let missing = problem_of(read_person(path("nobody")), &path("nobody"));
    assert_eq!(
        missing,
        KeyFileProblem::System(std::io::ErrorKind::NotFound)
    );
    fs::remove_dir_all(folder).unwrap();
}

/// One digit of the secret half, of the public half, or of the shape: with that key, nobody signs.
#[test]
fn breaking_a_secret_key_that_the_disk_changed_does_not_sign() {
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    let path = folder.join("ana.secret");
    let line = fs::read_to_string(&path).unwrap();
    for (place, digits) in [(0, "f"), (0, "0"), (150, "f"), (150, "0"), (128, "011e")] {
        let changed = format!(
            "{}{digits}{}",
            &line[..place],
            &line[place + digits.len()..]
        );
        if changed == line {
            continue;
        }
        fs::write(&path, changed).unwrap();
        let outcome = OwnKey::from_file(&path)
            .map_err(CallError::from)
            .and_then(|key| Caller::new(PURPOSE, key).prepare());
        assert_eq!(
            key_problem(outcome, &path),
            KeyFileProblem::Damaged,
            "{place}"
        );
    }
    fs::remove_dir_all(folder).unwrap();
}

/// The file was replaced by the key of somebody else while the program ran.
#[test]
fn breaking_a_key_that_is_another_one_since_does_not_sign() {
    let folder = new_folder();
    for name in ["ana", "ben"] {
        new_key_files(folder.join(name)).unwrap();
    }
    let path = folder.join("ana.secret");
    let caller = Caller::new(PURPOSE, OwnKey::from_file(&path).unwrap());
    fs::copy(folder.join("ben.secret"), &path).unwrap();
    assert_eq!(
        key_problem(caller.prepare(), &path),
        KeyFileProblem::Damaged
    );
    fs::remove_dir_all(folder).unwrap();
}

#[cfg(unix)]
#[test]
fn breaking_a_secret_that_others_can_read_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    let (path, mode) = (folder.join("ana.secret"), |path: &Path| {
        fs::metadata(path).unwrap().permissions().mode()
    });
    assert_eq!(mode(&path) & 0o777, 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        problem_of(OwnKey::from_file(&path), &path),
        KeyFileProblem::OthersCanRead
    );
    fs::remove_dir_all(folder).unwrap();
}

/// The secret key is for one person, and the public one for a service that another user of the computer runs too.
#[cfg(unix)]
#[test]
fn neutral_a_public_key_is_a_file_like_another() {
    use std::os::unix::fs::PermissionsExt;
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    fs::write(folder.join("another"), "").unwrap();
    let mode = |name: &str| {
        let metadata = fs::metadata(folder.join(name)).unwrap();
        metadata.permissions().mode() & 0o644
    };
    assert_eq!(mode("ana.public"), mode("another"));
    fs::remove_dir_all(folder).unwrap();
}

/// Gives everybody of this computer a right to read what is at this path, and what is made there from now on, with the
/// tool of the system.
#[cfg(any(target_os = "macos", windows))]
fn open_to_everybody(path: &Path) {
    let output = if cfg!(windows) {
        let users = ["/grant", "*S-1-5-32-545:(OI)(CI)(R)"];
        let of_a_file = ["/grant", "*S-1-5-32-545:(R)"];
        let right = if path.is_dir() { users } else { of_a_file };
        Command::new("icacls").arg(path).args(right).output()
    } else {
        let of_a_folder = "everyone allow read,file_inherit,directory_inherit";
        let right = if path.is_dir() {
            of_a_folder
        } else {
            "everyone allow read"
        };
        Command::new("/bin/chmod")
            .args(["+a", right])
            .arg(path)
            .output()
    };
    let output = output.unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// The mode of the file would say 600, and everybody would read it. Nothing of a secret is written there.
#[cfg(any(target_os = "macos", windows))]
#[test]
fn breaking_no_secret_is_made_in_a_folder_that_opens_it_to_others() {
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    open_to_everybody(&folder);
    let secret = folder.join("ben.secret");
    assert_eq!(
        key_problem(new_key_files(folder.join("ben")), &secret),
        KeyFileProblem::OthersReadTheFolder
    );
    assert!(!secret.exists());
    // The keys of the day of Ana are a secret too, and `prepare` says what is wrong. Windows gives the right to the files
    // that are there already: her key itself is open then, and does not sign.
    let caller = Caller::new(
        PURPOSE,
        OwnKey::from_file(folder.join("ana.secret")).unwrap(),
    );
    let (path, problem) = if cfg!(windows) {
        (folder.join("ana.secret"), KeyFileProblem::OthersCanRead)
    } else {
        let of_the_day = caller.file_of_the_day().unwrap();
        (of_the_day, KeyFileProblem::OthersReadTheFolder)
    };
    assert_eq!(key_problem(caller.prepare(), &path), problem);
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
    fs::remove_dir_all(folder).unwrap();
}

/// The right was given to the file itself, later.
#[cfg(any(target_os = "macos", windows))]
#[test]
fn breaking_a_key_that_a_list_of_rights_opens_to_others_does_not_sign() {
    let folder = new_folder();
    new_key_files(folder.join("ana")).unwrap();
    let path = folder.join("ana.secret");
    open_to_everybody(&path);
    let caller = Caller::new(PURPOSE, OwnKey::from_file(&path).unwrap());
    assert_eq!(
        key_problem(caller.prepare(), &path),
        KeyFileProblem::OthersCanRead
    );
    fs::remove_dir_all(folder).unwrap();
}

/// Any file may be given by mistake, the longest too: it is not read whole to know that it is no key.
#[test]
fn breaking_a_file_that_is_much_longer_than_a_key_is_none() {
    let folder = new_folder();
    let path = folder.join("film");
    fs::write(&path, "0".repeat(3_000_000)).unwrap();
    assert_eq!(
        problem_of(OwnKey::from_file(&path), &path),
        KeyFileProblem::NotAKey
    );
    assert_eq!(
        problem_of(read_person(&path), &path),
        KeyFileProblem::NotAKey
    );
    // A sound key, and something else far behind it.
    new_key_files(folder.join("ana")).unwrap();
    let ana = folder.join("ana.public");
    let line = fs::read_to_string(&ana).unwrap();
    fs::write(&ana, format!("{line}{}notes", " ".repeat(3_000))).unwrap();
    assert_eq!(problem_of(read_person(&ana), &ana), KeyFileProblem::NotAKey);
    fs::remove_dir_all(folder).unwrap();
}

/// A service starts in one folder, and works in another.
#[test]
fn neutral_a_key_is_found_from_any_folder() {
    let missing = Path::new("no-such.secret");
    let whole = std::env::current_dir().unwrap().join(missing);
    let not_found = KeyFileProblem::System(std::io::ErrorKind::NotFound);
    assert_eq!(problem_of(OwnKey::from_file(missing), &whole), not_found);
}

#[test]
fn breaking_a_file_that_is_no_key_is_seen_when_the_folder_is_opened() {
    let house = House::new();
    let people = house.folder.join("people");
    fs::write(people.join("notes.txt"), "not a key, and not looked at").unwrap();
    assert!(PeopleInFolder::new(&people).is_ok());
    let not_a_key = people.join("a-friend.public");
    fs::write(&not_a_key, "0300").unwrap();
    assert_eq!(
        problem_of(PeopleInFolder::new(&people), &not_a_key),
        KeyFileProblem::NotAKey
    );
    // Added while the server runs, and read before the key of Ana, it does not keep her out.
    let address = house.echoes();
    assert!(house.call(address, "ana").is_ok());
}

/// The key of Ana came on a USB key, and an editor is open on it. What macOS and the editor put beside it keeps the door
/// neither shut nor open to somebody else, and neither does a key that a program was stopped at.
#[test]
fn neutral_what_a_system_puts_beside_a_key_is_nobody() {
    let house = House::new();
    let people = house.folder.join("people");
    for name in ["._ana.public", ".#ana.public", "ana.public.unfinished-0c52"] {
        fs::write(people.join(name), "Mac OS X").unwrap();
    }
    let stranger = house.folder.join("stranger.public");
    fs::copy(&stranger, people.join(".stranger.public")).unwrap();
    fs::copy(&stranger, people.join("stranger.public.unfinished-0c52")).unwrap();
    let list = PeopleInFolder::new(&people).unwrap();
    let who_has = |name: &str| list.who_has(&house.person(name).key).unwrap();
    assert_eq!(who_has("ana").unwrap().name, "ana");
    assert_eq!(who_has("stranger"), None);
}

/// The file of Ana cannot be read: a folder has its name. Nobody knows whether she may come in, and Ben does.
#[test]
fn neutral_one_file_that_cannot_be_read_keeps_the_others_out_of_trouble() {
    let house = House::new();
    let her_file = house.folder.join("people/ana.public");
    fs::remove_file(&her_file).unwrap();
    fs::create_dir(&her_file).unwrap();
    let ana = house.door.still_lets_in(&house.person("ana"));
    assert!(matches!(ana, Err(CallError::ListNotRead { .. })), "{ana:?}");
    assert_eq!(house.door.still_lets_in(&house.person("ben")), Ok(true));
}

/// A thief takes any key that they like, and tries until one looks like that of Ana to somebody who compares a part
/// of it.
#[test]
fn breaking_a_key_that_looks_like_another_has_another_fingerprint() {
    let folder = new_folder();
    let key = new_key_files(folder.join("ana")).unwrap().key;
    let digits = fingerprint(&key);
    assert_eq!(
        (digits.len(), digits.split(' ').count()),
        (39, 8),
        "{digits}"
    );
    assert_eq!(
        digits.replace(' ', ""),
        hex::encode(&Sha256::digest(&key.to_bytes())[..16])
    );
    for changed in [0, 16, 32, 47] {
        let mut bytes = key.to_bytes();
        bytes[changed] ^= 1;
        let theirs = fingerprint(&PublicKey::from_bytes(&bytes).unwrap());
        let same = theirs
            .split(' ')
            .zip(digits.split(' '))
            .filter(|(ours, other)| ours == other);
        assert!(same.count() < 3, "byte {changed}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// The file of the keys of the day of Ana, and what it holds.
fn file_of_the_day(house: &House) -> (PathBuf, Vec<u8>) {
    let caller = house.caller("ana");
    caller.prepare().unwrap();
    let path = caller.file_of_the_day().unwrap();
    let bytes = fs::read(&path).unwrap();
    (path, bytes)
}

/// Ana comes in with a program that has just started.
fn ana_comes_in(house: &House) {
    let (address, answers) = house.answers_one();
    house.call(address, "ana").unwrap();
    assert_eq!(answers.join().unwrap().unwrap().person().name, "ana");
}

/// The second program of the day does not sign: with this secret key, it could not.
#[test]
fn passing_a_program_that_starts_again_finds_its_keys_of_the_day() {
    let house = House::new();
    let (path, before) = file_of_the_day(&house);
    assert_eq!(before.len(), 14_039);
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("ana.day-") && name.ends_with(".secret"),
        "{name}"
    );
    let secret = house.folder.join("ana.secret");
    let line = fs::read_to_string(&secret).unwrap();
    let digit = if line.starts_with('0') { "1" } else { "0" };
    fs::write(&secret, format!("{digit}{}", &line[1..])).unwrap();
    ana_comes_in(&house);
    assert_eq!(fs::read(&path).unwrap(), before);
}

/// Another program of Ana has its own file, and keys that are worth nothing in this one.
#[test]
fn neutral_each_program_has_its_own_keys_of_the_day() {
    let house = House::new();
    let (path, before) = file_of_the_day(&house);
    let own_key = OwnKey::from_file(house.folder.join("ana.secret")).unwrap();
    let other = Caller::new("another program", own_key);
    other.prepare().unwrap();
    let other_path = other.file_of_the_day().unwrap();
    assert_ne!(other_path, path);
    fs::copy(&other_path, &path).unwrap();
    ana_comes_in(&house);
    assert_ne!(fs::read(&path).unwrap(), before);
    assert_ne!(fs::read(&path).unwrap(), fs::read(&other_path).unwrap());
}

/// Whatever is wrong with this file, another one takes its place, and nobody hears of it.
#[test]
fn breaking_a_file_of_the_day_that_is_not_sound_is_made_again() {
    let house = House::new();
    let (path, sound) = file_of_the_day(&house);
    let mut files = vec![
        Vec::new(),
        sound[..sound.len() - 1].to_vec(),
        [&sound[..], &[0]].concat(),
    ];
    // The name, the end, the seed, the signature, the hashes.
    for place in [
        0,
        29,
        30,
        37,
        38,
        69,
        70,
        71,
        3_000,
        5_846,
        5_847,
        10_000,
        sound.len() - 1,
    ] {
        let mut changed = sound.clone();
        changed[place] ^= 1 << (place % 8);
        files.push(changed);
    }
    let of_ben = house.caller("ben");
    of_ben.prepare().unwrap();
    files.push(fs::read(of_ben.file_of_the_day().unwrap()).unwrap());
    for (number, false_file) in files.into_iter().enumerate() {
        fs::write(&path, &false_file).unwrap();
        ana_comes_in(&house);
        let now_there = fs::read(&path).unwrap();
        assert!(
            now_there != false_file && now_there.len() == sound.len(),
            "{number}"
        );
        // The new one is sound: the next program takes it as it is.
        house.caller("ana").prepare().unwrap();
        assert_eq!(fs::read(&path).unwrap(), now_there, "{number}");
    }
}

/// Others may have read it: the keys that it held are not used any more.
#[cfg(unix)]
#[test]
fn breaking_a_file_of_the_day_that_others_can_read_is_made_again() {
    use std::os::unix::fs::PermissionsExt;
    let house = House::new();
    let (path, before) = file_of_the_day(&house);
    let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(), 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    ana_comes_in(&house);
    assert_eq!(mode(), 0o600);
    assert_ne!(fs::read(&path).unwrap(), before);
}

/// The folder can only be read, or a folder has the name of the file: `prepare` says so, and the calls go on.
#[test]
fn neutral_a_file_that_cannot_be_written_stops_no_call() {
    let house = House::new();
    let caller = house.caller("ana");
    let path = caller.file_of_the_day().unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("something"), "").unwrap();
    let problem = key_problem(caller.prepare(), &path);
    assert!(matches!(problem, KeyFileProblem::System(_)), "{problem:?}");
    let (address, answers) = house.answers_one();
    assert!(caller.call(&address.to_string(), &house.server).is_ok());
    assert!(answers.join().unwrap().is_ok());
}

/// The seed of the day was written, and the file could not take its name. Nothing of it stays on the disk.
#[test]
fn breaking_a_file_of_the_day_that_was_not_finished_does_not_stay() {
    let house = House::new();
    let caller = house.caller("ana");
    let path = caller.file_of_the_day().unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("something"), "").unwrap();
    let names = || {
        let entries = fs::read_dir(&house.folder).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let before = names();
    key_problem(caller.prepare(), &path);
    assert_eq!(names(), before);
}

/// Yesterday, Ana had this program and another one. Their files would still say which calls of that day were hers. They
/// go when she signs for today, and what is not over, or not hers, stays.
#[test]
fn derived_the_files_of_the_days_before_are_taken_away() {
    let house = House::new();
    let (path, today) = file_of_the_day(&house);
    let ended_at = |end: u64| [&today[..30], &end.to_be_bytes(), &today[38..]].concat();
    let in_the_folder = |name: &str| house.folder.join(name);
    let write = |name: &str, end: u64| fs::write(in_the_folder(name), ended_at(end)).unwrap();
    write("ana.day-0000000000000001.secret", now() - 1);
    write("ana.day-0000000000000002.secret", now() + HOUR);
    write("ben.day-0000000000000001.secret", now() - 1);
    fs::write(in_the_folder("ana.day-notes.secret"), "something of hers").unwrap();
    let stopped = in_the_folder("ana.day-0000000000000003.unfinished-00.secret");
    fs::write(&stopped, "half").unwrap();
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(2 * HOUR);
    let file = fs::File::options().write(true).open(&stopped).unwrap();
    file.set_modified(long_ago).unwrap();
    drop(file);
    fs::write(&path, ended_at(now() - 1)).unwrap(); // the day is over

    house.caller("ana").prepare().unwrap();
    assert_eq!(fs::read(&path).unwrap().len(), today.len());
    for (name, stays) in [
        ("ana.day-0000000000000001.secret", false),
        ("ana.day-0000000000000002.secret", true),
        ("ana.day-0000000000000003.unfinished-00.secret", false),
        ("ana.day-notes.secret", true),
        ("ben.day-0000000000000001.secret", true),
        ("ana.secret", true),
    ] {
        assert_eq!(in_the_folder(name).exists(), stays, "{name}");
    }
}

/// Several programs of Ana start together, and none has keys of the day yet. All of them come in, and one sound file
/// is left.
#[test]
fn neutral_programs_that_start_together_do_not_disturb_each_other() {
    let house = House::new();
    let address = house.echoes();
    for round in 0..4 {
        let path = house.caller("ana").file_of_the_day().unwrap();
        fs::remove_file(&path).ok();
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let mut server = house.call(address, "ana").unwrap();
                    server.say("say", b"hello").unwrap();
                    assert_eq!(server.hear("said").unwrap(), b"hello");
                });
            }
        });
        house.caller("ana").prepare().unwrap();
        let kept = fs::read(&path).unwrap();
        house.caller("ana").prepare().unwrap();
        assert_eq!(fs::read(&path).unwrap(), kept, "{round}");
        let unfinished = |name: &str| name.contains(".unfinished");
        let names = fs::read_dir(&house.folder).unwrap();
        let left =
            names.filter(|entry| unfinished(entry.as_ref().unwrap().file_name().to_str().unwrap()));
        assert_eq!(left.count(), 0);
    }
}

/// Set for the program that this test starts, and stops: it makes keys of the day without end.
const MAKES_KEYS_IN: &str = "PRIVATE_LINE_TEST_MAKES_KEYS_IN";

/// The program is stopped at any moment, while it makes its file. The next one is not troubled.
#[test]
fn breaking_a_program_stopped_while_it_writes_leaves_nothing_that_harms() {
    if let Some(folder) = std::env::var_os(MAKES_KEYS_IN) {
        let path = PathBuf::from(folder).join("ana.secret");
        loop {
            let caller = Caller::new(PURPOSE, OwnKey::from_file(&path).unwrap());
            caller.prepare().ok();
            fs::remove_file(caller.file_of_the_day().unwrap()).ok();
        }
    }
    let house = House::new();
    for round in 0..12_u64 {
        let this_test = "breaking_a_program_stopped_while_it_writes_leaves_nothing_that_harms";
        let mut program: Child = Command::new(std::env::current_exe().unwrap())
            .args([this_test, "--exact"])
            .env(MAKES_KEYS_IN, &house.folder)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(120 + 7 * round));
        program.kill().unwrap();
        program.wait().unwrap();
        ana_comes_in(&house);
        let (path, kept) = file_of_the_day(&house);
        house.caller("ana").prepare().unwrap();
        assert_eq!(fs::read(path).unwrap(), kept);
    }
}

/// What somebody makes of a file that they have stolen: the pairs come out of the seed, and the rest is public.
fn papers_of_a_stolen_file(file: &[u8], owner: &SecretKey, place: u8) -> Calls {
    let (end, seed, signature) = (&file[30..38], &file[38..70], &file[70..5_847]);
    let part =
        |which: u8| Sha256::digest(&[seed, b"private-line 1, a pair", &[place, which]].concat());
    let kem_seed: [u8; 64] = [part(0), part(1)].concat().try_into().unwrap();
    let pair = Pair {
        kem: ml_kem::DecapsulationKey::from_seed(kem_seed.into()),
        curve: part(2),
    };

    let mut level: Vec<[u8; 32]> = file[5_847..].as_chunks().0.to_vec();
    assert_eq!(
        level[usize::from(place)],
        Sha256::digest(&[&[0], &pair.public()[..]].concat())
    );
    let (mut path, mut position) = (Vec::new(), usize::from(place));
    while level.len() > 1 {
        path.extend_from_slice(&level[position ^ 1]);
        let above = level
            .chunks(2)
            .map(|two| Sha256::digest(&[&[1], two.as_flattened()].concat()));
        (level, position) = (above.collect(), position / 2);
    }
    let who = [
        &owner.public_key().to_bytes()[..],
        &[place],
        &path,
        end,
        signature,
    ]
    .concat();
    Calls {
        purpose: PURPOSE.to_owned(),
        pair,
        who,
    }
}

/// Somebody has stolen the file of the day of Ana, and not her secret key. They come in as Ana until the day is over,
/// in this program and in no other.
#[test]
fn derived_a_stolen_file_of_the_day_is_worth_a_day_in_one_program() {
    let house = House::new();
    let (_, file) = file_of_the_day(&house);
    let end = u64::from_be_bytes(file[30..38].try_into().unwrap());
    assert!((now() + 23 * HOUR..=now() + 24 * HOUR).contains(&end));

    let ana = house.person("ana");
    let own_key = || OwnKey::from_file(house.folder.join("server.secret")).unwrap();
    let door_of = |purpose| Door::new(purpose, own_key(), vec![ana.clone()]).unwrap();
    for (place, purpose, expected) in [
        (0, PURPOSE, Ok(())),
        (255, PURPOSE, Ok(())),
        (3, "another program", Err(CallError::NotSigned(ana.key))),
    ] {
        let mut thief = papers_of_a_stolen_file(&file, &house.secret_key("ana"), place);
        purpose.clone_into(&mut thief.purpose);
        let door = door_of(purpose);
        let (mut stream, server) = pipe();
        thread::scope(|scope| {
            let server = scope.spawn(|| door.let_in_on(server).map(drop));
            let hello = thief.hello(by_hand::CHACHA);
            std::io::Write::write_all(&mut stream, &hello).unwrap();
            let answer = by_hand::read::<{ by_hand::ANSWER }>(&mut stream);
            let key = house.server.key.to_bytes();
            let (request, _) = thief.request(&key, &hello, &answer);
            std::io::Write::write_all(&mut stream, &request).unwrap();
            assert_eq!(server.join().unwrap(), expected, "{place}");
        });
    }
    // They have no key that signs: with the public half of hers, no file of tomorrow.
    let missing = refusal(Caller::new(PURPOSE, own_key()).call("127.0.0.1:1", &house.server));
    assert!(matches!(missing, CallError::NoAddress { .. }));
}
