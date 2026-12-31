// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Files that are written whole or not at all, and that their owner alone can read when they are secret.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin2050_primitives::hex;

use crate::error::{KeyFileError, KeyFileProblem};
use crate::rights::{mode_lets_others_in, others_can_read};
use crate::secrets::random_digits;

/// In the name of a file that is being written. Digits come after it.
const UNFINISHED: &str = ".unfinished-";
const SECRET_ENDING: &str = ".secret";
/// Nobody writes a file for this long: the program that did was stopped.
const TIME_TO_FINISH: Duration = Duration::from_secs(3_600);

/// Who may read a new file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Readers {
    ItsOwner,
    Everybody,
}

/// A new file, on the disk for good when this returns. It is not written over an old one. It has its name only once the
/// disk has the whole of it: a program that is stopped at any moment leaves no half of a key under the name of one.
pub(crate) fn write_new(path: &Path, bytes: &[u8], readers: Readers) -> Result<(), KeyFileError> {
    let (unfinished, mut file) = create_unfinished(path, readers)?;
    let written = whole_or_nothing(&unfinished, || {
        let folder = Folder::that_holds(path)?;
        let give_its_name = || name_if_free(&unfinished, path, &folder);
        write_for_good(&mut file, give_its_name, &folder, bytes)
    });
    written.map_err(|error| {
        if error.kind() == ErrorKind::AlreadyExists {
            return KeyFileError::new(path, KeyFileProblem::AlreadyThere);
        }
        KeyFileError::of_the_system(path, &error)
    })
}

/// Writes the whole of a secret file under another name, then gives it its own: whoever reads it meanwhile has the one
/// before. It is not awaited on the disk: a file that a cut of power leaves empty is made again.
pub(crate) fn replace_private_file(path: &Path, bytes: &[u8]) -> Result<(), KeyFileError> {
    let (unfinished, mut file) = create_unfinished(path, Readers::ItsOwner)?;
    let written = whole_or_nothing(&unfinished, || {
        file.write_all(bytes)?;
        fs::rename(&unfinished, path)
    });
    written.map_err(|error| KeyFileError::of_the_system(path, &error))
}

/// `ana.day-1f3a.secret` is `ana.day-1f3a.unfinished-0c52.secret` while it is written: whatever keeps the first out of a
/// copy, by its ending, keeps the second out too. `ana.public` is `ana.public.unfinished-0c52`: in a folder of people,
/// whatever ends as a public key does is somebody who may come in. Two programs that write at once each have their own.
fn unfinished_name(path: &Path, digits: &str) -> PathBuf {
    let is_secret = path.extension().is_some_and(|ending| ending == "secret");
    let (start, ending) = if is_secret {
        (path.with_extension(""), SECRET_ENDING)
    } else {
        (path.to_owned(), "")
    };
    let mut whole = start.into_os_string();
    whole.push(format!("{UNFINISHED}{digits}{ending}"));
    whole.into()
}

/// Whether this is a name that [`unfinished_name`] gives. A key may be called `ana.unfinished-business`: that is another
/// one.
fn is_unfinished(name: &str) -> bool {
    let name = name.strip_suffix(SECRET_ENDING).unwrap_or(name);
    name.rsplit_once(UNFINISHED)
        .is_some_and(|(_, digits)| hex::decode(digits).is_ok_and(|bytes| !bytes.is_empty()))
}

/// Takes away what programs that were stopped had begun to write beside this secret key: `ana.unfinished-0c52.secret`,
/// `ana.public.unfinished-0c52` and the like for `ana.secret`. What does not go away now does so another day.
pub(crate) fn take_away_unfinished(secret_key: &Path) {
    let Some(key) = secret_key.file_name().map(OsStr::to_string_lossy) else {
        return;
    };
    let start = format!("{}.", key.strip_suffix(SECRET_ENDING).unwrap_or(&key));
    for entry in fs::read_dir(folder_of(secret_key))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(&start) && is_unfinished(&name) && is_abandoned(&entry.path()) {
            fs::remove_file(entry.path()).ok();
        }
    }
}

/// Whether nobody can be writing this file any more.
fn is_abandoned(path: &Path) -> bool {
    let written = fs::metadata(path).and_then(|metadata| metadata.modified());
    let age = written.map(|written| written.elapsed().unwrap_or_default());
    age.is_ok_and(|age| age > TIME_TO_FINISH)
}

/// A file that its owner alone can read. One that others could read is worth nothing: they may have read it.
pub(crate) fn read_private_file(path: &Path) -> io::Result<Vec<u8>> {
    if mode_lets_others_in(&fs::metadata(path)?) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    fs::read(path)
}

/// An empty file that will be the one at `path`, and the name that it has until then. A secret is only written in it once
/// nobody else can read it: the rights that a folder gives to others on all that is made there would open it to them.
fn create_unfinished(path: &Path, readers: Readers) -> Result<(PathBuf, File), KeyFileError> {
    let of_the_system = |error: &io::Error| KeyFileError::of_the_system(path, error);
    let digits = random_digits().map_err(|error| of_the_system(&error))?;
    let unfinished = unfinished_name(path, &digits);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(
        &mut options,
        match readers {
            Readers::ItsOwner => 0o600,
            Readers::Everybody => 0o644,
        },
    );
    let file = options
        .open(&unfinished)
        .map_err(|error| of_the_system(&error))?;
    if readers == Readers::Everybody {
        return Ok((unfinished, file));
    }
    let problem = match others_can_read(&unfinished) {
        Ok(false) => return Ok((unfinished, file)),
        Ok(true) => KeyFileError::new(path, KeyFileProblem::OthersReadTheFolder),
        Err(error) => of_the_system(&error),
    };
    fs::remove_file(&unfinished).ok(); // it is empty
    Err(problem)
}

/// Gives a whole file its name, unless something has it: `rename` alone would write over it.
fn name_if_free(unfinished: &Path, path: &Path, folder: &Folder) -> io::Result<()> {
    match fs::hard_link(unfinished, path) {
        Ok(()) => {
            fs::remove_file(unfinished).ok(); // the file has its name now: the other one may go later
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Err(error),
        Err(_) => rename_if_free(unfinished, path, folder),
    }
}

/// The same on a disk where a file has one name alone, as most USB keys. Another program like this one waits for its
/// turn: it does not take the name between the look and the change.
fn rename_if_free(unfinished: &Path, path: &Path, folder: &Folder) -> io::Result<()> {
    let _turn = folder.wait_for_our_turn();
    if path.symlink_metadata().is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    fs::rename(unfinished, path)
}

/// Does what fills the file at `path`, and takes it away when that fails.
fn whole_or_nothing(path: &Path, fill: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let outcome = fill();
    if outcome.is_err() {
        fs::remove_file(path).ok(); // the first error is the one that counts
    }
    outcome
}

/// What waits until the disk has everything.
trait Durable {
    fn sync(&self) -> io::Result<()>;
}

impl Durable for File {
    fn sync(&self) -> io::Result<()> {
        self.sync_all()
    }
}

/// The folder of a file. The name of the file is in it: without its own wait, a cut of power right after may take the
/// file away. Windows does it by itself, and does not open folders.
struct Folder(Option<File>);

impl Folder {
    fn that_holds(path: &Path) -> io::Result<Self> {
        if cfg!(not(unix)) {
            return Ok(Self(None));
        }
        File::open(folder_of(path)).map(|file| Self(Some(file)))
    }

    /// Until what this gives goes. Windows opens no folder, and has no turns: a disk there with one name for a file has
    /// no rights either, and no secret is written on it.
    fn wait_for_our_turn(&self) -> Option<Turn<'_>> {
        let folder = self.0.as_ref()?;
        folder.lock().is_ok().then_some(Turn(folder))
    }
}

/// `ana.secret` is in `.`.
fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

struct Turn<'a>(&'a File);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.unlock().ok(); // it ends with the program at the latest
    }
}

impl Durable for Folder {
    fn sync(&self) -> io::Result<()> {
        self.0.as_ref().map_or(Ok(()), Durable::sync)
    }
}

/// The name comes after the whole of the file, and the disk has both when this returns.
fn write_for_good(
    file: &mut (impl Write + Durable),
    give_its_name: impl FnOnce() -> io::Result<()>,
    folder: &impl Durable,
    bytes: &[u8],
) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync()?;
    give_its_name()?;
    folder.sync()
}

#[cfg(test)]
#[path = "private_file_tests.rs"]
mod tests;
