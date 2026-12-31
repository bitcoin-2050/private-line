// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Our own key, and where it is.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{Sha256, hex};
use bitcoin2050_shrincs::params::HASH_SIZE_BYTES;
use bitcoin2050_shrincs::{PublicKey, SecretKey, sign_stateless};

use crate::call_keys::end_of_a_file;
use crate::day::{Role, SIGNATURE_BYTES};
use crate::error::{CallError, KeyFileError, KeyFileProblem};
use crate::files::{check_secret_key, read_secret_key};
use crate::private_file::take_away_unfinished;
use crate::rights::others_can_read;
use crate::secrets::Secret;

/// How much of the hash of its purpose is in the name of a file of keys of the day: each program has its own file.
const PURPOSE_BYTES_IN_A_NAME: usize = 8;
/// What a signature takes that no other one has: it is as long as a hash of SHRINCS.
const FRESH_BYTES: usize = HASH_SIZE_BYTES;

/// The secret key that says who we are. It signs once or twice a day, and never travels.
pub struct OwnKey {
    source: Source,
    public_key: PublicKey,
}

enum Source {
    Memory(Box<SecretKey>),
    File(PathBuf),
}

impl OwnKey {
    /// The key of this file, that [`new_key_files`](crate::new_key_files) made. It is read again each time that it
    /// signs, so that it does not stay in the memory of the program: leave it there. Before it signs, the list of rights
    /// that macOS and Windows keep beside a file is looked at too, and a key that others can read is not used.
    ///
    /// A program that calls keeps its keys of the day beside it, in a file that its owner alone can read. A program
    /// that runs for one call does not sign each time then.
    ///
    /// # Errors
    ///
    /// The file cannot be read, holds no secret key, or can be read by others.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, KeyFileError> {
        let path = path.as_ref();
        // The program may change its folder meanwhile.
        let whole =
            std::path::absolute(path).map_err(|error| KeyFileError::of_the_system(path, &error))?;
        let public_key = read_secret_key(&whole)?.public_key();
        Ok(Self {
            source: Source::File(whole),
            public_key,
        })
    }

    /// A key that you keep yourself. It stays in the memory, and nothing is written anywhere. The crate
    /// `bitcoin2050-shrincs` makes one, out of 48 bytes that nobody can guess:
    ///
    /// ```
    /// use bitcoin2050_private_line::OwnKey;
    /// use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut seed = [0; 48];
    /// getrandom::fill(&mut seed)?; // the same seed gives the same key: it is as secret as the key
    /// let structure = FxmssStructure::new(TreeShape::Unbalanced, u8::MAX)?;
    /// let own_key = OwnKey::in_memory(generate_keys(&seed, structure));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn in_memory(key: SecretKey) -> Self {
        Self {
            public_key: key.public_key(),
            source: Source::Memory(Box::new(key)),
        }
    }

    /// The public key that goes with it: the other end needs it.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub(crate) fn sign(&self, role: Role, text: &[u8]) -> Result<[u8; SIGNATURE_BYTES], CallError> {
        match &self.source {
            Source::Memory(key) => sign_with(key, role, text),
            Source::File(path) => {
                match others_can_read(path) {
                    Ok(false) => {}
                    Ok(true) => {
                        return Err(KeyFileError::new(path, KeyFileProblem::OthersCanRead).into());
                    }
                    Err(error) => return Err(KeyFileError::of_the_system(path, &error).into()),
                }
                let key = read_secret_key(path)?;
                if key.public_key() != self.public_key {
                    return Err(KeyFileError::new(path, KeyFileProblem::Damaged).into());
                }
                check_secret_key(path, &key)?;
                take_away_unfinished(path);
                sign_with(&key, role, text)
            }
        }
    }

    /// Where the keys of the day of this program are kept: `ana.day-1f3a9c0277d1e4b8.secret` beside `ana.secret`.
    pub(crate) fn file_of_the_day(&self, purpose: &str) -> Option<PathBuf> {
        let Source::File(path) = &self.source else {
            return None;
        };
        let hash = Sha256::digest(purpose.as_bytes());
        let which = hex::encode(hash.first_chunk::<PURPOSE_BYTES_IN_A_NAME>()?);
        Some(path.with_file_name(format!("{}{which}.secret", start_of_a_day(path)?)))
    }

    /// Takes away the files of the days that are over, for each program that this key had. They open nothing any more,
    /// and still say which of the calls that somebody recorded were ours. A file that stays, because the system does
    /// not let it go, is tried again the next day.
    pub(crate) fn forget_the_days_before(&self, now: u64) {
        let Source::File(path) = &self.source else {
            return;
        };
        let (Some(folder), Some(start)) = (path.parent(), start_of_a_day(path)) else {
            return;
        };
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with(&start) || !name.ends_with(".secret") {
                continue;
            }
            if end_of_a_file(&entry.path()).is_some_and(|end| end <= now) {
                fs::remove_file(entry.path()).ok();
            }
        }
    }
}

/// How the names of all the files of keys of the day of a key begin: `ana.day-` for `ana.secret`.
fn start_of_a_day(secret_key: &Path) -> Option<String> {
    let name = secret_key.file_name()?.to_string_lossy();
    let name = name.strip_suffix(".secret").unwrap_or(&name);
    Some(format!("{name}.day-"))
}

fn sign_with(key: &SecretKey, role: Role, text: &[u8]) -> Result<[u8; SIGNATURE_BYTES], CallError> {
    let fresh = Secret::<FRESH_BYTES>::fresh()?;
    let signature = sign_stateless(text, role.as_bytes(), key, Some(&fresh))
        .map_err(|_| CallError::BadSignature)?;
    signature
        .as_bytes()
        .try_into()
        .map_err(|_| CallError::BadSignature)
}

/// Shows whose key it is, and nothing of it.
impl fmt::Debug for OwnKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys};

    use super::{OwnKey, Role};
    use crate::day::is_signed_by;

    /// A log shows whose key it is by the half that everybody may know.
    #[test]
    fn derived_a_key_shows_its_public_half() {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 2).unwrap();
        let own_key = OwnKey::in_memory(generate_keys(&[7; 48], structure));
        let public_half = format!("public_key: {:?}", own_key.public_key());
        assert!(format!("{own_key:?}").contains(&public_half), "{own_key:?}");
    }

    /// Each signature takes random bytes of its own: a fault of the processor in one of two that would be the same shows
    /// nothing of the key.
    #[test]
    fn derived_two_signatures_of_one_text_differ() {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, u8::MAX).unwrap();
        let own_key = OwnKey::in_memory(generate_keys(&[7; 48], structure));
        let signatures = [(); 2].map(|()| own_key.sign(Role::Calls, b"text").unwrap());
        assert_ne!(signatures[0], signatures[1]);
        for signature in signatures {
            assert!(is_signed_by(
                own_key.public_key(),
                Role::Calls,
                b"text",
                &signature
            ));
        }
    }
}
