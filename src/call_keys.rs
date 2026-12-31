// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys of the day of the one who calls: 256 pairs, one for each call, that a single signature covers.
//!
//! A caller shows the pair of a call in the first message, in plain, and says whose it is only once the line is
//! sealed. With the same pair for all calls, whoever saw it once would know the caller again. So there is one for
//! each, and none says that it goes with another. Their hashes make a tree (Merkle, 1979; RFC 6962, 2.1), and the
//! owner signs its root: eight hashes show that a pair is one of those that were signed.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use bitcoin2050_primitives::Sha256;
use bitcoin2050_shrincs::PublicKey;
use bitcoin2050_shrincs::params::PUBLIC_KEY_SIZE_BYTES;
use zeroize::Zeroizing;

use crate::day::{END_BYTES, Role, SIGNATURE_BYTES, is_signed_by, text_to_sign};
use crate::error::CallError;
use crate::own_key::OwnKey;
use crate::secrets::{
    KeyPair, PAIR_SEED_BYTES, PUBLIC_PAIR_BYTES, SECRET_BYTES, STACK_OF_THE_KEYS, Secret,
    leaving_nothing,
};
use crate::seen_signatures::SeenSignatures;

/// One byte says which pair it is.
const PAIRS_OF_A_DAY: usize = 256;
const HASHES_IN_A_PATH: usize = PAIRS_OF_A_DAY.ilog2() as usize;
const HASH_BYTES: usize = 32;
const PATH_BYTES: usize = HASHES_IN_A_PATH * HASH_BYTES;
/// What a caller says of themselves, once the line is sealed: their key, which pair of the day this is, the hashes
/// that lead from it to the root, the end of the day, and the signature.
pub(crate) const WHO_BYTES: usize =
    PUBLIC_KEY_SIZE_BYTES + 1 + PATH_BYTES + END_BYTES + SIGNATURE_BYTES;

/// The first byte of what is hashed: a pair is never taken for two hashes (RFC 6962, 2.1).
const OF_A_PAIR: &[u8] = &[0];
const OF_TWO_HASHES: &[u8] = &[1];

/// How the file of these keys begins.
const FILE_START: &[u8; 30] = b"private-line 1, keys of a day\n";
const FILE_BYTES: usize =
    FILE_START.len() + END_BYTES + SECRET_BYTES + SIGNATURE_BYTES + PAIRS_OF_A_DAY * HASH_BYTES;

type Hash = [u8; HASH_BYTES];

pub(crate) struct CallKeys {
    /// All the pairs come out of it.
    seed: Secret<SECRET_BYTES>,
    tree: Tree,
    /// In seconds since 1970.
    pub(crate) end: u64,
    owner: PublicKey,
    signature: [u8; SIGNATURE_BYTES],
    /// Which pair comes next. After the last one, the first one comes back: somebody who listens sees then that two
    /// calls have the same caller, and not which one.
    next: AtomicUsize,
}

/// The pair of one call, and its place among those of the day.
pub(crate) struct OneCallPair {
    pub(crate) pair: KeyPair,
    pub(crate) public: [u8; PUBLIC_PAIR_BYTES],
    place: u8,
}

impl CallKeys {
    pub(crate) fn signed(own_key: &OwnKey, purpose: &str, end: u64) -> Result<Self, CallError> {
        leaving_nothing::<STACK_OF_THE_KEYS, _>(|| {
            let seed = Secret::fresh()?;
            let hashes = (0..=u8::MAX).map(|place| hash_of_a_pair(&pair_at(&seed, place).public()));
            let tree = Tree::over(hashes.collect());
            let text = text_to_sign(&tree.root(), end.to_be_bytes(), purpose);
            let signature = own_key.sign(Role::Calls, &text)?;
            let next = AtomicUsize::new(any_place()?);
            Ok(Self {
                seed,
                tree,
                end,
                owner: *own_key.public_key(),
                signature,
                next,
            })
        })
    }

    /// The pair for the next call. `None` when these keys are not what they were: a disk has changed them.
    pub(crate) fn pair_of_a_call(&self) -> Option<OneCallPair> {
        let place = self.next.fetch_add(1, Ordering::Relaxed) % PAIRS_OF_A_DAY;
        let place = u8::try_from(place).ok()?;
        let pair = pair_at(&self.seed, place);
        let public = pair.public();
        let is_sound = self.tree.pair(place) == Some(&hash_of_a_pair(&public));
        is_sound.then_some(OneCallPair {
            pair,
            public,
            place,
        })
    }

    /// What proves to somebody who has seen the public pair that it is ours.
    pub(crate) fn who(&self, one_call: &OneCallPair) -> Vec<u8> {
        [
            &self.owner.to_bytes()[..],
            &[one_call.place],
            self.tree.path_from(one_call.place).as_flattened(),
            &self.end.to_be_bytes(),
            &self.signature,
        ]
        .concat()
    }

    /// As they are kept in a file.
    pub(crate) fn to_file(&self) -> Zeroizing<Vec<u8>> {
        let end = self.end.to_be_bytes();
        let hashes = self.tree.pairs().as_flattened();
        Zeroizing::new(
            [
                &FILE_START[..],
                &end,
                &self.seed[..],
                &self.signature,
                hashes,
            ]
            .concat(),
        )
    }

    /// Keys that a file held, if `own_key` has signed them for this purpose. Whether they are still good today is
    /// another question.
    pub(crate) fn from_file(file: &[u8], own_key: &OwnKey, purpose: &str) -> Option<Self> {
        if file.len() != FILE_BYTES {
            return None;
        }
        let rest = file.strip_prefix(FILE_START)?;
        let (end, rest) = rest.split_first_chunk::<END_BYTES>()?;
        let (kept_seed, rest) = rest.split_first_chunk::<SECRET_BYTES>()?;
        let (signature, hashes) = rest.split_first_chunk::<SIGNATURE_BYTES>()?;
        let tree = Tree::over(hashes.as_chunks().0.to_vec());
        let text = text_to_sign(&tree.root(), *end, purpose);
        if !is_signed_by(own_key.public_key(), Role::Calls, &text, signature) {
            return None;
        }
        let seed = Secret::copy_of(kept_seed);
        // Programs that run one after the other, or together, do not take the same pair each time.
        let next = AtomicUsize::new(any_place().ok()?);
        let end = u64::from_be_bytes(*end);
        Some(Self {
            seed,
            tree,
            end,
            owner: *own_key.public_key(),
            signature: *signature,
            next,
        })
    }
}

/// When the keys of this file end, or ended. `None` when it is something else.
pub(crate) fn end_of_a_file(path: &Path) -> Option<u64> {
    let mut start = [0; FILE_START.len() + END_BYTES];
    File::open(path).ok()?.read_exact(&mut start).ok()?;
    let end = start.strip_prefix(FILE_START)?.first_chunk()?;
    Some(u64::from_be_bytes(*end))
}

/// What a caller said of themselves, taken apart.
pub(crate) struct Who<'a> {
    pub(crate) key: PublicKey,
    place: u8,
    path: &'a [Hash; HASHES_IN_A_PATH],
    pub(crate) end: [u8; END_BYTES],
    signature: &'a [u8; SIGNATURE_BYTES],
}

impl<'a> Who<'a> {
    pub(crate) fn read(bytes: &'a [u8; WHO_BYTES]) -> Option<Self> {
        let (key, rest) = bytes.split_first_chunk::<PUBLIC_KEY_SIZE_BYTES>()?;
        let (place, rest) = rest.split_first()?;
        let (path, rest) = rest.split_first_chunk::<PATH_BYTES>()?;
        let (end, rest) = rest.split_first_chunk::<END_BYTES>()?;
        Some(Self {
            key: PublicKey::from_bytes(key).ok()?,
            place: *place,
            path: path.as_chunks().0.first_chunk()?,
            end: *end,
            signature: rest.first_chunk()?,
        })
    }

    /// Whether the owner of the key has signed this pair for this program.
    pub(crate) fn has_signed(
        &self,
        public_pair: &[u8; PUBLIC_PAIR_BYTES],
        purpose: &str,
        seen: &SeenSignatures,
    ) -> bool {
        let root = root_from(&hash_of_a_pair(public_pair), self.place, self.path);
        let text = text_to_sign(&root, self.end, purpose);
        seen.is_signed_by(&self.key, Role::Calls, &text, self.signature)
    }
}

fn any_place() -> Result<usize, CallError> {
    let [place] = *Secret::<1>::fresh()?;
    Ok(usize::from(place))
}

/// The pair at this place: three hashes of the seed are the seed of the pair.
fn pair_at(seed: &[u8; SECRET_BYTES], place: u8) -> KeyPair {
    const { assert!(PAIR_SEED_BYTES == 3 * SECRET_BYTES) };
    let mut seed_of_the_pair = Secret::<PAIR_SEED_BYTES>::zeros();
    for (which, part) in (0_u8..).zip(seed_of_the_pair.as_chunks_mut::<SECRET_BYTES>().0) {
        let text = Zeroizing::new([&seed[..], b"private-line 1, a pair", &[place, which]].concat());
        part.copy_from_slice(&*Secret::hash_of(&text));
    }
    KeyPair::from_seed(&seed_of_the_pair)
}

fn hash_of_a_pair(public: &[u8; PUBLIC_PAIR_BYTES]) -> Hash {
    Sha256::digest(&[OF_A_PAIR, public].concat())
}

fn hash_of_two(left: &Hash, right: &Hash) -> Hash {
    Sha256::digest(&[OF_TWO_HASHES, left, right].concat())
}

/// The root above a pair, from the hash beside each step of the way up.
fn root_from(pair: &Hash, place: u8, path: &[Hash; HASHES_IN_A_PATH]) -> Hash {
    let mut hash = *pair;
    let mut place = place;
    for beside in path {
        let is_on_the_right = place % 2 == 1;
        hash = if is_on_the_right {
            hash_of_two(beside, &hash)
        } else {
            hash_of_two(&hash, beside)
        };
        place /= 2;
    }
    hash
}

/// Its levels, from the pairs up to the root.
struct Tree(Vec<Vec<Hash>>);

impl Tree {
    fn over(pairs: Vec<Hash>) -> Self {
        let mut levels = vec![pairs];
        while let Some(last) = levels.last().filter(|last| last.len() > 1) {
            let above = last
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[left, right]| hash_of_two(left, right));
            levels.push(above.collect());
        }
        Self(levels)
    }

    fn pairs(&self) -> &[Hash] {
        self.0.first().map_or(&[], Vec::as_slice)
    }

    fn pair(&self, place: u8) -> Option<&Hash> {
        self.pairs().get(usize::from(place))
    }

    fn root(&self) -> Hash {
        self.0
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or_default()
    }

    fn path_from(&self, place: u8) -> [Hash; HASHES_IN_A_PATH] {
        let mut path = [Hash::default(); HASHES_IN_A_PATH];
        let mut place = usize::from(place);
        for (beside, level) in path.iter_mut().zip(&self.0) {
            *beside = level.get(place ^ 1).copied().unwrap_or_default();
            place /= 2;
        }
        path
    }
}
