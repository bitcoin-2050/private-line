// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The same call, written a second time from its description at the top of `src/exchange.rs`, with nothing of the
//! crate. Whoever talks with the crate this way shows that the description says it all. Attackers use it too: they
//! say what they like, and lack what they lack.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use bitcoin2050_primitives::Sha256;
use bitcoin2050_shrincs::{SecretKey, sign_stateless};
use chacha20poly1305::ChaCha20Poly1305;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Generate, KeyExport, MlKem768,
    TryKeyInit,
};

pub(crate) const HELLO: usize = 1_225;
pub(crate) const ANSWER: usize = 9_314;
/// Of the third message, what is before the seal, then the whole.
pub(crate) const SECRETS: usize = 2_208;
pub(crate) const REQUEST: usize = 8_314;
/// Where the parts of the answer begin: the choice, the secret, the new keys, the keys of the day, their end, the
/// signature.
pub(crate) const ANSWER_PARTS: [usize; 6] = [8, 9, 1_097, 2_313, 3_529, 3_537];
pub(crate) const GREETING: &[u8; 8] = b"private\x01";
const KEM_KEY: usize = 1_184;
const SEALED: usize = 1_088;

pub(crate) const CHACHA: u8 = 1;
pub(crate) const AES: u8 = 2;

pub(crate) const SAID: u8 = 0;
pub(crate) const WELCOME: u8 = 1;
pub(crate) const REFUSED: u8 = 2;
pub(crate) const GOODBYE: u8 = 4;
/// What the two lines say to each other, and no program hears.
pub(crate) const PIECE: u8 = 6;
pub(crate) const ASKS: u8 = 7;
pub(crate) const COMES: u8 = 8;
pub(crate) const WAITS: u8 = 9;
pub(crate) const HEARS: u8 = 10;
/// What a message takes on the line beside its bytes and its word.
pub(crate) const BESIDE: usize = 4 + 1 + 8 + 1 + 16;

/// In the order of the table. One that is lacking stays at zero.
pub(crate) type Secrets = [[u8; 32]; 6];

/// A key of ML-KEM and one of X25519.
pub(crate) struct Pair {
    pub(crate) kem: DecapsulationKey<MlKem768>,
    pub(crate) curve: [u8; 32],
}

impl Pair {
    pub(crate) fn new() -> Self {
        Self {
            kem: DecapsulationKey::try_generate().unwrap(),
            curve: random(),
        }
    }

    /// 64 bytes for ML-KEM, then 32 for X25519.
    pub(crate) fn from_seed(seed: &[u8]) -> Self {
        let kem_seed: [u8; 64] = seed[..64].try_into().unwrap();
        Self {
            kem: DecapsulationKey::from_seed(kem_seed.into()),
            curve: seed[64..].try_into().unwrap(),
        }
    }

    /// The pair at this place among those of a day, from the seed that the file of the day holds.
    pub(crate) fn of_the_day(seed: &[u8], place: u8) -> Self {
        let part = |which: u8| {
            Sha256::digest(&[seed, b"private-line 1, a pair", &[place, which]].concat())
        };
        Self::from_seed([part(0), part(1), part(2)].as_flattened())
    }

    pub(crate) fn public(&self) -> Vec<u8> {
        [
            &self.kem.encapsulation_key().to_bytes()[..],
            &point(&self.curve),
        ]
        .concat()
    }

    pub(crate) fn opens(&self, sealed: &[u8]) -> [u8; 32] {
        self.kem.decapsulate(&sealed.try_into().unwrap()).into()
    }
}

pub(crate) fn random<const BYTES: usize>() -> [u8; BYTES] {
    let mut bytes = [0; BYTES];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

pub(crate) fn point(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

pub(crate) fn shared(secret: &[u8; 32], point: &[u8]) -> [u8; 32] {
    MontgomeryPoint(point.try_into().unwrap())
        .mul_clamped(*secret)
        .to_bytes()
}

/// A secret for the owner of this key, and what to send them.
pub(crate) fn seal_for(public: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let key = EncapsulationKey::<MlKem768>::new_from_slice(&public[..KEM_KEY]).unwrap();
    let (sealed, secret) = key.encapsulate();
    (sealed.to_vec(), secret.into())
}

pub(crate) fn point_of(public: &[u8]) -> &[u8] {
    &public[KEM_KEY..]
}

fn signature(key: &SecretKey, role: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    sign_stateless(&parts.concat(), role, key, None)
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// The keys of the day of somebody who answers.
pub(crate) struct Answerer {
    pub(crate) key: [u8; 48],
    pub(crate) purpose: String,
    pub(crate) day: Pair,
    /// The public keys of the day, their end, and the signature.
    pub(crate) proof: Vec<u8>,
}

impl Answerer {
    pub(crate) fn new(key: &SecretKey, purpose: &str, end: u64) -> Self {
        let day = Pair::new();
        let proof = Self::with_keys_of(key, purpose, &day.public(), end);
        Self {
            key: key.public_key().to_bytes(),
            purpose: purpose.to_owned(),
            day,
            proof,
        }
    }

    /// The proof that `key` signs for these public keys of the day, whoever has the secret ones.
    pub(crate) fn with_keys_of(key: &SecretKey, purpose: &str, public: &[u8], end: u64) -> Vec<u8> {
        let end = end.to_be_bytes();
        let role = b"private-line 1, the keys of the one who answers";
        let signed = signature(key, role, &[public, &end, purpose.as_bytes()]);
        [public, &end, &signed].concat()
    }
}

/// The keys of the day of somebody who calls: one pair, among 255 others that nobody has.
pub(crate) struct Calls {
    pub(crate) purpose: String,
    pub(crate) pair: Pair,
    /// What they say of themselves once the line is sealed.
    pub(crate) who: Vec<u8>,
}

impl Calls {
    pub(crate) fn new(key: &SecretKey, purpose: &str, end: u64) -> Self {
        let pair = Pair::new();
        let (place, path) = (random::<1>(), random::<256>());
        let mut hash = Sha256::digest(&[&[0], &pair.public()[..]].concat());
        for (level, beside) in path.chunks(32).enumerate() {
            let is_on_the_right = place[0] >> level & 1 == 1;
            let (left, right) = if is_on_the_right {
                (beside, &hash[..])
            } else {
                (&hash[..], beside)
            };
            hash = Sha256::digest(&[&[1], left, right].concat());
        }
        let end = end.to_be_bytes();
        let role = b"private-line 1, the keys of the one who calls";
        let signed = signature(key, role, &[&hash, &end, purpose.as_bytes()]);
        let who = [
            &key.public_key().to_bytes()[..],
            &place,
            &path,
            &end,
            &signed,
        ]
        .concat();
        Self {
            purpose: purpose.to_owned(),
            pair,
            who,
        }
    }

    pub(crate) fn hello(&self, ciphers: u8) -> Vec<u8> {
        [&GREETING[..], &[ciphers], &self.pair.public()].concat()
    }

    /// The third message, and the seals of the call: that of the caller, then that of the server.
    pub(crate) fn request(
        &self,
        answerer: &[u8; 48],
        hello: &[u8],
        answer: &[u8],
    ) -> (Vec<u8>, [Seal; 2]) {
        let own = random();
        let (start, secrets) = self.secrets(&own, answer);
        self.request_with(answerer, [hello, answer], start, &secrets)
    }

    /// What goes before the seal, and the six secrets.
    pub(crate) fn secrets(&self, own: &[u8; 32], answer: &[u8]) -> (Vec<u8>, Secrets) {
        let [_, secret, new, day, end, _] = ANSWER_PARTS;
        let (new, day) = (&answer[new..day], &answer[day..end]);
        let ((for_the_new, second), (for_the_day, third)) = (seal_for(new), seal_for(day));
        let first = self.pair.opens(&answer[secret..][..SEALED]);
        let start = [&for_the_new[..], &for_the_day, &point(own)].concat();
        let [new, day] = [point_of(new), point_of(day)];
        let secrets = [
            first,
            second,
            third,
            shared(&self.pair.curve, new),
            shared(own, day),
            shared(own, new),
        ];
        (start, secrets)
    }

    pub(crate) fn request_with(
        &self,
        answerer: &[u8; 48],
        [hello, answer]: [&[u8]; 2],
        start: Vec<u8>,
        secrets: &Secrets,
    ) -> (Vec<u8>, [Seal; 2]) {
        let said = said(&self.purpose, answerer, &[hello, answer, &start]);
        let cipher = answer[ANSWER_PARTS[0]];
        let sealed = Seal::new(cipher, key(secrets, &said, "who calls")).close(&[], &self.who);
        let seals = seals(cipher, secrets, &said, &sealed);
        ([start, sealed].concat(), seals)
    }
}

/// The second message, and what its author must keep.
pub(crate) struct Answered {
    pub(crate) message: Vec<u8>,
    pub(crate) new: Pair,
    pub(crate) first: [u8; 32],
}

impl Answerer {
    pub(crate) fn answer(&self, cipher: u8, hello: &[u8]) -> Answered {
        let new = Pair::new();
        let (for_them, first) = seal_for(&hello[9..]);
        let message = [
            &GREETING[..],
            &[cipher],
            &for_them,
            &new.public(),
            &self.proof,
        ]
        .concat();
        Answered {
            message,
            new,
            first,
        }
    }

    /// The six secrets of the one who answers.
    pub(crate) fn secrets(&self, hello: &[u8], answered: &Answered, request: &[u8]) -> Secrets {
        let own = &request[2 * SEALED..SECRETS];
        [
            answered.first,
            answered.new.opens(&request[..SEALED]),
            self.day.opens(&request[SEALED..2 * SEALED]),
            shared(&answered.new.curve, point_of(&hello[9..])),
            shared(&self.day.curve, own),
            shared(&answered.new.curve, own),
        ]
    }

    /// Who calls, as they say it, and the seals. `None` when it does not open.
    pub(crate) fn who(
        &self,
        hello: &[u8],
        answered: &Answered,
        request: &[u8],
        secrets: &Secrets,
    ) -> Option<(Vec<u8>, [Seal; 2])> {
        let (start, sealed) = request.split_at(SECRETS);
        let said = said(&self.purpose, &self.key, &[hello, &answered.message, start]);
        let cipher = answered.message[ANSWER_PARTS[0]];
        let who = Seal::new(cipher, key(secrets, &said, "who calls")).open(&[], sealed)?;
        Some((who, seals(cipher, secrets, &said, sealed)))
    }
}

pub(crate) fn said(purpose: &str, answerer: &[u8; 48], messages: &[&[u8]]) -> [u8; 32] {
    let start = [
        b"private-line 1, what was said",
        &Sha256::digest(purpose.as_bytes())[..],
        answerer,
    ]
    .concat();
    Sha256::digest(&[start, messages.concat()].concat())
}

pub(crate) fn key(secrets: &Secrets, said: &[u8; 32], usage: &str) -> [u8; 32] {
    Sha256::digest(
        &[
            &[0, 0, 0, 1],
            secrets.as_flattened(),
            said,
            b"private-line 1, ",
            usage.as_bytes(),
        ]
        .concat(),
    )
}

fn seals(cipher: u8, secrets: &Secrets, said: &[u8; 32], sealed: &[u8]) -> [Seal; 2] {
    let said = Sha256::digest(&[said, sealed].concat());
    ["from the one who calls", "from the one who answers"]
        .map(|usage| Seal::new(cipher, key(secrets, &said, usage)))
}

/// The messages of one end, numbered from 0. The key changes every 1,024.
pub(crate) struct Seal {
    cipher: u8,
    key: [u8; 32],
    pub(crate) number: u64,
}

impl Seal {
    pub(crate) fn new(cipher: u8, key: [u8; 32]) -> Self {
        Self {
            cipher,
            key,
            number: 0,
        }
    }

    fn next(&mut self) -> [u8; 12] {
        if self.number > 0 && self.number.is_multiple_of(1_024) {
            self.key = Sha256::digest(&[&self.key[..], b"private-line 1, the next key"].concat());
        }
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.number.to_le_bytes());
        self.number += 1;
        nonce
    }

    pub(crate) fn close(&mut self, in_plain: &[u8], message: &[u8]) -> Vec<u8> {
        let (nonce, mut sealed) = (self.next().into(), message.to_vec());
        let key = (&self.key).into();
        let tag: [u8; 16] = if self.cipher == AES {
            let cipher = Aes256Gcm::new(key);
            cipher
                .encrypt_inout_detached(&nonce, in_plain, sealed.as_mut_slice().into())
                .unwrap()
                .into()
        } else {
            let cipher = ChaCha20Poly1305::new(key);
            cipher
                .encrypt_inout_detached(&nonce, in_plain, sealed.as_mut_slice().into())
                .unwrap()
                .into()
        };
        sealed.extend(tag);
        sealed
    }

    pub(crate) fn open(&mut self, in_plain: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (message, tag) = sealed.split_last_chunk::<16>()?;
        let (nonce, mut message, tag) = (self.next().into(), message.to_vec(), (*tag).into());
        let key = (&self.key).into();
        let opened = if self.cipher == AES {
            Aes256Gcm::new(key).decrypt_inout_detached(
                &nonce,
                in_plain,
                message.as_mut_slice().into(),
                &tag,
            )
        } else {
            ChaCha20Poly1305::new(key).decrypt_inout_detached(
                &nonce,
                in_plain,
                message.as_mut_slice().into(),
                &tag,
            )
        };
        opened.ok().map(|()| message)
    }

    /// A whole message of the talk, as it goes on the line.
    pub(crate) fn message(
        &mut self,
        kind: u8,
        word: &str,
        bytes: &[u8],
        said_at_ms: u64,
    ) -> Vec<u8> {
        let word_length = [u8::try_from(word.len()).unwrap()];
        self.raw_message(
            &[
                bytes,
                word.as_bytes(),
                &word_length,
                &said_at_ms.to_le_bytes(),
                &[kind],
            ]
            .concat(),
        )
    }

    pub(crate) fn raw_message(&mut self, message: &[u8]) -> Vec<u8> {
        let length = u32::try_from(message.len() + 16).unwrap().to_le_bytes();
        let sealed = self.close(&length, message);
        [&length[..], &sealed].concat()
    }

    /// What a message says, with its end: the word, the time and the kind.
    pub(crate) fn read(&mut self, stream: &mut impl std::io::Read) -> Option<Vec<u8>> {
        let mut length = [0; 4];
        stream.read_exact(&mut length).ok()?;
        let mut sealed = vec![0; u32::from_le_bytes(length) as usize];
        stream.read_exact(&mut sealed).ok()?;
        self.open(&length, &sealed)
    }
}

pub(crate) fn read<const BYTES: usize>(stream: &mut impl std::io::Read) -> Vec<u8> {
    let mut message = vec![0; BYTES];
    stream.read_exact(&mut message).unwrap();
    message
}
