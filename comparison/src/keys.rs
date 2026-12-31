// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys and the certificates of TLS, made for one run of the comparison: none is kept in the repository.

use std::fs;
use std::path::{Path, PathBuf};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, KeyType, PKey, Private};
use openssl::x509::extension::BasicConstraints;
use openssl::x509::{X509, X509NameBuilder};

use crate::Failure;

/// What signs in a call of TLS.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signatures {
    /// ML-DSA-65 (FIPS 204), which is made to resist quantum computers.
    MlDsa65,
    /// ECDSA on P-256, as in most certificates of today. It does not resist.
    P256,
    /// Ed25519, which does not resist either.
    Ed25519,
}

const SEED_BYTES: usize = 32;
const DAYS: u32 = 2;
/// The name in every certificate. Each end knows the certificate of the other: nobody looks at it.
pub(crate) const NAME: &str = "comparison.example";
const ENDS: [&str; 2] = ["server", "client"];

/// Where the files of one end are.
pub(crate) struct Files {
    pub(crate) certificate: PathBuf,
    pub(crate) key: PathBuf,
}

impl Files {
    pub(crate) fn of_an_end(folder: &Path, end: &str, signatures: Signatures) -> Self {
        let kind = match signatures {
            Signatures::MlDsa65 => "mldsa",
            Signatures::P256 => "p256",
            Signatures::Ed25519 => "ed",
        };
        let file = |ending: &str| folder.join(format!("tls-{end}-{kind}.{ending}"));
        Self {
            certificate: file("pem"),
            key: file("key"),
        }
    }
}

/// Makes those of the server and of the client, of every kind, unless they are there.
pub(crate) fn make_in(folder: &Path) -> Result<(), Failure> {
    fs::create_dir_all(folder)?;
    for end in ENDS {
        for signatures in [Signatures::MlDsa65, Signatures::P256, Signatures::Ed25519] {
            let files = Files::of_an_end(folder, end, signatures);
            if files.certificate.exists() {
                continue;
            }
            let key = new_key(signatures)?;
            let certificate = certificate_of(&key, signatures)?;
            fs::write(&files.key, key.private_key_to_pem_pkcs8()?)?;
            fs::write(&files.certificate, certificate.to_pem()?)?;
        }
    }
    Ok(())
}

fn new_key(signatures: Signatures) -> Result<PKey<Private>, Failure> {
    let mut seed = [0; SEED_BYTES];
    getrandom::fill(&mut seed)?;
    Ok(match signatures {
        Signatures::MlDsa65 => PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed)?,
        Signatures::P256 => {
            let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            PKey::from_ec_key(EcKey::generate(&curve)?)?
        }
        Signatures::Ed25519 => PKey::private_key_from_raw_bytes(&seed, Id::ED25519)?,
    })
}

fn certificate_of(key: &PKey<Private>, signatures: Signatures) -> Result<X509, Failure> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", NAME)?;
    let name = name.build();
    let mut serial = [0; 8];
    getrandom::fill(&mut serial)?;
    let mut certificate = X509::builder()?;
    certificate.set_version(2)?; // that is version 3
    let number = BigNum::from_slice(&serial)?.to_asn1_integer()?;
    certificate.set_serial_number(&number)?;
    certificate.set_subject_name(&name)?;
    certificate.set_issuer_name(&name)?;
    certificate.set_pubkey(key)?;
    let (today, end) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(DAYS)?);
    certificate.set_not_before(&today)?;
    certificate.set_not_after(&end)?;
    certificate.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    let digest = match signatures {
        Signatures::MlDsa65 | Signatures::Ed25519 => MessageDigest::null(), // they sign the text itself
        Signatures::P256 => MessageDigest::sha256(),
    };
    certificate.sign(key, digest)?;
    Ok(certificate.build())
}
