// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! TLS 1.3 as rustls does it, over the code of AWS-LC. Each end knows the certificate of the other, as each end of a call
//! of ours knows the public key of the other, and checks its signature.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as provider, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, Error, HandshakeKind,
    ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use crate::keys::{self, Files, NAME, Signatures};
use crate::tunnel::{Tunnel, prepare};
use crate::{Connection, Failure, PLEASE_ANSWER, Side};

/// TLS 1.3 of rustls, with one choice of keys.
pub struct Rustls {
    choice: Choice,
    client: Arc<ClientConfig>,
    address: SocketAddr,
}

#[derive(Clone, Copy)]
struct Choice {
    name: &'static str,
    signatures: Signatures,
    has_ml_kem: bool,
    has_aes: bool,
    /// Comes back to its last session, with a new exchange (`psk_dhe_ke`): nobody signs then.
    comes_back: bool,
}

const RESISTS: Choice = Choice {
    name: "rustls, X25519MLKEM768 and ML-DSA-65, AES-256-GCM",
    signatures: Signatures::MlDsa65,
    has_ml_kem: true,
    has_aes: true,
    comes_back: false,
};
const RESISTS_WITH_CHACHA: Choice = Choice {
    name: "rustls, X25519MLKEM768 and ML-DSA-65, ChaCha20",
    has_aes: false,
    ..RESISTS
};
const COMES_BACK: Choice = Choice {
    name: "rustls, the same session again, with a new X25519MLKEM768",
    comes_back: true,
    ..RESISTS
};
/// What most sites have today: what is said resists, and who says it does not.
const ORDINARY_CERTIFICATES: Choice = Choice {
    name: "rustls, X25519MLKEM768 and P-256, AES-256-GCM (signatures that do not resist)",
    signatures: Signatures::P256,
    ..RESISTS
};
const DOES_NOT_RESIST: Choice = Choice {
    name: "rustls, X25519 and Ed25519, AES-256-GCM (does not resist)",
    signatures: Signatures::Ed25519,
    has_ml_kem: false,
    ..RESISTS
};

impl Rustls {
    /// A server and its client for each choice, with keys made in `folder`.
    ///
    /// # Errors
    ///
    /// A key was not made as it should, or no port is free.
    pub fn all(folder: &Path) -> Result<Vec<Self>, Failure> {
        keys::make_in(folder)?;
        [
            RESISTS,
            RESISTS_WITH_CHACHA,
            COMES_BACK,
            ORDINARY_CERTIFICATES,
            DOES_NOT_RESIST,
        ]
        .into_iter()
        .map(|choice| Self::start(folder, choice))
        .collect()
    }

    fn start(folder: &Path, choice: Choice) -> Result<Self, Failure> {
        let (provider, client_known) = (choice.provider(), known(folder, "client", choice)?);
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(client_known))
            .with_cert_resolver(Arc::new(certified(folder, "server", choice)?));
        server.send_tls13_tickets = usize::from(choice.comes_back);
        let server = Arc::new(server);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let server = Arc::clone(&server);
                thread::spawn(move || answer(server, stream));
            }
        });
        let side = Self {
            choice,
            client: Arc::new(client(folder, choice)?),
            address,
        };
        if choice.comes_back {
            // The session that the next ones come back to: its ticket comes with the first answer.
            let (mut first, _) = connect(&side.client, address)?;
            first.say(&[PLEASE_ANSWER])?;
            first.hear()?;
        }
        Ok(side)
    }

    /// One question from a program that has just started, with the keys that resist, from the files in `folder`.
    ///
    /// # Errors
    ///
    /// The server is not the one expected, or the line failed.
    pub fn one_question(folder: &Path, address: SocketAddr) -> Result<(), Failure> {
        let (mut connection, _) = connect(&Arc::new(client(folder, RESISTS)?), address)?;
        connection.say(b"question")?;
        connection.hear()?;
        Ok(())
    }
}

impl Choice {
    fn provider(self) -> Arc<CryptoProvider> {
        let exchange = if self.has_ml_kem {
            provider::kx_group::X25519MLKEM768
        } else {
            provider::kx_group::X25519
        };
        let cipher = if self.has_aes {
            provider::cipher_suite::TLS13_AES_256_GCM_SHA384
        } else {
            provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
        };
        Arc::new(CryptoProvider {
            cipher_suites: vec![cipher],
            kx_groups: vec![exchange],
            ..provider::default_provider()
        })
    }
}

fn client(folder: &Path, choice: Choice) -> Result<ClientConfig, Failure> {
    let mut client = ClientConfig::builder_with_provider(choice.provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(known(folder, "server", choice)?))
        .with_client_cert_resolver(Arc::new(certified(folder, "client", choice)?));
    if !choice.comes_back {
        client.resumption = Resumption::disabled();
    }
    Ok(client)
}

/// The connection, and whether it comes back to an earlier session.
fn connect(
    client: &Arc<ClientConfig>,
    address: SocketAddr,
) -> Result<(Tunnel<StreamOwned<ClientConnection, TcpStream>>, bool), Failure> {
    let stream = TcpStream::connect(address)?;
    prepare(&stream)?;
    let connection = ClientConnection::new(Arc::clone(client), ServerName::try_from(NAME)?)?;
    let mut stream = StreamOwned::new(connection, stream);
    // As the other sides do: whoever answers is known when this returns.
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    let has_come_back = stream.conn.handshake_kind() == Some(HandshakeKind::Resumed);
    Ok((Tunnel::new(stream), has_come_back))
}

/// A client that leaves is no failure of the server.
fn answer(server: Arc<ServerConfig>, stream: TcpStream) -> Result<(), Failure> {
    prepare(&stream)?;
    Tunnel::new(StreamOwned::new(ServerConnection::new(server)?, stream)).answers()
}

/// What an end shows of itself, and signs with.
fn certified(folder: &Path, end: &str, choice: Choice) -> Result<SingleCertAndKey, Failure> {
    let files = Files::of_an_end(folder, end, choice.signatures);
    let certificate =
        CertificateDer::from_pem_file(&files.certificate).map_err(|error| format!("{error:?}"))?;
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|error| format!("{error:?}"))?;
    let key = provider::sign::any_supported_type(&key)?;
    Ok(CertifiedKey::new(vec![certificate], key).into())
}

/// The one certificate that an end expects: what a public key in a file is for a call of ours.
#[derive(Debug)]
struct Known {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
    scheme: SignatureScheme,
}

fn known(folder: &Path, end: &str, choice: Choice) -> Result<Known, Failure> {
    let file = Files::of_an_end(folder, end, choice.signatures).certificate;
    Ok(Known {
        certificate: CertificateDer::from_pem_file(file).map_err(|error| format!("{error:?}"))?,
        provider: choice.provider(),
        scheme: match choice.signatures {
            Signatures::MlDsa65 => SignatureScheme::ML_DSA_65,
            Signatures::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            Signatures::Ed25519 => SignatureScheme::ED25519,
        },
    })
}

impl Known {
    fn check(&self, shown: &CertificateDer<'_>) -> Result<(), Error> {
        if *shown == self.certificate {
            Ok(())
        } else {
            Err(Error::General("another certificate".to_owned()))
        }
    }

    fn check_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if signed.scheme != self.scheme {
            return Err(Error::General("another kind of signature".to_owned()));
        }
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signed, algorithms)
    }
}

fn tls_1_2() -> Error {
    Error::General("TLS 1.3 alone".to_owned())
}

impl ServerCertVerifier for Known {
    fn verify_server_cert(
        &self,
        shown: &CertificateDer<'_>,
        _others: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(shown).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls_1_2())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
}

impl ClientCertVerifier for Known {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        shown: &CertificateDer<'_>,
        _others: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(shown).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls_1_2())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
}

impl Side for Rustls {
    fn name(&self) -> String {
        self.choice.name.to_owned()
    }

    fn address(&self) -> SocketAddr {
        self.address
    }

    fn open(&self, address: SocketAddr) -> Result<Box<dyn Connection>, Failure> {
        let (connection, has_come_back) = connect(&self.client, address)?;
        if has_come_back == self.choice.comes_back {
            Ok(Box::new(connection))
        } else {
            Err("this is not the kind of session that is measured".into())
        }
    }
}
