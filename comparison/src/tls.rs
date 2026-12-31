// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! TLS 1.3 as OpenSSL does it. Both ends show a certificate and check that of the other.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;

use openssl::ssl::{
    Ssl, SslContext, SslFiletype, SslMethod, SslMode, SslStream, SslVerifyMode, SslVersion,
};

use crate::keys::{self, Files, Signatures};
use crate::tunnel::{Tunnel, prepare};
use crate::{Connection, Failure, Side};

/// TLS 1.3 of OpenSSL, with one choice of keys and cipher.
pub struct Tls {
    choice: Choice,
    client: SslContext,
    address: SocketAddr,
}

#[derive(Clone, Copy)]
struct Choice {
    name: &'static str,
    signatures: Signatures,
    exchange: &'static str,
    cipher: &'static str,
}

const RESISTS: Choice = Choice {
    name: "OpenSSL, X25519MLKEM768 and ML-DSA-65, AES-256-GCM",
    signatures: Signatures::MlDsa65,
    exchange: "X25519MLKEM768",
    cipher: "TLS_AES_256_GCM_SHA384",
};
const RESISTS_WITH_CHACHA: Choice = Choice {
    name: "OpenSSL, X25519MLKEM768 and ML-DSA-65, ChaCha20",
    cipher: "TLS_CHACHA20_POLY1305_SHA256",
    ..RESISTS
};
/// What most sites have today: what is said resists, and who says it does not.
const ORDINARY_CERTIFICATES: Choice = Choice {
    name: "OpenSSL, X25519MLKEM768 and P-256, AES-256-GCM (signatures that do not resist)",
    signatures: Signatures::P256,
    ..RESISTS
};
const DOES_NOT_RESIST: Choice = Choice {
    name: "OpenSSL, X25519 and Ed25519, AES-256-GCM (does not resist)",
    signatures: Signatures::Ed25519,
    exchange: "X25519",
    ..RESISTS
};

impl Tls {
    /// A server and its client for each choice, with keys made in `folder`.
    ///
    /// # Errors
    ///
    /// The library of the system does not have one of the algorithms, or no port is free.
    pub fn all(folder: &Path) -> Result<Vec<Self>, Failure> {
        keys::make_in(folder)?;
        [
            RESISTS,
            RESISTS_WITH_CHACHA,
            ORDINARY_CERTIFICATES,
            DOES_NOT_RESIST,
        ]
        .into_iter()
        .map(|choice| Self::start(folder, choice))
        .collect()
    }

    fn start(folder: &Path, choice: Choice) -> Result<Self, Failure> {
        let server = context(
            folder,
            choice,
            ["server", "client"],
            SslMethod::tls_server(),
        )?;
        let client = context(
            folder,
            choice,
            ["client", "server"],
            SslMethod::tls_client(),
        )?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let server = server.clone();
                thread::spawn(move || answer(&server, stream));
            }
        });
        Ok(Self {
            choice,
            client,
            address,
        })
    }

    /// One question from a program that has just started, with the keys that resist, from the files in `folder`.
    ///
    /// # Errors
    ///
    /// The server is not the one expected, or the line failed.
    pub fn one_question(folder: &Path, address: SocketAddr) -> Result<(), Failure> {
        let client = context(
            folder,
            RESISTS,
            ["client", "server"],
            SslMethod::tls_client(),
        )?;
        let mut connection = connect(&client, address)?;
        connection.say(b"question")?;
        connection.hear()?;
        Ok(())
    }
}

fn context(
    folder: &Path,
    choice: Choice,
    [who, other]: [&str; 2],
    side: SslMethod,
) -> Result<SslContext, Failure> {
    let files = |end| Files::of_an_end(folder, end, choice.signatures);
    let (ours, theirs): (Files, PathBuf) = (files(who), files(other).certificate);
    let mut context = SslContext::builder(side)?;
    context.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    context.set_ciphersuites(choice.cipher)?;
    context.set_groups_list(choice.exchange)?;
    context.set_private_key_file(ours.key, SslFiletype::PEM)?;
    context.set_certificate_file(ours.certificate, SslFiletype::PEM)?;
    context.set_ca_file(theirs)?;
    context.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    // To come back to an earlier session takes `unsafe` code here: rustls does it on its side of the comparison. So no
    // ticket is made for it.
    context.set_num_tickets(0)?;
    context.set_mode(SslMode::AUTO_RETRY);
    context.set_read_ahead(true); // several messages in one read, as in a call of ours
    Ok(context.build())
}

fn connect(
    client: &SslContext,
    address: SocketAddr,
) -> Result<Tunnel<SslStream<TcpStream>>, Failure> {
    let stream = TcpStream::connect(address)?;
    prepare(&stream)?;
    let connected = Ssl::new(client)?.connect(stream);
    Ok(Tunnel::new(connected.map_err(|error| error.to_string())?))
}

/// A client that leaves is no failure of the server.
fn answer(server: &SslContext, stream: TcpStream) -> Result<(), Failure> {
    prepare(&stream)?;
    let accepted = Ssl::new(server)?.accept(stream);
    Tunnel::new(accepted.map_err(|error| error.to_string())?).answers()
}

impl Side for Tls {
    fn name(&self) -> String {
        self.choice.name.to_owned()
    }

    fn address(&self) -> SocketAddr {
        self.address
    }

    fn open(&self, address: SocketAddr) -> Result<Box<dyn Connection>, Failure> {
        Ok(Box::new(connect(&self.client, address)?))
    }
}
