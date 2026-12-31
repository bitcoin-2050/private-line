// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Both sides of the comparison do the same work: the same bytes go there and come back, and each end refuses whoever
//! does not prove who they are.

use std::path::PathBuf;

use bitcoin2050_private_line_comparison::{Failure, Ours, PLEASE_ANSWER, Rustls, Side, Tls};

fn folder_of(test: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "private-line-same-work-{}-{test}",
        std::process::id()
    ))
}

fn all_sides(test: &str) -> Result<Vec<Box<dyn Side>>, Failure> {
    let mut sides: Vec<Box<dyn Side>> = Vec::new();
    for side in Ours::all(&folder_of(test))? {
        sides.push(Box::new(side));
    }
    for side in Tls::all(&folder_of(test))? {
        sides.push(Box::new(side));
    }
    for side in Rustls::all(&folder_of(test))? {
        sides.push(Box::new(side));
    }
    Ok(sides)
}

#[test]
fn passing_every_side_answers_the_question() {
    for side in all_sides("answers").unwrap() {
        for size in [1, 8, 200, 100_000, 1 << 20] {
            let message = vec![PLEASE_ANSWER; size];
            assert_eq!(
                side.ask(side.address(), &message).unwrap(),
                size,
                "{}",
                side.name()
            );
        }
    }
    std::fs::remove_dir_all(folder_of("answers")).unwrap();
}

/// What is measured in bytes a second is one way: the server takes a message that does not ask for an answer, and
/// says nothing.
#[test]
fn neutral_a_message_that_asks_for_nothing_is_not_answered() {
    for side in all_sides("one-way").unwrap() {
        let mut connection = side.open(side.address()).unwrap();
        for _ in 0..3 {
            connection.say(&[b'x'; 5_000]).unwrap();
        }
        connection.say(&[PLEASE_ANSWER; 7]).unwrap();
        assert_eq!(connection.hear().unwrap(), 7, "{}", side.name());
    }
    std::fs::remove_dir_all(folder_of("one-way")).unwrap();
}

/// A client of one side does not get an answer from the server of the other.
#[test]
fn breaking_each_side_refuses_the_other() {
    let sides = all_sides("refuses").unwrap();
    let (ours, tls) = (sides.first().unwrap(), sides.last().unwrap());
    assert!(
        ours.ask(tls.address(), b"q")
            .is_err_and(|error| !error.to_string().is_empty())
    );
    assert!(
        tls.ask(ours.address(), b"q")
            .is_err_and(|error| !error.to_string().is_empty())
    );
    std::fs::remove_dir_all(folder_of("refuses")).unwrap();
}

/// The same with a program that has just started, as it is measured: it finds its keys, asks, and hears.
#[test]
fn derived_a_program_that_starts_asks_the_same_question() {
    let folder = folder_of("starts");
    let ours = Ours::all(&folder).unwrap();
    Ours::one_question(&folder, ours[0].address()).unwrap();
    let (tls, rustls) = (Tls::all(&folder).unwrap(), Rustls::all(&folder).unwrap());
    Tls::one_question(&folder, tls[0].address()).unwrap();
    Rustls::one_question(&folder, rustls[0].address()).unwrap();
    std::fs::remove_dir_all(folder).unwrap();
}

/// Everything that a server says back is what it was told, whichever side began.
#[test]
fn inverse_a_connection_goes_on_after_an_answer() {
    for side in all_sides("goes-on").unwrap() {
        let mut connection = side.open(side.address()).unwrap();
        for size in 1..50 {
            connection.say(&vec![PLEASE_ANSWER; size]).unwrap();
            assert_eq!(connection.hear().unwrap(), size, "{}", side.name());
        }
    }
    std::fs::remove_dir_all(folder_of("goes-on")).unwrap();
}

/// Each end of TLS knows one certificate, as each end of a call of ours knows one key. Another one, of the same kind, is
/// refused by both libraries: what is measured checks what it should.
#[test]
fn breaking_the_certificate_of_somebody_else_is_refused() {
    let (folder, elsewhere) = (folder_of("certificate"), folder_of("certificate-else"));
    let (tls, rustls) = (Tls::all(&folder).unwrap(), Rustls::all(&folder).unwrap());
    let (other_tls, other_rustls) = (
        Tls::all(&elsewhere).unwrap(),
        Rustls::all(&elsewhere).unwrap(),
    );
    let (said_by_openssl, said_by_rustls) = ("certificate verify failed", "another certificate");
    for (side, other, reason) in [
        (
            &tls[0] as &dyn Side,
            &other_tls[0] as &dyn Side,
            said_by_openssl,
        ),
        (&rustls[0], &other_rustls[0], said_by_rustls),
        (&tls[0], &other_rustls[0], said_by_openssl),
        (&rustls[0], &other_tls[0], said_by_rustls),
    ] {
        assert!(side.ask(side.address(), b"q").is_ok(), "{}", side.name());
        let refusal = side.ask(other.address(), b"q").unwrap_err().to_string();
        assert!(refusal.contains(reason), "{}: {refusal}", side.name());
    }
    std::fs::remove_dir_all(folder).unwrap();
    std::fs::remove_dir_all(elsewhere).unwrap();
}

/// The two libraries speak the same language, ML-DSA included: none of them is measured without its signatures.
#[test]
fn inverse_openssl_and_rustls_understand_each_other() {
    let folder = folder_of("both");
    let (tls, rustls) = (Tls::all(&folder).unwrap(), Rustls::all(&folder).unwrap());
    assert_eq!(tls[0].ask(rustls[0].address(), b"question").unwrap(), 8);
    assert_eq!(rustls[0].ask(tls[0].address(), b"question").unwrap(), 8);
    std::fs::remove_dir_all(folder).unwrap();
}
