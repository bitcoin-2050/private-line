// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A line that is long: everything takes the same time to cross it, however much there is.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_private_line_comparison::Failure;

/// A port that passes everything on to `server`, each piece `one_way` later.
pub(crate) fn in_front_of(server: SocketAddr, one_way: Duration) -> Result<SocketAddr, Failure> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(server) = TcpStream::connect(server) else {
                return;
            };
            server.set_nodelay(true).ok();
            client.set_nodelay(true).ok();
            let (Ok(to_server), Ok(to_client)) = (server.try_clone(), client.try_clone()) else {
                return;
            };
            pass_on(client, to_server, one_way);
            pass_on(server, to_client, one_way);
        }
    });
    Ok(address)
}

fn pass_on(source: TcpStream, target: TcpStream, one_way: Duration) {
    let (sender, receiver) = channel();
    thread::spawn(move || take(source, &sender, one_way));
    thread::spawn(move || give(target, &receiver));
}

fn take(mut source: TcpStream, sender: &Sender<(Instant, Vec<u8>)>, one_way: Duration) {
    let mut piece = vec![0; 64 * 1024];
    while let Ok(count @ 1..) = source.read(&mut piece) {
        let bytes = piece.get(..count).unwrap_or_default().to_vec();
        if sender.send((Instant::now() + one_way, bytes)).is_err() {
            return;
        }
    }
}

fn give(mut target: TcpStream, receiver: &Receiver<(Instant, Vec<u8>)>) {
    for (arrives, bytes) in receiver {
        thread::sleep(arrives.saturating_duration_since(Instant::now()));
        if target.write_all(&bytes).is_err() {
            return;
        }
    }
    target.shutdown(Shutdown::Write).ok();
}
