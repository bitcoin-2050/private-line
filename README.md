# bitcoin2050-private-line

[![tests](https://github.com/bitcoin-2050/private-line/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/private-line/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-private-line)](https://crates.io/crates/bitcoin2050-private-line) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-private-line)](https://docs.rs/bitcoin2050-private-line) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/private-line/blob/main/LICENSE)

![bitcoin2050-private-line opens an encrypted call between two programs: nobody else reads it, and each end knows who is at the other.](https://bitcoin2050.org/pictures/private-line/cover.svg)

A call between two programs of yours, over any network: nobody else reads it, nobody changes it without being seen, and each end knows who is at the other. It is made to resist quantum computers. Both ends have this crate and the public key of each other: for a site that anybody visits, take HTTPS.

```sh
cargo add bitcoin2050-private-line --features fast-signatures
```

Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use std::net::TcpListener;
use std::thread;

use bitcoin2050_private_line::{Caller, Door, OwnKey, new_key_files};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Once, on each computer: `till.secret` stays there, `till.public` is for the other end.
    let folder = std::env::temp_dir().join(format!("private-line-{}", std::process::id()));
    std::fs::create_dir(&folder)?;
    let warehouse = new_key_files(folder.join("warehouse"))?;
    let till = new_key_files(folder.join("till"))?;

    // The warehouse, which lets in the till and nobody else. Both ends give the same name, "stock v1".
    let door = Door::new("stock v1", OwnKey::from_file(folder.join("warehouse.secret"))?, vec![till])?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let answering = thread::spawn(move || {
        let mut till = door.let_in(listener.accept()?.0)?;
        println!("the warehouse hears: {}", String::from_utf8_lossy(&till.hear("how many")?));
        till.say("count", b"12")?;
        till.hang_up()
    });

    // The till, which speaks to the warehouse and to nobody else.
    let caller = Caller::new("stock v1", OwnKey::from_file(folder.join("till.secret"))?);
    let mut line = caller.call(&address, &warehouse)?;
    line.say("how many", b"lamps")?;
    println!("the till hears: {}", String::from_utf8_lossy(&line.hear("count")?));
    line.hang_up()?;
    answering.join().map_err(|_| "the warehouse stopped")??;
    std::fs::remove_dir_all(folder)?;
    Ok(())
}
```

It prints:

```text
the warehouse hears: lamps
the till hears: 12
```

The two ends are in one program here. For real, each has its half, on its own computer: [here is how](#on-two-computers). Without `--release`, a first run takes many seconds: [two lines](#while-you-write-your-program) cure that.

| You want to | Look at |
| --- | --- |
| put the two ends on two computers | [on two computers](#on-two-computers) |
| answer many callers at once | [many callers](#answer-many-callers) |
| choose who may come in, and shut somebody out | [the list](#who-may-come-in) |
| wait less or longer, and know that all was heard | [a line that is slow, dead or held](#a-line-that-is-slow-dead-or-held-by-somebody) |
| call over a Unix socket, a serial line or a tunnel | [a stream of your own](#over-a-stream-of-your-own) |
| keep the keys, or replace one that is lost | [the keys](#keys-and-where-they-are) |
| know what a listener or a thief gets | [who gets what](#who-gets-what) |
| know what stands against a quantum computer | [quantum computers](#quantum-computers) |
| compare it with TLS | [how fast](#how-fast) |
| know what it cannot do | [the limits](#limits) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/private-line/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

## How fast

Nobody signs during a call, each program does it once or twice a day. On ARM, a call opens, asks and hears its answer 3.4× faster than TLS 1.3 with OpenSSL, and 1.3× faster than with rustls, when they sign with keys that resist too; on x86-64, 2.9× and 1.1×. A session of TLS that comes back opens faster than a call, and so does rustls with ordinary certificates, which do not resist.

| | **This crate** | OpenSSL | rustls | rustls, the session comes back |
| --- | ---: | ---: | ---: | ---: |
| Open a call, ask, hear the answer | 0.33 ms | 1.13 ms | 0.44 ms | **0.21 ms** |
| The same, from a program that has just started | **4.0 ms** | 6.3 ms | 25 ms | |
| 1 GiB in messages of 64 KiB | 3,570 MB/s | 2,790 MB/s | **4,010 MB/s** | 3,920 MB/s |
| 1 GiB in messages of 1 MiB | 4,180 MB/s | 2,980 MB/s | **4,360 MB/s** | 4,090 MB/s |
| 200 bytes there and back | 13.2 µs | 14.2 µs | **11.3 µs** | **11.3 µs** |

TLS 1.3 has X25519MLKEM768, certificates of ML-DSA-65 on both sides and AES-256-GCM: OpenSSL 3.6.4, and rustls 0.23.48 over AWS-LC. Each end proves who it is, then they talk, over TCP on one computer with a 64-bit ARM processor. Measure it again with `cd comparison && cargo run --release`. Your program gets these times with `lto = "fat"` and `codegen-units = 1` in its `[profile.release]`.

The same on an x86-64 processor of 2013, that has instructions for AES and none for SHA-256, with OpenSSL 3.5.5:

| | **This crate** | OpenSSL | rustls | rustls, the session comes back |
| --- | ---: | ---: | ---: | ---: |
| Open a call, ask, hear the answer | 1.6 ms | 4.7 ms | 1.8 ms | **0.82 ms** |
| The same, from a program that has just started | **6.9 ms** | 12.9 ms | 50 ms | |
| 1 GiB in messages of 64 KiB | 1,380 MB/s | 1,300 MB/s | **1,620 MB/s** | 1,530 MB/s |
| 1 GiB in messages of 1 MiB | 1,440 MB/s | 1,030 MB/s | 1,440 MB/s | **1,530 MB/s** |
| 200 bytes there and back | 28 µs | 31 µs | 28 µs | **26 µs** |

- **What is not in the first line**: the signature that each end of a call makes once or twice a day, a tenth of a second. In TLS, each end signs at each connection, and that is in its time.
- **The first call of the day between two programs** also checks these two signatures, which takes a tenth of a millisecond, or nearly one on a processor without instructions for SHA-256. Each end remembers what it has checked, and the next calls do not check the same bytes again. TLS checks them at each connection.
- **A session of TLS that comes back** makes one exchange of keys and no signature: whoever holds its ticket is believed. A call makes three exchanges, because each end proves again that it has the keys that its owner signed for the day.
- **Ordinary certificates**, which a quantum computer would forge: with X25519 alone and Ed25519, rustls opens, asks and hears its answer in 0.20 ms, a little more than half the time of a call. It makes one exchange of keys. A call makes three, each of them with ML-KEM beside X25519.
- **Long messages**: AWS-LC has its ciphers in assembly, and this crate has them in Rust.
- **200 bytes**: the same, and one call to the system more: before each message, the line is told not to wait for ever, so that whoever stops reading never holds up the one who speaks.
- **Far away**, what counts is how many times the line is crossed. `call` waits until the other end has said that we are let in, then the question leaves: one trip there and back more than TLS. `call_and_say` sends the question with the call, and the answer comes as soon as with TLS:

  ```rust,no_run
  use bitcoin2050_private_line::{CallError, Caller, Person};

  fn ask(caller: &Caller, warehouse: &Person) -> Result<Vec<u8>, CallError> {
      let mut line = caller.call_and_say("203.0.113.7:7100", warehouse, "how many", b"lamps")?;
      line.hear("count")
  }
  ```

  When such a call fails, the question may have been heard all the same: a line that is cut, or somebody who changes what comes back, does not take it back. `error.may_have_been_heard()` says so. Ask it before you repeat an order that must not be obeyed twice.

- **A processor without instructions for AES** takes ChaCha20-Poly1305. There, OpenSSL carries 1.5× as many bytes a second as this crate, and rustls 1.7×: their ChaCha20 is in assembly too.
- **Once or twice a day**, a program signs: its keys last for a day, and it makes new ones when half of it has passed. With the feature `fast-signatures`, that is a tenth of a second, and five to seven times as long without it. The feature takes the instructions for SHA-256 of the processor, or AVX2 on an x86-64 one that has none, through `unsafe` code of `bitcoin2050-shrincs`, so you choose. This crate itself has no `unsafe` code.

## On two computers

![The warehouse and the till each have their own secret key, and the public key of the other.](https://bitcoin2050.org/pictures/private-line/two-computers.svg)

[`examples/stock.rs`](examples/stock.rs) is a whole program for a warehouse and its tills, with a command for each step. Install it on both computers:

```sh
cargo install bitcoin2050-private-line --example stock --features fast-signatures
```

Then type, in this order:

| On | Type | What it does |
| --- | --- | --- |
| the warehouse | `stock new-keys warehouse` | makes `warehouse.secret`, which stays there, and `warehouse.public`, to copy to the till |
| the till | `stock new-keys till` | the same: put `till.public` in a folder `may-call` of the warehouse |
| the warehouse | `stock warehouse 0.0.0.0:7100 warehouse.secret may-call` | waits for the calls of those who are in this folder |
| the till | `stock ask 203.0.113.7:7100 till.secret warehouse.public lamps` | asks, and prints `12`. `203.0.113.7` is the address of the warehouse |

`new-keys` shows eight groups of characters, to read to each other by telephone when the public file came by a way that you do not trust:

```text
till.secret stays here. till.public is for the other end: ff5f 740a ec8b 460a cdad 659a d72e c60c
```

Take `till.public` out of the folder, and the next call of the till is refused:

```text
the other end does not let us in: is our public key in its list, and are the two clocks right?
```

A message is a word, `how many` here, and bytes, up to one mebibyte. The name `stock v1` in the code is that of your program: both ends give the same, or they do not talk.

## Answer many callers

`serve` takes a thread for each call. This program has both ends too, and runs as it is. Its keys stay in the temporary folder, for the next run:

```rust
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use bitcoin2050_private_line::{Caller, Door, OwnKey, new_key_files, read_person, serve};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::temp_dir().join("private-line-first-example");
    std::fs::create_dir_all(&folder)?;

    // Once, on each computer: a secret key that stays there, and a public one for the other end.
    for name in ["warehouse", "till"] {
        if !folder.join(format!("{name}.public")).exists() {
            new_key_files(folder.join(name))?;
        }
    }

    // The warehouse: its key, and those who may call. "stock v1" is the name of the program, the same at both ends.
    let may_call = vec![read_person(folder.join("till.public"))?];
    let own_key = OwnKey::from_file(folder.join("warehouse.secret"))?;
    let door = Arc::new(Door::new("stock v1", own_key, may_call)?);
    let listener = TcpListener::bind("127.0.0.1:0")?; // 0.0.0.0:7100 for real
    let address = listener.local_addr()?.to_string();
    thread::spawn(move || {
        serve(&listener, &door, |address, till| {
            // A thread for each call. `till` is somebody of the list, or why they were not let in.
            let mut till = match till {
                Ok(till) => till,
                Err(reason) => return println!("{address}: {reason}"),
            };
            while let Ok(thing) = till.hear("how many") {
                let count: &[u8] = if thing == b"lamps" { b"12" } else { b"0" };
                if till.say("count", count).is_err() {
                    return;
                }
            }
        })
    });

    // The till.
    let caller = Caller::new("stock v1", OwnKey::from_file(folder.join("till.secret"))?);
    let warehouse = read_person(folder.join("warehouse.public"))?;
    let mut line = caller.call(&address, &warehouse)?;
    line.say("how many", b"lamps")?;
    assert_eq!(line.hear("count")?, b"12");
    line.hang_up()?; // Ok: the warehouse has heard everything
    Ok(())
}
```

## Who may come in

![Ana comes in because her public key is in the folder; a stranger does not.](https://bitcoin2050.org/pictures/private-line/door.svg)

`Door::new` takes the list of those who may call. A `Vec<Person>` is one. `PeopleInFolder` is a folder with a file for each person: add `ana.public` and Ana comes in, remove it and she does not. It is kept in memory, so ten thousand people are no trouble for it. Or give a function, and keep the list where you like:

```rust
use bitcoin2050_private_line::{CallError, Door, OwnKey, Person, PublicKey};

fn open(own_key: OwnKey) -> Result<Door, CallError> {
    let in_my_database = |key: &PublicKey| -> std::io::Result<Option<Person>> {
        // An error here says that nobody knows: the caller is not refused, and calls again.
        Ok(None)
    };
    Door::new("stock v1", own_key, in_my_database)
}
```

`serve` has 256 calls open at once: 256 people with one call each, or fewer who have several. One person may have 64 of them, so nobody takes all the places alone. Who finds none is not lost: `call` tries again by itself for some seconds. At the door, there are places for 64 strangers who have not said who they are. Whoever says nothing gives theirs up when somebody needs it, a crowd from one network pushes out its own, and when all of them come from different networks one is drawn by lot. `Server` changes these numbers, and stops:

```rust,no_run
use std::net::TcpListener;
use std::sync::Arc;

use bitcoin2050_private_line::{Door, Server};

fn run(door: Door, listener: &TcpListener) -> std::io::Result<()> {
    let server = Server::new(Arc::new(door)).most_calls(1_000).most_calls_of_one(4).most_strangers(256);
    let stop = server.stop_handle(); // give it to the thread that decides: `stop.stop()`
    server.run(listener, |address, caller| { /* as with `serve` */ })
}
```

A call that lasts for hours can ask `door.still_lets_in(line.person())` now and then.

A public key came by mail, and somebody may have changed it on the way? Read its `fingerprint` to each other by telephone. One letter that changed by accident makes another key too: nothing in the file shows it, and the call fails.

## Over a stream of your own

`call` and `serve` open TCP connections. With `call_on` and `let_in_on`, the line is yours, whatever reads and writes: a Unix socket, a serial line, a tunnel, a proxy. Give it a timeout first, as `set_read_timeout` does for a socket, or somebody who says nothing keeps you. On Windows, a `TcpStream` whose timeout ends a read may lose what comes at that moment, and the call with it: take the `TimedTcpStream` of `bitcoin2050-timed-stream` in its place.

```rust
use std::io::{Read, Write};

use bitcoin2050_private_line::{CallError, Caller, Door, Person};

/// The side that calls.
fn greet(line: impl Read + Write, caller: &Caller, server: &Person) -> Result<Vec<u8>, CallError> {
    let mut line = caller.call_on(line, server)?;
    line.say("my name is", b"Ana")?;
    line.hear("hello")
}

/// The side that is called.
fn answer(line: impl Read + Write, door: &Door) -> Result<(), CallError> {
    let mut line = door.let_in_on(line)?;
    let name = line.hear("my name is")?;
    line.say("hello", &name)
}
```

## A line that is slow, dead, or held by somebody

| You want to | Do |
| --- | --- |
| know that the other program heard everything | `hang_up` gives `Ok` |
| know what the other end answers before you leave | `hear` its answer, then `hang_up` |
| wait less, or longer, for a silent line | `set_patience`: it is a minute otherwise |
| wait for a word for a time that you choose, then do something else | `hear_within` |
| work for longer than half of the patience before you answer | call `still_here` in the middle of it |
| have a call begin within two seconds, or not at all | `within`, and `prepare` when the program starts |
| not obey an order that comes too late | look at `said_ago` first |
| call again after an error, with an order that must not be obeyed twice | look at `error.may_have_been_heard()` first |

What stands behind each line:

- **A slow line works.** A call puts 18,853 bytes on the line, both ways together, and 30 more before its first word. At 300 bytes a second, as over a radio, it opens in a little more than a minute.
- **A long message on a slow line is waited for.** It leaves there behind a question: how much has come? The other end says it in 38 bytes, at once, then four times in your patience for as long as something comes, and when its program takes a word. So `say`, the `hear` of the answer and `hang_up` wait for as long as it comes, with a minute of patience and at 300 bytes a second too, when the program at the other end hears. A shorter patience needs a line that is as much faster. The program at the other end may work for a while before each word: its line tells yours each time that it has heard one, and the wait begins again. One single work of about half of your patience, or more, says nothing, and `hang_up` may give `CallError::Silence` then, though all of it arrives: call `still_here` in the middle of it. The first long message of a call shows how fast the line is: after it, a fast one is asked about from time to time only, as it may become slow. That takes a hundredth of the time at most.
- **Four million bytes wait for your program.** What the other end says while you speak is kept until you `hear` it, up to there. Then your line reads nothing more, and `say` waits for no answer: it would come behind these words. When each end has more than that to say, `hear` something between two `say`: otherwise the two systems fill up as well, and `say` gives `CallError::Silence`. A program that works before each word keeps its line in reach: once more than three million bytes of yours may wait there, `say` comes back when it has heard about half of them, when it has heard none for a patience and a quarter, or after eight patiences. One that hears as fast as the line carries is asked about it for a hundredth of the time only.
- **What was said arrives after the program has left**, on a slow line too, with a goodbye or without one: nothing is written to whoever does not wait for it, which would cut the line. So a peer that you let go without a goodbye stays for what may be on its way to it: two trips there and back, most often, and longer when your line has asked something of a program at work. Let it go before your program ends. When the other end is still talking, `hang_up`, or `hear` it first: what it says to a program that has left cuts the line. Only `hang_up` tells that it was heard.
- **A dead one is known.** After a minute without a byte, `hear` gives `CallError::Silence`. It takes a quarter of a minute more when the other end had not heard all of your words yet: your line has asked for a sign of it, and listens for the answer. You may call `hear` again: what had begun to come is kept. Whether the other end heard your last words, a silence does not say. `set_patience` changes the minute.
- **Somebody whom you know cannot keep you.** Whatever their line says, one `hang_up` ends after eight patiences in all, and so does a peer that you let go: that is eight minutes, unless you change the patience. Within that, `hang_up` waits twice, for what is on its way, then for their goodbye. Each wait lasts for a patience and a quarter, and the time that your last bytes need to come, a patience at most. One second more is given for each 300 bytes of yours when they say for the first time that these have come, and the same patience and a quarter when they have heard one more of your words. Nothing else gives time, and nothing gives it twice. A program that is honest, and has more than eight patiences of work in front of it, loses nothing: `hang_up` gives `CallError::NotAllHeard` with the number of messages that it had not heard yet, and it hears them later. To know that it did, `hear` its answer before you hang up. `say` waits for a program that hears slowly for eight patiences at most too, then goes on. It counts the bytes that they send, for they may hold the line, and your line keeps four million of them at most. `hear` waits for the word that is coming, and for as long as they say `still_here`: `hear_within` waits for the time that you give, whatever they do.
- **A call may have a time to begin**, for somebody who waits in front of a door. Sign before the first call, with `prepare`:

  ```rust,no_run
  use std::time::Duration;

  use bitcoin2050_private_line::{CallError, Caller, KnownPeer, OwnKey, Person};

  fn ring(own_key: OwnKey, warehouse: &Person) -> Result<KnownPeer, CallError> {
      let caller = Caller::new("stock v1", own_key).within(Duration::from_secs(2));
      caller.prepare()?; // once, when the program starts: it signs the keys of the day
      caller.call("203.0.113.7:7100", warehouse)
  }
  ```

  The search of the address counts in this time, and so does the signature when nobody called `prepare`. If the signature takes all of it, the error is `CallError::KeysNotReady`, and nobody was called.
- **A long work says so.** Whoever needs ten minutes to answer calls `still_here` now and then. The other end goes on waiting, and a minute of patience is enough for it.
- **An order that comes late shows its age.** Somebody who holds the line can keep a message back and let it go later. `said_ago` says how long ago it was said, at most, even when the computer that hears it has slept meanwhile. The two clocks need not agree.
- **The end of a call is told apart from a cut.** `hang_up` waits until the other end has said goodbye too, and each goodbye tells how many messages were heard before it. `Ok` means that the other program has heard everything, and `CallError::NotAllHeard` that it hung up before that, or is still far from it after eight patiences. When it had said no meanwhile, you have its words instead, `CallError::Declined`. A line that ends otherwise gives `CallError::Cut`, on both sides. One case is excused: whoever has said nothing but no, with `decline`, is not told when the other end leaves without a word.

## Quantum computers

![The secret of a call is mixed from ML-KEM-768 and X25519: both must be broken to open it.](https://bitcoin2050.org/pictures/private-line/quantum.svg)

The secret of each call comes out of ML-KEM-768 (FIPS 203), the standard of NIST for this, mixed with X25519. To open a call that was recorded, somebody must break both, or take the secrets from one of the two computers during the call. A quantum computer large enough would break X25519. Nobody knows today how it would break ML-KEM. The keys of the day are signed with SHRINCS (BIP 363, still a draft). These signatures rest on SHA-256 alone, and nobody knows how a quantum computer would forge one.

## Who gets what

| Somebody | What they get |
| --- | --- |
| listens, or records everything | nothing of what is said, nor who calls. [They still see this](#seen-by-whoever-listens) |
| stands in the middle, changes, repeats or cuts | the call ends, and both ends know that it was cut |
| breaks X25519 with a quantum computer, one day | the same: ML-KEM still stands in front of them |
| breaks ML-KEM, one day | the same: X25519 still stands in front of them |
| breaks both, one day | what was said in the calls that they recorded, and the place of either end |
| steals the keys of the day of one end, or of both | their place until these keys end by the clock of the other end: a day, and as much more as this clock is late. No call that was recorded opens. With those of a caller, they find which calls of that day were theirs |
| steals the secret key of one end | the place of that end, until you replace the key. Not the place of others in front of it |
| shows the public key of somebody else, or the signed keys of their day | nothing, not even whether that person is in the list |
| plays a whole call again | nothing |
| takes the keys of a call from the memory | the rest of this call, and the last 1,024 messages of each end at most |

Keys are wiped from the memory when they have served, and so is the stack under them. The secret key is read from its file to sign, and wiped right after.

### Seen by whoever listens

- That this is a call of this protocol, between which two addresses, when, how many bytes each message has, and whether each processor has instructions for AES.
- That a line is slow, or that a lot is said on it at once: it leaves in two pieces then, and the end that hears answers with short messages. So they see whether the program at that end hears or is at work, and how long the one who speaks is patient: the answers come four times in this patience, and when the program takes a word. The same is seen when a program waits for one that is at work, or hangs up.
- Whether the caller was refused: the line ends there.
- That two addresses are the same server: it shows the same keys to everybody all day, and to a stranger who asks. When these keys end, too: they were signed 23 to 24 hours before.
- For whoever has the public key of the server, that this is the one. They can also check a name of a program that they think of: put nothing private in it.
- When a program calls more than 256 times in a day, or is started many times, that some of these calls have the same caller, not which one.

## Keys, and where they are

- `new_key_files` makes `ana.secret`, that its owner alone can read, and `ana.public`. It never writes over a key. Is the power cut in the middle? Ask it again: it goes on from what is there. A file `ana.unfinished-…secret` that a stopped program leaves is no key in use, and goes away by itself once it is an hour old, the next time that `ana.secret` signs. A key is lost or stolen: make another one with another name, give the new public file to the other ends, and remove the old one there.
- On macOS and Windows, a folder can open to others everything that is made in it. No secret is written there, and a key that others can read does not sign. A folder in your home is yours alone. For `C:\stock`, say it once in a Command Prompt, before the keys: `icacls C:\stock /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "SYSTEM:(OI)(CI)F"`. On macOS, `chmod -N` takes such a right away.
- A program that calls keeps its keys of the day beside its secret key, in `ana.day-….secret`: a program that runs for one call does not sign each time. Keep this file out of your copies: whoever has it calls in your place that day, and finds which calls of that day were yours. The files of past days go away when the key signs again. When no program uses the key any more, remove them with it. A damaged one is made again.
- The clocks of the two computers must agree within ten hours.
- `OwnKey::in_memory` takes a key that you keep yourself, and nothing is written anywhere.

## While you write your program

Without `--release`, the libraries are compiled without optimisation, and the keys and the signatures of a first run take many seconds. Two lines in your `Cargo.toml` give them back their speed while you write your program:

```toml
[profile.dev.package."*"]
opt-level = 3
```

## How it works

Nobody signs during a call. Each end proves who it is because it opens a secret that only it can open: the idea is that of KEMTLS (2020) and PQNoise (2022). The keys that open them last for a day and are signed once, with SHRINCS.

```text
the one who calls                                     the one who answers

greeting, keys for this call              ------->
                                          <-------    a secret for these keys, new keys, keys of the day, signed
a secret for the new keys, another one
for the keys of the day, and, sealed:
who calls, and the proof                  ------->
the first word, with `call_and_say`       ------->
                                          <-------    sealed: welcome, or refused
```

The six secrets of a call, three of ML-KEM and three of X25519, are hashed together with all that was said. The keys come out of this hash, so one bit that somebody changes on the way, that of the choice of the cipher too, and nothing opens any more. Then each message is sealed with AES-256-GCM, or ChaCha20-Poly1305, under a number that is used once. The whole of it, message by message, is at the top of [`src/exchange.rs`](src/exchange.rs): it reads in ten minutes.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play attack-a-call` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| attack your own call | [attack-a-call](https://bitcoin2050.org/cookbook/private-line/attack-a-call/) |
| talk in private | [private-chat](https://bitcoin2050.org/cookbook/private-line/private-chat/) |
| let two programs of yours talk, and nobody else | [private-line](https://bitcoin2050.org/cookbook/private-line/private-line/) |
| send a file, encrypted | [send-file](https://bitcoin2050.org/cookbook/private-line/send-file/) |

It is also in [remote-switch](https://bitcoin2050.org/cookbook/together/remote-switch/), [weather-stations](https://bitcoin2050.org/cookbook/together/weather-stations/), [branch-ledger](https://bitcoin2050.org/cookbook/trades/branch-ledger/), [meter-readings](https://bitcoin2050.org/cookbook/trades/meter-readings/), [night-alerts](https://bitcoin2050.org/cookbook/trades/night-alerts/), [night-sync](https://bitcoin2050.org/cookbook/trades/night-sync/) and others. [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/private-line
cd private-line
```

| Command | What it does |
| --- | --- |
| `cargo test --all-features` | every test but the slow ones, in half a minute |
| `cargo test --all-features --test strangers -- --ignored` | a call and two photos at 300 bytes a second, in six minutes |
| `cargo test --all-features --test talks -- --ignored` | four hundred talks at random, over lines of all speeds, in five minutes |
| `python3 tests/second_calculation.py` | opens the same call in another language |
| `(cd comparison && cargo run --release)` | the measures, against OpenSSL 3.5 or later, and rustls |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . stranger_bytes)` | tries bytes of its own for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust |

What the tests look at:

- One bit changed at each of the 18,853 places of the exchange, each message cut, repeated or taken from another call: nobody comes in, and the end that sees it says what it saw.
- The exchange written a second time from its description, for each side, and a third time in Python with nothing in common: they find the same keys and open the same messages.
- Each of the six secrets taken away in turn, thieves with every key that can be stolen, a server that passes a call on to another one, points of the curve chosen to give the secret away, another cipher.
- On Linux, the whole memory of the program is searched after a call for each of its secrets, and for the secret keys.
- A flood of callers from 64 addresses, from one subscriber of IPv6 and from everywhere, a thousand strangers at the door, a system that has no file left, a program stopped at any moment while it makes its keys.
- AES-256-GCM and ChaCha20-Poly1305 against the vectors of their standards.

To read the code, start with `src/exchange.rs`, then `src/call_keys.rs` and `src/line.rs`.

## Limits

- ML-KEM comes from the crate `ml-kem`, held at version 0.3.8. It is young: that is why X25519 stands beside it.
- If somebody forged the signatures of SHRINCS one day, they could take a place from then on, and would not open the calls of before.
- A word has 255 bytes at most, and a message one mebibyte: cut what is larger in pieces.
- When somebody sets the clock of a computer forward during a call, by more than half of your patience, its line no longer says how much has come: a long message on a slow line then waits for all of your patience, and `hang_up` may give `CallError::Silence` though all of it was heard.
- It waits on the stream, in a thread for each call, with 512 KiB of stack at least: those that Rust makes have two mebibytes. There is no version for `async`.
- A call belongs to one thread, which listens and speaks in turn: `hear_within` gives it back after the time that you choose.
- `cargo add` shows a feature `test-support`: it is for tests, and not for programs.
- Keys that the system wrote to its swap file, or in an image of the memory, are out of its reach.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code. Two libraries under it, `curve25519-dalek` and `subtle`, have the BSD 3-clause license: a program that you give away keeps their notices too.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
