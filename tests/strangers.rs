// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The door of a server that everybody can call: strangers by hundreds, slow lines, and lines that say nothing.

mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
// `Child`, `Door`, `OwnKey` and `PeopleInFolder` serve the test of the last file alone, which is for Unix.
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_private_line::{
    BYTES_OF_AN_EXCHANGE, CallError, KnownPeer, MOST_BYTES, MOST_STRANGERS, serve,
};
#[cfg(unix)]
use bitcoin2050_private_line::{Door, OwnKey, PeopleInFolder};

use support::by_hand::{self, ANSWER, Calls};
use support::{HOUR, House, LONG_ENOUGH, PURPOSE, now, open_port, refusal};

/// Serves the house, and tells who was not let in.
fn tells_who_was_not_let_in(house: &House) -> (SocketAddr, Receiver<CallError>) {
    let (listener, address) = open_port();
    let (sender, refusals) = channel();
    let door = Arc::clone(&house.door);
    thread::spawn(move || {
        serve(
            &listener,
            &door,
            move |_, caller: Result<KnownPeer, CallError>| match caller {
                Ok(mut peer) => while peer.hear_any().is_ok() {},
                Err(error) => drop(sender.send(error)),
            },
        )
    });
    (address, refusals)
}

fn ana_is_answered(house: &House, address: SocketAddr) -> Duration {
    let ana = house.caller("ana");
    ana.prepare().unwrap();
    let asked = Instant::now();
    let mut server = ana.call(&address.to_string(), &house.server).unwrap();
    server.say("say", b"hello").unwrap();
    assert_eq!(server.hear("said").unwrap(), b"hello");
    asked.elapsed()
}

/// A thousand lines from her own address: some say nothing, some say anything, and some begin well and stop there.
#[test]
fn breaking_a_thousand_strangers_do_not_shut_the_door() {
    let house = House::new();
    let address = house.echoes();
    let hello = Calls::new(&house.secret_key("stranger"), PURPOSE, now() + HOUR).hello(3);
    let strangers = thread::spawn(move || {
        let mut lines = Vec::new();
        for number in 0..1_000 {
            let Ok(mut line) = TcpStream::connect(address) else {
                continue;
            };
            let said: &[u8] = match number % 4 {
                0 => b"",
                1 => b"GET / HTTP/1.1\r\n\r\n",
                2 => &hello,
                _ => by_hand::GREETING,
            };
            line.write_all(said).ok();
            // The first ones stay as long as they can: more of them than there are places. An ordinary terminal
            // gives 256 files to a program, and each line takes two of them here.
            if lines.len() < MOST_STRANGERS + 6 && number % 4 != 1 {
                lines.push(line);
            }
            thread::sleep(Duration::from_millis(3));
        }
        lines
    });
    thread::sleep(Duration::from_millis(500)); // every place is taken
    for _ in 0..5 {
        let waited = ana_is_answered(&house, address);
        assert!(waited < Duration::from_secs(8), "{waited:?}");
    }
    // They have stopped coming, and those who are there stay.
    let lines = strangers.join().unwrap();
    assert!(ana_is_answered(&house, address) < Duration::from_secs(8));
    assert!(lines.len() > MOST_STRANGERS);
}

/// Whoever leaves early, or says anything, is told apart from somebody who was refused.
#[test]
fn derived_the_server_knows_why_each_one_was_not_let_in() {
    let house = House::new();
    let (address, refusals) = tells_who_was_not_let_in(&house);
    let next = || refusals.recv_timeout(LONG_ENOUGH).unwrap();
    drop(TcpStream::connect(address).unwrap());
    assert_eq!(next(), CallError::GoneBeforeTheirName);

    TcpStream::connect(address)
        .unwrap()
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .unwrap();
    assert_eq!(next(), CallError::NotOurs);

    let mut leaves = TcpStream::connect(address).unwrap();
    leaves
        .write_all(&Calls::new(&house.secret_key("ana"), PURPOSE, now() + HOUR).hello(3))
        .unwrap();
    by_hand::read::<ANSWER>(&mut leaves);
    drop(leaves);
    assert_eq!(next(), CallError::GoneBeforeTheirName);

    assert_eq!(refusal(house.call(address, "stranger")), CallError::Refused);
    assert_eq!(
        next(),
        CallError::NotInTheList(house.person("stranger").key)
    );
}

/// Passes everything on, this many bytes a second each way, as a radio does.
fn slow_line_to(server: SocketAddr, bytes_a_second: usize) -> SocketAddr {
    changing_line_to(server, Arc::new(AtomicUsize::new(bytes_a_second))).0
}

/// How long nothing has come from the one who calls, at most, once it has begun to speak: what the line has seen, whatever this computer did meanwhile.
#[derive(Default)]
struct LongestSilence(Mutex<Duration>);

impl LongestSilence {
    fn sees(&self, silence: Duration) {
        let mut longest = self.0.lock().unwrap();
        *longest = longest.max(silence);
    }

    fn forgets(&self) {
        *self.0.lock().unwrap() = Duration::ZERO;
    }

    fn longest(&self) -> Duration {
        *self.0.lock().unwrap()
    }
}

/// The same, on a line that becomes faster or slower when somebody says so, and that tells its silences.
fn changing_line_to(
    server: SocketAddr,
    bytes_a_second: Arc<AtomicUsize>,
) -> (SocketAddr, Arc<LongestSilence>) {
    const PIECES_A_SECOND: usize = 10;
    const MOST_BYTES_OF_A_PIECE: usize = 10_000;
    let (listener, address) = open_port();
    let pass_on = |speed: Arc<AtomicUsize>,
                   mut source: TcpStream,
                   mut target: TcpStream,
                   silence: &LongestSilence| {
        let mut piece = [0; MOST_BYTES_OF_A_PIECE];
        loop {
            let most = speed.load(Ordering::Relaxed) / PIECES_A_SECOND;
            let room = &mut piece[..most.min(MOST_BYTES_OF_A_PIECE)];
            let waits = Instant::now();
            let came = source.read(room);
            silence.sees(waits.elapsed());
            let Ok(count @ 1..) = came else {
                break;
            };
            thread::sleep(
                Duration::from_secs(1) * u32::try_from(count).unwrap()
                    / u32::try_from(speed.load(Ordering::Relaxed)).unwrap(),
            );
            if target.write_all(&room[..count]).is_err() {
                break;
            }
        }
        target.shutdown(Shutdown::Write).ok();
    };
    let of_who_calls = Arc::<LongestSilence>::default();
    let silence = Arc::clone(&of_who_calls);
    thread::spawn(move || {
        let (caller, _) = listener.accept().unwrap();
        let server = TcpStream::connect(server).unwrap();
        let (to_caller, to_server) = (caller.try_clone().unwrap(), server.try_clone().unwrap());
        let back = Arc::clone(&bytes_a_second);
        thread::spawn(move || pass_on(back, server, to_caller, &LongestSilence::default()));
        pass_on(bytes_a_second, caller, to_server, &silence);
    });
    (address, of_who_calls)
}

/// Passes on what comes, so many bytes a second, and each of them half a trip after it left.
fn far_line_to(server: SocketAddr, bytes_a_second: u32, trip: Duration) -> SocketAddr {
    const PIECES_A_SECOND: u32 = 100;
    let (listener, address) = open_port();
    let pass_on = move |mut source: TcpStream, mut target: TcpStream| {
        let (leaves, arrives) = channel::<(Instant, Vec<u8>)>();
        let far_end = thread::spawn(move || {
            for (moment, bytes) in arrives {
                thread::sleep(moment.saturating_duration_since(Instant::now()));
                if target.write_all(&bytes).is_err() {
                    return;
                }
            }
            target.shutdown(Shutdown::Write).ok();
        });
        let mut piece = vec![0; usize::try_from(bytes_a_second / PIECES_A_SECOND).unwrap()];
        while let Ok(count @ 1..) = source.read(&mut piece) {
            thread::sleep(Duration::from_secs(1) * u32::try_from(count).unwrap() / bytes_a_second);
            if leaves
                .send((Instant::now() + trip / 2, piece[..count].to_vec()))
                .is_err()
            {
                break;
            }
        }
        drop(leaves);
        far_end.join().unwrap();
    };
    thread::spawn(move || {
        let (caller, _) = listener.accept().unwrap();
        let server = TcpStream::connect(server).unwrap();
        let (to_caller, to_server) = (caller.try_clone().unwrap(), server.try_clone().unwrap());
        thread::spawn(move || pass_on(server, to_caller));
        pass_on(caller, to_server);
    });
    address
}

/// The slowest line that is promised, that of a radio over a long distance.
#[test]
#[ignore = "it takes more than a minute: cargo test --test strangers -- --ignored"]
fn passing_a_line_of_300_bytes_a_second_carries_a_call() {
    let house = House::new();
    let address = slow_line_to(house.echoes(), 300);
    let waited = ana_is_answered(&house, address);
    let least = Duration::from_secs(u64::try_from(BYTES_OF_AN_EXCHANGE).unwrap() / 300);
    assert!(waited >= least, "{waited:?}");
}

/// The same, twenty times faster.
#[test]
fn passing_a_slow_line_carries_a_call() {
    let house = House::new();
    let waited = ana_is_answered(&house, slow_line_to(house.echoes(), 6_000));
    assert!(waited >= Duration::from_secs(3), "{waited:?}");
}

/// Each message takes twice as long as our patience, and the line never stops: we wait for it.
///
/// Between two programs of a loaded computer, a system may carry nothing at all for a second, and tries again after that. It is a silence for whoever is patient
/// for as long, and the line has seen it too. `src/hours_tests.rs` has the same talk on a line that never does that.
#[test]
fn passing_a_large_message_on_a_slow_line_is_waited_for_as_long_as_it_comes() {
    const PATIENCE: Duration = Duration::from_secs(1);
    const BYTES_A_SECOND: usize = MOST_BYTES / 2;
    const MESSAGE_COUNT: usize = 3;
    let house = House::new();
    let (address, caller) = house.answers_one();
    let speed = Arc::new(AtomicUsize::new(BYTES_A_SECOND));
    let (line, silence) = changing_line_to(address, speed);
    let mut server = house.call(line, "ana").unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    let message = vec![7; MOST_BYTES];
    let hears_it_all = thread::spawn(move || -> Result<(), CallError> {
        for _ in 0..MESSAGE_COUNT {
            let heard = ana.hear("photo")?;
            assert_eq!(heard.len(), MOST_BYTES);
        }
        Ok(())
    });
    server.set_patience(PATIENCE);
    silence.forgets();

    let asked = Instant::now();
    let said = (0..MESSAGE_COUNT).try_for_each(|_| server.say("photo", &message));

    assert!(asked.elapsed() > PATIENCE, "it had nothing to wait for");
    drop(server);
    let heard = hears_it_all.join().unwrap();
    if silence.longest() < PATIENCE * 9 / 10 {
        assert_eq!((said, heard), (Ok(()), Ok(())), "{:?}", silence.longest());
    }
}

/// Sends two photos on a line of this speed: she answers the first one, and the caller hangs up right after the second.
fn sends_two_photos(bytes_a_second: usize, photo_bytes: usize, patience: Option<Duration>) {
    let house = House::new();
    let (address, caller) = house.answers_one();
    let mut server = house
        .call(slow_line_to(address, bytes_a_second), "ana")
        .unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    let photo = vec![7; photo_bytes];
    let expected = photo.clone();
    let hears_them = thread::spawn(move || {
        assert!(ana.hear("photo").unwrap() == expected);
        ana.say("seen", b"").unwrap();
        assert!(ana.hear("photo").unwrap() == expected);
        assert_eq!(ana.hear_any(), Err(CallError::HungUp));
    });
    if let Some(patience) = patience {
        server.set_patience(patience);
    }

    server.say("photo", &photo).unwrap();
    server.hear("seen").unwrap();
    server.say("photo", &photo).unwrap();
    assert_eq!(server.hang_up(), Ok(()));

    hears_them.join().unwrap();
}

/// The system takes each photo at once, and the line carries it for twice our patience. The answer comes after that, and so
/// does the goodbye: neither is given up meanwhile.
#[test]
fn derived_the_answer_to_a_long_message_is_waited_for_while_it_crosses_the_line() {
    sends_two_photos(100_000, 400_000, Some(Duration::from_secs(2)));
}

/// The trip there and back takes two thirds of the patience, and each photo much longer than it. Everything comes, and so does the
/// goodbye: a question that came too late for its answer would look like a silence.
#[test]
fn passing_a_far_and_slow_line_is_not_taken_for_a_silence() {
    const TRIP: Duration = Duration::from_secs(1);
    const PHOTOS: usize = 2;
    let house = House::new();
    let photo = vec![7; 250_000];
    let talk = |both: bool| {
        let (address, caller) = house.answers_one();
        let mut server = house
            .call(far_line_to(address, 100_000, TRIP), "ana")
            .unwrap();
        let mut ana = caller.join().unwrap().unwrap();
        for peer in [&mut server, &mut ana] {
            peer.set_patience(TRIP * 3 / 2);
        }
        let photo_of_ana = photo.clone();
        let answers = thread::spawn(move || {
            for _ in 0..PHOTOS {
                if both {
                    ana.say("photo", &photo_of_ana).unwrap();
                }
                assert!(ana.hear("photo").unwrap() == photo_of_ana);
            }
            assert_eq!(ana.hear_any(), Err(CallError::HungUp));
        });
        for _ in 0..PHOTOS {
            server.say("photo", &photo).unwrap();
            if both {
                assert!(server.hear("photo").unwrap() == photo);
            }
        }
        assert_eq!(server.hang_up(), Ok(()));
        answers.join().unwrap();
    };
    thread::scope(|scope| {
        scope.spawn(|| talk(false));
        scope.spawn(|| talk(true));
    });
}

/// The line was fast for a photo. A while later it is slow, as a telephone that goes away, and nobody knows it yet: the next photo and the
/// goodbye are waited for all the same.
#[test]
fn passing_a_line_that_becomes_slow_during_the_call_is_not_taken_for_a_silence() {
    const PATIENCE: Duration = Duration::from_secs(1);
    /// How many times as long as a question took passes before the next one, on a fast line.
    const TIMES_BETWEEN_QUESTIONS: u32 = 100;
    let house = House::new();
    let (address, caller) = house.answers_one();
    let bytes_a_second = Arc::new(AtomicUsize::new(1_000_000_000));
    let (line, _) = changing_line_to(address, Arc::clone(&bytes_a_second));
    let mut server = house.call(line, "ana").unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    server.set_patience(PATIENCE);
    let hears = thread::spawn(move || {
        ana.hear("photo").unwrap();
        ana.hear("second photo").unwrap();
        assert_eq!(ana.hear_any(), Err(CallError::HungUp));
    });

    let says = Instant::now();
    server.say("photo", &vec![7; 300_000]).unwrap();
    thread::sleep(says.elapsed() * TIMES_BETWEEN_QUESTIONS);
    bytes_a_second.store(50_000, Ordering::Relaxed);
    server.say("second photo", &vec![7; 150_000]).unwrap();

    assert_eq!(server.hang_up(), Ok(()));
    hears.join().unwrap();
}

/// Both say a long word at once, with hardly any patience. The answers of each wait behind its own word, for longer than the other one
/// is patient: what comes meanwhile shows that nobody has left.
#[test]
fn inverse_two_long_words_that_cross_each_other_are_both_waited_for() {
    const PATIENCE: Duration = Duration::from_secs(1);
    let house = House::new();
    let (address, caller) = house.answers_one();
    let mut server = house.call(slow_line_to(address, 40_000), "ana").unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    for peer in [&mut server, &mut ana] {
        peer.set_patience(PATIENCE);
    }
    let film = vec![7; 120_000];
    let photo = vec![7; 200_000];
    thread::scope(|scope| {
        scope.spawn(|| {
            ana.say("film", &film).unwrap();
            assert!(ana.hear("photo").unwrap() == photo);
            assert_eq!(ana.hear_any(), Err(CallError::HungUp));
        });
        server.say("photo", &photo).unwrap();
        assert!(server.hear("film").unwrap() == film);
        assert_eq!(server.hang_up(), Ok(()));
    });
}

/// The one who answers has the first word, a long one, before the other end has said anything: when that one began to count, the
/// line itself has told.
#[test]
fn inverse_who_answers_may_say_a_lot_first_on_a_slow_line() {
    const FILM_BYTES: usize = 40_000;
    let house = House::new();
    let (address, caller) = house.answers_one();
    let mut server = house.call(slow_line_to(address, 6_000), "ana").unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    ana.set_patience(Duration::from_millis(1_500));
    let hears_it = thread::spawn(move || {
        assert_eq!(server.hear("film").unwrap().len(), FILM_BYTES);
        server.say("seen", b"").unwrap();
        assert_eq!(server.hear_any(), Err(CallError::HungUp));
    });

    ana.say("film", &vec![7; FILM_BYTES]).unwrap();
    ana.hear("seen").unwrap();
    assert_eq!(ana.hang_up(), Ok(()));

    hears_it.join().unwrap();
}

/// The slowest line that is promised, with the patience of every call, a minute: each photo takes two.
#[test]
#[ignore = "it takes five minutes: cargo test --test strangers -- --ignored"]
fn passing_a_line_of_300_bytes_a_second_carries_long_messages() {
    sends_two_photos(300, 36_000, None);
}

/// They say several words, and leave without a goodbye. Whoever comes to them a little later hears all of it, and learns at once
/// that the call was cut: nothing that we answer meanwhile makes their system throw away what they had said.
#[test]
fn neutral_what_was_said_before_they_left_is_heard() {
    const LATER: Duration = Duration::from_millis(300);
    let house = House::new();
    for (count, photo_bytes, late) in [
        (20, 1_000, LATER),
        (10, 20_000, Duration::ZERO),
        (10, 20_000, LATER),
        (4, 100_000, LATER),
        (2, 1_000_000, Duration::ZERO),
        (5, 1_000_000, LATER),
    ] {
        let (mut server, mut ana) = house.talk();
        let photo = vec![7; photo_bytes];
        let speaks = thread::spawn(move || {
            for _ in 0..count {
                server.say("photo", &photo).unwrap();
            }
        });
        thread::sleep(late);

        for number in 0..count {
            let heard = ana.hear("photo").map(|heard| heard.len());
            assert_eq!(heard, Ok(photo_bytes), "{number} of {count}");
        }

        let all_heard = Instant::now();
        assert_eq!(ana.hear_any(), Err(CallError::Cut));
        assert!(all_heard.elapsed() < Duration::from_secs(5));
        speaks.join().unwrap();
    }
}

/// The same on a slow line, where the last words need several times the patience to arrive: they arrive after the one who said
/// them has left.
#[test]
fn neutral_what_was_said_before_they_left_arrives_by_a_slow_line_too() {
    const PATIENCE: Duration = Duration::from_secs(2);
    let house = House::new();
    for (count, photo_bytes) in [(1, 300_000), (5, 60_000), (40, 5_000)] {
        let (address, caller) = house.answers_one();
        let mut server = house.call(slow_line_to(address, 100_000), "ana").unwrap();
        let mut ana = caller.join().unwrap().unwrap();
        server.set_patience(PATIENCE);
        let photo = vec![7; photo_bytes];
        let speaks = thread::spawn(move || {
            for _ in 0..count {
                server.say("photo", &photo).unwrap();
            }
        });

        for number in 0..count {
            let heard = ana.hear("photo").map(|heard| heard.len());
            assert_eq!(heard, Ok(photo_bytes), "{number} of {count}");
        }

        assert_eq!(ana.hear_any(), Err(CallError::Cut));
        speaks.join().unwrap();
    }
}

/// A program that a test starts and stops: this test again, with something in its environment.
fn this_program(test: &str, name: &str, value: &std::ffi::OsStr) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--nocapture"])
        .env(name, value);
    command.stdout(Stdio::null());
    command
}

/// The end of a program that a test has started, whatever happens to the test.
#[cfg(unix)]
struct Stopped(Child);

#[cfg(unix)]
impl Drop for Stopped {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// The system gives a program few files, and strangers take them all long before every place at the door is taken. One of
/// them is sent away for the one who comes.
#[cfg(unix)]
#[test]
fn breaking_strangers_who_take_the_last_file_do_not_shut_the_door() {
    const FOLDER: &str = "PRIVATE_LINE_TEST_FEW_FILES";
    let test = "breaking_strangers_who_take_the_last_file_do_not_shut_the_door";
    if let Some(folder) = std::env::var_os(FOLDER) {
        let folder = std::path::PathBuf::from(folder);
        let own_key = OwnKey::from_file(folder.join("server.secret")).unwrap();
        let people = PeopleInFolder::new(folder.join("people")).unwrap();
        let door = Arc::new(Door::new(PURPOSE, own_key, people).unwrap());
        let (listener, address) = open_port();
        std::fs::write(folder.join("address.part"), address.to_string()).unwrap();
        std::fs::rename(folder.join("address.part"), folder.join("address")).unwrap();
        serve(&listener, &door, |_, caller| {
            let Ok(mut peer) = caller else { return };
            while let Ok(heard) = peer.hear("say") {
                peer.say("said", &heard).ok();
            }
        })
        .unwrap();
        return;
    }
    let house = House::new();
    let in_a_shell = this_program(test, FOLDER, house.folder.as_os_str());
    let mut limited = Command::new("sh");
    limited.args(["-c", "ulimit -n 40; exec \"$0\" \"$@\""]);
    limited
        .arg(in_a_shell.get_program())
        .args(in_a_shell.get_args());
    limited.env(FOLDER, &house.folder).stdout(Stdio::null());
    let _server = Stopped(limited.spawn().unwrap());
    let address = std::iter::repeat_with(|| {
        thread::sleep(Duration::from_millis(20));
        std::fs::read_to_string(house.folder.join("address")).ok()
    });
    let address = address.take(500).flatten().next().unwrap().parse().unwrap();

    let strangers: Vec<_> = (0..60)
        .filter_map(|_| TcpStream::connect_timeout(&address, Duration::from_secs(1)).ok())
        .collect();
    assert!(strangers.len() > 40);
    assert!(ana_is_answered(&house, address) < Duration::from_secs(8));
}

/// A call takes 256 KiB of the stack for its keys, that it wipes. The documentation says what a thread needs.
#[test]
fn derived_a_call_fits_in_a_thread_of_the_size_that_is_written() {
    const STACK: &str = "PRIVATE_LINE_TEST_STACK_KIB";
    const WRITTEN_KIB: usize = 512;
    let test = "derived_a_call_fits_in_a_thread_of_the_size_that_is_written";
    if let Some(size) = std::env::var_os(STACK) {
        let size = size.to_str().unwrap().parse::<usize>().unwrap() * 1_024;
        let house = House::new();
        let address = house.echoes();
        let calls = thread::Builder::new().stack_size(size).spawn(move || {
            ana_is_answered(&house, address);
        });
        calls.unwrap().join().unwrap();
        return;
    }
    // In a program of its own: a stack that is too small stops all of it.
    let ended = this_program(test, STACK, WRITTEN_KIB.to_string().as_ref()).status();
    assert!(ended.unwrap().success());
    for file in ["README.md", "src/caller.rs", "src/door.rs"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let written = std::fs::read_to_string(path).unwrap();
        assert!(written.contains(&format!("{WRITTEN_KIB} KiB of stack")));
    }
}
