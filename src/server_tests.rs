// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A house where few can come in at once, and a server that stops.

use std::cell::Cell;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    AtTheDoor, FAILURES_OF_A_BROKEN_LISTENER, KnownPeer, PAUSE_AFTER_A_FAILURE, Person, Refusals,
    Server, Stop, Usher, WaitingRoom, after_a_failure, from_here, serve,
};
use crate::caller::Caller;
use crate::door::Door;
use crate::error::CallError;
use crate::files::{new_key_files, read_person};
use crate::own_key::OwnKey;

/// Whoever finds no place tries again for as long.
const TIME_TO_BE_REFUSED: Duration = Duration::from_millis(1_500);
/// How many times somebody calls who is told that there is no place, each time for some seconds.
const MOST_CALLS_OF_A_TILL: usize = 10;

struct House {
    folder: PathBuf,
}

impl House {
    fn new(test: &str) -> Self {
        let folder =
            std::env::temp_dir().join(format!("private-line-{}-{test}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        new_key_files(folder.join("server")).unwrap();
        Self { folder }
    }
}

impl Drop for House {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.folder).ok();
    }
}

impl House {
    /// Serves in a house with few places, and says back what it hears. Gives its address.
    fn serves_in(&self, calls: usize, strangers: usize) -> String {
        let ana = new_key_files(self.folder.join("ana")).unwrap();
        let own_key = OwnKey::from_file(self.folder.join("server.secret")).unwrap();
        let door = Arc::new(Door::new("tests", own_key, vec![ana]).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = Server::new(door)
            .most_calls(calls)
            .most_calls_of_one(calls)
            .most_strangers(strangers);
        thread::spawn(move || {
            server.run(&listener, |_, caller| {
                let Ok(mut peer) = caller else { return };
                while let Ok(heard) = peer.hear("say") {
                    peer.say("said", &heard).ok();
                }
            })
        });
        address
    }

    fn ana(&self) -> Caller {
        let caller = Caller::new(
            "tests",
            OwnKey::from_file(self.folder.join("ana.secret")).unwrap(),
        );
        caller.prepare().unwrap();
        caller
    }

    fn server(&self) -> Person {
        read_person(self.folder.join("server.public")).unwrap()
    }
}

/// The house is full of people who talk. One more finds the door shut, and comes in when somebody leaves.
#[test]
fn neutral_a_house_that_is_full_takes_the_next_one_when_somebody_leaves() {
    let house = House::new("door-full");
    let address = house.serves_in(3, 2);
    let (ana, server) = (house.ana(), house.server());
    let mut inside: Vec<KnownPeer> = (0..3)
        .map(|_| ana.call(&address, &server).unwrap())
        .collect();
    let hurried = house.ana().within(Duration::from_millis(400));
    let refused = hurried.call(&address, &server).err();
    assert_eq!(refused, Some(CallError::HungUpAtTheDoor));
    inside.pop().unwrap().hang_up().unwrap();
    assert!(ana.call(&address, &server).is_ok());
    // Those who are inside were never troubled.
    for peer in &mut inside {
        peer.say("say", b"still there").unwrap();
        assert_eq!(peer.hear("said").unwrap(), b"still there");
    }
}

/// While the house is full, nobody is listened to at the door: a line is cut at once, before its first word.
#[test]
fn breaking_a_house_that_is_full_listens_to_nobody() {
    use std::io::Read;
    let house = House::new("door-deaf");
    let address = house.serves_in(1, 8);
    let _inside = house.ana().call(&address, &house.server()).unwrap();
    let mut line = TcpStream::connect(address).unwrap();
    line.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let end = line.read(&mut [0; 1]).map_err(|error| error.kind());
    assert!(
        matches!(end, Ok(0) | Err(ErrorKind::ConnectionReset)),
        "{end:?}"
    );
}

/// Each limit leaves the two others as they are, and none of them is zero.
#[test]
fn neutral_a_limit_changes_no_other_one() {
    let house = House::new("server-limits");
    let limits = |server: &Server| {
        let places = &server.house;
        [places.places, places.most_of_one, server.most_strangers]
    };
    let server = Server::new(house.door_for(Vec::new()));
    let [_, of_one, strangers] = limits(&server);
    let server = server.most_calls(7);
    assert_eq!(limits(&server), [7, of_one, strangers]);
    let server = server.most_calls_of_one(5);
    assert_eq!(limits(&server), [7, 5, strangers]);
    let server = server.most_strangers(3);
    assert_eq!(limits(&server), [7, 5, 3]);
    let server = server.most_calls(0).most_calls_of_one(0).most_strangers(0);
    assert_eq!(limits(&server), [1, 1, 1]);
}

/// Many more tills than there are places call at the same second, from behind one box. All of them are answered. A till that has tried for some seconds is told
/// that there is no place, on a computer that has too much to do: it calls again, a few times.
#[test]
fn passing_a_whole_shop_calls_at_once() {
    let house = House::new("door-shop");
    let address = house.serves_in(100, 8);
    let (ana, server) = (house.ana(), house.server());
    thread::scope(|scope| {
        let calls = [(); 40].map(|()| {
            scope.spawn(|| {
                let calls = || {
                    let mut peer = ana.call_and_say(&address, &server, "say", b"hello")?;
                    peer.hear("said")
                };
                let mut answers = std::iter::repeat_with(calls).take(MOST_CALLS_OF_A_TILL);
                let has_a_place =
                    |answer: &Result<_, _>| *answer != Err(CallError::HungUpAtTheDoor);
                answers.find(has_a_place)
            })
        });
        for call in calls {
            assert_eq!(call.join().unwrap(), Some(Ok(b"hello".to_vec())));
        }
    });
}

/// What `work` is told of those who are not let in.
fn tells(server: &Server, listener: TcpListener) -> std::sync::mpsc::Receiver<CallError> {
    let (sender, refusals) = channel();
    let server = server.clone();
    thread::spawn(move || {
        server.run(&listener, move |_, caller| match caller {
            Ok(mut peer) => while peer.hear_any().is_ok() {},
            Err(reason) => drop(sender.send(reason)),
        })
    });
    refusals
}

fn port() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

impl House {
    fn door_for(&self, people: Vec<Person>) -> Arc<Door> {
        let own_key = OwnKey::from_file(self.folder.join("server.secret")).unwrap();
        Arc::new(Door::new("tests", own_key, people).unwrap())
    }

    fn caller(&self, name: &str) -> Caller {
        let own_key = OwnKey::from_file(self.folder.join(format!("{name}.secret"))).unwrap();
        let caller = Caller::new("tests", own_key);
        caller.prepare().unwrap();
        caller
    }
}

/// Ana, or somebody who has stolen her keys of the day, opens as many calls as she can and keeps them. Ben comes in all
/// the same, and the server is told of whom there are too many.
#[test]
fn breaking_one_person_does_not_take_every_place_of_the_house() {
    let house = House::new("server-one-person");
    let [ana, ben] = ["ana", "ben"].map(|name| new_key_files(house.folder.join(name)).unwrap());
    let server = Server::new(house.door_for(vec![ana.clone(), ben]))
        .most_calls(6)
        .most_calls_of_one(4);
    let (listener, address) = port();
    let refusals = tells(&server, listener);
    let (hers, warehouse) = (house.caller("ana"), house.server());
    let mut inside: Vec<KnownPeer> = (0..4)
        .map(|_| hers.call(&address, &warehouse).unwrap())
        .collect();
    let hurried = hers.clone().within(TIME_TO_BE_REFUSED);
    assert_eq!(
        hurried.call(&address, &warehouse).err(),
        Some(CallError::HungUpAtTheDoor)
    );
    assert_eq!(refusals.recv().unwrap(), CallError::NoPlaceFor(ana.key));
    let of_ben = house.caller("ben").call(&address, &warehouse).unwrap();
    assert_eq!(server.calls_open(), 5);
    // One of hers ends: she has a place again.
    inside.pop().unwrap().hang_up().unwrap();
    inside.push(hers.call(&address, &warehouse).unwrap());
    drop((inside, of_ben));
    let started = Instant::now();
    while server.calls_open() > 0 {
        assert!(started.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(5));
    }
}

/// Lines by hundreds that say nothing, and a program that takes its time to write why they were refused. It runs in a
/// few threads, the door stays open, and none of those who were refused is forgotten.
#[test]
fn breaking_the_calls_that_are_refused_have_a_limit_too() {
    const PLACES: usize = 4;
    let house = House::new("server-refusals");
    let ana = new_key_files(house.folder.join("ana")).unwrap();
    let server = Server::new(house.door_for(vec![ana])).most_strangers(PLACES);
    let (listener, address) = port();
    let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let is_written = Arc::new(Mutex::new(()));
    let others = Arc::new(Mutex::new(0));
    let (counted, highest, writes, told) = (
        Arc::clone(&now),
        Arc::clone(&most),
        Arc::clone(&is_written),
        Arc::clone(&others),
    );
    thread::spawn(move || {
        server.run(&listener, move |_, caller| {
            let Err(reason) = caller else { return };
            if let CallError::OthersRefused { callers } = reason {
                *told.lock().unwrap() += callers;
                return;
            }
            highest.fetch_max(counted.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            drop(writes.lock().unwrap());
            counted.fetch_sub(1, Ordering::SeqCst);
        })
    });
    let slow_disk = is_written.lock().unwrap();
    let caller = house.caller("ana");
    for _ in 0..200 {
        drop(TcpStream::connect(&address).unwrap());
    }
    while now.load(Ordering::SeqCst) < PLACES {
        thread::sleep(Duration::from_millis(1));
    }
    // Nobody can be told of these: they find a place at the door, leave, and are counted.
    for _ in 0..50 {
        drop(TcpStream::connect(&address).unwrap());
        thread::sleep(Duration::from_millis(5));
    }
    assert!(caller.call(&address, &house.server()).is_ok());
    assert_eq!(most.load(Ordering::SeqCst), PLACES);
    drop(slow_disk);
    let started = Instant::now();
    while *others.lock().unwrap() == 0 {
        assert!(started.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(1));
    }
}

/// Whoever made the listener said that it does not block. The server waits for calls all the same: it is not taken for a
/// listener that is broken, and a caller who takes their time to say hello, alone at the door, keeps their place.
#[test]
fn neutral_a_listener_that_does_not_block_sends_nobody_away() {
    let house = House::new("server-nonblocking");
    let (listener, address) = port();
    listener.set_nonblocking(true).unwrap();
    let door = house.door_for(Vec::new());
    let server = thread::spawn(move || serve(&listener, &door, |_, _| {}));
    let line = TcpStream::connect(&address).unwrap();
    let time_to_find_it_broken = PAUSE_AFTER_A_FAILURE * FAILURES_OF_A_BROKEN_LISTENER;
    line.set_read_timeout(Some(2 * time_to_find_it_broken))
        .unwrap();
    let nothing_came = io::Read::read(&mut &line, &mut [0]).unwrap_err().kind();
    assert!(
        matches!(nothing_came, ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{nothing_came}"
    );
    assert!(!server.is_finished());
}

/// What each error of a listener means: a caller who has gone, a system that has no room left, or a listener that is
/// broken. The last one is not kept from the program.
#[test]
fn breaking_a_listener_that_is_broken_is_told() {
    let sent_away = Arc::new(AtomicUsize::new(0));
    let (strangers, count) = (WaitingRoom::with_seats(2), Arc::clone(&sent_away));
    let long_ago = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    let closes_the_line = move || {
        count.fetch_add(1, Ordering::SeqCst);
    };
    let _seat = strangers.enter([203, 0, 113, 5].into(), long_ago, closes_the_line);

    let has_gone = after_a_failure(ErrorKind::ConnectionAborted.into(), 7, &strangers);
    assert_eq!(has_gone.unwrap(), 7);
    let mut failures = 0;
    for _ in 0..99 {
        failures = after_a_failure(ErrorKind::InvalidInput.into(), failures, &strangers).unwrap();
    }
    let broken = after_a_failure(ErrorKind::InvalidInput.into(), failures, &strangers);
    assert_eq!(broken.unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(sent_away.load(Ordering::SeqCst), 0);

    let no_file_left = io::Error::from_raw_os_error(if cfg!(windows) { 10_024 } else { 24 });
    assert_eq!(
        after_a_failure(no_file_left, failures, &strangers).unwrap(),
        0
    );
    assert_eq!(sent_away.load(Ordering::SeqCst), 1);
}

/// It is asked to stop while it waits for a call, and while somebody is in. They finish, nobody comes in any more, and
/// `work` hears nothing of it.
#[test]
fn passing_a_server_stops_when_it_is_asked() {
    let house = House::new("server-stops");
    let ana = new_key_files(house.folder.join("ana")).unwrap();
    for everywhere in ["127.0.0.1:0", "0.0.0.0:0", "[::]:0"] {
        let server = Server::new(house.door_for(vec![ana.clone()]));
        let listener = TcpListener::bind(everywhere).unwrap();
        // A listener of IPv6 takes no call of IPv4 on Windows.
        let address = from_here(listener.local_addr().unwrap()).to_string();
        let refused = Arc::new(AtomicUsize::new(0));
        let (runs, count) = (server.clone(), Arc::clone(&refused));
        let ends = thread::spawn(move || {
            runs.run(&listener, move |_, caller| {
                let Ok(mut peer) = caller else {
                    count.fetch_add(1, Ordering::SeqCst);
                    return;
                };
                while let Ok(heard) = peer.hear("say") {
                    peer.say("said", &heard).ok();
                }
            })
        });
        let caller = house.caller("ana");
        let mut inside = caller.call(&address, &house.server()).unwrap();
        server.stop_handle().stop();
        assert!(ends.join().unwrap().is_ok(), "{everywhere}");
        inside.say("say", b"still in").unwrap();
        assert_eq!(inside.hear("said").unwrap(), b"still in");
        let hurried = caller.clone().within(TIME_TO_BE_REFUSED);
        assert!(hurried.call(&address, &house.server()).is_err());
        inside.hang_up().unwrap();
        assert_eq!(refused.load(Ordering::SeqCst), 0);
        // It was asked already: it does not begin.
        let another = TcpListener::bind(everywhere).unwrap();
        assert!(server.run(&another, |_, _| {}).is_ok());
    }
}

/// A person who may have two calls ends one, and begins one again: that makes two, and there is no place for a third.
#[test]
fn breaking_a_call_that_ends_gives_back_its_own_place_alone() {
    let house = House::new("server-places");
    let places = Arc::new(super::House::with_places(10, 2));
    let calls = || super::House::take_a_place(&places, &house.server().key);
    let [first, second] = [(); 2].map(|()| calls().unwrap());
    assert!(calls().is_none());
    drop(first);
    let third = calls().unwrap();
    assert!(calls().is_none());
    drop((second, third));
    let left = places.lock();
    assert_eq!((left.in_all, left.of_each.len()), (0, 0));
}

/// The thread that has said why somebody was refused leaves its place to the next one.
#[test]
fn neutral_the_place_of_a_refusal_is_free_once_it_is_told() {
    let refusals = Refusals::with_places(2);
    let [first, _second] = [(); 2].map(|()| refusals.take_a_place().unwrap());
    assert!(refusals.take_a_place().is_none());
    drop(first);
    assert!(refusals.take_a_place().is_some());
}

/// Somebody has been at the door for longer than their time. Heard, they have more of it; refused, they have none.
#[test]
fn derived_what_the_door_hears_decides_who_keeps_a_place() {
    let house = Arc::new(super::House::with_places(1, 1));
    let long_ago = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    for (is_heard, is_refused, is_sent_away) in [
        (false, false, true),
        (true, false, false),
        (true, true, true),
    ] {
        let strangers = WaitingRoom::with_seats(1);
        let seat = strangers.enter([203, 0, 113, 5].into(), long_ago, || {});
        let caller = AtTheDoor {
            seat: seat.unwrap(),
            house: &house,
            place: Cell::default(),
        };
        if is_heard {
            caller.is_heard();
        }
        if is_refused {
            caller.has_refused();
        }
        let next = strangers.enter([198, 51, 100, 7].into(), Instant::now(), || {});
        assert_eq!(next.is_some(), is_sent_away, "{is_heard} {is_refused}");
    }
}

/// Where a server that is stopped has to be woken up: the places where it listens now, and as this computer calls them.
#[test]
fn inverse_a_place_where_nobody_listens_any_more_is_forgotten() {
    let [first, second] = ["127.0.0.1:7100", "[::1]:7200"].map(|text| text.parse().unwrap());
    let stop = Stop::default();
    let listens_first = stop.knows(first);
    let listens_second = stop.knows(second);
    drop(listens_first);
    assert_eq!(*stop.addresses(), [second]);
    drop(listens_second);
    assert_eq!(*stop.addresses(), []);

    for (listens, calls) in [
        ("0.0.0.0:7100", "127.0.0.1:7100"),
        ("[::]:7100", "[::1]:7100"),
        ("203.0.113.5:7100", "203.0.113.5:7100"),
    ] {
        assert_eq!(from_here(listens.parse().unwrap()).to_string(), calls);
    }
}
