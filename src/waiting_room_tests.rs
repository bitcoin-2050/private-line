// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Who keeps their place at the door, and who gives it up.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{SURE_OF_THEIR_PLACE_MS, Seat, WaitingRoom};

/// A room, and who was sent away from it, in order. The time is what the test says.
struct Room {
    seats: WaitingRoom,
    opened: Instant,
    sent_away: Arc<Mutex<Vec<String>>>,
}

impl Room {
    fn new() -> Self {
        let (seats, sent_away) = (WaitingRoom::with_seats(SEATS), Arc::default());
        Self {
            seats,
            opened: Instant::now(),
            sent_away,
        }
    }

    fn after(&self, milliseconds: u64) -> Instant {
        self.opened + Duration::from_millis(milliseconds)
    }

    fn enter(&self, address: &str, name: usize, milliseconds: u64) -> Option<Seat> {
        let (list, name) = (Arc::clone(&self.sent_away), format!("{address} {name}"));
        let send_away = move || list.lock().unwrap().push(name.clone());
        self.seats.enter(
            address.parse().unwrap(),
            self.after(milliseconds),
            send_away,
        )
    }

    fn sent_away(&self) -> Vec<String> {
        std::mem::take(&mut self.sent_away.lock().unwrap())
    }
}

const SHOP: &str = "203.0.113.5";
const SEATS: usize = 64;

/// A shop with sixty tills behind one box: nobody is sent away while there is room.
#[test]
fn passing_a_whole_house_may_come_at_once() {
    let room = Room::new();
    let seats: Vec<Seat> = (0..SEATS)
        .filter_map(|number| room.enter(SHOP, number, 0))
        .collect();
    assert_eq!((seats.len(), room.sent_away().len()), (SEATS, 0));
    // One more finds no place, and calls again: nobody loses theirs for it.
    assert!(room.enter(SHOP, 99, 1).is_none() && room.enter(SHOP, 99, 49).is_none());
    drop(seats);
    assert!(room.enter(SHOP, 99, 49).is_some() && room.sent_away().is_empty());
}

/// Whoever opens lines by hundreds pushes out their own, the first ones first, and nobody else.
#[test]
fn neutral_one_place_that_takes_many_seats_pushes_nobody_else_out() {
    let room = Room::new();
    let _honest = room.enter("203.0.113.6", 0, 0).unwrap();
    let mut crowd: Vec<_> = (0..SEATS - 1)
        .filter_map(|number| room.enter(SHOP, number, 0))
        .collect();
    // Those of another address come in at once, in place of the crowd.
    crowd.extend((0..2).filter_map(|number| room.enter("198.51.100.7", number, 10)));
    assert_eq!(room.sent_away(), ["203.0.113.5 0", "203.0.113.5 1"]);
    // The crowd itself waits until its first ones have had their time.
    assert!(room.enter(SHOP, 63, 49).is_none());
    crowd.extend((63..65).filter_map(|number| room.enter(SHOP, number, 50)));
    assert_eq!(room.sent_away(), ["203.0.113.5 2", "203.0.113.5 3"]);
    // A seat that is free pushes nobody out.
    drop(crowd);
    assert!(room.enter(SHOP, 99, 50).is_some() && room.sent_away().is_empty());
}

/// One subscriber has all the addresses of a network of 64 bits, and `::ffff:203.0.113.5` is `203.0.113.5`.
#[test]
fn derived_one_house_with_many_addresses_is_one_place() {
    let of_a_house: fn(usize) -> String = |number| format!("2001:db8:0:1::{number:x}");
    // The one who comes next has the second name, that fewer of them have.
    let of_the_shop: fn(usize) -> String =
        |number| [SHOP, "::ffff:203.0.113.5"][usize::from(number >= 40)].to_owned();
    for address in [of_a_house, of_the_shop] {
        let room = Room::new();
        let seats = (0..SEATS).filter_map(|number| room.enter(&address(number), number, 0));
        let _seats: Vec<Seat> = seats.collect();
        assert!(room.enter(&address(201), 201, 0).is_none());
        assert!(room.enter("2001:db8:0:2::1", 0, 0).is_some());
        assert_eq!(room.sent_away(), [format!("{} 0", address(0))]);
    }
}

/// One subscriber has more than a network of 64 bits: often 56, and 48 for a company. A line from each of its smallest
/// networks is a crowd all the same, and gives way to somebody else at once.
#[test]
fn breaking_the_many_networks_of_one_subscriber_are_one_crowd() {
    let of_a_company: fn(usize) -> String = |number| format!("2001:db8:0:{:x}::1", number << 8);
    let of_a_home: fn(usize) -> String = |number| format!("2001:db8:0:{number:x}::1");
    let neighbour = "2001:db8:0:ff00::1";
    for (address, newcomer) in [(of_a_company, "2001:db8:1::1"), (of_a_home, neighbour)] {
        let room = Room::new();
        let seats = (0..SEATS).filter_map(|number| room.enter(&address(number), number, 0));
        let _seats: Vec<Seat> = seats.collect();
        assert!(room.enter(&address(SEATS), SEATS, 0).is_none());
        assert!(room.enter(newcomer, 0, 0).is_some(), "{newcomer}");
        assert_eq!(room.sent_away(), [format!("{} 0", address(0))]);
    }
}

/// Forty lines of the shop, half of them written `::ffff:203.0.113.5`, are more than the twenty-four of somebody
/// else.
#[test]
fn derived_two_ways_to_write_an_address_are_one_place() {
    let room = Room::new();
    let mut seats: Vec<_> = (0..24)
        .filter_map(|number| room.enter("198.51.100.7", number, 0))
        .collect();
    seats.extend((0..20).filter_map(|number| room.enter(SHOP, number, 0)));
    seats.extend((20..40).filter_map(|number| room.enter("::ffff:203.0.113.5", number, 0)));
    assert_eq!(seats.len(), SEATS);
    assert!(room.enter("192.0.2.1", 0, 10).is_some());
    assert_eq!(room.sent_away(), ["203.0.113.5 0"]);
}

/// The system has no file left for the one who comes, long before every seat is taken.
#[test]
fn derived_room_is_made_for_the_system_as_for_a_seat() {
    let room = Room::new();
    let _honest = room.enter("203.0.113.6", 0, 0).unwrap();
    room.seats.send_one_away(room.after(49));
    assert_eq!(room.sent_away(), Vec::<String>::new());
    let _crowd: Vec<_> = (0..5)
        .filter_map(|number| room.enter(SHOP, number, 40))
        .collect();
    room.seats.send_one_away(room.after(49));
    assert_eq!(room.sent_away(), ["203.0.113.5 0"]);
    room.seats.send_one_away(room.after(2_000));
    assert_eq!(room.sent_away(), ["203.0.113.5 1"]);
}

/// Three lines of the shop that have just come weigh less than one that has had its time, and half as long again.
#[test]
fn inverse_a_small_crowd_that_has_just_come_does_not_go_first() {
    let room = Room::new();
    let _slow = room.enter("198.51.100.7", 0, 0).unwrap();
    let _crowd = [0, 1, 2].map(|number| room.enter(SHOP, number, 65).unwrap());
    room.seats.send_one_away(room.after(75));
    assert_eq!(room.sent_away(), ["198.51.100.7 0"]);
}

/// Whoever is heard more often than there are steps to come in keeps the time of the last step.
#[test]
fn neutral_who_is_heard_once_too_often_has_the_longest_time() {
    let room = Room::new();
    let seat = room.enter(SHOP, 0, 0).unwrap();
    for _ in 0..2 * SURE_OF_THEIR_PLACE_MS.len() {
        seat.is_heard(room.after(10));
    }
    let end = 10 + SURE_OF_THEIR_PLACE_MS.last().unwrap();
    room.seats.send_one_away(room.after(end - 1));
    assert_eq!(room.sent_away(), Vec::<String>::new());
    room.seats.send_one_away(room.after(end));
    assert_eq!(room.sent_away(), [format!("{SHOP} 0")]);
}

/// From as many places as there are seats, nobody is a crowd: who comes waits until somebody has had their time.
/// Whoever has said something has longer.
#[test]
fn neutral_those_who_come_from_everywhere_have_their_time_too() {
    let room = Room::new();
    let enter = |number: usize, time| room.enter(&format!("198.51.100.{number}"), number, time);
    let seats: Vec<_> = (0..SEATS).map(|number| enter(number, 0).unwrap()).collect();
    assert!(enter(100, 49).is_none());
    seats[1..]
        .iter()
        .for_each(|seat| seat.is_heard(room.after(49)));
    seats[2..]
        .iter()
        .for_each(|seat| seat.is_heard(room.after(49)));
    let mut next = Vec::new();
    for (sent_away, time) in [(0, 50), (1, 549), (2, 3_049)] {
        assert!(enter(100, time - 1).is_none(), "{time}");
        let seat = enter(100, time).ok_or(time).unwrap();
        assert_eq!(
            room.sent_away(),
            [format!("198.51.100.{sent_away} {sent_away}")]
        );
        // The one who has just come signs too.
        (0..2).for_each(|_| seat.is_heard(room.after(time)));
        next.push(seat);
    }
}

/// Somebody opens lines that say nothing, hundreds a second, from the address of the shop itself. A till that is far
/// and slow, a quarter of a second to say hello and two seconds to sign, keeps its place once it has one, and finds
/// one within a few calls.
#[test]
fn inverse_a_till_comes_in_through_a_flood_from_its_own_address() {
    // Any numbers that do not follow each other: the lines come at no regular pace.
    let mut last = 20_261_227_u64;
    let mut up_to = |most: u64| {
        last = last
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (last >> 33) % most
    };
    for lines_a_second in [50, 300, 1_000] {
        let room = Room::new();
        let (mut mute, mut next_line, mut calls, mut came_in) = (Vec::new(), 0, 0, 0);
        let mut call_at = 1_000;
        let mut seat: Option<Seat> = None;
        for time in 0..60_000 {
            while next_line <= time * 1_000 {
                mute.extend(room.enter(SHOP, 0, time));
                next_line += up_to(2 * 1_000_000 / lines_a_second);
            }
            if time == call_at {
                calls += 1;
                seat = room.enter(SHOP, 1, time);
                call_at += if seat.is_some() {
                    5_000
                } else {
                    100 + up_to(900)
                };
            }
            if let Some(till) = &seat {
                match time + 5_000 - call_at {
                    0 | 250 => till.is_heard(room.after(time)),
                    2_250 => (seat, came_in) = (None, came_in + 1),
                    _ => {}
                }
            }
            assert!(
                !room.sent_away().contains(&format!("{SHOP} 1")),
                "{lines_a_second}, {time}"
            );
        }
        assert!(
            came_in >= 6 && calls <= 3 * came_in,
            "{lines_a_second}: {came_in} in {calls}"
        );
    }
}

/// Numbers that do not follow each other, the same each time.
struct Numbers(u64);

impl Numbers {
    fn up_to(&mut self, most: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % most
    }
}

/// What a server does with somebody who comes.
fn comes(room: &Room, address: &str, name: usize, time: u64, lot: u64) -> Option<Seat> {
    room.enter(address, name, time).or_else(|| {
        let list = Arc::clone(&room.sent_away);
        let shown = format!("{address} {name}");
        room.seats.enter_by_lot(
            address.parse().unwrap(),
            room.after(time),
            usize::try_from(lot).unwrap(),
            move || list.lock().unwrap().push(shown.clone()),
        )
    })
}

/// For a minute, lines come from many addresses at once, say a sound hello, and nothing more. Somebody honest, a tenth
/// of a second away, calls every second or so, and again after a pause when they lose their place. How many of their
/// calls came in, of how many.
fn honest_calls(lines_a_second: u64, address_of_a_line: impl Fn(u64) -> String) -> (u32, u32) {
    const PAUSES_MS: [u64; 8] = [100, 200, 400, 800, 1_000, 1_000, 1_000, 1_000];
    const HONEST: &str = "203.0.113.9";
    let (room, mut numbers) = (Room::new(), Numbers(7));
    let (mut theirs, mut hers) = (Vec::new(), None);
    let (mut line_count, mut next_line_us) = (0, 0);
    let (mut calls, mut came_in, mut tries, mut call_at) = (0, 0, 0, 1_000);
    for time in 0..60_000 {
        while next_line_us <= time * 1_000 {
            let address = address_of_a_line(line_count);
            if let Some(seat) = comes(&room, &address, 0, time, numbers.up_to(1 << 16)) {
                seat.is_heard(room.after(time));
                theirs.push(seat);
            }
            line_count += 1;
            next_line_us += numbers.up_to(2 * 1_000_000 / lines_a_second);
        }
        if theirs.len() > 8 * SEATS {
            theirs.drain(..4 * SEATS); // sent away long ago
        }
        let is_sent_away = room.sent_away().contains(&format!("{HONEST} 1"));
        if hers.is_some() && time == call_at + 100 && !is_sent_away {
            (hers, calls, came_in, tries) = (None, calls + 1, came_in + 1, 0);
            call_at = time + 1_000;
        } else if hers.is_some() && is_sent_away || hers.is_none() && time == call_at {
            hers = if is_sent_away {
                None
            } else {
                comes(&room, HONEST, 1, time, numbers.up_to(1 << 16))
            };
            if let Some(seat) = &hers {
                seat.is_heard(room.after(time));
            } else if let Some(pause) = PAUSES_MS.get(tries) {
                tries += 1;
                call_at = time + pause / 2 + numbers.up_to(pause / 2);
            } else {
                (calls, tries, call_at) = (calls + 1, 0, time + 1_000);
            }
        }
    }
    (came_in, calls)
}

/// The door of a server that everybody can call, and somebody who has many addresses. As many as there are places, of
/// IPv4; the networks of 64 bits of one subscriber of IPv6, 256 of them or 65,536; and one for each line.
#[test]
fn breaking_who_has_many_addresses_does_not_shut_the_door() {
    let of_ipv4 = |number: u64| format!("198.51.{}.{}", 100 + number % 4, number % 4_096 / 16 % 16);
    let of_a_56: fn(u64) -> String = |number| format!("2001:db8:0:{:x}::1", number % 256);
    let of_a_48: fn(u64) -> String = |number| format!("2001:db8:0:{:x}::1", number % 65_536);
    let of_everywhere: fn(u64) -> String = |number| {
        format!(
            "2001:{:x}:{:x}::1",
            0xdb8 + number / 65_536,
            number % 65_536
        )
    };
    for lines_a_second in [25, 200, 1_000] {
        for (name, address) in [
            ("64 addresses", &of_ipv4 as &dyn Fn(u64) -> String),
            ("one /56", &of_a_56),
            ("one /48", &of_a_48),
            ("everywhere", &of_everywhere),
        ] {
            let (came_in, calls) = honest_calls(lines_a_second, address);
            assert!(
                calls > 5 && f64::from(came_in) >= 0.9 * f64::from(calls),
                "{name}, {lines_a_second} lines a second: {came_in} of {calls}"
            );
        }
    }
}

/// Whoever has shown their keys is at the end, and is not drawn. Neither is anybody for somebody who has a place too.
#[test]
fn neutral_the_lot_falls_on_those_who_have_shown_nothing() {
    let room = Room::new();
    let seats: Vec<Seat> = (0..SEATS)
        .map(|number| {
            room.enter(&format!("198.51.100.{number}"), number, 0)
                .unwrap()
        })
        .collect();
    for seat in &seats[1..] {
        (0..2).for_each(|_| seat.is_heard(room.after(1)));
    }
    let by_lot = |address: &str, lot| {
        let address = address.parse().unwrap();
        room.seats.enter_by_lot(address, room.after(2), lot, || ())
    };
    assert!(
        by_lot("198.51.100.7", 5).is_none(),
        "it has a place already"
    );
    let _new = by_lot("192.0.2.1", 5).unwrap();
    assert_eq!(room.sent_away(), ["198.51.100.0 0"]);
    // The one who has just come has shown nothing either.
    let _newer = by_lot("192.0.2.2", 5).unwrap();
    assert!(room.sent_away().is_empty(), "its own line was closed");
}

/// They were told no, and keep the line open. Their place is the first that is taken.
#[test]
fn derived_who_is_refused_gives_their_place_first() {
    let room = Room::new();
    let seats: Vec<Seat> = (0..SEATS)
        .map(|number| {
            room.enter(&format!("198.51.100.{number}"), number, 0)
                .unwrap()
        })
        .collect();
    (0..2).for_each(|_| seats[9].is_heard(room.after(1)));
    assert!(room.enter("192.0.2.1", 0, 2).is_none());
    seats[9].is_refused();
    assert!(room.enter("192.0.2.1", 0, 2).is_some());
    assert_eq!(room.sent_away(), ["198.51.100.9 9"]);
}

/// The system had no file left with twenty strangers at the door. For ten seconds there are twelve seats, then all of
/// them again.
#[test]
fn inverse_seats_that_the_system_has_no_file_for_come_back() {
    let room = Room::new();
    let mut seats: Vec<Seat> = (0..20)
        .map(|number| room.enter(SHOP, number, 0).unwrap())
        .collect();
    room.seats.keep_files_free(room.after(0));
    seats.push(room.enter("192.0.2.1", 0, 100).unwrap());
    assert_eq!(room.sent_away().len(), 9);
    seats.push(room.enter("192.0.2.2", 0, 9_999).unwrap());
    assert_eq!(room.sent_away().len(), 1);
    seats.push(room.enter("192.0.2.3", 0, 10_000).unwrap());
    assert_eq!(room.sent_away().len(), 0);
}
