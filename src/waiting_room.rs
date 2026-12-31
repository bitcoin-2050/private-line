// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The places at the door, for those who have not said who they are yet.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a stranger is sure of their place: until their hello, which comes with the call; then until they have shown
/// that its keys are theirs, from the other end of the world; then until the list has said whether they come in. After
/// that, they keep it as long as nobody needs it.
const SURE_OF_THEIR_PLACE_MS: [u64; 3] = [50, 500, 3_000];
/// How many times somebody was heard who has shown that the keys of their hello are theirs.
const HAS_SHOWN_THEIR_KEYS: usize = 2;
/// One subscriber has all the addresses of IPv6 that share their first 64 bits, often 56, and 48 for a company (RFC
/// 6177). A network counts as one, whichever of these it is. The widest is first.
const NETWORK_BITS: [u32; 3] = [48, 56, 64];

/// When the system has no file left, so many are kept free for those who come in: the list of people is read then, and
/// the program writes its own files.
const FILES_KEPT_FREE: usize = 8;
/// For how long there are fewer seats after that.
const TIME_WITH_FEWER_SEATS: Duration = Duration::from_secs(10);

/// The networks of an address, the widest first. One of IPv4 stands for itself.
type Networks = [IpAddr; NETWORK_BITS.len()];

/// Each stranger is sure of their place for a moment. When there is none left, whoever stays beyond it gives theirs
/// up to the one who comes, and first those of the network that has the most of them. So who opens lines by hundreds
/// and says nothing pushes out their own, and a whole shop may call at the same second from behind one box.
///
/// Somebody who calls from as many networks as there are places could still keep them all, each for its moment. Then one
/// of them is drawn by lot: whoever comes in earnest stays for the time of a call, and is seldom the one.
#[derive(Clone)]
pub(crate) struct WaitingRoom(Arc<Mutex<Waiting>>);

struct Waiting {
    seats: usize,
    /// How many there are for now, and until when, once the system had no room left.
    fewer_seats: Option<(usize, Instant)>,
    strangers: Vec<Stranger>,
    /// How many came in all: each has a number.
    came: u64,
}

struct Stranger {
    number: u64,
    networks: Networks,
    /// When we heard them for the last time, or when they came.
    since: Instant,
    /// How many times we heard them.
    heard: usize,
    /// They were told no, and have nothing more to wait for.
    is_refused: bool,
    send_away: Box<dyn Fn() + Send>,
}

/// It is free once this goes.
pub(crate) struct Seat {
    room: WaitingRoom,
    number: u64,
}

impl WaitingRoom {
    pub(crate) fn with_seats(seats: usize) -> Self {
        Self(Arc::new(Mutex::new(Waiting {
            seats,
            fewer_seats: None,
            strangers: Vec::new(),
            came: 0,
        })))
    }

    /// Gives a seat, if there is one or if somebody must give theirs up: `send_away` closes the line of this
    /// stranger, the day when it is their turn.
    pub(crate) fn enter(
        &self,
        address: IpAddr,
        now: Instant,
        send_away: impl Fn() + Send + 'static,
    ) -> Option<Seat> {
        let networks = networks_of(address);
        let mut waiting = self.lock();
        while waiting.is_full(now) {
            let last = waiting.who_gives_way_to(&networks, now)?;
            waiting.send_away(last);
        }
        Some(self.seat_for(&mut waiting, networks, now, Box::new(send_away)))
    }

    /// The same, when nobody has to give their seat up yet: `lot`, any number, says whose it is. Whoever has as many
    /// seats already as the others is not given one more this way.
    pub(crate) fn enter_by_lot(
        &self,
        address: IpAddr,
        now: Instant,
        lot: usize,
        send_away: impl Fn() + Send + 'static,
    ) -> Option<Seat> {
        let networks = networks_of(address);
        let mut waiting = self.lock();
        while waiting.is_full(now) {
            let drawn = waiting.who_is_drawn_for(&networks, lot)?;
            waiting.send_away(drawn);
        }
        Some(self.seat_for(&mut waiting, networks, now, Box::new(send_away)))
    }

    fn seat_for(
        &self,
        waiting: &mut Waiting,
        networks: Networks,
        now: Instant,
        send_away: Box<dyn Fn() + Send>,
    ) -> Seat {
        waiting.came += 1;
        let number = waiting.came;
        waiting.strangers.push(Stranger {
            number,
            networks,
            since: now,
            heard: 0,
            is_refused: false,
            send_away,
        });
        Seat {
            room: self.clone(),
            number,
        }
    }

    /// The system had no file left for a caller. There are fewer seats for a while, so that those who come in find some.
    pub(crate) fn keep_files_free(&self, now: Instant) {
        let mut waiting = self.lock();
        let seats = waiting.strangers.len().saturating_sub(FILES_KEPT_FREE);
        waiting.fewer_seats = Some((seats.max(1), now + TIME_WITH_FEWER_SEATS));
    }

    /// Makes room when the system has none left, and a caller waits.
    pub(crate) fn send_one_away(&self, now: Instant) {
        let mut waiting = self.lock();
        let of_nobody = networks_of(Ipv6Addr::UNSPECIFIED.into());
        if let Some(last) = waiting.who_gives_way_to(&of_nobody, now) {
            waiting.send_away(last);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn networks_of(address: IpAddr) -> Networks {
    match address.to_canonical() {
        IpAddr::V6(address) => NETWORK_BITS.map(|bits| {
            let others = u128::MAX >> bits;
            Ipv6Addr::from_bits(address.to_bits() & !others).into()
        }),
        address @ IpAddr::V4(_) => [address; NETWORK_BITS.len()],
    }
}

impl Waiting {
    fn is_full(&self, now: Instant) -> bool {
        let fewer = self.fewer_seats.filter(|(_, end)| now < *end);
        let seats = fewer.map_or(self.seats, |(seats, _)| seats.min(self.seats));
        self.strangers.len() >= seats
    }

    fn send_away(&mut self, index: usize) {
        (self.strangers.remove(index).send_away)();
    }

    /// Somebody whose time is over, or whose network has many more seats than that of the one who comes. Of those, the
    /// one who has used the most of their time, counted as many times as their network has seats.
    fn who_gives_way_to(&self, newcomer: &Networks, now: Instant) -> Option<usize> {
        let seats = Seats::taken_by(&self.strangers);
        let candidates = self
            .strangers
            .iter()
            .enumerate()
            .filter_map(|(index, stranger)| {
                let (theirs, ours) = seats.apart(&stranger.networks, newcomer);
                let time_used = stranger.time_used(now);
                let may_go = time_used >= 1.0 || theirs > ours + 1;
                let theirs = f64::from(u32::try_from(theirs).unwrap_or(u32::MAX));
                may_go.then_some((index, time_used * theirs))
            });
        // Of two who are equal, the one who came first.
        candidates
            .rev()
            .max_by(|(_, one), (_, other)| one.total_cmp(other))
            .map(|(index, _)| index)
    }

    /// Any of those whose network has more seats than that of the one who comes, but whoever has shown their keys: they
    /// are at the end.
    fn who_is_drawn_for(&self, newcomer: &Networks, lot: usize) -> Option<usize> {
        let seats = Seats::taken_by(&self.strangers);
        let may_be_drawn = |stranger: &Stranger| {
            let (theirs, ours) = seats.apart(&stranger.networks, newcomer);
            stranger.heard < HAS_SHOWN_THEIR_KEYS && theirs > ours
        };
        let strangers = self.strangers.iter().enumerate();
        let drawn: Vec<usize> = strangers
            .filter(|(_, stranger)| may_be_drawn(stranger))
            .map(|(index, _)| index)
            .collect();
        drawn.get(lot.checked_rem(drawn.len())?).copied()
    }
}

/// How many seats each network has, by its place among the networks of an address.
struct Seats(HashMap<(usize, IpAddr), usize>);

impl Seats {
    fn taken_by(strangers: &[Stranger]) -> Self {
        let mut seats = HashMap::new();
        for stranger in strangers {
            for network in stranger.networks.into_iter().enumerate() {
                *seats.entry(network).or_default() += 1;
            }
        }
        Self(seats)
    }

    /// The seats of each of the two, counted in the widest networks that hold one of them and not the other. For two of
    /// the same network, those of this network.
    fn apart(&self, one: &Networks, other: &Networks) -> (usize, usize) {
        let which = (one.iter().zip(other))
            .position(|(one, other)| one != other)
            .unwrap_or(NETWORK_BITS.len() - 1);
        let seats_of = |networks: &Networks| {
            let network = networks.get(which).map(|network| (which, *network));
            network
                .and_then(|network| self.0.get(&network))
                .copied()
                .unwrap_or_default()
        };
        (seats_of(one), seats_of(other))
    }
}

impl Stranger {
    /// 1 when the time that they are sure of is over.
    fn time_used(&self, now: Instant) -> f64 {
        if self.is_refused {
            return f64::MAX;
        }
        let last = SURE_OF_THEIR_PLACE_MS.len() - 1;
        let sure_for_ms = SURE_OF_THEIR_PLACE_MS
            .get(self.heard.min(last))
            .copied()
            .unwrap_or(1);
        now.saturating_duration_since(self.since)
            .div_duration_f64(Duration::from_millis(sure_for_ms))
    }
}

impl Seat {
    /// They have just shown a little more of who they are: each time, they have longer for the rest.
    pub(crate) fn is_heard(&self, now: Instant) {
        self.change(|stranger| (stranger.since, stranger.heard) = (now, stranger.heard + 1));
    }

    /// They read that they are refused, and theirs is the first place that is taken when somebody needs one.
    pub(crate) fn is_refused(&self) {
        self.change(|stranger| stranger.is_refused = true);
    }

    fn change(&self, change: impl FnOnce(&mut Stranger)) {
        let mut waiting = self.room.lock();
        let mut strangers = waiting.strangers.iter_mut();
        if let Some(ourselves) = strangers.find(|stranger| stranger.number == self.number) {
            change(ourselves);
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.room
            .lock()
            .strangers
            .retain(|stranger| stranger.number != self.number);
    }
}

#[cfg(test)]
#[path = "waiting_room_tests.rs"]
mod tests;
