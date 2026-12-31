// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Calls over TCP, from the first word to the goodbye.

mod support;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_private_line::{CallError, Caller, Door, MOST_BYTES, OwnKey, Person, PublicKey};

use support::{House, LONG_ENOUGH, PURPOSE, next_call, open_port, refusal};

#[test]
fn passing_two_who_know_each_other_talk_both_ways() {
    let (mut server, mut ana) = House::new().talk();
    assert_eq!(
        (ana.person().name.as_str(), server.person().name.as_str()),
        ("ana", "server")
    );
    for size in [0, 1, 200, 8_100, 70_000, MOST_BYTES] {
        let bytes: Vec<u8> = (0..=250).cycle().take(size).collect();
        thread::scope(|scope| {
            scope.spawn(|| {
                server.say("question", &bytes).unwrap();
                assert!(server.hear("answer").unwrap() == bytes);
            });
            assert!(ana.hear("question").unwrap() == bytes);
            ana.say("answer", &bytes).unwrap();
        });
    }
}

/// The first word leaves with the call, and is heard once.
#[test]
fn passing_the_first_word_leaves_with_the_call() {
    let house = House::new();
    let (address, caller) = house.answers_one();
    let answers = thread::spawn(move || {
        let mut ana = caller.join().unwrap().unwrap();
        assert_eq!(ana.hear("how many").unwrap(), b"lamps");
        ana.say("count", b"12").unwrap();
        ana.hang_up()
    });
    let ana = house.caller("ana");
    let mut server = ana
        .call_and_say(&address.to_string(), &house.server, "how many", b"lamps")
        .unwrap();
    assert_eq!(server.hear("count").unwrap(), b"12");
    assert_eq!(
        (server.hang_up(), answers.join().unwrap()),
        (Ok(()), Ok(()))
    );
}

#[test]
fn breaking_a_stranger_is_refused_and_does_not_learn_why() {
    let house = House::new();
    let (address, caller) = house.answers_one();
    assert_eq!(refusal(house.call(address, "stranger")), CallError::Refused);
    let stranger = house.person("stranger").key;
    assert_eq!(
        refusal(caller.join().unwrap()),
        CallError::NotInTheList(stranger)
    );

    // With a word that was on its way: the refusal comes all the same.
    let (second_address, second_caller) = house.answers_one();
    let said = vec![0; MOST_BYTES];
    let caller_with_a_word = house.caller("stranger");
    let outcome =
        caller_with_a_word.call_and_say(&second_address.to_string(), &house.server, "open", &said);
    assert_eq!(refusal(outcome), CallError::Refused);
    assert_eq!(
        refusal(second_caller.join().unwrap()),
        CallError::NotInTheList(stranger)
    );
}

#[test]
fn breaking_a_message_that_is_too_long_does_not_leave() {
    let (mut server, mut ana) = House::new().talk();
    let too_long = vec![0; MOST_BYTES + 1];
    let error = CallError::TooLong {
        bytes: MOST_BYTES + 1,
    };
    assert_eq!(server.say("much", &too_long), Err(error.clone()));
    assert_eq!(
        server.say(&"w".repeat(256), b""),
        Err(CallError::TooLong { bytes: 256 })
    );
    // Nothing of it has left: the call goes on.
    server.say(&"w".repeat(255), b"!").unwrap();
    assert_eq!(ana.hear(&"w".repeat(255)).unwrap(), b"!");
}

/// What the call says for itself is not said with words: a program takes the words that it likes.
#[test]
fn neutral_no_word_of_a_program_means_something_for_the_call() {
    let (mut server, mut ana) = House::new().talk();
    for word in [
        "",
        "goodbye",
        "refused",
        "declined",
        "welcome",
        "still here",
        "é 中",
    ] {
        server.say(word, b"mine").unwrap();
        assert_eq!(ana.hear_any().unwrap(), (word.to_owned(), b"mine".to_vec()));
    }
}

#[test]
fn breaking_another_word_than_the_expected_one_is_told() {
    let (mut server, mut ana) = House::new().talk();
    ana.say("other", b"").unwrap();
    ana.say("answer", b"12").unwrap();
    let expected = CallError::AnotherWord {
        heard: "other".into(),
        expected: "answer".into(),
    };
    assert_eq!(server.hear("answer"), Err(expected));
    assert_eq!(server.hear("answer").unwrap(), b"12");
}

/// The words of a no come from the other end: what shows the error does not let them move the cursor.
#[test]
fn breaking_a_request_that_is_declined_ends_with_the_reason() {
    let (mut server, mut ana) = House::new().talk();
    ana.decline("\"c:\\lamps\" isn't here").unwrap();
    assert_eq!(
        server.hear("answer").unwrap_err().to_string(),
        r#"the other end says no: "c:\lamps" isn't here"#
    );
    ana.decline("closed\u{1b}[2J on Sunday").unwrap();
    let declined = server.hear("answer").unwrap_err();
    assert_eq!(
        declined,
        CallError::Declined("closed\u{1b}[2J on Sunday".to_owned())
    );
    assert_eq!(
        declined.to_string(),
        r"the other end says no: closed\u{1b}[2J on Sunday"
    );
    ana.say("answer", b"on Monday").unwrap();
    assert_eq!(server.hear("answer").unwrap(), b"on Monday");
}

#[test]
fn neutral_silence_is_no_error_and_loses_nothing() {
    let (mut server, mut ana) = House::new().talk();
    let turn = Duration::from_millis(20);
    assert_eq!(ana.hear_within(turn).unwrap(), None);
    server.say("late", b"1").unwrap();
    let heard = std::iter::repeat_with(|| ana.hear_within(turn).unwrap()).find_map(|heard| heard);
    assert_eq!(heard.unwrap(), ("late".to_owned(), b"1".to_vec()));
    ana.set_patience(turn);
    let asked = Instant::now();
    assert_eq!(ana.hear("late").unwrap_err(), CallError::Silence);
    assert!(asked.elapsed() >= turn && asked.elapsed() < Duration::from_secs(2));
    server.say("late", b"2").unwrap();
    ana.set_patience(LONG_ENOUGH);
    assert_eq!(ana.hear("late").unwrap(), b"2");
}

/// The word may still be on its way when we ask: we ask until it has come, each time without waiting for it. The long
/// one takes several calls, and none of its bytes is lost between them.
#[test]
fn passing_no_patience_at_all_gives_a_word_that_has_come() {
    let (mut server, mut ana) = House::new().talk();
    ana.set_patience(Duration::ZERO);
    for size in [1, 20_000] {
        let bytes: Vec<u8> = (0..=250).cycle().take(size).collect();
        server.say("early", &bytes).unwrap();
        let said = Instant::now();
        let mut heard = ana.hear("early");
        while heard == Err(CallError::Silence) && said.elapsed() < LONG_ENOUGH {
            thread::sleep(Duration::from_millis(1));
            heard = ana.hear("early");
        }
        assert!(heard.unwrap() == bytes, "{size} bytes");
    }
}

#[test]
fn breaking_no_patience_at_all_is_silence_while_nothing_has_come() {
    let (mut server, mut ana) = House::new().talk();
    ana.set_patience(Duration::ZERO);
    assert_eq!(ana.hear("late"), Err(CallError::Silence));
    ana.set_patience(LONG_ENOUGH);
    server.say("late", b"1").unwrap();
    assert_eq!(ana.hear("late").unwrap(), b"1");
}

/// Both ends know that the other has heard everything, whoever hangs up first, or both at once.
#[test]
fn passing_a_call_ends_with_a_goodbye_on_both_sides() {
    let house = House::new();
    for who_waits in 0..3 {
        let (mut server, mut ana) = house.talk();
        ana.say("order", b"ten lamps").unwrap();
        let ana = thread::spawn(move || {
            if who_waits == 1 {
                assert_eq!(ana.hear("answer"), Err(CallError::HungUp));
                assert_eq!(
                    ana.hear("answer"),
                    Err(CallError::HungUp),
                    "the second time too"
                );
            }
            ana.hang_up()
        });
        assert_eq!(server.hear("order").unwrap(), b"ten lamps");
        if who_waits == 2 {
            assert_eq!(server.hear("order"), Err(CallError::HungUp));
        }
        assert_eq!(
            (server.hang_up(), ana.join().unwrap()),
            (Ok(()), Ok(())),
            "{who_waits}"
        );
    }
}

/// Somebody on the way cuts the line. Neither end takes it for the end of the conversation, and not the one who has
/// just said "sell everything" either.
#[test]
fn breaking_a_call_that_was_cut_is_not_taken_for_its_end() {
    let house = House::new();
    for (hangs_up, cut_later) in [(false, false), (true, false), (true, true)] {
        let (mut server, ana) = house.talk();
        if cut_later {
            thread::spawn(|| {
                thread::sleep(Duration::from_millis(200)); // our goodbye is on its way, and she never hears it
                drop(ana);
            });
        } else {
            drop(ana);
        }
        let end = if hangs_up {
            server.say("sell", b"everything").ok();
            server.hang_up()
        } else {
            server.hear("order").map(|_| ())
        };
        let end = end.unwrap_err();
        assert_eq!(end, CallError::Cut);
        assert!(end.is_a_cut() && !CallError::HungUp.is_a_cut());
    }
}

/// The line is cut, and nobody had said anything. It is no goodbye all the same.
#[test]
fn breaking_a_cut_is_told_to_who_has_said_nothing() {
    let (server, ana) = House::new().talk();
    drop(ana);
    assert_eq!(server.hang_up(), Err(CallError::Cut));
}

/// A no is a message like another: who said it learns that it was heard.
#[test]
fn neutral_a_no_that_was_heard_is_no_message_lost() {
    let (mut server, mut ana) = House::new().talk();
    ana.decline("not on Sunday").unwrap();
    let her_no = CallError::Declined("not on Sunday".to_owned());
    assert_eq!(server.hear("answer"), Err(her_no));
    let leaves = thread::spawn(move || server.hang_up());
    assert_eq!(ana.hang_up(), Ok(()));
    assert_eq!(leaves.join().unwrap(), Ok(()));
}

/// The system takes what is said on a line that the other end has left: `say` would answer that all is well.
#[test]
fn breaking_nothing_is_said_on_a_line_that_was_heard_cut() {
    let (mut server, ana) = House::new().talk();
    drop(ana);
    assert_eq!(server.hear("order"), Err(CallError::Cut));

    assert_eq!(server.say("answer", b"ten lamps"), Err(CallError::Cut));
    assert_eq!(server.still_here(), Err(CallError::Cut));
    assert_eq!(server.hang_up(), Err(CallError::Cut));
}

/// The other side: after a silence, or a goodbye that is not theirs yet, the line is whole, and what is said is heard.
#[test]
fn neutral_a_silence_takes_nothing_from_what_is_said_after_it() {
    let (mut server, mut ana) = House::new().talk();
    assert_eq!(server.hear_within(Duration::from_millis(20)), Ok(None));
    server.say("answer", b"ten lamps").unwrap();
    assert_eq!(ana.hear("answer").unwrap(), b"ten lamps");
}

/// Whoever goes on talking does not keep the one who hangs up.
#[test]
fn derived_hanging_up_ends_even_when_the_other_one_talks_on() {
    let (mut server, mut ana) = House::new().talk();
    let began = Instant::now();
    let talks = thread::spawn(move || {
        while began.elapsed() < LONG_ENOUGH && ana.say("and", &[0; 1_000]).is_ok() {}
    });
    server.set_patience(Duration::from_millis(500));
    let started = Instant::now();
    assert_eq!(server.hang_up(), Err(CallError::Silence));
    assert!(started.elapsed() < Duration::from_secs(5));
    talks.join().unwrap();
}

/// Ana hears no, and leaves without a word, as a program does that ends with an error. The server does not take it
/// for a line that was cut.
#[test]
fn neutral_who_hears_no_may_leave_without_a_word() {
    let house = House::new();
    for says_more in [false, true] {
        let (mut server, mut ana) = house.talk();
        ana.decline("not on Sunday").unwrap();
        if says_more {
            ana.say("but", b"on Monday").unwrap();
        }
        assert_eq!(
            server.hear("answer"),
            Err(CallError::Declined("not on Sunday".to_owned()))
        );
        drop(server);
        // What came after the no may have counted.
        let expected = if says_more {
            Err(CallError::Cut)
        } else {
            Ok(())
        };
        assert_eq!(ana.hang_up(), expected);
    }
}

/// The server sells one thing and refuses another, and the line is cut before Ana hears either. What excuses a line
/// that ends after a no is that nothing else was said: here, a sale is lost with it.
#[test]
fn breaking_a_cut_after_a_no_is_told_when_something_was_said_before_it() {
    let house = House::new();
    let (mut to_server, mut to_ana) = house.talk();
    to_server
        .say("two orders", b"the lamps, and the house")
        .unwrap();
    assert_eq!(
        to_ana.hear("two orders").unwrap(),
        b"the lamps, and the house"
    );
    drop(to_server); // somebody on the way: what comes next never arrives
    let sold = to_ana.say("sold", b"the lamps");
    let refused = to_ana.decline("the house is not yours");
    let end = to_ana.hang_up();
    assert_eq!(end, Err(CallError::Cut), "{sold:?} {refused:?}");
}

/// Ana gives an order and hangs up. The server hangs up at the same moment, for a reason of its own, and has not
/// heard it: she is told so, whichever goodbye comes first.
#[test]
fn breaking_an_order_that_nobody_heard_is_told_to_who_gave_it() {
    let house = House::new();
    for hears_their_goodbye_first in [false, true] {
        let (mut to_server, to_ana) = house.talk();
        to_server.say("sell", b"everything").unwrap();
        to_server.say("buy", b"a lamp").unwrap();
        let leaves = thread::spawn(move || to_ana.hang_up());
        if hears_their_goodbye_first {
            assert_eq!(to_server.hear("sold"), Err(CallError::HungUp));
        }
        let not_heard = CallError::NotAllHeard { messages: 2 };
        assert!(!not_heard.is_a_cut());
        assert_eq!(to_server.hang_up(), Err(not_heard));
        // Everything that the server said, which is nothing, was heard.
        assert_eq!(leaves.join().unwrap(), Ok(()));
    }
}

/// A shop is closed: it says so to whoever calls, and hangs up. Ana had already said her order, and hangs up too. She
/// learns why nobody heard it, whichever goodbye comes first.
#[test]
fn passing_who_hangs_up_on_a_no_learns_why_nobody_heard_them() {
    let house = House::new();
    for order_comes_first in [false, true] {
        let (mut shop, mut ana) = house.talk();
        if order_comes_first {
            ana.say("order", b"a lamp").unwrap();
            shop.decline("closed on Sunday").unwrap();
        } else {
            shop.decline("closed on Sunday").unwrap();
            ana.say("order", b"a lamp").unwrap();
        }
        let leaves = thread::spawn(move || shop.hang_up());
        let closed = CallError::Declined("closed on Sunday".to_owned());
        assert!(!closed.is_a_cut());
        assert_eq!(ana.hang_up(), Err(closed));
        // Her goodbye left before she knew of the no.
        let not_heard = CallError::NotAllHeard { messages: 1 };
        assert_eq!(leaves.join().unwrap(), Err(not_heard));
    }
}

/// The shop has heard the whole order, and says no to it after that. Ana hangs up without waiting for the answer: her
/// goodbye says that all was heard, as it always did, and `hear` before it gives the no.
#[test]
fn neutral_a_no_that_comes_after_everything_was_heard_changes_no_goodbye() {
    let house = House::new();
    for waits_for_the_answer in [false, true] {
        let (mut shop, mut ana) = house.talk();
        ana.say("order", b"a lamp").unwrap();
        assert_eq!(shop.hear("order").unwrap(), b"a lamp");
        shop.decline("none left").unwrap();
        let leaves = thread::spawn(move || shop.hang_up());
        let mut told_to_the_shop = Err(CallError::NotAllHeard { messages: 1 });
        if waits_for_the_answer {
            let none_left = CallError::Declined("none left".to_owned());
            assert_eq!(ana.hear("answer"), Err(none_left));
            told_to_the_shop = Ok(());
        }
        assert_eq!(ana.hang_up(), Ok(()));
        assert_eq!(leaves.join().unwrap(), told_to_the_shop);
    }
}

/// The one who says no is told as before that the other end did not hear something else that it had said.
#[test]
fn inverse_the_one_who_says_no_still_learns_what_was_not_heard() {
    let (mut shop, mut ana) = House::new().talk();
    ana.say("order", b"a lamp").unwrap();
    shop.say("news", b"new lamps on Monday").unwrap();
    shop.decline("closed on Sunday").unwrap();
    let leaves = thread::spawn(move || ana.hang_up());
    assert_eq!(shop.hear("order").unwrap(), b"a lamp");
    let not_heard = CallError::NotAllHeard { messages: 2 };
    assert_eq!(shop.hang_up(), Err(not_heard));
    assert_eq!(leaves.join().unwrap(), Ok(()));
}

/// A no does not hide a cut: somebody on the way who holds the goodbye back may hold an order back with it.
#[test]
fn breaking_a_no_without_a_goodbye_is_still_a_cut() {
    let (mut shop, mut ana) = House::new().talk();
    ana.say("order", b"a lamp").unwrap();
    shop.decline("closed on Sunday").unwrap();
    drop(shop);
    assert_eq!(ana.hang_up(), Err(CallError::Cut));
}

/// Two orders are refused, one after the other, and the third is not heard: the last words count.
#[test]
fn derived_of_two_refusals_the_last_one_is_told() {
    let (mut shop, mut ana) = House::new().talk();
    ana.say("order", b"a lamp").unwrap();
    shop.decline("no lamps").unwrap();
    shop.say("note", b"we have candles").unwrap();
    shop.decline("closed now").unwrap();
    let leaves = thread::spawn(move || shop.hang_up());
    let closed = CallError::Declined("closed now".to_owned());
    assert_eq!(ana.hang_up(), Err(closed));
    let not_heard = CallError::NotAllHeard { messages: 3 };
    assert_eq!(leaves.join().unwrap(), Err(not_heard));
}

/// Signs of life are no messages: nobody is told that one of them was not heard.
#[test]
fn neutral_a_sign_of_life_that_nobody_heard_is_no_message_lost() {
    let (mut to_server, to_ana) = House::new().talk();
    to_server.still_here().unwrap();
    let leaves = thread::spawn(move || to_ana.hang_up());
    assert_eq!(to_server.hang_up(), Ok(()));
    assert_eq!(leaves.join().unwrap(), Ok(()));
}

/// Two programs that say a lot at once would wait for each other, if none of them heard anything meanwhile.
#[test]
fn neutral_both_may_say_a_lot_at_the_same_time() {
    let (mut server, mut ana) = House::new().talk();
    let much = vec![7; MOST_BYTES];
    thread::scope(|scope| {
        for peer in [&mut server, &mut ana] {
            let much = &much;
            scope.spawn(move || {
                peer.set_patience(LONG_ENOUGH);
                for _ in 0..3 {
                    peer.say("much", much).unwrap();
                }
                for _ in 0..3 {
                    assert!(peer.hear("much").unwrap() == *much);
                }
            });
        }
    });
}

/// It takes the call and nothing else: what we say fills the line, and we do not wait for ever.
#[test]
fn breaking_who_takes_nothing_holds_nobody() {
    let (mut server, mut ana) = House::new().talk();
    server.set_patience(Duration::from_millis(500));
    let much = vec![7; MOST_BYTES];
    let started = Instant::now();
    let error = std::iter::repeat_with(|| server.say("much", &much)).find_map(Result::err);
    assert_eq!(error, Some(CallError::Silence));
    assert!(started.elapsed() < LONG_ENOUGH);
    // A part of a message has left. The line is free again once she has heard the others, and nothing more is said
    // after that part.
    ana.set_patience(Duration::from_millis(500));
    while ana.hear("much").is_ok() {}
    assert_eq!(server.say("little", b""), Err(CallError::Silence));
    assert_eq!(ana.hear("little"), Err(CallError::Silence));
}

/// Passes everything on between a caller and `server`. What the server hears is first given to `hold`, which may
/// wait.
fn through(server: SocketAddr, hold: impl Fn(usize, &[u8]) + Send + 'static) -> SocketAddr {
    let (listener, address) = open_port();
    thread::spawn(move || {
        let (mut caller, _) = listener.accept().unwrap();
        let mut server = TcpStream::connect(server).unwrap();
        server.set_nodelay(true).unwrap();
        let (mut to_caller, mut from_server) =
            (caller.try_clone().unwrap(), server.try_clone().unwrap());
        thread::spawn(move || {
            std::io::copy(&mut from_server, &mut to_caller).ok();
            to_caller.shutdown(Shutdown::Write).ok();
        });
        let (mut piece, mut passed) = (vec![0; 65_536], 0);
        while let Ok(count @ 1..) = caller.read(&mut piece) {
            hold(passed, &piece[..count]);
            passed += count;
            if server.write_all(&piece[..count]).is_err() {
                break;
            }
        }
        server.shutdown(Shutdown::Write).ok();
    });
    address
}

/// Somebody holds the line, keeps an order back for a second, and lets it go. The order says how old it is.
#[test]
fn derived_an_order_that_was_kept_back_shows_its_age() {
    let house = House::new();
    let (address, caller) = house.answers_one();
    let kept_for = Duration::from_millis(1_000);
    let exchanged = 9_539; // the hello and the request
    let holds = move |passed, _: &[u8]| {
        if passed > exchanged + 100 {
            thread::sleep(kept_for);
        }
    };
    let mut server = house.call(through(address, holds), "ana").unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    server.say("open", &[0; 100]).unwrap();
    ana.hear("open").unwrap();
    let on_time = ana.said_ago();
    server.say("open", b"").unwrap();
    ana.hear("open").unwrap();
    assert!(on_time < kept_for / 2, "{on_time:?}");
    assert!(ana.said_ago() >= kept_for, "{:?}", ana.said_ago());
    // The answer goes the other way, where nobody holds anything.
    thread::sleep(kept_for);
    ana.say("opened", b"").unwrap();
    server.hear("opened").unwrap();
    assert!(server.said_ago() < kept_for / 2, "{:?}", server.said_ago());
}

/// The whole call was slow to begin: what comes then looks older than it is, and never younger.
#[test]
fn neutral_a_call_that_was_kept_back_from_the_start_does_not_look_young() {
    let house = House::new();
    let (address, caller) = house.answers_one();
    let kept_for = Duration::from_millis(400);
    let mut server = house
        .call(through(address, move |_, _| thread::sleep(kept_for)), "ana")
        .unwrap();
    let mut ana = caller.join().unwrap().unwrap();
    server.say("open", b"").unwrap();
    ana.hear("open").unwrap();
    assert!(ana.said_ago() >= kept_for, "{:?}", ana.said_ago());
}

/// Whoever answers hangs up at once, each time: its door is full, or it is a program that does not know us. We try
/// again, then say so when the time is over, and hardly later: the last call may have begun just before.
#[test]
fn inverse_a_door_that_is_full_is_tried_again() {
    let house = House::new();
    let (listener, address) = open_port();
    let (sender, calls) = channel();
    thread::spawn(move || {
        while let Ok(line) = listener.accept() {
            drop(line);
            sender.send(()).unwrap();
        }
    });
    let ana = house.caller("ana").within(Duration::from_secs(3));
    ana.prepare().unwrap();
    for says_a_word in [false, true] {
        let started = Instant::now();
        let outcome = if says_a_word {
            ana.call_and_say(&address.to_string(), &house.server, "sell", b"everything")
        } else {
            ana.call(&address.to_string(), &house.server)
        };
        let (took, call_count) = (started.elapsed(), calls.try_iter().count());
        assert_eq!(refusal(outcome), CallError::HungUpAtTheDoor);
        assert!(took < Duration::from_secs(4), "{took:?}");
        assert!(call_count >= 3, "{call_count} calls");
    }
}

/// The line is cut once the first word has left. Nobody knows whether it was heard: it is not said a second time.
#[test]
fn breaking_a_first_word_that_may_have_been_heard_is_not_said_again() {
    let house = House::new();
    let (listener, address) = open_port();
    let door = Arc::clone(&house.door);
    let heard = Arc::new(Mutex::new(0));
    let count = Arc::clone(&heard);
    thread::spawn(move || {
        loop {
            // The welcome does not come through: only one way is passed on after the answer.
            let (mut caller, _) = listener.accept().unwrap();
            let (inner, inner_address) = open_port();
            let mut to_the_door = TcpStream::connect(inner_address).unwrap();
            let line = next_call(&inner);
            let (door, count) = (Arc::clone(&door), Arc::clone(&count));
            let server = thread::spawn(move || {
                let mut ana = door.let_in(line).unwrap();
                assert_eq!(ana.hear("sell").unwrap(), b"everything");
                *count.lock().unwrap() += 1;
            });
            let mut answer = vec![0; 9_314];
            let mut hello = vec![0; 1_225];
            caller.read_exact(&mut hello).unwrap();
            to_the_door.write_all(&hello).unwrap();
            to_the_door.read_exact(&mut answer).unwrap();
            caller.write_all(&answer).unwrap();
            let mut rest = vec![0; 8_314 + 4 + 10 + 10 + 4 + 16];
            caller.read_exact(&mut rest).unwrap();
            to_the_door.write_all(&rest).unwrap();
            server.join().unwrap();
        }
    });
    let ana = house.caller("ana");
    let outcome = ana.call_and_say(&address.to_string(), &house.server, "sell", b"everything");
    assert_eq!(refusal(outcome), CallError::Cut);
    assert_eq!(*heard.lock().unwrap(), 1);
}

/// What the one who answers says before its welcome.
const ANSWER_BYTES: usize = 9_314;

/// Passes on what a caller says, as it is. What the server says goes through `change`, which is told how many bytes came
/// before.
fn pass_on(
    mut caller: TcpStream,
    server: SocketAddr,
    change: impl Fn(usize, Vec<u8>) -> Vec<u8> + Send + 'static,
) {
    let mut server = TcpStream::connect(server).unwrap();
    let (mut to_caller, mut from_server) =
        (caller.try_clone().unwrap(), server.try_clone().unwrap());
    thread::spawn(move || {
        let (mut piece, mut passed) = (vec![0; 65_536], 0);
        while let Ok(count @ 1..) = from_server.read(&mut piece) {
            let changed = change(passed, piece[..count].to_vec());
            passed += count;
            to_caller.write_all(&changed).ok(); // the caller may have left
        }
    });
    std::io::copy(&mut caller, &mut server).ok();
}

/// Answers one call, and says how many times it was told to sell: once it is over, or after a second.
fn sells_once(house: &House) -> (SocketAddr, Receiver<bool>) {
    let (address, caller) = house.answers_one();
    let (sender, was_heard) = channel();
    thread::spawn(move || {
        let mut ana = caller.join().unwrap().unwrap();
        let order = ana.hear_within(Duration::from_secs(1));
        sender.send(matches!(order, Ok(Some((word, _))) if word == "sell"))
    });
    (address, was_heard)
}

/// Somebody on the line changes one bit of the welcome, and nothing of what Ana says. Her order was heard, once, and she
/// is not told that it was not.
#[test]
fn breaking_a_welcome_that_was_changed_does_not_hide_that_a_word_was_heard() {
    let house = House::new();
    let ana = house.caller("ana");
    // A length that no message has, a byte of what is sealed, and one of the seal.
    for (place, bit) in [(0, 2), (4, 1), (29, 0x80)] {
        for says_a_word in [true, false] {
            let (server, was_heard) = sells_once(&house);
            let (listener, address) = open_port();
            thread::spawn(move || {
                pass_on(next_call(&listener), server, move |before, mut piece| {
                    let place = (ANSWER_BYTES + place).checked_sub(before);
                    if let Some(byte) = place.and_then(|place| piece.get_mut(place)) {
                        *byte ^= bit;
                    }
                    piece
                });
            });
            let address = address.to_string();
            let error = refusal(if says_a_word {
                ana.call_and_say(&address, &house.server, "sell", b"everything")
            } else {
                ana.call(&address, &house.server)
            });
            let expected = if says_a_word {
                CallError::WelcomeChanged
            } else {
                CallError::SomebodyElse
            };
            assert_eq!(error, expected, "{place}");
            assert_eq!(error.may_have_been_heard(), says_a_word);
            assert_eq!(
                error.to_string().contains("may have been heard"),
                says_a_word
            );
            assert_eq!(was_heard.recv_timeout(LONG_ENOUGH), Ok(says_a_word));
        }
    }
}

/// The door is full the first time. The second time, the order is heard, and its welcome is kept back until the time is
/// over: how the first try ended does not hide it.
#[test]
fn breaking_a_door_that_was_full_does_not_hide_that_a_word_was_heard() {
    let house = House::new();
    let (server, was_heard) = sells_once(&house);
    let (listener, address) = open_port();
    thread::spawn(move || {
        drop(next_call(&listener));
        pass_on(next_call(&listener), server, |before, mut piece| {
            piece.truncate(ANSWER_BYTES.saturating_sub(before));
            piece
        });
    });
    let ana = house.caller("ana").within(Duration::from_secs(2));
    ana.prepare().unwrap();
    let outcome = ana.call_and_say(&address.to_string(), &house.server, "sell", b"everything");
    let error = refusal(outcome);
    assert_eq!(
        (&error, error.may_have_been_heard()),
        (&CallError::Silence, true)
    );
    assert_eq!(was_heard.recv_timeout(LONG_ENOUGH), Ok(true));
}

/// Another program, or nobody of ours: it says what to look at, and no word of messages that may be lost.
#[test]
fn breaking_who_hangs_up_at_the_door_is_told_apart() {
    let house = House::new();
    let (listener, address) = open_port();
    let other = thread::spawn(move || drop(listener.accept().unwrap()));
    let refused = refusal(house.call(address, "ana"));
    assert_eq!(refused, CallError::HungUpAtTheDoor);
    assert!(
        refused.is_a_cut()
            && refused
                .to_string()
                .starts_with("the other end hung up before")
    );
    other.join().unwrap();
}

/// Somebody waits in front of a door, and the program behind it is frozen: it takes the call, and says nothing. The
/// one who calls has said how long is too long.
#[test]
fn breaking_a_call_ends_when_the_caller_said_even_when_nobody_speaks() {
    let house = House::new();
    let (listener, address) = open_port();
    let frozen = thread::spawn(move || {
        let (line, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(3));
        drop(line);
    });
    let time = Duration::from_millis(500);
    let ana = house.caller("ana").within(time);
    ana.prepare().unwrap();
    let started = Instant::now();
    let outcome = ana.call(&address.to_string(), &house.server);
    let waited = started.elapsed();
    assert_eq!(refusal(outcome), CallError::Silence);
    assert!(
        waited >= time && waited < Duration::from_secs(2),
        "{waited:?}"
    );
    frozen.join().unwrap();
}

const MOST_LOOKS_AT_THE_KEYS: usize = 20;

/// The first call of the day signs, and the time that the caller gave is over long before. It ends in time all the same,
/// and the keys are there for the next one.
#[test]
fn breaking_a_call_that_has_a_time_ends_in_this_time_the_first_time_too() {
    let house = House::new();
    let time = Duration::from_millis(5);
    let ana = house.caller("ana").within(time);
    let started = Instant::now();
    let outcome = ana.call("127.0.0.1:1", &house.server);
    let waited = started.elapsed();
    assert_eq!(refusal(outcome), CallError::KeysNotReady);
    ana.prepare().unwrap(); // it waits for the signature that has begun
    let signed_after = started.elapsed();
    assert!(waited < signed_after, "{waited:?} {signed_after:?}");
    // On a loaded computer, five milliseconds may not be enough to look at keys that are there.
    let mut outcomes = (0..MOST_LOOKS_AT_THE_KEYS)
        .map(|_| refusal(ana.call("127.0.0.1:1", &house.server)))
        .skip_while(|refused| *refused == CallError::KeysNotReady);
    assert!(matches!(
        outcomes.next(),
        Some(CallError::NoAddress { .. } | CallError::Silence)
    ));
}

/// Our own signature took all the time that the call had: nobody was called, and the error says so, with what to do. Once
/// the keys are signed, the same program is let in.
#[test]
fn breaking_a_time_that_our_own_signature_took_is_not_the_silence_of_the_other_end() {
    let house = House::new();
    let (listener, address) = open_port();
    let ana = house.caller("ana");
    let hurried = ana.clone().within(Duration::from_millis(5));
    let error = refusal(hurried.call(&address.to_string(), &house.server));
    assert_eq!(error, CallError::KeysNotReady);
    let told = error.to_string();
    for word in ["nobody was called", "`prepare`", "`fast-signatures`"] {
        assert!(told.contains(word), "{told}");
    }
    ana.prepare().unwrap(); // it waits for the signature that has begun
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

    let (open_door, caller) = house.answers_one();
    let in_time = ana.within(Duration::from_secs(20));
    assert!(in_time.call(&open_door.to_string(), &house.server).is_ok());
    caller.join().unwrap().unwrap();
}

/// Somebody hangs up on her three times, then nobody answers any more. All her tries of one call show the same pair,
/// and the next call another one: 256 pairs are enough for 256 calls.
#[test]
fn derived_the_tries_of_one_call_take_one_pair() {
    let house = House::new();
    let ana = house.caller("ana");
    let shown = [(), ()].map(|()| {
        let (listener, address) = open_port();
        let hangs_up = thread::spawn(move || {
            [(), (), ()].map(|()| {
                let mut hello = vec![0; 1_225];
                let (mut line, _) = listener.accept().unwrap();
                line.read_exact(&mut hello).unwrap();
                hello
            })
        });
        let outcome = ana.call(&address.to_string(), &house.server);
        assert_eq!(refusal(outcome), CallError::HungUpAtTheDoor);
        let [first, second, third] = hangs_up.join().unwrap();
        assert!(first == second && second == third);
        first
    });
    assert_ne!(shown[0], shown[1]);
}

/// The time to begin is not the time to talk: a call that began goes on after it.
#[test]
fn neutral_the_time_to_begin_a_call_does_not_end_it() {
    let house = House::new();
    let time = Duration::from_secs(2);
    let ana = house.caller("ana").within(time);
    ana.prepare().unwrap();
    let (address, caller) = house.answers_one();
    let mut server = ana.call(&address.to_string(), &house.server).unwrap();
    let mut in_the_house = caller.join().unwrap().unwrap();
    thread::sleep(time + Duration::from_millis(200));
    server.say("late", b"still here").unwrap();
    assert_eq!(in_the_house.hear("late").unwrap(), b"still here");
}

/// Somebody who wants to wait for ever says so with the longest time that there is.
#[test]
fn derived_the_longest_time_is_a_time_like_another() {
    let house = House::new();
    let (address, caller) = house.answers_one();
    let ana = house.caller("ana").within(Duration::MAX);
    let mut server = ana.call(&address.to_string(), &house.server).unwrap();
    let mut in_the_house = caller.join().unwrap().unwrap();
    server.set_patience(Duration::MAX);
    server.say("say", b"").unwrap();
    assert_eq!(
        in_the_house.hear_within(Duration::MAX).unwrap().unwrap().0,
        "say"
    );
    in_the_house.say("said", b"").unwrap();
    server.hear("said").unwrap();
}

#[test]
fn breaking_an_address_where_nobody_is_says_which_one() {
    let house = House::new();
    let ana = house.caller("ana");
    for address in ["127.0.0.1", "127.0.0.1:http", "my-house.invalid:7100"] {
        let error = refusal(ana.call(address, &house.server));
        let is_it =
            matches!(&error, CallError::NoAddress { address: shown, .. } if shown == address);
        assert!(
            is_it && error.to_string().starts_with(&format!("{address}: ")),
            "{error}"
        );
    }
    let (listener, address) = open_port();
    drop(listener);
    let error = refusal(ana.call(&address.to_string(), &house.server));
    let nobody = CallError::NoAddress {
        address: address.to_string(),
        kind: ErrorKind::ConnectionRefused,
    };
    assert_eq!(error, nobody);
}

#[test]
fn inverse_somebody_whose_key_is_taken_away_no_longer_comes_in() {
    let house = House::new();
    let address = house.echoes();
    let ben_in_the_house = house.call(address, "ben").unwrap();
    let ben = house.person("ben");
    assert_eq!(house.door.still_lets_in(&ben), Ok(true));
    std::fs::remove_file(house.folder.join("people/ben.public")).unwrap();
    assert_eq!(house.door.still_lets_in(&ben), Ok(false));
    assert_eq!(refusal(house.call(address, "ben")), CallError::Refused);
    assert!(house.call(address, "ana").is_ok());
    ben_in_the_house.hang_up().unwrap();
}

/// The list is on a disk or in a database that does not answer. That says nothing of Ana: she is not told that she
/// may not come in.
#[test]
fn neutral_a_list_that_cannot_be_read_refuses_nobody() {
    let house = House::new();
    let in_the_list = house.person("ana");
    let is_there = Arc::new(Mutex::new(false));
    let (list, asked) = (Arc::clone(&is_there), Arc::new(Mutex::new(Vec::new())));
    let keys_asked = Arc::clone(&asked);
    let people = move |key: &PublicKey| -> std::io::Result<Option<Person>> {
        keys_asked.lock().unwrap().push(*key);
        if *list.lock().unwrap() {
            Ok(Some(in_the_list.clone()))
        } else {
            Err(ErrorKind::TimedOut.into())
        }
    };
    let own_key = OwnKey::from_file(house.folder.join("server.secret")).unwrap();
    let door = Arc::new(Door::new(PURPOSE, own_key, people).unwrap());
    for (is_readable, expected) in [(false, Some(CallError::HungUpAtTheDoor)), (true, None)] {
        *is_there.lock().unwrap() = is_readable;
        let (listener, address) = open_port();
        let door = Arc::clone(&door);
        let server = thread::spawn(move || door.let_in(next_call(&listener)).map(drop));
        let mut ana = house.caller("ana");
        if !is_readable {
            // The second time that she calls, nobody answers any more.
            ana = ana.within(Duration::from_millis(300));
        }
        ana.prepare().unwrap();
        assert_eq!(
            ana.call(&address.to_string(), &house.server).err(),
            expected
        );
        let of_the_server = server.join().unwrap();
        let not_read = Err(CallError::ListNotRead {
            kind: ErrorKind::TimedOut,
            why: "timed out".to_owned(),
        });
        assert_eq!(of_the_server, if is_readable { Ok(()) } else { not_read });
    }
    assert_eq!(*asked.lock().unwrap(), [house.person("ana").key; 2]);
}

/// A key that the program keeps itself: nothing is written anywhere.
#[test]
fn neutral_a_key_in_memory_calls_as_well() {
    let house = House::new();
    let files = || std::fs::read_dir(&house.folder).unwrap().count();
    let before = files();
    let caller = Caller::new(PURPOSE, OwnKey::in_memory(house.secret_key("ana")));
    let (address, answers) = house.answers_one();
    assert_eq!((caller.file_of_the_day(), caller.prepare()), (None, Ok(())));
    assert!(caller.call(&address.to_string(), &house.server).is_ok());
    assert_eq!(answers.join().unwrap().unwrap().person().name, "ana");
    assert_eq!(files(), before);
}

/// What the errors and the types show of themselves is for a log: nothing secret, and nothing of what was said.
#[test]
fn derived_what_is_shown_holds_no_secret() {
    let house = House::new();
    let (mut server, ana) = house.talk();
    server.say("secret", b"the code is 1234").unwrap();
    let caller = house.caller("ana");
    let shown = format!("{server:?} {ana:?} {caller:?} {:?}", house.door);
    let secret = std::fs::read_to_string(house.folder.join("ana.secret")).unwrap();
    assert!(
        !shown.contains("1234") && !shown.contains(&secret[..16]),
        "{shown}"
    );
    assert!(
        shown.contains("KnownPeer") && shown.contains("ana"),
        "{shown}"
    );
}

/// A log tells one side from another by what it is for.
#[test]
fn derived_what_is_shown_says_whose_side_it_is() {
    let house = House::new();
    for shown in [
        format!("{:?}", house.caller("ana")),
        format!("{:?}", house.door),
    ] {
        assert!(shown.contains(PURPOSE), "{shown}");
    }
}
