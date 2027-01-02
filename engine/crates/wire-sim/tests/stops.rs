//! A device that fills up, a phone that closes the app: the write stops. What is in memory is then ahead of what was kept, and is
//! not to be trusted. The simulator stops it here and there, by chance. Here it stops at each place where it can, one after
//! another, and the device does not die: it goes on, and asks for the same again.

use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use wire_core::{Engine, Setup, State};
use wire_server::{mem::MemDb, Service};
use wire_sim::{log_key, randomness, sign};
use wire_types::*;

const NOW: u64 = 1_800_000_000_000;
/// The places are shared out among so many worlds, each in its thread.
const WORLDS: u64 = 8;

struct Server {
    service: Service,
    db: MemDb,
    log: bool,
}
impl Server {
    fn new(log: bool) -> Self {
        Self { service: if log { Service::with_log(log_key()) } else { Service::default() }, db: MemDb::default(), log }
    }
    fn engine(&self, person: u8) -> Engine {
        let account = k256::ecdsa::SigningKey::from_slice(&[person; 32]).unwrap();
        let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(person.into())).unwrap();
        let st = setup.statement(address_of(account.verifying_key()), &[], NOW).unwrap();
        let mut e = setup.admit(&[sign(&account, st)]).unwrap();
        if self.log {
            e.trust_log(log_key().verifying_key().to_bytes()).unwrap();
        }
        e
    }
    fn ask(&mut self, by: DeviceId, r: Request) -> Response {
        self.service.handle(&mut self.db, by, r, NOW).unwrap().0
    }
    fn honest(&mut self, all: &mut [&mut Engine]) {
        for _ in 0..3 {
            for e in all.iter_mut() {
                e.connected();
                let mut left = 300;
                while let Some(r) = e.next_request(NOW).unwrap() {
                    let answer = self.ask(e.me().device, r.clone());
                    e.handle(&r, answer, NOW).unwrap();
                    left -= 1;
                    assert!(left > 0, "it never finishes: {r:?}");
                }
            }
        }
    }
    /// All that a device has to do, with a disk that stops once: the `place`th time that SQLite looks up. Whether it got that far.
    fn stopped(&mut self, e: &mut Engine, place: u64, first: impl FnOnce(&mut Engine)) -> bool {
        let looked = Arc::new(AtomicU64::new(0));
        let count = looked.clone();
        e.disk().progress_handler(1, Some(move || count.fetch_add(1, Ordering::Relaxed) + 1 == place)).unwrap();
        first(e);
        e.connected();
        for _ in 0..300 {
            match e.next_request(NOW) {
                Ok(Some(r)) => {
                    let answer = self.ask(e.me().device, r.clone());
                    let _ = e.handle(&r, answer, NOW);
                }
                Ok(None) => break,
                Err(_) => {}
            }
        }
        e.disk().progress_handler(0, None::<fn() -> bool>).unwrap();
        looked.load(Ordering::Relaxed) >= place
    }
}
fn troubles(e: &Engine) -> Vec<String> {
    e.troubles().unwrap().into_iter().map(|t| t.what).collect()
}
fn all_of(e: &Engine, g: GroupId) -> Vec<String> {
    let all = e.messages(g, None, usize::MAX).unwrap();
    let mut all: Vec<_> = all.into_iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect();
    all.sort();
    all
}
/// Every place from the first to the last there is.
fn everywhere(at_least: u64, world: impl Fn(&mut dyn Iterator<Item = u64>) -> u64 + Sync) {
    let world = &world;
    let places = std::thread::scope(|s| {
        let all: Vec<_> = (1..=WORLDS).map(|n| s.spawn(move || world(&mut (n..).step_by(WORLDS as usize)))).collect();
        all.into_iter().map(|w| w.join().unwrap()).min().unwrap()
    });
    assert!(places > at_least, "only {places} places");
}

/// It reads messages, follows a change of the group, makes one and writes. Afterwards nothing is missing and nothing is twice, and
/// everybody is still in the same group.
fn in_a_group(log: bool) {
    everywhere(1000, |places| {
        let mut s = Server::new(log);
        let (mut a, mut b, mut c) = (s.engine(1), s.engine(2), s.engine(3));
        s.honest(&mut [&mut a, &mut b, &mut c]);
        let g = a.open_channel().unwrap();
        s.honest(&mut [&mut a]);
        let bob = b.me().account;
        a.add(g, bob).unwrap();
        a.add(g, c.me().account).unwrap();
        s.honest(&mut [&mut a, &mut b, &mut c]);
        a.change_rules(g, |p| p.admins = List(vec![bob])).unwrap();
        s.honest(&mut [&mut a, &mut b, &mut c]);
        let mut said = Vec::new();
        for (round, place) in places.enumerate() {
            for (e, text) in [(&mut a, format!("a{place}")), (&mut c, format!("c{place}"))] {
                e.send(g, 1, text.as_bytes(), NOW).unwrap();
                said.push(text);
            }
            a.change_rules(g, |p| p.members_invite = round % 2 == 0).unwrap();
            s.honest(&mut [&mut a, &mut c]);
            let mine = format!("b{place}");
            let stopped = s.stopped(&mut b, place, |b| {
                // With its name: a disk can stop when all was kept and only saying so was left.
                while b.send_as(g, u128::from(place).to_be_bytes(), 1, mine.as_bytes(), NOW).is_err() {}
                while b.change_rules(g, |p| p.members_invite = round % 4 < 2).is_err() {}
            });
            said.push(mine);
            said.sort();
            s.honest(&mut [&mut b, &mut a, &mut c]);
            assert_eq!(troubles(&b), [""; 0], "stopped at {place}");
            assert!(all_of(&b, g) == said, "stopped at {place}: not the same messages");
            assert_eq!(b.fingerprint(g).unwrap(), a.fingerprint(g).unwrap(), "stopped at {place}");
            if !stopped {
                for e in [&a, &c] {
                    assert_eq!(troubles(e), [""; 0]);
                    assert!(all_of(e, g) == said);
                }
                return place;
            }
        }
        unreachable!()
    });
}
#[test]
fn a_write_that_stops_anywhere_loses_nothing() {
    in_a_group(false);
}
#[test]
fn nor_with_the_log_of_accounts() {
    in_a_group(true);
}

/// A device that comes into a group while its disk stops, with a welcome or by itself with an invitation.
fn coming_in(by_itself: bool) {
    everywhere(500, |places| {
        for place in places {
            let mut s = Server::new(false);
            let (mut a, mut b) = (s.engine(1), s.engine(2));
            s.honest(&mut [&mut a, &mut b]);
            let g = a.open_channel().unwrap();
            s.honest(&mut [&mut a]);
            let link = SigningKey::from_bytes(&[7; 32]);
            let i = a.invite(g, Audience::Link(link.verifying_key().to_bytes()), NOW / 1000 + 86_400).unwrap();
            if !by_itself {
                a.add(g, b.me().account).unwrap();
            }
            s.honest(&mut [&mut a]);
            let ticket = Ticket::for_link(i, &link, b.me().device);
            let stopped = s.stopped(&mut b, place, |b| while by_itself && b.accept(&ticket).is_err() {});
            s.honest(&mut [&mut b, &mut a]);
            assert_eq!(troubles(&b), [""; 0], "stopped at {place}");
            assert_eq!(b.chats().unwrap()[0].state, State::Active, "stopped at {place}");
            a.send(g, 1, b"welcome", NOW).unwrap();
            b.send(g, 1, b"thank you", NOW).unwrap();
            s.honest(&mut [&mut a, &mut b]);
            for e in [&a, &b] {
                assert_eq!(all_of(e, g), ["thank you", "welcome"], "stopped at {place}");
            }
            assert_eq!(b.fingerprint(g).unwrap(), a.fingerprint(g).unwrap(), "stopped at {place}");
            if !stopped {
                return place;
            }
        }
        unreachable!()
    });
}
#[test]
fn a_device_comes_in_with_a_welcome() {
    coming_in(false);
}
#[test]
fn a_device_comes_in_by_itself() {
    coming_in(true);
}
