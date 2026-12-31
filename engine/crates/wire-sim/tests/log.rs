//! W3 and W16 of docs/wire/ATAQUES.md: the real engine against a server that shows some devices to one person and others to
//! another, and against somebody in a chat who makes up the messages of the engine.

use rusqlite::Connection;
use wire_core::{Engine, News, Profile, Setup};
use wire_log::{Audit, Change};
use wire_server::{mem::MemDb, store::Tx, Service};
use wire_sim::{log_key, randomness, sign};
use wire_types::*;

const NOW: u64 = 1_800_000_000_000;
const WEEK: u64 = 7 * 86_400_000;

fn account(n: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap()
}
fn key() -> [u8; 32] {
    log_key().verifying_key().to_bytes()
}
/// A device more for a person who has said this until now.
fn device(person: u8, seed: u64, chain: &[SignedStatement], trusts: bool) -> Engine {
    let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(seed)).unwrap();
    let st = setup.statement(address_of(account(person).verifying_key()), chain, NOW).unwrap();
    let mut e = setup.admit(&[chain, &[sign(&account(person), st)]].concat()).unwrap();
    if trusts {
        e.trust_log(key()).unwrap();
    }
    e
}

type Cheat<'a> = &'a mut dyn FnMut(&Request, Response) -> Response;
struct Server {
    service: Service,
    db: MemDb,
    now: u64,
}
impl Server {
    fn new() -> Self {
        Self { service: Service::with_log(log_key()), db: MemDb::default(), now: NOW }
    }
    fn ask(&mut self, by: DeviceId, r: Request) -> Response {
        self.service.handle(&mut self.db, by, r, self.now).unwrap().0
    }
    fn serve(&mut self, e: &mut Engine, cheat: Cheat) {
        e.connected();
        for _ in 0..300 {
            let Some(r) = e.next_request(self.now).unwrap() else { return };
            let a = self.ask(e.me().device, r.clone());
            // What travels is bytes.
            let a = Response::from_bytes(&cheat(&r, a).to_bytes()).unwrap();
            let _ = e.handle(&r, a, self.now);
        }
        panic!("it never finishes: {:?}", e.next_request(self.now).unwrap());
    }
    fn honest(&mut self, all: &mut [&mut Engine]) {
        for _ in 0..3 {
            all.iter_mut().for_each(|e| self.serve(e, &mut |_, a| a));
        }
    }
    /// The whole log, read by somebody who has nothing to do with the server.
    fn audit(&mut self) -> Result<(), wire_log::AuditError> {
        let nobody = AccountId([9; 32]);
        let q = Request::Prove(Question { account: nobody, seen: None });
        let Response::Proven(p) = self.ask(DeviceId([0; 32]), q) else { panic!("no log") };
        let mut audit = Audit::new(p.head.era);
        self.db.records().iter().try_for_each(|(r, c)| audit.next(r, c))?;
        audit.is(&p.head)
    }
}
fn troubles(e: &Engine) -> Vec<String> {
    e.troubles().unwrap().into_iter().map(|t| t.what).collect()
}
fn texts(e: &Engine, g: GroupId) -> Vec<String> {
    e.messages(g, None, 1000).unwrap().into_iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect()
}
fn inside(e: &mut Engine, g: GroupId) -> Vec<DeviceId> {
    e.members(g).unwrap().into_iter().map(|m| m.device).collect()
}
/// A person with two devices, who takes the first one out from the second. Gives the two, and the database from before.
fn stolen(s: &mut Server) -> (Engine, Engine, MemDb) {
    let mut lost = device(1, 1, &[], true);
    s.honest(&mut [&mut lost]);
    let mut good = device(1, 2, lost.chain(), true);
    s.honest(&mut [&mut good]);
    let before = s.db.clone();
    let bye = sign(&account(1), good.goodbye_to(lost.me().device, NOW).unwrap());
    good.say(&[good.chain(), &[bye]].concat()).unwrap();
    s.honest(&mut [&mut good]);
    (lost, good, before)
}

#[test]
fn with_an_honest_server_nobody_notices_that_there_is_a_log() {
    let mut s = Server::new();
    let (mut a, mut b) = (device(1, 1, &[], true), device(2, 2, &[], true));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    for n in 0..12u64 {
        s.now = NOW + n * WEEK / 4;
        a.send(g, 1, format!("a{n}").as_bytes(), s.now).unwrap();
        b.send(g, 1, format!("b{n}").as_bytes(), s.now).unwrap();
        s.honest(&mut [&mut a, &mut b]);
    }
    assert_eq!((troubles(&a), troubles(&b)), (vec![], vec![]));
    assert_eq!(texts(&a, g).len(), 24);
    assert_eq!(texts(&a, g), texts(&b, g));
    // Each has told the other what they saw, at once and then once a week, behind something that they wrote.
    let envelopes = s.db.log_of(g).iter().filter(|e| !e.1.is_commit).count();
    assert_eq!(envelopes, 24 + 2 * 3);
    assert!(a.two_logs().unwrap().is_none());
    s.audit().unwrap();
}

/// The server and whoever has the stolen device work together: when somebody new writes to the account, it gives the keys of
/// that device and says nothing of the other. The device is good, because its account did let it in once.
#[test]
fn a_device_that_was_taken_out_is_not_let_in_although_the_server_offers_it() {
    for trusts in [false, true] {
        let mut s = Server::new();
        let (lost, good, mut before) = stolen(&mut s);
        let mut b = device(2, 3, &[], trusts);
        s.honest(&mut [&mut b]);
        let g = b.open_dm(good.me().account).unwrap();
        let of_old = |r: &Request, a: Response| match r {
            Request::ClaimKeyPackages(whose) if *whose == lost.me().account => {
                let key = before.take_key_package(lost.me().device).unwrap().unwrap();
                Response::KeyPackages(List(vec![ClaimedKeyPackage {
                    device: lost.me().device,
                    key_package: Blob(key),
                }]))
            }
            _ => a,
        };
        // The server itself takes the change: it is the one that cheats.
        let mut cheat = of_old;
        b.connected();
        let mut commit = None;
        for _ in 0..100 {
            let Some(r) = b.next_request(NOW).unwrap() else { break };
            if let Request::Commit(c) = &r {
                commit = Some(c.clone());
                break;
            }
            let a = s.ask(b.me().device, r.clone());
            b.handle(&r, cheat(&r, a), NOW).unwrap();
        }
        // This is what the log is for: without it, the next message was going to be closed for the stolen device.
        assert_eq!(commit.is_some(), !trusts);
        if trusts {
            assert_eq!(inside(&mut b, g), [b.me().device]);
            // With the true keys, the one that is let in is the one that the account has.
            s.now += 60_000;
            s.honest(&mut [&mut b]);
            assert_eq!(inside(&mut b, g).len(), 2);
            assert!(inside(&mut b, g).contains(&good.me().device));
            assert_eq!(troubles(&b), [""; 0]);
        }
    }
}

/// The same device, by the other door: it comes into the chat by itself, with a server that lets it. Nothing that is written from
/// then on is for it, also if the server does not want to talk of the log: then what is written waits.
#[test]
fn a_device_that_was_taken_out_and_comes_in_by_itself_reads_nothing() {
    for (trusts, mute) in [(false, false), (true, false), (true, true)] {
        let mut s = Server::new();
        let (mut good, mut b) = (device(1, 2, &[], true), device(2, 3, &[], trusts));
        s.honest(&mut [&mut good, &mut b]);
        let g = b.open_dm(good.me().account).unwrap();
        s.honest(&mut [&mut b, &mut good]);
        // With `b` away, she has another device, which is stolen before it comes into the chat, and she takes it out.
        let mut lost = device(1, 1, good.chain(), true);
        let all = List(lost.chain().to_vec());
        assert_eq!(s.ask(lost.me().device, Request::Register(Register { chain: all })), Response::Done);
        s.honest(&mut [&mut good]);
        let mut before = s.db.clone();
        let bye = sign(&account(1), good.goodbye_to(lost.me().device, NOW).unwrap());
        good.say(&[good.chain(), &[bye]].concat()).unwrap();
        s.honest(&mut [&mut good]);
        s.db.let_back_in(lost.me().device);
        let service = Service::with_log(log_key());
        let mut accomplice = |r: &Request, a: Response| match r {
            Request::Register(_) => Response::Done,
            // To the thief it does not hide that they are a thief; it just does not say it.
            Request::Prove(_) => service.handle(&mut before, DeviceId([0; 32]), r.clone(), NOW).unwrap().0,
            _ => a,
        };
        lost.connected();
        for _ in 0..100 {
            let Some(r) = lost.next_request(NOW).unwrap() else { break };
            let a = s.ask(lost.me().device, r.clone());
            let _ = lost.handle(&r, accomplice(&r, a), NOW);
        }
        assert!(inside(&mut lost, g).contains(&lost.me().device), "it is in: {:?}", troubles(&lost));
        b.send(g, 1, b"nobody else hears this", NOW).unwrap();
        if mute {
            for _ in 0..3 {
                s.serve(&mut b, &mut |r, a| {
                    if matches!(r, Request::Prove(_)) {
                        Response::Refused(Refusal::NotFound)
                    } else {
                        a
                    }
                });
                s.serve(&mut lost, &mut accomplice);
            }
            assert!(inside(&mut b, g).contains(&lost.me().device));
            assert_eq!(b.messages(g, None, 9).unwrap()[0].seq, None, "it waits, in sight");
            assert_eq!(troubles(&b)[0], "the server does not show its log of accounts");
            assert_eq!(texts(&lost, g), [""; 0]);
            s.now += 3_600_000;
        }
        s.honest(&mut [&mut b]);
        s.serve(&mut lost, &mut accomplice);
        s.honest(&mut [&mut good]);
        assert_eq!(texts(&good, g), ["nobody else hears this"]);
        // Without the log it does hear it.
        assert_eq!(texts(&lost, g).is_empty(), trusts);
        assert_eq!(inside(&mut b, g).contains(&lost.me().device), !trusts);
    }
}

/// The program dies while it takes the answer that says that the device is out, at each place where it can. When it opens again the
/// server no longer wants to talk of the log. What it had not finished learning is not taken for learnt.
#[test]
fn dying_while_it_learns_who_is_out_lets_nobody_read() {
    let mut deaths = 0;
    for at in 1..8 {
        let mut s = Server::new();
        let (mut good, mut b) = (device(1, 2, &[], true), device(2, 3, &[], true));
        s.honest(&mut [&mut good, &mut b]);
        let g = b.open_dm(good.me().account).unwrap();
        s.honest(&mut [&mut b, &mut good]);
        let her = good.me().account;
        let mut lost = device(1, 1, good.chain(), true);
        let all = List(lost.chain().to_vec());
        s.ask(lost.me().device, Request::Register(Register { chain: all }));
        s.honest(&mut [&mut good]);
        // It comes in while it still may, and is taken out of the account afterwards. The server says nothing of it.
        s.serve(&mut lost, &mut |_, a| a);
        let bye = sign(&account(1), good.goodbye_to(lost.me().device, NOW).unwrap());
        let chain = List([good.chain(), &[bye]].concat());
        assert_eq!(s.ask(good.me().device, Request::Register(Register { chain })), Response::Done);
        s.db.let_back_in(lost.me().device);

        b.send(g, 1, b"nobody else hears this", NOW).unwrap();
        b.connected();
        for _ in 0..100 {
            let Some(r) = b.next_request(NOW).unwrap() else { break };
            assert!(!matches!(r, Request::Publish(_)) || deaths > 0, "it wrote before it knew");
            let a = s.ask(b.me().device, r.clone());
            if matches!(&r, Request::Prove(q) if q.account == her) {
                let mut left = at;
                let stop = move || {
                    left -= 1;
                    left == 0
                };
                b.disk().commit_hook(Some(stop)).unwrap();
                let died = b.handle(&r, a, NOW).is_err();
                b.disk().commit_hook(None::<fn() -> bool>).unwrap();
                deaths += u32::from(died);
                break;
            }
            b.handle(&r, a, NOW).unwrap();
        }
        let mut b = Setup::open(b.close(), randomness(77)).unwrap().start().unwrap().unwrap();
        b.trust_log(key()).unwrap();
        for _ in 0..3 {
            s.serve(&mut b, &mut |r, a| match r {
                Request::Prove(_) => Response::Refused(Refusal::NotFound),
                _ => a,
            });
        }
        // Either it is out, or nothing has been said in front of it.
        let went = b.messages(g, None, 9).unwrap()[0].seq.is_some();
        assert!(!went || !inside(&mut b, g).contains(&lost.me().device), "it died at commit {at}, and then it wrote");
    }
    assert!(deaths >= 2, "it only died {deaths} times");
}

/// It does say which devices there are, and leaves out the end; or it does not want to talk about it.
#[test]
fn what_the_log_does_not_prove_lets_nobody_in() {
    let why = [
        "the devices that the server gave are not the ones in the log of accounts",
        "the server does not show its log of accounts",
        "the log of accounts is not signed with its key",
        "the end of the log of accounts was not shown",
    ];
    for (how, why) in why.into_iter().enumerate() {
        let mut s = Server::new();
        let (_, good, _) = stolen(&mut s);
        let her = good.me().account;
        let mut b = device(2, 3, &[], true);
        s.honest(&mut [&mut b]);
        let g = b.open_dm(her).unwrap();
        s.serve(&mut b, &mut |r, a| match (r, a) {
            (Request::Prove(q), Response::Proven(mut p)) if q.account == her => {
                match how {
                    0 => p.chain.0.truncate(2),
                    1 => return Response::Refused(Refusal::NotFound),
                    2 => p.head = Head::new(&account_key(), p.head.era, p.head.size, p.head.root, p.head.at),
                    _ => p.last = None,
                }
                Response::Proven(p)
            }
            (_, a) => a,
        });
        assert_eq!(inside(&mut b, g), [b.me().device], "{why}");
        assert_eq!(troubles(&b), [why]);
        assert!(b.news().contains(&News::Log));
        // As soon as the server says the truth, it goes on.
        s.now += 60_000;
        s.honest(&mut [&mut b]);
        assert!(inside(&mut b, g).contains(&good.me().device), "{why}");
    }
}
fn account_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[13; 32])
}

/// The server signs two logs: one for a person and another for everybody else. Each of them, alone, checks perfectly. When
/// those two write to each other, both signatures are in the hands of one of them.
#[test]
fn two_people_who_were_shown_two_logs_find_out() {
    // The other log has as many entries as the true one, or more, or fewer.
    for (more_here, more_there) in [(1, 1), (1, 3), (3, 1)] {
        let mut s = Server::new();
        let (mut a, mut b) = (device(1, 1, &[], true), device(2, 2, &[], true));
        s.honest(&mut [&mut a, &mut b]);
        let g = a.open_dm(b.me().account).unwrap();
        s.honest(&mut [&mut a, &mut b]);
        let mut other = Server { db: s.db.clone(), ..Server::new() };
        let new = |s: &mut Server, from: u8, many: u8| {
            (from..from + many).for_each(|n| s.honest(&mut [&mut device(n, n.into(), &[], false)]));
        };
        new(&mut s, 50, more_here);
        new(&mut other, 80, more_there);
        let b_is = b.me().device;
        // About accounts, `b` is only told what the other log says.
        let mut lie = |r: &Request, a: Response| match r {
            Request::Prove(_) => other.ask(DeviceId([0; 32]), r.clone()),
            // Whichever of its two logs has those sizes.
            Request::LogPath(_) if matches!(a, Response::Refused(_)) => other.ask(b_is, r.clone()),
            _ => a,
        };
        s.serve(&mut a, &mut |_, a| a);
        s.serve(&mut b, &mut lie);
        assert_eq!(troubles(&b), [""; 0], "alone it cannot be told");
        a.send(g, 1, b"are you there?", NOW).unwrap();
        s.serve(&mut a, &mut |_, a| a);
        s.serve(&mut b, &mut lie);
        s.serve(&mut b, &mut lie);
        assert_eq!(texts(&b, g), ["are you there?"]);
        assert!(troubles(&b).contains(&"the server keeps two logs of accounts".to_owned()), "{:?}", troubles(&b));
        let (one, two) = b.two_logs().unwrap().unwrap();
        assert!(one.is_signed_by(&key()) && two.is_signed_by(&key()));
        assert_ne!(one.root, two.root);
        // Whoever had already seen the true one is not taken to the other: they notice by themselves.
        assert_eq!(troubles(&a), [""; 0]);
        s.serve(&mut a, &mut lie);
        let why = if more_there < more_here {
            "the log of accounts got shorter"
        } else {
            "the log of accounts is not the one of before"
        };
        assert_eq!(troubles(&a), [why]);
    }
}

/// It says that it cannot show it now, and always says so. After a day of asking each hour, that is an answer too.
#[test]
fn a_server_that_never_shows_that_its_log_is_one_is_told_of() {
    let mut s = Server::new();
    let (mut a, mut b) = (device(1, 1, &[], true), device(2, 2, &[], true));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    a.send(g, 1, b"are you there?", NOW).unwrap();
    s.serve(&mut a, &mut |_, a| a);
    s.honest(&mut [&mut device(50, 50, &[], false)]);
    let mut asked = 0;
    for hour in 0..30 {
        s.now = NOW + hour * 3_600_000;
        assert_eq!(troubles(&b).is_empty(), asked < 24, "after {asked}");
        s.serve(&mut b, &mut |r, a| match r {
            Request::LogPath(_) => {
                asked += 1;
                Response::Refused(Refusal::NotFound)
            }
            _ => a,
        });
    }
    assert_eq!(
        (asked, troubles(&b)),
        (24, vec!["the server does not show that its log of accounts is one".to_owned()])
    );
}

/// In one and the same log, the server puts an account back to how it was. Each proof is good, and the device remembers.
#[test]
fn what_an_account_said_is_not_taken_back() {
    let mut s = Server::new();
    let (_, good, _) = stolen(&mut s);
    let her = good.me().account;
    let mut b = device(2, 3, &[], true);
    b.look_up(her);
    s.honest(&mut [&mut b]);
    b.look_up(her);
    s.serve(&mut b, &mut |_, a| a);
    assert_eq!(b.person(her).unwrap().unwrap().len(), 3);
    s.db.hide_statements(her, 2);
    let mut book = s.db.lock_log(true).unwrap();
    let back = Change { account: her, number: 2, head: good.chain()[1].statement.hash() };
    book.write(&mut s.db, &back).unwrap();
    s.db.put_log(&book, Some(&back)).unwrap();
    b.look_up(her);
    s.serve(&mut b, &mut |_, a| a);
    assert_eq!(troubles(&b), ["the server took back something that an account had said"]);
    assert_eq!(b.person(her).unwrap().unwrap().len(), 3);
    // Somebody who comes now cannot tell. Whoever reads the whole log does.
    let mut c = device(3, 4, &[], true);
    c.look_up(her);
    s.serve(&mut c, &mut |_, a| a);
    assert_eq!(troubles(&c), [""; 0]);
    assert!(s.audit().is_err());
}

/// The server is put back from a copy, and with it an account forgets that it took a device out. Whoever had seen it says it
/// again, although the owner is not there, and is told that the log began again. Once.
#[test]
fn what_a_copy_lost_is_told_again_by_whoever_knew_it() {
    let mut s = Server::new();
    let (lost, good, before) = stolen(&mut s);
    let her = good.me().account;
    let mut b = device(2, 3, &[], true);
    s.honest(&mut [&mut b]);
    b.look_up(her);
    s.serve(&mut b, &mut |_, a| a);
    assert_eq!(troubles(&b), [""; 0]);

    s.now += 3_600_000;
    s.db = before;
    s.db.after_restore();
    assert_eq!(s.db.chain(her).unwrap().len(), 2);
    b.look_up(her);
    s.honest(&mut [&mut b]);
    assert_eq!(troubles(&b), ["the server began its log of accounts again"]);
    assert_eq!(s.db.chain(her).unwrap().len(), 3);
    assert_eq!(s.db.account_of(lost.me().device).unwrap(), None);
    s.audit().unwrap();
    // The server of before does not come back for it.
    let seen = b.log_seen().unwrap().clone();
    assert_eq!(seen.era, s.now);
}

/// A server without the key of a log goes on as before for whoever does not ask for one.
#[test]
fn without_a_log_all_is_as_it_was() {
    let mut s = Server { service: Service::default(), ..Server::new() };
    let (mut a, mut b) = (device(1, 1, &[], false), device(2, 2, &[], false));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    a.send(g, 1, b"hello", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!(texts(&b, g), ["hello"]);
    assert_eq!(s.db.log_of(g).iter().filter(|e| !e.1.is_commit).count(), 1);
    assert!(s.db.records().is_empty());
    // The log begins later, with the people who were already here: each one is written down before it is told.
    s.service = Service::with_log(log_key());
    a.trust_log(key()).unwrap();
    b.trust_log(key()).unwrap();
    a.send(g, 1, b"with a log", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!((troubles(&a), troubles(&b), s.db.records().len()), (vec![], vec![], 2));
    s.audit().unwrap();
}

/// W16: somebody in a chat makes up the messages with which devices speak among themselves. Nothing changes, and nobody sees them.
#[test]
fn made_up_messages_of_the_engine_are_nothing() {
    let mut s = Server::new();
    let (mut a, mut b, mut c) = (device(1, 1, &[], true), device(2, 2, &[], true), device(3, 3, &[], true));
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let g = a.open_channel().unwrap();
    for x in [&b, &c] {
        a.add(g, x.me().account).unwrap();
    }
    a.set_profile(g, ["Herons", "", ""], NOW).unwrap();
    a.set(&[("consent/x", b"blocked")], NOW).unwrap();
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let dm = b.open_dm(a.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let (members, seen) = (inside(&mut a, g), a.log_seen().unwrap().clone());

    // `b` is a member and nothing more. It signs what it can sign: with its own key.
    let papers = b.chain()[0].clone();
    let name = Profile::new(b.device_key(), papers, g, ["Mine now", "", ""], NOW + 1).to_bytes();
    let of_another = Leave { device: c.me().device, ..Leave::new(b.device_key(), g) }.to_bytes();
    let elsewhere = Leave::new(b.device_key(), dm).to_bytes();
    // A state of the log that nobody but `b` has signed: if it were believed, there would be two logs.
    let head = Head::new(&account_key(), seen.era, seen.size, [7; 32], NOW).to_bytes();
    let changed = Head { root: [7; 32], ..seen.clone() }.to_bytes();
    let mut bad: Vec<Vec<u8>> = vec![name, of_another, elsewhere, head, changed, Vec::new(), vec![0xff; 300]];
    // The settings of a person, in a chat that is not of their devices alone.
    bad.push(
        [
            &[1u8][..],
            &1u32.to_be_bytes(),
            &9u32.to_be_bytes(),
            b"consent/x",
            &7u32.to_be_bytes(),
            b"allowed",
            &(NOW + 9).to_be_bytes(),
        ]
        .concat(),
    );
    for (n, kind) in (0xFF00..=0xFFFFu16).enumerate() {
        for body in bad.iter().filter(|_| kind >= 0xFFF8 || n % 16 == 0) {
            for group in [g, dm] {
                b.send(group, kind, body, NOW).unwrap();
            }
        }
    }
    b.send(g, 1, b"the last one", NOW).unwrap();
    s.honest(&mut [&mut b]);
    s.honest(&mut [&mut b, &mut a, &mut c]);
    assert_eq!(texts(&a, g), ["the last one"]);
    assert_eq!(texts(&a, dm), [""; 0]);
    assert_eq!(a.profile(g).unwrap().unwrap().name.0, b"Herons");
    assert_eq!(a.setting("consent/x").unwrap().unwrap(), b"blocked");
    assert_eq!(inside(&mut a, g), members);
    assert_eq!((troubles(&a), troubles(&c)), (vec![], vec![]));
    assert!(a.two_logs().unwrap().is_none());
}
