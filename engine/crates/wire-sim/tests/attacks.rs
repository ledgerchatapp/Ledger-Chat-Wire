//! The real engine against a server, a member or a stranger that cheats. The numbers are those of Part 9 of
//! docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md.

use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as AccountKey;
use openmls::prelude::{tls_codec::*, *};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{
    signatures::{Signer, SignerError},
    types::SignatureScheme,
    OpenMlsProvider,
};
use rusqlite::Connection;
use wire_core::{Engine, Query, Setup, State};
use wire_server::{mem::MemDb, Service};
use wire_sim::{randomness, sign};
use wire_types::{GroupId, *};

const NOW: u64 = 1_800_000_000_000;

fn account(n: u8) -> AccountKey {
    AccountKey::from_slice(&[n; 32]).unwrap()
}
fn engine_on(db: Connection, person: u8, device: u64) -> Engine {
    let setup = Setup::open(db, randomness(device)).unwrap();
    let st = setup.statement(address_of(account(person).verifying_key()), &[], NOW).unwrap();
    setup.admit(&[sign(&account(person), st)]).unwrap()
}
fn engine(person: u8) -> Engine {
    engine_on(Connection::open_in_memory().unwrap(), person, person.into())
}

#[derive(Default)]
struct Server {
    service: Service,
    db: MemDb,
}
type Cheat<'a> = &'a mut dyn FnMut(&Request, Response) -> Response;
impl Server {
    fn put_back(&mut self, copy: &MemDb) {
        self.db = copy.clone();
        self.db.after_restore();
    }
    fn ask(&mut self, by: DeviceId, r: Request) -> Response {
        self.service.handle(&mut self.db, by, r, NOW).unwrap().0
    }
    /// The device says all that it has to say. Whatever the server answers goes through `cheat`.
    fn serve(&mut self, e: &mut Engine, cheat: Cheat) {
        e.connected();
        for _ in 0..200 {
            let Some(r) = e.next_request(NOW).unwrap() else { return };
            let a = self.ask(e.me().device, r.clone());
            let _ = e.handle(&r, cheat(&r, a), NOW);
        }
        panic!("it never finishes: {:?}", e.next_request(NOW).unwrap());
    }
    fn honest(&mut self, all: &mut [&mut Engine]) {
        for _ in 0..3 {
            all.iter_mut().for_each(|e| self.serve(e, &mut |_, a| a));
        }
    }
}
fn texts(e: &Engine, g: GroupId) -> Vec<String> {
    e.messages(g, None, 1000).unwrap().into_iter().map(|m| String::from_utf8_lossy(&m.body).into_owned()).collect()
}
fn troubles(e: &Engine) -> Vec<String> {
    e.troubles().unwrap().into_iter().map(|t| t.what).collect()
}
fn state(e: &Engine, g: GroupId) -> State {
    e.chats().unwrap().iter().find(|c| c.group == g).unwrap().state
}
/// Two people in their chat, with a word from each.
fn two(s: &mut Server) -> (Engine, Engine, GroupId) {
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    a.send(g, 1, b"hello", NOW).unwrap();
    b.send(g, 1, b"hi", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!(texts(&a, g).len(), 2);
    (a, b, g)
}
/// Changes the entries that a device reads.
fn on_entries(mut f: impl FnMut(&mut Vec<Entry>)) -> impl FnMut(&Request, Response) -> Response {
    move |_, a| match a {
        Response::Entries(mut e) => {
            f(&mut e.entries.0);
            Response::Entries(e)
        }
        a => a,
    }
}

/// W7: the server keeps one message back and moves the numbers so that nothing seems to be missing.
#[test]
fn a_message_kept_back_is_noticed() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    for t in ["one", "two", "three"] {
        a.send(g, 1, t.as_bytes(), NOW).unwrap();
    }
    s.serve(&mut a, &mut |_, a| a);
    s.serve(
        &mut b,
        &mut on_entries(|e| {
            if e.len() == 3 {
                e.remove(1);
                e[1].seq -= 1;
            }
        }),
    );
    assert_eq!(texts(&b, g), ["hello", "hi", "one", "three"]);
    assert_eq!(troubles(&b), ["a message before this one did not arrive"]);
}

/// W7: the server gives the same message again, with its own name and with another.
#[test]
fn a_message_given_twice_is_seen_once() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    a.send(g, 1, b"pay me 10", NOW).unwrap();
    s.serve(&mut a, &mut |_, a| a);
    s.serve(
        &mut b,
        &mut on_entries(|e| {
            if let [only] = e.as_slice() {
                let (mut same, mut renamed) = (only.clone(), only.clone());
                same.seq += 1;
                renamed.seq += 2;
                renamed.id = [9; 16];
                e.extend([same, renamed]);
            }
        }),
    );
    assert_eq!(texts(&b, g).iter().filter(|t| *t == "pay me 10").count(), 1);
}

/// The server puts another name on an envelope, to hide it behind one already read.
#[test]
fn an_envelope_with_another_name_is_not_shown() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    a.send(g, 1, b"x", NOW).unwrap();
    s.serve(&mut a, &mut |_, a| a);
    s.serve(&mut b, &mut on_entries(|e| e.iter_mut().filter(|e| !e.is_commit).for_each(|e| e.id = [7; 16])));
    assert_eq!(texts(&b, g), ["hello", "hi"]);
    assert_eq!(troubles(&b), ["an envelope with another name inside"]);
}

/// Bytes that are nothing do not stop what comes behind them.
#[test]
fn rubbish_does_not_stop_the_rest() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    a.send(g, 1, b"after the rubbish", NOW).unwrap();
    s.serve(&mut a, &mut |_, a| a);
    let mut seed = randomness(3);
    s.serve(
        &mut b,
        &mut on_entries(|e| {
            let Some(good) = e.first().cloned().filter(|e| !e.is_commit) else { return };
            let mut all: Vec<Entry> = (0..60u64)
                .map(|i| {
                    let mut bytes = good.bytes.0.clone();
                    let mut r = [0; 4];
                    seed(&mut r);
                    match i % 4 {
                        0 => bytes.truncate(r[0] as usize % bytes.len()),
                        1 => bytes[r[0] as usize % 40] ^= r[1] | 1,
                        2 => bytes = r.repeat(40),
                        // A length that says a gigabyte.
                        _ => bytes.splice(4..5, [0xbf, 0xff, 0xff, 0xff]).for_each(drop),
                    }
                    Entry { seq: good.seq + i, id: [i as u8; 16], bytes: Blob(bytes), ..good }
                })
                .collect();
            all.push(Entry { seq: good.seq + 60, ..good.clone() });
            *e = all;
        }),
    );
    assert_eq!(texts(&b, g).last().unwrap(), "after the rubbish");
    assert_eq!(state(&b, g), State::Active);
}

/// W5: a change that cannot be read. The device comes back in by itself and goes on.
#[test]
fn a_broken_change_is_overcome() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    a.renew(NOW).unwrap();
    let mut later = NOW;
    while a.next_request(later).unwrap().is_none() {
        later += 60_000;
    }
    while let Some(r) = a.next_request(later).unwrap() {
        let answer = s.ask(a.me().device, r.clone());
        a.handle(&r, answer, later).unwrap();
    }
    s.serve(
        &mut b,
        &mut on_entries(|e| {
            e.iter_mut().filter(|e| e.is_commit).for_each(|e| {
                let n = e.bytes.0.len();
                e.bytes.0[n / 2] ^= 1;
            })
        }),
    );
    assert!(troubles(&b).iter().any(|t| t == "a change that this device could not read"), "{:?}", troubles(&b));
    b.send(g, 1, b"I am back", NOW).unwrap();
    s.honest(&mut [&mut b, &mut a]);
    assert_eq!(texts(&a, g).last().unwrap(), "I am back");
    assert_eq!(a.fingerprint(g).unwrap(), b.fingerprint(g).unwrap());
}

/// Somebody lets a device in and writes to it, and the news of it gets lost. The device, which was coming in by itself,
/// is sent to its welcome: coming in later would skip what was written.
#[test]
fn a_device_does_not_skip_its_own_welcome() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    // The chat exists and nobody has let `b` in. It looks at how to come in…
    let create = a.next_request(NOW).unwrap().unwrap_or(Request::ListGroups);
    assert!(matches!(create, Request::CreateGroup(_)));
    let answer = s.ask(a.me().device, create.clone());
    a.handle(&create, answer, NOW).unwrap();
    b.heard(&Push::Group(GroupHead { group: g, last_seq: 0 })).unwrap();
    let list = b.next_request(NOW).unwrap().unwrap();
    let answer = s.ask(b.me().device, list.clone());
    b.handle(&list, answer, NOW).unwrap();
    // …and meanwhile `a` lets it in and writes. Nobody tells `b`.
    a.send(g, 1, b"for you", NOW).unwrap();
    while let Some(r) = a.next_request(NOW).unwrap() {
        let answer = s.ask(a.me().device, r.clone());
        a.handle(&r, answer, NOW).unwrap();
    }
    while let Some(r) = b.next_request(NOW).unwrap() {
        let answer = s.ask(b.me().device, r.clone());
        b.handle(&r, answer, NOW).unwrap();
    }
    assert_eq!(texts(&b, g), ["for you"]);
    assert_eq!(troubles(&b), [""; 0]);
}

/// W14: somebody puts back an old copy of the database. Going on from it would close two texts with the same key.
#[test]
fn an_old_copy_of_the_database_is_noticed() {
    let mut s = Server::default();
    let dir = std::env::temp_dir().join(format!("wire-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (now, old) = (dir.join("now.db"), dir.join("old.db"));
    let _ = std::fs::remove_file(&now);
    let (mut a, mut b) = (engine_on(Connection::open(&now).unwrap(), 1, 1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let g = a.open_dm(b.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    drop(a.close());
    std::fs::copy(&now, &old).unwrap();
    let open = |p: &std::path::Path, n: u64| {
        Setup::open(Connection::open(p).unwrap(), randomness(n)).unwrap().start().unwrap().unwrap()
    };
    let mut a = open(&now, 98);
    a.send(g, 1, b"written after the copy", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    drop(a.close());
    std::fs::copy(&old, &now).unwrap();
    let mut a = open(&now, 99);
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!(troubles(&a), ["this device's memory is older than what it wrote"]);
    a.send(g, 1, b"with new keys", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!(texts(&b, g), ["written after the copy", "with new keys"]);
    assert_eq!(a.fingerprint(g).unwrap(), b.fingerprint(g).unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

struct Key(ed25519_dalek::SigningKey);
impl Signer for Key {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, SignerError> {
        use ed25519_dalek::Signer as _;
        Ok(self.0.sign(m).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// W1: the server lets a stranger into a private chat, with a commit that is perfect except that nobody allowed it. It
/// says nothing of rules to the members: they see it by themselves, stop there, and the stranger reads nothing more.
#[test]
fn a_stranger_let_in_by_the_server_stops_everybody() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    let Response::JoinInfo(info) = s.ask(a.me().device, Request::GetJoinInfo(g)) else { panic!() };

    let (provider, key) = (OpenMlsRustCrypto::default(), Key(ed25519_dalek::SigningKey::from_bytes(&[66; 32])));
    let device = DeviceId(key.0.verifying_key().to_bytes());
    let st = Statement {
        admit: true,
        address: address_of(account(66).verifying_key()),
        device,
        number: 1,
        issued_at: 0,
        previous: [0; 32],
    };
    let credential = CredentialWithKey {
        credential: wire_policy::credential(&sign(&account(66), st)),
        signature_key: device.0.to_vec().into(),
    };
    let MlsMessageBodyIn::GroupInfo(gi) =
        MlsMessageIn::tls_deserialize_exact_bytes(&info.group_info.0).unwrap().extract()
    else {
        panic!()
    };
    let evidence = Evidence { id: [1; 16], ticket: None, leaves: List::default(), revocations: List::default() };
    let config = MlsGroupJoinConfig::builder().wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).build();
    let (mut spy, bundle) = MlsGroup::external_commit_builder()
        .with_ratchet_tree(RatchetTreeIn::tls_deserialize_exact_bytes(&info.tree.0).unwrap())
        .with_config(config)
        .with_aad(evidence.to_bytes())
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .build_group(&provider, gi, credential)
        .unwrap()
        .leaf_node_parameters(LeafNodeParameters::builder().with_capabilities(wire_policy::capabilities()).build())
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.rand(), provider.crypto(), &key, |_| true)
        .unwrap()
        .finalize(&provider)
        .unwrap();
    let commit = bundle.into_contents().0.tls_serialize_detached().unwrap();

    let at = s.db.log_of(g).last().unwrap().1.seq + 1;
    let mut inject = on_entries(|e| {
        e.push(Entry {
            seq: at,
            accepted_at: NOW,
            is_commit: true,
            yours: false,
            id: [1; 16],
            bytes: Blob(commit.clone()),
        })
    });
    for e in [&mut a, &mut b] {
        e.heard(&Push::Group(GroupHead { group: g, last_seq: at })).unwrap();
        let r = Request::Fetch(Fetch { group: g, after: at - 1, last: MessageId::default() });
        let answer = s.ask(e.me().device, r.clone());
        e.handle(&r, inject(&r, answer), NOW).unwrap();
        assert_eq!(state(e, g), State::Halted);
        assert!(troubles(e)[0].starts_with("a change that the rules of the group do not allow"), "{:?}", troubles(e));
        assert!(e.send(g, 1, b"a secret", NOW).is_err(), "nothing more is written for the stranger");
    }
    // The commit was good for MLS: without the rules, they would have followed it.
    assert!(spy.create_message(&provider, &key, b"x").is_ok());
}

/// The name of a private chat can be worked out from two addresses. To a stranger, the server answers the same whether
/// it exists or not.
#[test]
fn nobody_can_ask_who_talks_to_whom() {
    let mut s = Server::default();
    let (a, b, g) = two(&mut s);
    let mut c = engine(3);
    s.honest(&mut [&mut c]);
    let none = GroupId::dm(a.me().account, c.me().account);
    let sealed = s.db.log_of(g).last().unwrap().1.clone();
    let ask = |group: GroupId| {
        vec![
            Request::GetJoinInfo(group),
            Request::Fetch(Fetch { group, after: 0, last: MessageId::default() }),
            Request::Publish(Publish {
                group,
                messages: List(vec![Sealed { id: [1; 16], bytes: Blob(sealed.bytes.0.clone()) }]),
            }),
            Request::Commit(wire_types::Commit {
                group,
                id: [1; 16],
                commit: Blob(vec![1]),
                welcome: None,
                group_info: Blob(vec![1]),
            }),
        ]
    };
    let other = GroupId([5; 32]);
    let _ = (b, none);
    for (real, unreal) in ask(g).into_iter().zip(ask(other)) {
        let (x, y) = (s.ask(c.me().device, real), s.ask(c.me().device, unreal));
        assert_eq!(x, Response::Refused(Refusal::NotFound));
        assert_eq!(x, y);
    }
}

/// Two new devices of one person at the same moment: both sign that they are the second. One of them signs again, and
/// nothing that it had is lost.
#[test]
fn two_new_devices_at_once() {
    let mut s = Server::default();
    let first = engine(1);
    let chain = |s: &mut Server, e: &Engine| match s.ask(e.me().device, Request::GetChain(e.me().account)) {
        Response::Chain(c) => c.0,
        _ => panic!(),
    };
    let mut first = first;
    s.honest(&mut [&mut first]);
    let known = chain(&mut s, &first);
    let second = |seed: u64, known: &[SignedStatement]| {
        let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(seed)).unwrap();
        let st = setup.statement(address_of(account(1).verifying_key()), known, NOW).unwrap();
        setup.admit(&[known, &[sign(&account(1), st)]].concat()).unwrap()
    };
    let (mut b, mut c) = (second(11, &known), second(12, &known));
    s.honest(&mut [&mut b, &mut c]);
    assert!(!b.must_sign_again() && c.must_sign_again());
    let id = c.me().device;
    let known = chain(&mut s, &b);
    let setup = c.start_over();
    let st = setup.statement(address_of(account(1).verifying_key()), &known, NOW).unwrap();
    let mut c = setup.admit(&[known.as_slice(), &[sign(&account(1), st)]].concat()).unwrap();
    s.honest(&mut [&mut c]);
    assert!(!c.must_sign_again() && c.me().device == id);
    assert!(matches!(s.ask(id, Request::ListGroups), Response::Groups(_)));
}

/// Three people in a group, with a word from each.
fn three(s: &mut Server) -> (Engine, Engine, Engine, GroupId) {
    let (mut a, mut b, mut c) = (engine(1), engine(2), engine(3));
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let g = a.open_channel().unwrap();
    s.honest(&mut [&mut a]);
    a.add(g, b.me().account).unwrap();
    a.add(g, c.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b, &mut c]);
    for (e, text) in [(&mut a, b"a"), (&mut b, b"b"), (&mut c, b"c")] {
        e.send(g, 1, text, NOW).unwrap();
    }
    s.honest(&mut [&mut a, &mut b, &mut c]);
    assert_eq!(texts(&b, g).len(), 3);
    (a, b, c, g)
}
/// The next sending of a device, which stays unanswered: the program can ask for it again.
fn on_its_way(s: &mut Server, e: &mut Engine) -> Publish {
    loop {
        match e.next_request(NOW).unwrap().unwrap() {
            Request::Publish(p) => return p,
            r => {
                let answer = s.ask(e.me().device, r.clone());
                e.handle(&r, answer, NOW).unwrap();
            }
        }
    }
}

/// Plan v2, 6.3: the server tells somebody in the group the name of a message that is on its way, and they send another
/// first with that same name. The real one arrives all the same.
#[test]
fn a_name_taken_by_somebody_else_silences_nobody() {
    let mut s = Server::default();
    let (mut a, mut thief, mut c, g) = three(&mut s);
    a.send(g, 1, b"the real one", NOW).unwrap();
    let real = on_its_way(&mut s, &mut a).messages.0.remove(0);
    thief.send(g, 1, b"noise", NOW).unwrap();
    let noise = on_its_way(&mut s, &mut thief).messages.0.remove(0);
    let stolen = Publish { group: g, messages: List(vec![Sealed { id: real.id, bytes: noise.bytes }]) };
    let r = s.ask(thief.me().device, Request::Publish(stolen));
    assert!(matches!(r, Response::Published(_)), "{r:?}");
    s.honest(&mut [&mut a, &mut c]);
    for e in [&a, &c] {
        assert_eq!(texts(e, g).iter().filter(|t| *t == "the real one").count(), 1);
        assert_eq!(troubles(e), ["an envelope with another name inside"]);
    }
}

/// Who sends an envelope is closed with a key that the whole group has. Somebody sends again what another wrote, with a
/// new name or with the same one: its author must not take its own memory for an old copy, and leave.
#[test]
fn nobody_puts_another_out_with_a_copy_of_their_words() {
    let mut s = Server::default();
    let (mut a, mut victim, mut thief, g) = three(&mut s);
    victim.send(g, 1, b"said once", NOW).unwrap();
    s.honest(&mut [&mut victim, &mut a, &mut thief]);
    let said = s.db.log_of(g).last().unwrap().1.clone();
    for id in [[9; 16], said.id] {
        let copy = Sealed { id, bytes: Blob(said.bytes.0.clone()) };
        let r = s.ask(thief.me().device, Request::Publish(Publish { group: g, messages: List(vec![copy]) }));
        assert!(matches!(r, Response::Published(_)), "{r:?}");
    }
    a.send(g, 1, b"after", NOW).unwrap();
    s.honest(&mut [&mut a, &mut victim]);
    assert_eq!(state(&victim, g), State::Active);
    assert_eq!(troubles(&victim), ["somebody else sent this in the name of this device"; 2]);
    for e in [&a, &victim] {
        assert_eq!(texts(e, g).iter().filter(|t| *t == "said once").count(), 1);
        assert_eq!(texts(e, g).last().unwrap(), "after");
    }
}

/// W11: the device that nobody vouched for, and the one that was taken out, get nothing.
#[test]
fn without_a_statement_there_is_no_service() {
    let mut s = Server::default();
    let (a, _, g) = two(&mut s);
    let nobody = DeviceId([1; 32]);
    for r in [
        Request::ListGroups,
        Request::Fetch(Fetch { group: g, after: 0, last: MessageId::default() }),
        Request::ClaimKeyPackages(a.me().account),
        Request::FetchWelcomes(0),
    ] {
        assert_eq!(s.ask(nobody, r), Response::Refused(Refusal::NotAllowed));
    }
    // Somebody else's good statement does not make this device theirs.
    let Response::Chain(chain) = s.ask(a.me().device, Request::GetChain(a.me().account)) else { panic!() };
    assert_eq!(s.ask(nobody, Request::Register(Register { chain })), Response::Refused(Refusal::NotAllowed));
}

// ---- V-15: the server is put back from a copy made some time ago --------------------------------------------------

fn again(s: &mut Server, copy: &MemDb, all: &mut [&mut Engine]) {
    s.put_back(copy);
    for e in all.iter_mut() {
        e.connected();
    }
    s.honest(all);
}
fn commits(s: &Server, g: GroupId) -> usize {
    s.db.log_of(g).iter().filter(|e| e.1.is_commit).count()
}

/// Only words were lost. They go again, and nobody has to come in again.
#[test]
fn what_the_server_lost_is_said_again() {
    let mut s = Server::default();
    let (mut a, mut b, mut c, g) = three(&mut s);
    let copy = s.db.clone();
    a.send(g, 1, b"one", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    b.send(g, 1, b"two", NOW).unwrap();
    s.honest(&mut [&mut b, &mut a]);
    // `c` had not read them. `b` writes something more that never left.
    b.send(g, 1, b"three", NOW).unwrap();
    let before = commits(&s, g);
    again(&mut s, &copy, &mut [&mut c, &mut b, &mut a]);
    assert_eq!(commits(&s, g), before);
    let all = texts(&c, g);
    assert_eq!(all.len(), 6);
    assert_eq!(texts(&a, g), all);
    assert_eq!(texts(&b, g), all);
    let at = |t: &str| all.iter().position(|x| x == t).unwrap();
    assert!(at("two") < at("three"));
    assert!(troubles(&c).is_empty(), "{:?}", troubles(&c));
    assert_eq!(troubles(&a), ["the server went back to an older copy of itself"]);
}

/// Somebody was put out after the copy was made, and is in again. Until the owner puts them out again nobody says
/// anything there, and what had been said without them does not reach them.
#[test]
fn whoever_was_put_out_does_not_come_back_with_the_copy() {
    let mut s = Server::default();
    let (mut a, mut b, mut c, g) = three(&mut s);
    let copy = s.db.clone();
    let thief = c.me().account;
    a.put_out(g, thief).unwrap();
    s.honest(&mut [&mut a, &mut b, &mut c]);
    b.send(g, 1, b"now that they are gone", NOW).unwrap();
    s.honest(&mut [&mut b, &mut a, &mut c]);
    assert_eq!(state(&c, g), State::Out);
    s.put_back(&copy);
    b.connected();
    s.honest(&mut [&mut b]);
    let said = |s: &Server| s.db.log_of(g).iter().filter(|e| !e.1.is_commit).count();
    let words = said(&s);
    b.send(g, 1, b"and this neither", NOW).unwrap();
    s.honest(&mut [&mut b]);
    assert_eq!(said(&s), words, "it spoke in front of somebody it had seen go");
    a.connected();
    s.honest(&mut [&mut a, &mut b]);
    assert!(a.members(g).unwrap().iter().all(|m| m.account != thief));
    assert!(
        texts(&a, g).ends_with(&["now that they are gone".into(), "and this neither".into()]),
        "{:?}",
        texts(&a, g)
    );
}

/// People who came in and groups that were opened after the copy was made.
#[test]
fn what_was_opened_after_the_copy_is_opened_again() {
    let mut s = Server::default();
    let (mut a, mut b, mut c) = (engine(1), engine(2), engine(3));
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let copy = s.db.clone();
    let g = a.open_channel().unwrap();
    s.honest(&mut [&mut a]);
    a.add(g, b.me().account).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    let d = b.open_dm(c.me().account).unwrap();
    s.honest(&mut [&mut b, &mut c]);
    b.send(g, 1, b"in the channel", NOW).unwrap();
    c.send(d, 1, b"in private", NOW).unwrap();
    s.honest(&mut [&mut a, &mut b, &mut c]);
    again(&mut s, &copy, &mut [&mut b, &mut c, &mut a]);
    s.honest(&mut [&mut b, &mut c, &mut a]);
    for (e, g, t) in
        [(&a, g, "in the channel"), (&b, g, "in the channel"), (&b, d, "in private"), (&c, d, "in private")]
    {
        assert_eq!(state(e, g), State::Active);
        assert_eq!(texts(e, g), [t]);
    }
}

/// Somebody came into a channel with an invitation, and its owner had not read it yet when the server went back to before there
/// was a channel. The owner opens it again without knowing of them; their invitation is still good.
#[test]
fn whoever_came_in_with_an_invitation_comes_in_again() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let copy = s.db.clone();
    let g = a.open_channel().unwrap();
    s.honest(&mut [&mut a]);
    let link = SigningKey::from_bytes(&[9; 32]);
    let i = a.invite(g, Audience::Link(link.verifying_key().to_bytes()), NOW / 1000 + 86_400).unwrap();
    b.accept(&Ticket::for_link(i, &link, b.me().device)).unwrap();
    s.honest(&mut [&mut b]);
    assert_eq!(state(&b, g), State::Active);
    b.send(g, 1, b"I am in", NOW).unwrap();
    s.honest(&mut [&mut b]);
    // They are the first to notice, and there is nobody to ask.
    s.put_back(&copy);
    s.honest(&mut [&mut b]);
    assert_eq!(state(&b, g), State::Out);
    assert_eq!(troubles(&b), ["the server went back to an older copy of itself", "a group that is not there"]);
    assert!(b.wake_at().unwrap().is_some_and(|at| at > NOW), "it looks again by itself");
    s.honest(&mut [&mut a]);
    assert_eq!(a.members(g).unwrap().len(), 1);
    s.honest(&mut [&mut b, &mut a]);
    assert_eq!((state(&b, g), a.members(g).unwrap().len()), (State::Active, 2));
    assert_eq!(texts(&a, g), ["I am in"]);
    assert_eq!(b.wake_at().unwrap(), None);
}

/// Somebody came into a channel with an invitation on one device. The other one knows that they are in, and the server goes back to
/// before that: it is not let in. When the first one comes in again the server says so, and the other one follows, on the same
/// connection.
#[test]
fn a_device_that_was_not_let_in_follows_another_of_its_person() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(78)).unwrap();
    let mut chain = b.chain().to_vec();
    chain.push(sign(&account(2), setup.statement(address_of(account(2).verifying_key()), &chain, NOW).unwrap()));
    let mut b2 = setup.admit(&chain).unwrap();
    s.honest(&mut [&mut b2]);
    let g = a.open_channel().unwrap();
    s.honest(&mut [&mut a]);
    let copy = s.db.clone();
    let link = SigningKey::from_bytes(&[9; 32]);
    let i = a.invite(g, Audience::Link(link.verifying_key().to_bytes()), NOW / 1000 + 86_400).unwrap();
    b.accept(&Ticket::for_link(i, &link, b.me().device)).unwrap();
    s.honest(&mut [&mut b]);
    // It hears of the group and asks for it when the server has gone back.
    b2.connected();
    while !b2.chats().unwrap().iter().any(|c| c.group == g && c.state == State::Wanted) {
        let r = b2.next_request(NOW).unwrap().expect("something to ask");
        let answer = s.ask(b2.me().device, r.clone());
        b2.handle(&r, answer, NOW).unwrap();
    }
    s.put_back(&copy);
    s.honest(&mut [&mut b2]);
    assert_eq!((state(&b2, g), troubles(&b2)), (State::Out, vec!["this device was not let in".to_string()]));
    s.honest(&mut [&mut b]);
    assert_eq!(state(&b, g), State::Active);
    b2.heard(&Push::Group(GroupHead { group: g, last_seq: 1 })).unwrap();
    while let Some(r) = b2.next_request(NOW).unwrap() {
        let answer = s.ask(b2.me().device, r.clone());
        b2.handle(&r, answer, NOW).unwrap();
    }
    assert_eq!(state(&b2, g), State::Active);
}

/// The commit with which it was coming in was on its way when the server went back to before the chat (world 361521). It is not
/// left out of its own chat: it opens it again.
#[test]
fn a_chat_that_is_lost_while_coming_in_is_opened_again() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let copy = s.db.clone();
    let g = b.open_dm(a.me().account).unwrap();
    b.send(g, 1, b"are you there?", NOW).unwrap();
    s.honest(&mut [&mut b]);
    a.open_dm(b.me().account).unwrap();
    while state(&a, g) != State::Joining {
        let r = a.next_request(NOW).unwrap().expect("something to ask");
        let answer = s.ask(a.me().device, r.clone());
        a.handle(&r, answer, NOW).unwrap();
    }
    s.put_back(&copy);
    s.honest(&mut [&mut a]);
    assert_eq!(state(&a, g), State::Active);
    assert_eq!(troubles(&a), Vec::<String>::new());
    b.connected();
    s.honest(&mut [&mut b, &mut a]);
    assert_eq!(texts(&a, g), ["are you there?"]);
}

/// Somebody with a good invitation finds that the server has lost the channel (world 501882). They wait for whoever runs it, who
/// opens it again, and they do not need another invitation.
#[test]
fn an_invitation_waits_for_a_channel_that_the_server_lost() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let copy = s.db.clone();
    let g = a.open_channel().unwrap();
    s.honest(&mut [&mut a]);
    let link = SigningKey::from_bytes(&[7; 32]);
    let i = a.invite(g, Audience::Link(link.verifying_key().to_bytes()), NOW / 1000 + 86_400).unwrap();
    s.put_back(&copy);
    b.accept(&Ticket::for_link(i, &link, b.me().device)).unwrap();
    s.honest(&mut [&mut b]);
    assert!(b.next_request(NOW).unwrap().is_none(), "it does not ask without a pause");
    let later = b.wake_at().unwrap().expect("it asks again by itself");
    a.connected();
    s.honest(&mut [&mut a]);
    for _ in 0..20 {
        let Some(r) = b.next_request(later).unwrap() else { break };
        let answer = s.ask(b.me().device, r.clone());
        b.handle(&r, answer, later).unwrap();
    }
    assert_eq!(state(&b, g), State::Active);
}

/// The owner of a channel puts somebody out on one device. Another device of theirs, that is not in yet and does not know whose
/// the channel is, says that they leave. They stay, and whoever was put out goes.
#[test]
fn the_owner_of_a_channel_does_not_leave_it_by_mistake() {
    let mut s = Server::default();
    let (mut a, mut b, mut c, g) = three(&mut s);
    assert!(a.leave(g, NOW).is_err());
    let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(77)).unwrap();
    let mut chain = a.chain().to_vec();
    chain.push(sign(&account(1), setup.statement(address_of(account(1).verifying_key()), &chain, NOW).unwrap()));
    let mut a2 = setup.admit(&chain).unwrap();
    while !a2.chats().unwrap().iter().any(|x| x.group == g) {
        let r = a2.next_request(NOW).unwrap().expect("something to ask");
        let answer = s.ask(a2.me().device, r.clone());
        a2.handle(&r, answer, NOW).unwrap();
    }
    a2.leave(g, NOW).unwrap();
    a.put_out(g, c.me().account).unwrap();
    s.honest(&mut [&mut a2]);
    s.honest(&mut [&mut b, &mut c, &mut a, &mut a2]);
    let owner = a.me().account;
    let inside: Vec<_> = b.members(g).unwrap().iter().map(|m| m.account).collect();
    assert_eq!(inside.iter().filter(|x| **x == owner).count(), 2, "both devices of the owner");
    assert_eq!((state(&a, g), state(&a2, g), state(&c, g)), (State::Active, State::Active, State::Out));
}

/// Two people open the same chat at once and the other one is first. Before this device comes into it the server goes back to
/// when there was none, and the other person is not there to open it again.
#[test]
fn a_chat_that_was_about_to_be_joined_is_opened_again() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let copy = s.db.clone();
    let g = b.open_dm(a.me().account).unwrap();
    b.send(g, 1, b"are you there?", NOW).unwrap();
    a.open_dm(b.me().account).unwrap();
    s.honest(&mut [&mut a]);
    while state(&b, g) != State::Wanted {
        let r = b.next_request(NOW).unwrap().expect("something to ask");
        let answer = s.ask(b.me().device, r.clone());
        b.handle(&r, answer, NOW).unwrap();
    }
    again(&mut s, &copy, &mut [&mut b]);
    assert_eq!(state(&b, g), State::Active);
    s.honest(&mut [&mut b, &mut a]);
    a.connected();
    s.honest(&mut [&mut a, &mut b]);
    assert_eq!(texts(&a, g), ["are you there?"]);
}

/// A device that was taken out after the copy was made: the server hears it again from the others.
#[test]
fn a_device_taken_out_does_not_come_back_with_the_copy() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    let known = match s.ask(a.me().device, Request::GetChain(a.me().account)) {
        Response::Chain(c) => c.0,
        _ => panic!(),
    };
    let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(77)).unwrap();
    let st = setup.statement(address_of(account(1).verifying_key()), &known, NOW).unwrap();
    let mut stolen = setup.admit(&[known.as_slice(), &[sign(&account(1), st)]].concat()).unwrap();
    s.honest(&mut [&mut stolen, &mut a, &mut b]);
    assert_eq!(state(&stolen, g), State::Active);
    let copy = s.db.clone();
    let bye = sign(&account(1), a.goodbye_to(stolen.me().device, NOW).unwrap());
    let chain = [a.chain(), &[bye]].concat();
    a.say(&chain).unwrap();
    s.honest(&mut [&mut a, &mut b]);
    // The account's own device does not come back at once: its contact is enough.
    s.put_back(&copy);
    b.connected();
    s.honest(&mut [&mut b]);
    assert!(b.members(g).unwrap().iter().all(|m| m.device != stolen.me().device));
    stolen.connected();
    s.honest(&mut [&mut stolen]);
    assert!(stolen.is_signed_out());
}

/// A device tells the server up to which welcome it has read. If a server put back from a copy gave those numbers again,
/// the next welcome would be thrown away unread, and with it what was said since.
#[test]
fn a_welcome_after_the_copy_is_not_taken_for_one_already_read() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    let copy = s.db.clone();
    let let_in = |s: &mut Server, a: &mut Engine, now: u64| {
        let g = a.open_channel().unwrap();
        a.add(g, engine(2).me().account).unwrap();
        a.connected();
        // An hour later the server's clock has moved on, as clocks do.
        while let Some(r) = a.next_request(now).unwrap() {
            let answer = s.service.handle(&mut s.db, a.me().device, r.clone(), now).unwrap().0;
            a.handle(&r, answer, now).unwrap();
        }
        a.send(g, 1, b"before you came to look", now).unwrap();
        s.honest(&mut [a]);
        g
    };
    let_in(&mut s, &mut a, NOW);
    s.honest(&mut [&mut b]);
    s.put_back(&copy);
    let g = let_in(&mut s, &mut a, NOW + 3_600_000);
    s.honest(&mut [&mut b]);
    assert_eq!(texts(&b, g), ["before you came to look"]);
}

/// How a group is called: sealed, signed by an admin, and told again to whoever comes in.
#[test]
fn the_name_of_a_group_is_for_its_people_and_from_its_admins() {
    let mut s = Server::default();
    let (mut a, mut b, mut c, g) = three(&mut s);
    a.set_profile(g, ["The heron club", "Birds", ""], NOW).unwrap();
    assert!(b.set_profile(g, ["Mine now", "", ""], NOW).is_err());
    s.honest(&mut [&mut a, &mut b, &mut c]);
    let name = |e: &Engine| e.profile(g).unwrap().map(|p| String::from_utf8(p.name.0).unwrap());
    assert_eq!(name(&c).unwrap(), "The heron club");
    // A client of its own sends a name signed by nobody who may.
    let mut p = b.profile(g).unwrap().unwrap();
    (p.name, p.stamp) = (Blob(b"Mine now".to_vec()), p.stamp + 1);
    b.send(g, 0xFFFD, &p.to_bytes(), NOW).unwrap();
    s.honest(&mut [&mut b, &mut a, &mut c]);
    assert_eq!(name(&a).unwrap(), "The heron club");
    // Somebody new, let in by the owner, and nobody sees any of this as a message.
    let mut d = engine(4);
    s.honest(&mut [&mut d]);
    a.add(g, d.me().account).unwrap();
    s.honest(&mut [&mut a, &mut d]);
    assert_eq!(name(&d).unwrap(), "The heron club");
    assert_eq!(texts(&a, g).len(), 3);
    let server: Vec<u8> = s.db.log_of(g).into_iter().flat_map(|e| e.1.bytes.0).collect();
    assert!(!server.windows(9).any(|w| w == b"The heron"));
}

/// Few are asked to wait little: whoever comes in by itself does not see a group without a name while two devices wait
/// for each other. The chat takes a group without a name for one that has none after ten seconds (lib/wire/client.ts).
#[test]
fn whoever_comes_in_by_itself_is_told_at_once_in_a_small_group() {
    for seed in 0..12 {
        let mut s = Server::default();
        let mut a = engine(1);
        s.honest(&mut [&mut a]);
        a.set(&[("theme", b"dark")], NOW).unwrap();
        s.honest(&mut [&mut a]);
        let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(100 + seed)).unwrap();
        let st = setup.statement(address_of(account(1).verifying_key()), a.chain(), NOW).unwrap();
        let mut second = setup.admit(&[a.chain(), &[sign(&account(1), st)]].concat()).unwrap();
        s.honest(&mut [&mut second]);
        s.serve(&mut a, &mut |_, r| r);
        let at = a.wake_at().unwrap().expect("it owes a word to the new one");
        assert!((NOW + 500..NOW + 1_000).contains(&at), "seed {seed}: {} ms", at - NOW);
    }
}

/// The settings of a person reach their devices, also one that comes later, and nobody else.
#[test]
fn settings_follow_the_person() {
    let mut s = Server::default();
    let mut a = engine(1);
    s.honest(&mut [&mut a]);
    a.set(&[("consent/x", b"allowed"), ("theme", b"dark")], NOW).unwrap();
    s.honest(&mut [&mut a]);
    let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(9)).unwrap();
    let st = setup.statement(address_of(account(1).verifying_key()), a.chain(), NOW).unwrap();
    let mut second = setup.admit(&[a.chain(), &[sign(&account(1), st)]].concat()).unwrap();
    s.honest(&mut [&mut second]);
    // It came in by itself, so nobody in particular has to tell it, and whoever does waits a little.
    for late in [NOW + 1_000, NOW + 60_000] {
        a.connected();
        while let Some(r) = a.next_request(late).unwrap() {
            let answer = s.ask(a.me().device, r.clone());
            a.handle(&r, answer, late).unwrap();
        }
    }
    assert!(a.wake_at().unwrap().is_none_or(|at| at > NOW + 60_000));
    s.honest(&mut [&mut second]);
    assert_eq!(second.setting("consent/x").unwrap().unwrap(), b"allowed");
    second.set(&[("theme", b"")], NOW).unwrap();
    s.honest(&mut [&mut second, &mut a]);
    assert_eq!(a.setting("theme").unwrap(), None);
    assert_eq!(a.settings("con").unwrap().len(), 1);
}

/// What is asked by the hour is what the app asks: the last ones, the ones since an hour, and the ones that wait.
#[test]
fn messages_are_found_by_their_hour() {
    let mut s = Server::default();
    let (mut a, mut b, g) = two(&mut s);
    for n in 0..5u64 {
        a.send(g, 1, format!("m{n}").as_bytes(), NOW).unwrap();
        a.connected();
        while let Some(r) = a.next_request(NOW).unwrap() {
            let answer = s.service.handle(&mut s.db, a.me().device, r.clone(), NOW + n * 1_000).unwrap().0;
            a.handle(&r, answer, NOW).unwrap();
        }
    }
    s.honest(&mut [&mut a, &mut b]);
    b.send(g, 1, b"waiting", NOW + 9_000).unwrap();
    let ask = |after: Option<u64>, before: Option<u64>, newest_first: bool, limit: usize| -> Vec<String> {
        let all = b.find(g, Query { after, before, newest_first, limit }).unwrap();
        all.into_iter().map(|m| String::from_utf8(m.body).unwrap()).collect()
    };
    assert_eq!(ask(None, None, true, 3), ["waiting", "m4", "m3"]);
    assert_eq!(ask(None, None, false, 3), ["hello", "hi", "m0"]);
    assert_eq!(ask(Some(NOW + 2_000), None, false, 9), ["m3", "m4", "waiting"]);
    assert_eq!(ask(Some(NOW), Some(NOW + 3_000), false, 9), ["m1", "m2"]);
    assert_eq!(ask(Some(NOW + 99_000), None, false, 9), [""; 0]);
}

/// All the keys that the server would give of a device, one after another: those of one use and then, always, the one of reserve.
fn keys_of(s: &mut Server, by: DeviceId, whose: &Engine) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let Response::KeyPackages(k) = s.ask(by, Request::ClaimKeyPackages(whose.me().account)) else { panic!() };
        let one = k.0.into_iter().next().unwrap().key_package.0;
        if all.last() == Some(&one) {
            return all;
        }
        all.push(one);
    }
}

/// World 471435. A device leaves its keys, and the answer is lost. Somebody is given one of them. The server is put back from a
/// copy of before, and the device says again what nobody told it had arrived: a key that is good once would be given twice,
/// and the second time the welcome cannot be opened.
#[test]
fn a_key_that_was_given_is_not_left_again_after_the_copy() {
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a]);
    // It comes in, and its keys arrive, but it does not hear so.
    b.connected();
    let mut copy = s.db.clone();
    loop {
        let r = b.next_request(NOW).unwrap().unwrap();
        let left = matches!(&r, Request::AddKeyPackages(k) if !k.one_use.0.is_empty());
        let answer = s.ask(b.me().device, r.clone());
        if left {
            break;
        }
        b.handle(&r, answer, NOW).unwrap();
        copy = s.db.clone();
    }
    let given = keys_of(&mut s, a.me().device, &b);
    assert_eq!(given.len(), 21);
    s.put_back(&copy);
    s.honest(&mut [&mut b]);
    let now = keys_of(&mut s, a.me().device, &b);
    assert_eq!(now.len(), 21);
    assert!(now.iter().all(|k| !given.contains(k)));

    // And if the server was not put back, those that did arrive are the ones that are there: they are not made again.
    s.honest(&mut [&mut b]);
    let mut c = engine(3);
    c.connected();
    let mut seen = 0;
    while let Some(r) = c.next_request(NOW).unwrap() {
        let answer = s.ask(c.me().device, r.clone());
        if matches!(&r, Request::AddKeyPackages(k) if !k.one_use.0.is_empty()) {
            seen += 1;
            if seen == 1 {
                c.connected(); // cut before the answer
                continue;
            }
        }
        c.handle(&r, answer, NOW).unwrap();
    }
    assert_eq!((seen, keys_of(&mut s, a.me().device, &c).len()), (1, 21));
}

/// The keys have a date. Each four weeks there are new ones, the server gives none of before, and their private halves go once
/// nobody can use them.
#[test]
fn keys_are_changed_long_before_their_date_and_the_old_ones_are_forgotten() {
    const DAY: u64 = 86_400_000;
    let mut s = Server::default();
    let (mut a, mut b) = (engine(1), engine(2));
    s.honest(&mut [&mut a, &mut b]);
    for day in 0..400 {
        let now = NOW + day * DAY;
        b.connected();
        while let Some(r) = b.next_request(now).unwrap() {
            let answer = s.service.handle(&mut s.db, b.me().device, r.clone(), now).unwrap().0;
            b.handle(&r, answer, now).unwrap();
        }
        let there = keys_of(&mut Server { service: Service::default(), db: s.db.clone() }, a.me().device, &b);
        assert_eq!(there.len(), 21, "on day {day}");
        for k in &there {
            let k = KeyPackageIn::tls_deserialize_exact_bytes(k).unwrap();
            // Good today, and in fifty days.
            for at in [now, now + 50 * DAY] {
                let when = LeafNodeLifetimePolicy::VerifyAt(at / 1000);
                assert!(
                    k.clone()
                        .validate_with_lifetime_policy(
                            OpenMlsRustCrypto::default().crypto(),
                            ProtocolVersion::Mls10,
                            when
                        )
                        .is_ok(),
                    "on day {day}"
                );
            }
        }
    }
    // Those of the last 168 days, by batches of 21.
    let kept: usize = b.disk().query_row("SELECT count(*) FROM openmls_key_packages", [], |r| r.get(0)).unwrap();
    assert!((21 * 6..=21 * 8).contains(&kept), "{kept}");
}
