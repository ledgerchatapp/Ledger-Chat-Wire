//! The real engine against a server, a member or a stranger that cheats. The numbers are those of Part 9 of
//! docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md.

use k256::ecdsa::SigningKey as AccountKey;
use openmls::prelude::{tls_codec::*, *};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{
    signatures::{Signer, SignerError},
    types::SignatureScheme,
    OpenMlsProvider,
};
use rusqlite::Connection;
use wire_core::{Engine, Setup, State};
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
        e.push(Entry { seq: at, accepted_at: NOW, is_commit: true, id: [1; 16], bytes: Blob(commit.clone()) })
    });
    for e in [&mut a, &mut b] {
        e.heard(&Push::Group(GroupHead { group: g, last_seq: at })).unwrap();
        let r = Request::Fetch(Fetch { group: g, after: at - 1 });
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
            Request::Fetch(Fetch { group, after: 0 }),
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

/// W11: the device that nobody vouched for, and the one that was taken out, get nothing.
#[test]
fn without_a_statement_there_is_no_service() {
    let mut s = Server::default();
    let (a, _, g) = two(&mut s);
    let nobody = DeviceId([1; 32]);
    for r in [
        Request::ListGroups,
        Request::Fetch(Fetch { group: g, after: 0 }),
        Request::ClaimKeyPackages(a.me().account),
        Request::FetchWelcomes(0),
    ] {
        assert_eq!(s.ask(nobody, r), Response::Refused(Refusal::NotAllowed));
    }
    // Somebody else's good statement does not make this device theirs.
    let Response::Chain(chain) = s.ask(a.me().device, Request::GetChain(a.me().account)) else { panic!() };
    assert_eq!(s.ask(nobody, Request::Register(Register { chain })), Response::Refused(Refusal::NotAllowed));
}
