//! Devices as the app has them, over the same frames that travel on a real connection.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use k256::ecdsa::SigningKey as AccountKey;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use wire_app::App;
use wire_server::{mem::MemDb, Service};
use wire_sim::randomness;
use wire_types::*;

const NOW: u64 = 1_800_000_000_000;

/// The door of the server, without the network and without checking the token.
#[derive(Default)]
struct Server {
    service: Service,
    db: MemDb,
    who: BTreeMap<usize, DeviceId>,
}
struct Phone {
    app: App,
    key: AccountKey,
    /// The news that nobody looked at yet.
    news: Vec<Value>,
}
fn account(n: u8) -> AccountKey {
    AccountKey::from_slice(&[n; 32]).unwrap()
}
fn phone(person: u8, seed: u64) -> Phone {
    let key = account(person);
    let db = Connection::open_in_memory().unwrap();
    let mut app = App::open(db, address_of(key.verifying_key()), randomness(seed)).unwrap();
    app.call("signIn", &json!({}), NOW).unwrap();
    Phone { app, key, news: Vec::new() }
}
fn personal_sign(key: &AccountKey, text: &str) -> [u8; 65] {
    let (sig, id) = key.sign_prehash_recoverable(&personal_hash(text));
    let mut out = [27 + id.to_byte(); 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out
}

fn hello(n: usize, now: u64) -> Hello {
    Hello { server: Blob(b"test".to_vec()), challenge: [n as u8; 32], now }
}
/// Everybody connects and says what they have to say, and the person signs whatever is asked.
fn run(s: &mut Server, all: &mut [&mut Phone], now: u64) {
    run_with(s, all, now, &[]);
}
/// Each phone with its own clock, this much ahead of or behind the one of the server.
fn run_with(s: &mut Server, all: &mut [&mut Phone], hour: u64, clocks: &[i64]) {
    let clock = |n: usize| hour.saturating_add_signed(clocks.get(n).copied().unwrap_or(0));
    let mut waiting: Vec<(usize, FromServer)> = Vec::new();
    for (n, p) in all.iter_mut().enumerate() {
        p.app.opened(b"token".to_vec());
        waiting.push((n, FromServer::Hello(hello(n, hour))));
    }
    for _ in 0..10_000 {
        for (n, m) in std::mem::take(&mut waiting) {
            all[n].app.received(&m.to_bytes(), clock(n)).unwrap();
        }
        for (n, p) in all.iter_mut().enumerate() {
            for note in p.app.news() {
                if note["kind"] == "sign" {
                    let signature = personal_sign(&p.key, note["text"].as_str().unwrap());
                    p.app.signed(&signature, note["at"].as_u64().unwrap()).unwrap();
                }
                p.news.push(note);
            }
            for bytes in p.app.outgoing(clock(n)).unwrap() {
                match FromDevice::from_bytes(&bytes).unwrap() {
                    FromDevice::Auth(a) => {
                        assert!(a.is_for(&hello(n, hour)));
                        s.who.insert(n, a.device);
                        waiting.push((n, FromServer::Ready));
                    }
                    FromDevice::Ask(a) => {
                        let (response, notices) = s.service.handle(&mut s.db, s.who[&n], a.request, hour).unwrap();
                        waiting.push((n, FromServer::Answer(Answer { n: a.n, response })));
                        for (d, p) in notices {
                            waiting.extend(
                                s.who.iter().filter(|w| *w.1 == d).map(|w| (*w.0, FromServer::Push(p.clone()))),
                            );
                        }
                    }
                }
            }
        }
        if waiting.is_empty() {
            s.who.clear();
            return;
        }
    }
    panic!("they never finish");
}
impl Phone {
    fn ask(&mut self, name: &str, args: Value) -> Value {
        self.app.call(name, &args, NOW).unwrap()
    }
    fn me(&mut self) -> String {
        self.ask("me", json!({}))["account"].as_str().unwrap().into()
    }
    fn texts(&mut self, group: &Value) -> Vec<String> {
        let all = self.ask("messages", json!({ "group": group }));
        all.as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap().into()).collect()
    }
}

#[test]
fn two_people_and_a_second_device() {
    let mut s = Server::default();
    let (mut ana, mut ben) = (phone(1, 1), phone(2, 2));
    assert_eq!(ana.ask("me", json!({}))["in"], false);
    assert!(ana.app.call("chats", &json!({}), NOW).is_err());
    run(&mut s, &mut [&mut ana, &mut ben], NOW);
    assert_eq!(ana.ask("me", json!({}))["in"], true);

    let chat = {
        let account = ben.me();
        ana.ask("openPrivate", json!({ "account": account }))
    };
    let id = ana.ask("send", json!({ "group": chat, "text": "hola, Ben 👋" }));
    assert_eq!(ana.ask("message", json!({ "id": id }))["state"], "waiting");
    run(&mut s, &mut [&mut ana, &mut ben], NOW);
    assert_eq!(ana.ask("message", json!({ "id": id }))["state"], "sent");
    assert_eq!(ben.texts(&chat), ["hola, Ben 👋"]);
    let seen = |p: &Phone, kind: &str| p.news.iter().filter(|n| n["kind"] == kind).count();
    assert!(seen(&ben, "message") == 1 && seen(&ben, "group") > 0);
    let c = &ben.ask("chats", json!({}))[0];
    assert_eq!((c["kind"].as_str(), c["peer"].as_str()), (Some("private"), Some(ana.me().as_str())));

    // Another device of Ana, with Ben away. It is in the chat, and what Ben writes later reaches both.
    let mut tablet = phone(1, 3);
    run(&mut s, &mut [&mut tablet, &mut ana], NOW);
    assert_eq!(tablet.ask("chat", json!({ "group": chat }))["state"], "in");
    ben.ask("send", json!({ "group": chat, "text": "hola" }));
    run(&mut s, &mut [&mut ben, &mut tablet, &mut ana], NOW);
    assert_eq!(tablet.texts(&chat), ["hola"]);
    assert_eq!(ana.texts(&chat).len(), 2);
    let members = ben.ask("members", json!({ "group": chat }));
    let (a, address) = (ana.me(), ana.ask("me", json!({}))["address"].clone());
    let hers = members.as_array().unwrap().iter().find(|m| m["account"] == a.as_str()).unwrap();
    assert_eq!((hers["devices"].as_array().unwrap().len(), &hers["address"]), (2, &address));

    // The tablet is lost. Ana takes it out from the phone.
    let device = tablet.ask("me", json!({}))["device"].clone();
    let paper = ana.ask("goodbyeText", json!({ "device": device }));
    assert!(paper["text"].as_str().unwrap().contains("Take this device out"));
    let bad = json!({ "device": device, "at": paper["at"], "signature": hex(&personal_sign(&ben.key, paper["text"].as_str().unwrap())) });
    assert!(ana.app.call("goodbye", &bad, NOW).is_err());
    let good = json!({ "device": device, "at": paper["at"], "signature": hex(&personal_sign(&ana.key, paper["text"].as_str().unwrap())) });
    ana.ask("goodbye", good);
    run(&mut s, &mut [&mut ana, &mut ben, &mut tablet], NOW);
    assert_eq!(ana.ask("me", json!({}))["devices"].as_array().unwrap().len(), 1);
    assert_eq!(seen(&tablet, "out"), 1);
    assert_eq!(tablet.ask("me", json!({}))["in"], false);
}

/// A server that cannot cope says «not now». Asked again at once by everybody, it never would.
/// The app gives the key of the log before the device is in, and everything goes on as always. With a key that is not the one of
/// the server, nobody is let in and the app is told.
#[test]
fn with_the_key_of_the_log_of_accounts() {
    let ours = hex(&wire_sim::log_key().verifying_key().to_bytes());
    for (key, good) in [(ours, true), (hex(&[7; 32]), false)] {
        let mut s = Server { service: Service::with_log(wire_sim::log_key()), ..Server::default() };
        let (mut a, mut b) = (phone(1, 1), phone(2, 2));
        for p in [&mut a, &mut b] {
            p.app.call("trustLog", &json!({ "key": key }), NOW).unwrap();
            assert!(p.app.call("trustLog", &json!({ "key": "00" }), NOW).is_err());
        }
        run(&mut s, &mut [&mut a, &mut b], NOW);
        let with = hex(&b.app.account().0);
        let g = a.app.call("openPrivate", &json!({ "account": with }), NOW).unwrap();
        a.app.call("send", &json!({ "group": g, "text": "hello" }), NOW).unwrap();
        run(&mut s, &mut [&mut a, &mut b], NOW);
        run(&mut s, &mut [&mut a, &mut b], NOW);
        let log = a.app.call("log", &json!({}), NOW).unwrap();
        let there = b.app.call("messages", &json!({ "group": g }), NOW).map_or(0, |m| m.as_array().map_or(0, Vec::len));
        assert_eq!((there, log["seen"]["size"] == 2, &log["two"]), (usize::from(good), good, &Value::Null));
        assert_eq!(a.news.iter().any(|n| n["kind"] == "log"), !good);
        let why = a.app.call("troubles", &json!({}), NOW).unwrap();
        assert_eq!(
            why.as_array().unwrap().iter().any(|t| t["what"] == "the log of accounts is not signed with its key"),
            !good
        );
    }
}

#[test]
fn told_not_now_it_waits_and_then_goes_on() {
    let (mut s, mut a, mut b) = (Server::default(), phone(1, 1), phone(2, 2));
    run(&mut s, &mut [&mut a, &mut b], NOW);
    let dm = a.ask("openPrivate", json!({ "account": account_of(&b) }));
    a.ask("send", json!({ "group": dm, "text": "hello" }));
    a.app.opened(b"token".to_vec());
    a.app.received(&FromServer::Hello(hello(0, NOW)).to_bytes(), NOW).unwrap();
    a.app.outgoing(NOW).unwrap();
    a.app.received(&FromServer::Ready.to_bytes(), NOW).unwrap();
    a.app.news();
    let (mut asked, mut at) = (0, NOW);
    while at < NOW + 120_000 {
        for bytes in a.app.outgoing(at).unwrap() {
            let FromDevice::Ask(ask) = FromDevice::from_bytes(&bytes).unwrap() else { panic!("out of turn") };
            asked += 1;
            let answer = Answer { n: ask.n, response: Response::Refused(Refusal::Busy) };
            a.app.received(&FromServer::Answer(answer).to_bytes(), at).unwrap();
        }
        assert!(!a.app.news().iter().any(|n| n["kind"] == "idle"), "it has not finished, it is waiting");
        // It says when to come back, and never that it is already late.
        let next = a.app.wake_at().unwrap();
        assert!(next > at && next <= at + 30_000, "{}", next - at);
        at = next;
    }
    assert!((6..=16).contains(&asked), "{asked} times in two minutes");
    // The server copes again. The clock of the phone went back meanwhile, and it does not wait for that either.
    run(&mut s, &mut [&mut a, &mut b], NOW - 3_600_000);
    assert_eq!(b.texts(&dm), ["hello"]);
    assert!(a.app.wake_at().is_none_or(|w| w > NOW));
}

/// A phone whose clock is a year ahead, or a year behind (W21).
#[test]
fn a_clock_that_is_wrong_by_a_year_does_not_leave_anybody_without_messages() {
    const YEAR: i64 = 365 * 86_400_000;
    for clocks in [[YEAR, 0], [-YEAR, 0], [0, YEAR], [0, -YEAR], [YEAR, -YEAR]] {
        let (mut s, mut a, mut b) = (Server::default(), phone(1, 1), phone(2, 2));
        run_with(&mut s, &mut [&mut a, &mut b], NOW, &clocks);
        let dm = a.ask("openPrivate", json!({ "account": account_of(&b) }));
        a.ask("send", json!({ "group": dm, "text": "hello" }));
        run_with(&mut s, &mut [&mut a, &mut b], NOW + 60_000, &clocks);
        b.ask("send", json!({ "group": dm, "text": "and hello" }));
        run_with(&mut s, &mut [&mut a, &mut b], NOW + 120_000, &clocks);
        assert_eq!((a.texts(&dm).len(), b.texts(&dm).len()), (2, 2), "{clocks:?}");
        // In a group one is let in by somebody else, with keys that say until when they are good.
        let group = a.ask("openGroup", json!({ "people": [account_of(&b)], "name": "Garzas" }));
        a.ask("send", json!({ "group": group, "text": "all of you" }));
        for t in 3..9 {
            run_with(&mut s, &mut [&mut a, &mut b], NOW + t * 60_000, &clocks);
        }
        assert_eq!(b.texts(&group), ["all of you"], "{clocks:?}");
    }
}

/// The keys that a device leaves for whoever lets it in are good for some weeks. Somebody whom nobody has added to anything in
/// all that time can still be added.
#[test]
fn after_months_of_quiet_somebody_can_still_be_added() {
    const DAY: u64 = 86_400_000;
    // Every day in the app, or away the whole time.
    for daily in [true, false] {
        let (mut s, mut a, mut b) = (Server::default(), phone(1, 1), phone(2, 2));
        run(&mut s, &mut [&mut a, &mut b], NOW);
        if daily {
            for d in (1..200).step_by(3) {
                run(&mut s, &mut [&mut b], NOW + d * DAY);
            }
        }
        let later = NOW + 200 * DAY;
        run(&mut s, &mut [&mut b], later);
        let people = [account_of(&b)];
        let g = a.app.call("openGroup", &json!({ "people": people, "name": "Garzas" }), later).unwrap();
        a.app.call("send", &json!({ "group": g, "text": "hello" }), later).unwrap();
        for m in 0..4 {
            run(&mut s, &mut [&mut a, &mut b], later + m * 60_000);
        }
        assert_eq!(b.texts(&g), ["hello"], "daily: {daily}");
    }
}

#[test]
fn a_group_with_its_name_and_its_admins() {
    let mut s = Server::default();
    let (mut ana, mut ben, mut eva) = (phone(1, 1), phone(2, 2), phone(3, 3));
    run(&mut s, &mut [&mut ana, &mut ben, &mut eva], NOW);
    let people = [ben.me(), eva.me()];
    let g = ana.ask("openGroup", json!({ "people": people, "name": "Garzas" }));
    ana.ask("send", json!({ "group": g, "text": "bienvenidos" }));
    run(&mut s, &mut [&mut ana, &mut ben, &mut eva], NOW);
    let c = eva.ask("chat", json!({ "group": g }));
    assert_eq!((c["name"].as_str(), c["kind"].as_str()), (Some("Garzas"), Some("group")));
    assert!(ben.app.call("name", &json!({ "group": g, "name": "Otra cosa" }), NOW).is_err());
    ana.ask("rules", json!({ "group": g, "admins": [people[0]], "announcements": true }));
    run(&mut s, &mut [&mut ana, &mut ben, &mut eva], NOW);
    // An admin changes only the description, and the name stays.
    ben.ask("name", json!({ "group": g, "description": "Los jueves" }));
    ben.ask("putOut", json!({ "group": g, "people": [people[1]] }));
    run(&mut s, &mut [&mut ben, &mut ana, &mut eva], NOW);
    let c = ana.ask("chat", json!({ "group": g }));
    assert_eq!((c["name"].as_str(), c["description"].as_str()), (Some("Garzas"), Some("Los jueves")));
    assert_eq!(eva.ask("chat", json!({ "group": g }))["state"], "out");
    assert_eq!(ana.ask("members", json!({ "group": g })).as_array().unwrap().len(), 2);
}

#[test]
fn who_can_be_written_to() {
    let mut s = Server::default();
    let (mut ana, mut ben) = (phone(1, 1), phone(2, 2));
    run(&mut s, &mut [&mut ana, &mut ben], NOW);
    let nobody = hex(&AccountId::of(&[7; 20]).0);
    for a in [ben.me(), nobody.clone()] {
        assert_eq!(ana.ask("person", json!({ "account": a })), Value::Null);
        ana.ask("lookUp", json!({ "account": a }));
    }
    run(&mut s, &mut [&mut ana], NOW);
    let b = ben.me();
    let found = ana.ask("person", json!({ "account": b }));
    assert_eq!(found["address"], ben.ask("me", json!({}))["address"]);
    assert_eq!(found["devices"].as_array().unwrap().len(), 1);
    assert_eq!(ana.ask("person", json!({ "account": nobody }))["devices"], json!([]));
    assert_eq!(ana.news.iter().filter(|n| n["kind"] == "person" && n["account"] == nobody.as_str()).count(), 1);
}

#[test]
fn a_signature_of_somebody_else_lets_nobody_in() {
    let mut s = Server::default();
    let mut ana = phone(1, 1);
    ana.key = account(2);
    ana.app.opened(b"t".to_vec());
    for m in [FromServer::Hello(hello(0, NOW)), FromServer::Ready] {
        ana.app.received(&m.to_bytes(), NOW).unwrap();
    }
    let asked = ana.app.outgoing(NOW).unwrap();
    let FromDevice::Ask(a) = FromDevice::from_bytes(asked.last().unwrap()).unwrap() else { panic!() };
    let d = ana.app.device().unwrap();
    let response = s.service.handle(&mut s.db, d, a.request, NOW).unwrap().0;
    ana.app.received(&FromServer::Answer(Answer { n: a.n, response }).to_bytes(), NOW).unwrap();
    let text = ana.app.to_sign(NOW).unwrap().unwrap();
    assert!(ana.app.signed(&personal_sign(&ana.key, &text), NOW).is_err());
    // The person can try again.
    assert!(ana.app.signed(&personal_sign(&account(1), &text), NOW).is_ok());
}

#[test]
fn what_a_device_signs_for_the_app() {
    let mut s = Server::default();
    let mut ana = phone(1, 1);
    run(&mut s, &mut [&mut ana], NOW);
    let key = ana.ask("me", json!({}))["device"].clone();
    let signature = ana.ask("sign", json!({ "text": "a payment address" }));
    let check = |t: &str| json!({ "key": key, "text": t, "signature": signature });
    assert_eq!(ana.ask("verify", check("a payment address")), true);
    assert_eq!(ana.ask("verify", check("another")), false);
}

/// Ten devices, and an eleventh: the person takes two of the old ones out from the new one, and then comes in.
#[test]
fn a_full_account_makes_room_from_the_new_device() {
    let mut s = Server::default();
    let mut all: Vec<Phone> = (0..10).map(|n| phone(1, 100 + n)).collect();
    for p in &mut all {
        run(&mut s, &mut [p], NOW);
    }
    let mut new = phone(1, 200);
    run(&mut s, &mut [&mut new], NOW);
    let full = new.news.iter().find(|n| n["kind"] == "full").unwrap().clone();
    assert_eq!(full["devices"].as_array().unwrap().len(), 10);
    assert!(!new.news.iter().any(|n| n["kind"] == "sign"));
    for old in &all[..2] {
        let device = hex(&old.app.device().unwrap().0);
        let paper = new.ask("goodbyeText", json!({ "device": device }));
        let signature = hex(&personal_sign(&new.key, paper["text"].as_str().unwrap()));
        new.ask("goodbye", json!({ "device": device, "at": paper["at"], "signature": signature }));
        run(&mut s, &mut [&mut new], NOW);
    }
    assert_eq!(new.ask("me", json!({}))["in"], true);
    assert_eq!(new.ask("me", json!({}))["devices"].as_array().unwrap().len(), 9);
    let gone = &mut all[0];
    run(&mut s, &mut [gone], NOW);
    assert_eq!(gone.news.iter().filter(|n| n["kind"] == "out").count(), 1);
}

// ---- What there was before ---------------------------------------------------------------------------------------------

fn account_of(p: &Phone) -> String {
    hex(&AccountId::of(&address_of(p.key.verifying_key())).0)
}
fn address(p: &Phone) -> String {
    format!("0x{}", hex(&address_of(p.key.verifying_key())))
}
/// What the reader of the old files gives: a private chat, a group of which `owner` is the owner, and what was written.
fn old_history(owner: &Phone, all: &[&Phone]) -> Value {
    let people: Vec<Value> = all.iter().map(|p| json!({ "account": account_of(p), "address": address(p) })).collect();
    let accounts: Vec<String> = all.iter().map(|p| account_of(p)).collect();
    json!({
        "mark": "1", "people": people,
        "chats": [{ "was": "aa".repeat(16), "owner": account_of(owner), "people": accounts, "name": "Family",
                    "description": "", "image": "", "born": NOW - 9_000, "inside": true }],
        "messages": (0..5).map(|i| json!({ "was": "aa".repeat(16), "id": format!("{i:064x}"), "account": accounts[i % accounts.len()],
            "ns": format!("{}", (NOW - 5_000 + i as u64) * 1_000_000 + 7), "text": format!("old {i}"), "gone": true })).collect::<Vec<_>>(),
    })
}
fn texts(p: &mut Phone, group: &str) -> Vec<String> {
    let all = p.app.call("messages", &json!({ "group": group }), NOW).unwrap();
    all.as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap().to_owned()).collect()
}
fn old_group(p: &mut Phone) -> Value {
    let all = p.app.call("chats", &json!({}), NOW).unwrap();
    all.as_array().unwrap().iter().find(|c| c["kind"] == "group").cloned().unwrap_or(Value::Null)
}

/// The owner comes first and goes on with the group. The others come whenever they come, each with their own history, and it
/// is the same conversation for all of them. Two devices of the owner do not make two groups.
#[test]
fn an_old_group_goes_on_here() {
    let mut s = Server::default();
    let (mut ana, mut tablet, mut ben, mut cat) = (phone(1, 1), phone(1, 2), phone(2, 3), phone(3, 4));
    let history = old_history(&ana, &[&ana, &ben, &cat]);
    run(&mut s, &mut [&mut ana, &mut tablet], NOW);
    for p in [&mut ana, &mut tablet] {
        let kept = p.app.call("keepOld", &history, NOW).unwrap();
        assert_eq!((kept["leftOut"].as_u64(), kept["messages"].as_u64()), (Some(0), Some(5)));
        // Again, and nothing is twice.
        assert_eq!(p.app.call("keepOld", &history, NOW).unwrap()["messages"], 5);
    }
    assert_eq!(old_group(&mut ana)["state"], "old");
    let g = old_group(&mut ana)["id"].as_str().unwrap().to_owned();
    // Until the old network has been heard whole it only can be read: what is written now would reach nobody who came later.
    run(&mut s, &mut [&mut ana, &mut tablet], NOW + 500);
    assert_eq!(old_group(&mut ana)["state"], "old");
    assert!(ana.app.call("send", &json!({ "group": g, "text": "too soon" }), NOW).is_err());
    for p in [&mut ana, &mut tablet] {
        p.app.call("oldSettled", &json!({}), NOW + 600).unwrap();
    }
    run(&mut s, &mut [&mut ana, &mut tablet], NOW + 1_000);
    for p in [&mut ana, &mut tablet] {
        let c = old_group(p);
        assert_eq!(
            (c["id"].as_str(), c["state"].as_str(), c["name"].as_str()),
            (Some(&*g), Some("in"), Some("Family"))
        );
        assert_eq!(c["was"], json!(["aa".repeat(16)]));
    }

    // Ben comes. He had it from before, and is let in as soon as the owner is there.
    run(&mut s, &mut [&mut ben], NOW + 2_000);
    ben.app.call("keepOld", &history, NOW).unwrap();
    assert_eq!((old_group(&mut ben)["id"].as_str(), old_group(&mut ben)["state"].as_str()), (Some(&*g), Some("old")));
    assert_eq!(texts(&mut ben, &g).len(), 5);
    // Only the owner can go on with it.
    assert!(ben.app.call("send", &json!({ "group": g, "text": "anybody?" }), NOW).is_err());
    run(&mut s, &mut [&mut ana, &mut ben], NOW + 3_000);
    assert_eq!(old_group(&mut ben)["state"], "in");
    ana.app.call("send", &json!({ "group": g, "text": "here we are" }), NOW + 4_000).unwrap();
    run(&mut s, &mut [&mut ana, &mut ben, &mut tablet], NOW + 5_000);
    let all = ["old 0", "old 1", "old 2", "old 3", "old 4", "here we are"];
    for p in [&mut ana, &mut ben, &mut tablet] {
        assert_eq!(texts(p, &g), all);
        let last = p.app.call("messages", &json!({ "group": g, "newestFirst": true, "limit": 2 }), NOW).unwrap();
        assert_eq!((&last[0]["text"], &last[1]["text"]), (&json!("here we are"), &json!("old 4")));
    }
    // Ben leaves. He was in the old one, and is not brought back.
    ben.app.call("leave", &json!({ "group": g }), NOW + 6_000).unwrap();
    for t in 7..10 {
        run(&mut s, &mut [&mut ana, &mut ben], NOW + t * 1_000);
    }
    assert_ne!(old_group(&mut ben)["state"], "in");

    // Cat comes days later, without her files: for her it is a group like any other.
    run(&mut s, &mut [&mut cat], NOW + 300_000_000);
    run(&mut s, &mut [&mut ana, &mut cat], NOW + 300_001_000);
    assert_eq!((old_group(&mut cat)["id"].as_str(), old_group(&mut cat)["name"].as_str()), (Some(&*g), Some("Family")));
}

/// Ana puts Ben out of the group in the old network, from her phone. Her tablet had the app closed: in its files Ben is still there. He does not come
/// back, whichever of the two comes first, and however many times they connect.
#[test]
fn who_was_put_out_stays_out() {
    for tablet_first in [true, false] {
        let mut s = Server::default();
        let (mut ana, mut tablet, mut ben, mut cat) = (phone(1, 1), phone(1, 2), phone(2, 3), phone(3, 4));
        run(&mut s, &mut [&mut ana, &mut tablet, &mut ben, &mut cat], NOW);
        let before = old_history(&ana, &[&ana, &ben, &cat]);
        let after = old_history(&ana, &[&ana, &cat]);
        tablet.app.call("keepOld", &before, NOW).unwrap();
        ana.app.call("keepOld", &after, NOW).unwrap();
        let settle = |p: &mut Phone, at: u64| drop(p.app.call("oldSettled", &json!({}), at).unwrap());
        if !tablet_first {
            settle(&mut ana, NOW + 1);
        }
        for t in 1..6 {
            run(&mut s, &mut [&mut ana, &mut tablet, &mut ben, &mut cat], NOW + t * 1_000);
        }
        // The tablet has not let in anybody by itself. Now it hears the old network, and with it that Ben is not there.
        tablet.app.call("keepOld", &after, NOW + 7_000).unwrap();
        settle(&mut tablet, NOW + 7_001);
        settle(&mut ana, NOW + 7_002);
        for t in 8..20 {
            run(&mut s, &mut [&mut ana, &mut tablet, &mut ben, &mut cat], NOW + t * 1_000);
        }
        for p in [&mut ana, &mut tablet, &mut cat] {
            assert_eq!(old_group(p)["state"], "in", "tablet first: {tablet_first}");
        }
        assert!(old_group(&mut ben).is_null(), "tablet first: {tablet_first}");
        let g = old_group(&mut ana)["id"].as_str().unwrap().to_owned();
        let inside = ana.app.call("members", &json!({ "group": g }), NOW + 20_000).unwrap();
        assert_eq!(inside.as_array().unwrap().len(), 2);
    }
}

/// What was not known at first of a group is corrected by what is read later, until somebody has gone on with it: another owner, and whether this
/// person is still in it. Its messages go with it.
#[test]
fn an_old_group_is_heard_again() {
    let mut s = Server::default();
    let (mut ana, mut ben, mut cat) = (phone(1, 1), phone(2, 2), phone(3, 3));
    run(&mut s, &mut [&mut ana, &mut ben, &mut cat], NOW);
    cat.app.call("keepOld", &old_history(&ana, &[&ana, &ben, &cat]), NOW).unwrap();
    let first = old_group(&mut cat);
    // Ana had left it, and it is Ben's now.
    let mut later = old_history(&ben, &[&ben, &cat]);
    later["messages"] = json!([]);
    cat.app.call("keepOld", &later, NOW + 1).unwrap();
    let then = old_group(&mut cat);
    assert_ne!(first["id"], then["id"]);
    assert_eq!(then["owner"].as_str(), Some(&*account_of(&ben)));
    assert_eq!(texts(&mut cat, then["id"].as_str().unwrap()).len(), 5);
    // And then Cat was put out.
    let mut out = old_history(&ben, &[&ben]);
    (out["messages"], out["chats"][0]["inside"]) = (json!([]), json!(false));
    cat.app.call("keepOld", &out, NOW + 2).unwrap();
    assert_eq!(old_group(&mut cat)["inside"], false);
    assert_eq!(texts(&mut cat, then["id"].as_str().unwrap()).len(), 5);
}

/// An old private chat goes on with whoever was there, also if they have not come yet.
#[test]
fn an_old_private_chat_goes_on_here() {
    let mut s = Server::default();
    let (mut ana, mut ben) = (phone(1, 1), phone(2, 2));
    run(&mut s, &mut [&mut ana], NOW);
    let message = |id: u8, who: &Phone, ns: u64, text: &str, gone: bool| json!({ "was": "bb".repeat(16), "id": hex(&[id; 32]), "account": account_of(who), "ns": ns.to_string(), "text": text, "gone": gone });
    let at = (NOW - 1_000) * 1_000_000;
    let mut messages = vec![message(1, &ana, at + 1, "one", true), message(2, &ben, at + 2, "two", true)];
    messages.push(message(3, &ana, at + 3, "it never left", false));
    messages.push(json!({ "was": "bb".repeat(16), "id": "nonsense", "text": "?" }));
    let old = json!({
        "mark": "", "messages": messages, "people": [{ "account": account_of(&ben), "address": address(&ben) }],
        "chats": [{ "was": "bb".repeat(16), "peer": account_of(&ben), "born": 5, "inside": true }],
    });
    // A line that does not hold is counted, and stops nothing.
    assert_eq!(ana.app.call("keepOld", &old, NOW).unwrap(), json!({ "leftOut": 1, "messages": 3 }));
    let c = ana.app.call("chats", &json!({}), NOW).unwrap()[0].clone();
    assert_eq!(
        (c["kind"].as_str(), c["state"].as_str(), c["peer"].as_str()),
        (Some("private"), Some("old"), Some(&*account_of(&ben)))
    );
    // Who it is with is known, although he is not here.
    let him = ana.app.call("person", &json!({ "account": account_of(&ben) }), NOW).unwrap();
    assert_eq!((him["address"].as_str(), him["devices"].as_array().unwrap().len()), (Some(&*address(&ben)), 0));
    let g = c["id"].as_str().unwrap().to_owned();
    let third = ana.app.call("message", &json!({ "id": hex(&[3; 32]) }), NOW).unwrap();
    assert_eq!((third["state"].as_str(), third["text"].as_str()), (Some("failed"), Some("it never left")));

    ana.app.call("send", &json!({ "group": g, "text": "are you here?" }), NOW).unwrap();
    run(&mut s, &mut [&mut ana], NOW + 1_000);
    assert_eq!(texts(&mut ana, &g), ["one", "two", "it never left", "are you here?"]);
    // Ben comes two weeks later, and what was written for him is there.
    run(&mut s, &mut [&mut ben], NOW + 1_209_600_000);
    run(&mut s, &mut [&mut ana, &mut ben], NOW + 1_209_601_000);
    assert_eq!(texts(&mut ben, &g), ["are you here?"]);
}
