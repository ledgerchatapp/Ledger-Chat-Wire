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

fn hello(n: usize) -> Hello {
    Hello { server: Blob(b"test".to_vec()), challenge: [n as u8; 32] }
}
/// Everybody connects and says what they have to say, and the person signs whatever is asked.
fn run(s: &mut Server, all: &mut [&mut Phone], now: u64) {
    let mut waiting: Vec<(usize, FromServer)> = Vec::new();
    for (n, p) in all.iter_mut().enumerate() {
        p.app.opened(b"token".to_vec());
        waiting.push((n, FromServer::Hello(hello(n))));
    }
    for _ in 0..10_000 {
        for (n, m) in std::mem::take(&mut waiting) {
            all[n].app.received(&m.to_bytes(), now).unwrap();
        }
        for (n, p) in all.iter_mut().enumerate() {
            for note in p.app.news() {
                if note["kind"] == "sign" {
                    let signature = personal_sign(&p.key, note["text"].as_str().unwrap());
                    p.app.signed(&signature, note["at"].as_u64().unwrap()).unwrap();
                }
                p.news.push(note);
            }
            for bytes in p.app.outgoing(now).unwrap() {
                match FromDevice::from_bytes(&bytes).unwrap() {
                    FromDevice::Auth(a) => {
                        assert!(a.is_for(&hello(n)));
                        s.who.insert(n, a.device);
                        waiting.push((n, FromServer::Ready));
                    }
                    FromDevice::Ask(a) => {
                        let (response, notices) = s.service.handle(&mut s.db, s.who[&n], a.request, now).unwrap();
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
    for m in [FromServer::Hello(hello(0)), FromServer::Ready] {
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
