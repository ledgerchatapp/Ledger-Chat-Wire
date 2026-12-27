//! Everything inside one worker: two people, and the service with a database in memory. It says how long each thing takes.

use crate::{fail, random, Disk};
use k256::ecdsa::SigningKey;
use wasm_bindgen::prelude::*;
use wire_core::{Engine, Setup};
use wire_server::{mem::MemDb, Service};
use wire_types::*;

/// Not a common word: it is looked for in the files afterwards.
const PHRASE: &str = "the heron waits by the blue gate at a quarter past nine";

struct Lab {
    service: Service,
    db: MemDb,
}
impl Lab {
    fn talk(&mut self, all: &mut [&mut Engine]) -> Result<(), JsError> {
        let mut busy = true;
        while busy {
            busy = false;
            for e in all.iter_mut() {
                while let Some(r) = e.next_request(now()).map_err(fail)? {
                    let (a, _) =
                        self.service.handle(&mut self.db, e.me().device, r.clone(), now()).map_err(|e| fail(e.0))?;
                    e.handle(&r, a, now()).map_err(fail)?;
                    busy = true;
                }
            }
        }
        Ok(())
    }
}
fn now() -> u64 {
    js_sys::Date::now() as u64
}
fn clock() -> f64 {
    let performance = js_sys::Reflect::get(&js_sys::global(), &"performance".into()).unwrap_or(JsValue::NULL);
    let f = js_sys::Reflect::get(&performance, &"now".into()).ok().and_then(|f| f.dyn_into::<js_sys::Function>().ok());
    f.and_then(|f| f.call0(&performance).ok()).and_then(|v| v.as_f64()).unwrap_or(0.0)
}
fn person(db: rusqlite::Connection, n: u8) -> Result<Engine, JsError> {
    let key = SigningKey::from_slice(&[n; 32]).map_err(fail)?;
    let setup = Setup::open(db, random).map_err(fail)?;
    let statement = setup.statement(address_of(key.verifying_key()), &[], now()).map_err(fail)?;
    let (sig, id) = key.sign_prehash_recoverable(&personal_hash(&statement.text()));
    let mut signature = [27 + id.to_byte(); 65];
    signature.iter_mut().zip(sig.to_bytes()).for_each(|(to, from)| *to = from);
    setup.admit(&[SignedStatement { statement, signature }]).map_err(fail)
}
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v.get(v.len() / 2).copied().unwrap_or(0.0)
}

/// What is measured, as JSON. `phrase` is in the messages: outside, the files are searched for it.
#[wasm_bindgen]
pub async fn lab(folder: String) -> Result<String, JsError> {
    let t = clock();
    let disk = Disk::open(folder).await?;
    let opened = clock() - t;
    let key = [42; 32];

    let t = clock();
    let mut a = person(disk.database("a.db", &key)?, 1)?;
    let started = clock() - t;
    let mut b = person(disk.database("b.db", &key)?, 2)?;
    let mut s = Lab { service: Service::default(), db: MemDb::default() };
    let t = clock();
    s.talk(&mut [&mut a, &mut b])?;
    let registered = clock() - t;

    let t = clock();
    let g = a.open_dm(b.me().account).map_err(fail)?;
    s.talk(&mut [&mut a, &mut b])?;
    b.connected();
    s.talk(&mut [&mut b])?;
    let chat = clock() - t;

    let (mut send, mut whole) = (Vec::new(), Vec::new());
    for i in 0..100 {
        let t = clock();
        a.send(g, 1, format!("{PHRASE} {i}").as_bytes(), now()).map_err(fail)?;
        send.push(clock() - t);
        s.talk(&mut [&mut a])?;
        b.connected();
        s.talk(&mut [&mut b])?;
        whole.push(clock() - t);
    }
    let got = b.messages(g, None, 1000).map_err(fail)?.len();

    // A channel that fills up, one person after another: each one comes in by itself.
    let channel = a.open_channel().map_err(fail)?;
    s.talk(&mut [&mut a])?;
    let mut join = 0.0;
    for n in 0..24u8 {
        let mut c = person(rusqlite::Connection::open_in_memory().map_err(fail)?, n + 10)?;
        let i = a.invite(channel, Audience::Account(c.me().account), now() / 1000 + 600).map_err(fail)?;
        c.accept(&Ticket { invitation: i, proof: None }).map_err(fail)?;
        let t = clock();
        s.talk(&mut [&mut c])?;
        join = clock() - t;
    }
    let t = clock();
    a.connected();
    s.talk(&mut [&mut a])?;
    let caught_up = clock() - t;
    let members = a.members(channel).map_err(fail)?.len();

    // Closed and opened again, with the same key and with another.
    drop((a.close(), b.close()));
    let t = clock();
    let again = Setup::open(disk.database("b.db", &key)?, random)
        .map_err(fail)?
        .start()
        .map_err(fail)?
        .map_err(|_| fail("it forgot"))?;
    let reopened = clock() - t;
    let kept = again.messages(g, None, 1000).map_err(fail)?.len();
    drop(again.close());
    let wrong = disk.database("b.db", &[1; 32]).is_err();

    Ok(format!(
        r#"{{"phrase":"{PHRASE}","openDiskMs":{opened:.1},"startMs":{started:.1},"registerTwoMs":{registered:.1},"openChatMs":{chat:.1},"sendMs":{:.2},"sendAndReceiveMs":{:.2},"received":{got},"joinGroupOf25Ms":{join:.1},"catchUp24JoinsMs":{caught_up:.1},"members":{members},"reopenMs":{reopened:.1},"kept":{kept},"wrongKeyRefused":{wrong}}}"#,
        median(send),
        median(whole)
    ))
}
