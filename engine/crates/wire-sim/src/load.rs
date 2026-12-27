//! Real devices against a real server: `wire-load <pairs> <messages each> <ms between messages> <ws url>...`
//!
//! Each pair opens its private chat and both write at once. Every device connects to any of the addresses, and to
//! another when one stops answering: a server can be killed while this runs. At the end every message has to be on
//! both sides, once, in the same order. The token key is made here from `WIRE_LOAD_SEED`; `wire-load keys` prints the
//! public set for the server.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use k256::ecdsa::SigningKey as AccountKey;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rusqlite::Connection;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use wire_core::{Engine, Setup};
use wire_sim::{randomness, sign, Rng};
use wire_types::*;

type Fault = Box<dyn std::error::Error + Send + Sync>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
fn token_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}
fn keys() -> String {
    let p = token_key().verifying_key().to_sec1_point(false);
    format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"load","x":"{}","y":"{}"}}]}}"#,
        B64.encode(p.x().unwrap()),
        B64.encode(p.y().unwrap())
    )
}
fn token(a: AccountId) -> Vec<u8> {
    let t = now() / 1000;
    let head = B64.encode(r#"{"alg":"ES256","kid":"load"}"#);
    let claims = B64.encode(format!(
        r#"{{"iss":"https://ledgerchat.org","aud":"wire","iat":{t},"exp":{},"acc":"{}"}}"#,
        t + 600,
        hex(&a.0)
    ));
    let body = format!("{head}.{claims}");
    let s: Signature = token_key().sign(body.as_bytes());
    format!("{body}.{}", B64.encode(s.to_bytes())).into_bytes()
}

struct Shared {
    urls: Vec<String>,
    ready: AtomicUsize,
    done: AtomicUsize,
    reconnections: AtomicUsize,
    waits: Mutex<Vec<u64>>,
    all: usize,
}

struct Plan {
    peer: AccountId,
    messages: usize,
    every: Duration,
    seed: u64,
}

async fn device(mut e: Engine, plan: Plan, s: Arc<Shared>) -> Engine {
    let mut rng = Rng::new(plan.seed);
    let dm = e.open_dm(plan.peer).unwrap();
    let mut written = 0;
    let (mut ready, mut finished) = (false, false);
    loop {
        let url = s.urls[rng.below(s.urls.len())].clone();
        let done = talk(&mut e, dm, &plan, &s, &url, &mut written, &mut ready, &mut finished).await;
        if done.is_ok() {
            return e;
        }
        s.reconnections.fetch_add(1, Relaxed);
        tokio::time::sleep(Duration::from_millis(100 + rng.draw() % 400)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn talk(
    e: &mut Engine,
    dm: GroupId,
    plan: &Plan,
    s: &Shared,
    url: &str,
    written: &mut usize,
    ready: &mut bool,
    finished: &mut bool,
) -> Result<(), Fault> {
    let (ws, _) = tokio::time::timeout(Duration::from_secs(5), connect_async(url)).await??;
    let (mut out, mut input) = ws.split();
    let say = |m: FromDevice| Message::Binary(m.to_bytes().into());
    let read = |m: Message| FromServer::from_bytes(&m.into_data());
    let FromServer::Hello(hello) = read(input.next().await.ok_or("gone")??)? else { return Err("no greeting".into()) };
    out.send(say(FromDevice::Auth(Auth::new(e.device_key(), &hello, token(e.me().account))))).await?;
    let FromServer::Ready = read(input.next().await.ok_or("gone")??)? else { return Err("not let in".into()) };
    e.connected();
    let (mut n, mut waiting): (u32, Option<(u32, Request, Instant)>) = (0, None);
    let mut write = tokio::time::interval(plan.every);
    write.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut quiet = tokio::time::interval(Duration::from_millis(500));
    loop {
        if waiting.is_none() {
            if let Some(r) = e.next_request(now())? {
                n += 1;
                out.send(say(FromDevice::Ask(Ask { n, request: r.clone() }))).await?;
                waiting = Some((n, r, Instant::now()));
            }
        }
        tokio::select! {
            m = input.next() => {
                let m = m.ok_or("gone")??;
                if !m.is_binary() { continue }
                match read(m)? {
                    FromServer::Answer(a) => if let Some((k, r, _)) = waiting.take() {
                        if a.n != k { return Err("an answer to something else".into()) }
                        let before = if matches!(r, Request::Fetch(_)) { e.messages(dm, None, 1)?.last().and_then(|m| m.seq) } else { None };
                        if matches!(a.response, Response::Refused(Refusal::Busy | Refusal::TooMany)) { tokio::time::sleep(Duration::from_millis(50)).await }
                        e.handle(&r, a.response, now())?;
                        if let Request::Fetch(_) = r {
                            let me = e.me().device;
                            let t = now();
                            let new: Vec<u64> = e.messages(dm, None, 40)?.iter()
                                .filter(|m| m.device != me && m.seq > before).map(|m| t.saturating_sub(m.sent_at)).collect();
                            s.waits.lock().unwrap().extend(new);
                        }
                    }
                    FromServer::Push(p) => e.heard(&p)?,
                    _ => return Err("let go".into()),
                }
            }
            _ = write.tick(), if s.ready.load(Relaxed) == s.all && *written < plan.messages => {
                e.send(dm, 1, format!("message {written}").as_bytes(), now())?;
                *written += 1;
            }
            _ = quiet.tick() => {
                if waiting.as_ref().is_some_and(|w| w.2.elapsed() > Duration::from_secs(10)) { return Err("no answer".into()) }
                let have = e.messages(dm, None, 1_000_000)?.iter().filter(|m| m.seq.is_some()).count();
                if !*ready && e.members(dm).is_ok_and(|m| m.len() == 2) {
                    *ready = true;
                    s.ready.fetch_add(1, Relaxed);
                }
                if !*finished && have == 2 * plan.messages {
                    *finished = true;
                    s.done.fetch_add(1, Relaxed);
                }
                if s.done.load(Relaxed) == s.all { return Ok(()) }
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args[0] == "keys" {
        println!("{}", keys());
        return;
    }
    let (pairs, messages, every): (usize, usize, u64) =
        (args[0].parse().unwrap(), args[1].parse().unwrap(), args[2].parse().unwrap());
    let all = pairs * 2;
    let s = Arc::new(Shared {
        urls: args[3..].to_vec(),
        ready: 0.into(),
        done: 0.into(),
        reconnections: 0.into(),
        waits: Mutex::default(),
        all,
    });
    let salt = now();
    let engines: Vec<Engine> = (0..all)
        .map(|i| {
            let key = AccountKey::from_slice(&std::array::from_fn::<u8, 32, _>(|b| {
                (Rng::new(salt + i as u64).draw() >> (b % 8)) as u8 | 1
            }))
            .unwrap();
            let setup =
                Setup::open(Connection::open_in_memory().unwrap(), randomness(salt.wrapping_mul(31) + i as u64))
                    .unwrap();
            let st = setup.statement(address_of(key.verifying_key()), &[], now()).unwrap();
            setup.admit(&[sign(&key, st)]).unwrap()
        })
        .collect();
    let people: Vec<AccountId> = engines.iter().map(|e| e.me().account).collect();
    let start = Instant::now();
    let tasks: Vec<_> = engines
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let plan =
                Plan { peer: people[i ^ 1], messages, every: Duration::from_millis(every), seed: salt + i as u64 };
            tokio::spawn(device(e, plan, s.clone()))
        })
        .collect();
    let mut began = None;
    let watch = async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let (r, d) = (s.ready.load(Relaxed), s.done.load(Relaxed));
            if r == all && began.is_none() {
                began = Some(Instant::now());
                println!("{all} devices in their chats after {:.1?}", start.elapsed());
            }
            println!("ready {r}, finished {d}, reconnections {}", s.reconnections.load(Relaxed));
        }
    };
    let mut ends = Vec::new();
    tokio::select! {
        () = watch => {}
        () = async { for t in tasks { ends.push(t.await.unwrap()) } } => {}
    }
    for (i, pair) in ends.chunks(2).enumerate() {
        let [a, b] = pair else { unreachable!() };
        let dm = GroupId::dm(a.me().account, b.me().account);
        let list = |e: &Engine| {
            e.messages(dm, None, 1_000_000).unwrap().into_iter().map(|m| (m.seq, m.id, m.body)).collect::<Vec<_>>()
        };
        let (x, y) = (list(a), list(b));
        assert!(x == y && x.len() == 2 * messages, "pair {i} does not agree: {} and {}", x.len(), y.len());
        assert!(a.troubles().unwrap().is_empty() && b.troubles().unwrap().is_empty(), "pair {i} had trouble");
    }
    let mut w = s.waits.lock().unwrap().clone();
    w.sort_unstable();
    let at = |p: usize| w.get(w.len() * p / 100).copied().unwrap_or(0);
    println!(
        "{} messages, all on both sides, once and in order. {:.0} a second. From one to the other: median {} ms, 95 in 100 under {} ms, 99 under {} ms. Reconnections: {}",
        all * messages,
        (all * messages) as f64 / began.map_or(1.0, |b| b.elapsed().as_secs_f64()),
        at(50), at(95), at(99),
        s.reconnections.load(Relaxed)
    );
}
