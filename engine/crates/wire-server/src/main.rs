//! The server of the messages: `wire-server`. Everything comes from the environment; see infra/wire/README.md.

mod limits;

use ed25519_dalek::SigningKey;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use limits::{Counted, Meter, People, Person};
use rand_core::{OsRng, TryRngCore};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request as Http, Response as HttpResponse};
use tokio_tungstenite::tungstenite::protocol::{
    frame::{
        coding::{Data, OpCode},
        Frame,
    },
    WebSocketConfig,
};
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::WebSocketStream;
use wire_server::{gate::Gate, pg, store::Tx, Service};
use wire_types::*;

/// Requests of one device: this many at once, and then this many a second.
const BURST: f64 = 200.0;
const PER_SECOND: f64 = 30.0;
const QUEUE: usize = 1_024;
const PING_EVERY: Duration = Duration::from_secs(25);
const SILENCE: Duration = Duration::from_secs(70);
/// A connection lasts this and up to two hours more, by chance. Then the device brings a new token: whoever was signed out
/// of the web app is out of here too in the end, and if the web app is down there are hours to put it back.
const LIFE: Duration = Duration::from_secs(12 * 3_600);
/// PostgreSQL takes less than 8,000 bytes in one notice, and refuses the whole transaction if there are more. Written in
/// hexadecimal, a byte is two.
const NOTICE: usize = 7_900 / 2;

/// The one of the C library keeps what it was once given: with 9,500 phones gone, the 94 MB that they took were still here. This one
/// gives it back in seconds. How is in engine/.cargo/config.toml, and goes into the program when it is built.
#[global_allocator]
static MEMORY: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Fault = Box<dyn std::error::Error + Send + Sync>;

fn env(name: &str, default: Option<&str>) -> Result<String, Fault> {
    std::env::var(name).ok().or(default.map(Into::into)).ok_or_else(|| format!("{name} is not set").into())
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
/// A line for whoever looks after the server. Never an account, a group, an address or a token.
fn log(what: &str) {
    println!("{{\"at\":{},\"what\":{what:?}}}", now_ms());
}

/// Thirty-two bytes in hexadecimal, as scripts/wire/new-log-key.mjs writes them. Anything else stops the server: with half a
/// key there would be a log that nobody can check.
fn log_key(text: &str) -> Result<SigningKey, Fault> {
    let digits = (0..64).step_by(2).map(|i| text.get(i..i + 2).and_then(|d| u8::from_str_radix(d, 16).ok()));
    let bytes: Option<Vec<u8>> = digits.collect();
    let bytes = bytes
        .filter(|_| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    Ok(SigningKey::from_bytes(&bytes.ok_or("WIRE_LOG_KEY has to be 64 hexadecimal digits")?))
}

#[derive(Default)]
struct Counters {
    connections: AtomicU64,
    refused: AtomicU64,
    requests: AtomicU64,
    busy: AtomicU64,
    too_many: AtomicU64,
    database_errors: AtomicU64,
    pushes: AtomicU64,
}

struct Job {
    device: DeviceId,
    account: AccountId,
    request: Request,
    who: Arc<Person>,
    done: oneshot::Sender<Response>,
}

/// What waits for one connection, and whether it has been closed. The channel of the library keeps room for thirty-two from the
/// start: 1.8 KB for each quiet phone, more than all the rest that is known of it. This one keeps nothing until something comes.
#[derive(Default)]
struct Mailbox {
    waiting: Mutex<Option<VecDeque<Push>>>,
    bell: Notify,
}
impl Mailbox {
    /// Notices that can wait. Whoever does not take them in this many is let go.
    const MOST: usize = 256;
    fn open() -> Arc<Self> {
        Arc::new(Self { waiting: Mutex::new(Some(VecDeque::new())), bell: Notify::new() })
    }
    /// Whether it is still of use.
    fn put(&self, p: &Push) -> bool {
        let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if w.as_ref().is_some_and(|w| w.len() >= Self::MOST) {
            *w = None;
        }
        if let Some(w) = w.as_mut() {
            w.push_back(p.clone());
        }
        self.bell.notify_one();
        w.is_some()
    }
    /// The next one, or nothing once it is closed. Nothing is lost if the one who waits stops waiting.
    async fn take(&self) -> Option<Push> {
        loop {
            {
                let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
                let all = w.as_mut()?;
                if let Some(p) = all.pop_front() {
                    if all.is_empty() {
                        *all = VecDeque::new();
                    }
                    return Some(p);
                }
            }
            self.bell.notified().await;
        }
    }
}
/// The side of whoever puts things in. When it goes, the mailbox is closed.
struct Slot(Arc<Mailbox>);
impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.waiting.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.0.bell.notify_one();
    }
}
#[derive(Default)]
struct Hub {
    next: AtomicU64,
    here: Mutex<HashMap<DeviceId, Vec<(u64, Slot)>>>,
}
impl Hub {
    fn join(&self, d: DeviceId) -> (u64, Arc<Mailbox>) {
        let (n, m) = (self.next.fetch_add(1, Relaxed), Mailbox::open());
        self.here.lock().unwrap_or_else(PoisonError::into_inner).entry(d).or_default().push((n, Slot(m.clone())));
        (n, m)
    }
    fn leave(&self, d: DeviceId, n: u64) {
        let mut all = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = all.get_mut(&d) {
            v.retain(|x| x.0 != n);
            if v.is_empty() {
                all.remove(&d);
            }
        }
    }
    /// A device that does not keep up is let go: it connects again and asks for everything it missed.
    fn tell(&self, d: DeviceId, p: &Push) {
        let mut all = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = all.get_mut(&d) {
            v.retain(|x| x.1 .0.put(p));
        }
    }
}

struct Shared {
    gate: Gate,
    log: Option<SigningKey>,
    name: String,
    origins: Vec<String>,
    jobs: std_mpsc::SyncSender<Job>,
    hub: Hub,
    people: People,
    count: Counters,
}

/// One connection to the database, one request at a time, each in its own transaction.
fn work(db: &pg::Database, jobs: &Mutex<std_mpsc::Receiver<Job>>, shared: &Shared) {
    let service = shared.log.clone().map_or_else(Service::default, Service::with_log);
    let mut client = None;
    loop {
        let next = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(job) = next else { return };
        let answer = match &mut client {
            Some(c) => Some(c),
            None => match db.connect() {
                Ok(c) => Some(client.insert(c)),
                Err(e) => {
                    log(&format!("no database: {}", e.0));
                    std::thread::sleep(Duration::from_millis(250));
                    None
                }
            },
        }
        .map(|c| {
            let start = Instant::now();
            let done = transact(c, &service, &job);
            job.who.worked(start.elapsed());
            done
        });
        let response = match answer {
            Some(Ok(r)) => r,
            other => {
                if let Some(Err(e)) = other {
                    shared.count.database_errors.fetch_add(1, Relaxed);
                    log(&format!("the database refused: {}", e.0));
                }
                if client.as_ref().is_some_and(postgres::Client::is_closed) {
                    client = None;
                }
                // Nothing was kept. The device asks again, and what it asks can be repeated.
                Response::Refused(Refusal::Busy)
            }
        };
        let _ = job.done.send(response);
    }
}

fn transact(
    c: &mut postgres::Client,
    service: &Service,
    job: &Job,
) -> Result<Response, wire_server::store::StoreError> {
    let mut tx = pg::PgTx(c.transaction()?);
    // A device never speaks for an account other than the one its person signed in with.
    let whose = match &job.request {
        Request::Register(r) => r.chain.0.first().map(SignedStatement::account),
        _ => tx.account_of(job.device)?.or(Some(job.account)),
    };
    if whose != Some(job.account) {
        return Ok(Response::Refused(Refusal::NotAllowed));
    }
    let (response, notices) = service.handle(&mut tx, job.device, job.request.clone(), now_ms())?;
    if matches!(response, Response::Refused(_)) {
        tx.0.rollback()?;
        return Ok(response);
    }
    for some in in_notices(&notices) {
        tx.0.execute("SELECT pg_notify('wire', $1)", &[&hex(&some)])?;
    }
    tx.0.commit()?;
    Ok(response)
}

/// Whatever the size of the group, no notice is larger than what fits in one.
fn in_notices(all: &[wire_server::Notice]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (d, p) in all {
        let one = [d.to_bytes(), Blob::<100>(p.to_bytes()).to_bytes()].concat();
        match out.last_mut().filter(|last| last.len() + one.len() <= NOTICE) {
            Some(last) => last.extend(one),
            None => out.push(one),
        }
    }
    out
}

/// What any of the machines did reaches the devices of this one.
fn listen(db: &pg::Database, shared: &Shared) {
    use fallible_iterator::FallibleIterator;
    let (mut before, mut deaf) = (false, false);
    loop {
        let done = (|| -> Result<(), wire_server::store::StoreError> {
            let mut c = db.connect()?;
            c.batch_execute("LISTEN wire")?;
            if std::mem::take(&mut deaf) {
                log("listening again");
            }
            if std::mem::replace(&mut before, true) {
                // Whoever is connected here may have missed something. They come back and ask. Now, and not when it was
                // lost: until there is a database there is nothing to come back for.
                shared.hub.here.lock().unwrap_or_else(PoisonError::into_inner).clear();
            }
            let mut all = c.notifications();
            let mut all = all.blocking_iter();
            while let Some(n) = all.next()? {
                let text = n.payload();
                let bytes: Option<Vec<u8>> =
                    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect();
                let bytes = bytes.unwrap_or_default();
                let mut r = Reader::new(&bytes);
                while let (Ok(d), Ok(p)) = (DeviceId::read(&mut r), Blob::<100>::read(&mut r)) {
                    if let Ok(p) = Push::from_bytes(&p.0) {
                        shared.count.pushes.fetch_add(1, Relaxed);
                        shared.hub.tell(d, &p);
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = done {
            // Once, and not twice a second for as long as it lasts.
            if !std::mem::replace(&mut deaf, true) {
                log(&format!("stopped listening: {}", e.0));
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A large answer goes as one message in many frames. The library copies each frame to a buffer of the connection that never
/// gets smaller: whole, everybody who once asked for a lot would keep that memory for as long as they are here.
fn in_parts(answer: &Bytes) -> impl Iterator<Item = Message> + '_ {
    const PART: usize = 64 * 1024;
    let parts = answer.len().div_ceil(PART).max(1);
    (0..parts).map(move |i| {
        let part = answer.slice(i * PART..answer.len().min((i + 1) * PART));
        let kind = if i == 0 { Data::Binary } else { Data::Continue };
        Message::Frame(Frame::message(part, OpCode::Data(kind), i + 1 == parts))
    })
}

type Out = SplitSink<WebSocketStream<Counted>, Message>;
type In = SplitStream<WebSocketStream<Counted>>;
/// Somebody who has said who they are.
struct Guest {
    device: DeviceId,
    account: AccountId,
    person: limits::Seat,
    out: Out,
    input: In,
    meter: Arc<Meter>,
    /// By chance, so that not everybody who came at once leaves at once.
    chance: u8,
}
fn say(m: FromServer) -> Message {
    Message::Binary(m.to_bytes().into())
}

/// From an open socket to somebody who has said who they are. Nobody, if they are not let in.
async fn greet(stream: TcpStream, shared: &Shared) -> Result<Option<Guest>, Fault> {
    stream.set_nodelay(true)?;
    let (stream, meter) = Counted::new(stream, &shared.people);
    let origins = shared.origins.clone();
    // tungstenite's own type for a refusal: it is not ours to make smaller.
    #[allow(clippy::result_large_err)]
    let check = move |r: &Http, ok: HttpResponse| -> Result<HttpResponse, ErrorResponse> {
        match r.headers().get("origin").map(|o| o.to_str().unwrap_or_default()) {
            Some(o) if !origins.iter().any(|x| x == o) => {
                let mut no = ErrorResponse::new(None);
                *no.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::FORBIDDEN;
                Err(no)
            }
            _ => Ok(ok),
        }
    };
    // The library keeps 128 KB for each connection to read into: with ten thousand quiet phones, 1.3 GB of nothing.
    let limits = WebSocketConfig::default()
        .read_buffer_size(1024)
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let accept = tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(limits));
    let ws = tokio::time::timeout(Duration::from_secs(10), accept).await??;
    let (mut out, mut input) = ws.split();

    let mut challenge = [0; 32];
    OsRng.try_fill_bytes(&mut challenge).map_err(|_| "no randomness")?;
    let hello = Hello { server: Blob(shared.name.clone().into_bytes()), challenge, now: now_ms() };
    meter.give(out.send(say(FromServer::Hello(hello.clone())))).await?;
    let first = tokio::time::timeout(Duration::from_secs(10), input.next()).await?.ok_or("gone")??;
    let auth = match FromDevice::from_bytes(&first.into_data()) {
        Ok(FromDevice::Auth(a)) if a.is_for(&hello) => {
            shared.gate.account(&a.token.0, now_ms() / 1000).map(|account| (a.device, account))
        }
        _ => None,
    };
    let Some((device, account)) = auth else {
        shared.count.refused.fetch_add(1, Relaxed);
        meter.give(out.send(say(FromServer::Goodbye(Refusal::NotAllowed)))).await?;
        return Ok(None);
    };
    let Some(person) = shared.people.sit(account) else {
        shared.count.too_many.fetch_add(1, Relaxed);
        meter.give(out.send(say(FromServer::Goodbye(Refusal::TooMany)))).await?;
        return Ok(None);
    };
    meter.is(&person.0);
    meter.give(out.send(say(FromServer::Ready))).await?;
    Ok(Some(Guest { device, account, person, out, input, meter, chance: challenge[0] }))
}

/// One request and its answer. `may` is whether this device has any left.
async fn answer(g: &mut Guest, shared: &Shared, bytes: Bytes, may: bool) -> Result<(), Fault> {
    let size = bytes.len();
    let FromDevice::Ask(ask) = FromDevice::from_bytes(&bytes)? else { return Err("out of turn".into()) };
    drop(bytes);
    shared.count.requests.fetch_add(1, Relaxed);
    let (done, answer) = oneshot::channel();
    let may = may && g.person.0.may(&ask.request, size);
    let mut room = if may { shared.people.room(&g.person.0, &ask.request).await } else { None };
    let job = Job { device: g.device, account: g.account, request: ask.request, who: g.person.0.clone(), done };
    let response = if !may {
        shared.count.too_many.fetch_add(1, Relaxed);
        Response::Refused(Refusal::TooMany)
    } else if room.is_none() || shared.jobs.try_send(job).is_err() {
        shared.count.busy.fetch_add(1, Relaxed);
        Response::Refused(Refusal::Busy)
    } else {
        answer.await.unwrap_or(Response::Refused(Refusal::Busy))
    };
    g.meter.whole();
    let answer = Bytes::from(FromServer::Answer(Answer { n: ask.n, response }).to_bytes());
    if let Some(room) = &mut room {
        room.fit(answer.len());
    }
    for part in in_parts(&answer) {
        g.meter.give(g.out.send(part)).await?;
    }
    Ok(())
}

/// Coming in and being answered take room, and nobody is doing either most of the time: each is kept apart (`Box::pin`) and only
/// while it lasts. What is left here is what a quiet phone costs, and there is a test of how much that is.
async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Result<(), Fault> {
    let Some(mut g) = Box::pin(greet(stream, &shared)).await? else { return Ok(()) };
    let (seat, pushes) = shared.hub.join(g.device);
    let (mut tokens, mut last) = (BURST, Instant::now());
    let (mut heard, mut ping) = (Instant::now(), tokio::time::interval(PING_EVERY));
    let end = tokio::time::sleep(LIFE + Duration::from_secs(u64::from(g.chance) * 28));
    tokio::pin!(end);
    let done: Result<(), Fault> = async {
        loop {
            tokio::select! {
                m = g.input.next() => {
                    let Some(m) = m else { return Ok(()) };
                    heard = Instant::now();
                    tokens = (tokens + last.elapsed().as_secs_f64() * PER_SECOND).min(BURST) - 1.0;
                    last = Instant::now();
                    if tokens < -BURST {
                        return Err("it does not listen".into());
                    }
                    let bytes = match m? {
                        Message::Binary(b) => b,
                        Message::Close(_) => return Ok(()),
                        Message::Ping(_) | Message::Pong(_) => { g.meter.whole(); continue }
                        _ => return Err("not our language".into()),
                    };
                    Box::pin(answer(&mut g, &shared, bytes, tokens >= 0.0)).await?;
                }
                p = pushes.take() => {
                    let Some(p) = p else { return Ok(()) };
                    g.meter.give(g.out.send(say(FromServer::Push(p)))).await?;
                }
                _ = ping.tick() => {
                    if heard.elapsed() > SILENCE { return Ok(()) }
                    g.meter.give(g.out.send(Message::Ping(Vec::new().into()))).await?;
                }
                () = &mut end => return Ok(()),
            }
        }
    }
    .await;
    shared.hub.leave(g.device, seat);
    let _ = g.meter.give(g.out.close()).await;
    done
}

/// Health and counters, on a port that is not published.
async fn inside(listener: TcpListener, shared: Arc<Shared>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok((mut s, _)) = listener.accept().await {
        let c = &shared.count;
        let v = |a: &AtomicU64| a.load(Relaxed);
        let body = format!(
            "wire_connections_total {}\nwire_connected_devices {}\nwire_refused_total {}\nwire_requests_total {}\nwire_busy_total {}\nwire_too_many_total {}\nwire_database_errors_total {}\nwire_pushes_total {}\n",
            v(&c.connections),
            shared.hub.here.lock().unwrap_or_else(PoisonError::into_inner).len(),
            v(&c.refused),
            v(&c.requests),
            v(&c.busy),
            v(&c.too_many),
            v(&c.database_errors),
            v(&c.pushes),
        );
        tokio::spawn(async move {
            let mut b = [0; 1024];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), Fault> {
    let db = pg::Database::new(&env("WIRE_DATABASE_URL", None)?, std::env::var("WIRE_DATABASE_CA").ok().as_deref())?;
    let gate = Gate::new(&env("WIRE_TOKEN_KEYS", None)?, &env("WIRE_ISSUER", Some("https://ledgerchat.org"))?)?;
    let name = env("WIRE_NAME", Some("org.ledgerchat.wire"))?;
    let origins = env("WIRE_ORIGINS", Some("https://ledgerchat.org,https://www.ledgerchat.org"))?
        .split(',')
        .map(str::to_owned)
        .collect();
    let accounts = std::env::var("WIRE_LOG_KEY").ok().filter(|k| !k.is_empty()).map(|k| log_key(&k)).transpose()?;
    match &accounts {
        // Whoever builds the app writes this in it. It is not a secret.
        Some(k) => log(&format!("the log of accounts is signed with {}", hex(&k.verifying_key().to_bytes()))),
        None => log("there is no log of accounts: WIRE_LOG_KEY is not set"),
    }
    let workers: usize = env("WIRE_WORKERS", Some("8"))?.parse()?;
    let keep: u64 = env("WIRE_KEEP_DAYS", Some("90"))?.parse()?;

    let (jobs, queue) = std_mpsc::sync_channel(QUEUE);
    let queue = Arc::new(Mutex::new(queue));
    let shared = Arc::new(Shared {
        gate,
        log: accounts,
        name,
        origins,
        jobs,
        hub: Hub::default(),
        people: People::default(),
        count: Counters::default(),
    });
    // A database that is being made, that is waking up or that has just moved is not there yet. It is waited for, and said.
    loop {
        let there = db.clone();
        let look = move || {
            pg::keep_days(&mut there.connect()?, now_ms(), keep)?;
            there.hears()
        };
        match tokio::task::spawn_blocking(look).await? {
            Ok(true) => break,
            // It would take messages and tell nobody.
            Ok(false) => return Err("the servers cannot hear each other through this address: it is the one of a pooler, and it has to be the direct one".into()),
            Err(e) => log(&format!("waiting for the database: {}", e.0)),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    for _ in 0..workers {
        let (db, queue, shared) = (db.clone(), queue.clone(), shared.clone());
        std::thread::spawn(move || work(&db, &queue, &shared));
    }
    {
        let (db, shared) = (db.clone(), shared.clone());
        std::thread::spawn(move || listen(&db, &shared));
    }
    let everybody = shared.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(3_600));
        everybody.people.forget_the_old();
        if let Err(e) = db.connect().and_then(|mut c| pg::keep_days(&mut c, now_ms(), keep)) {
            log(&format!("the days were not made: {}", e.0));
        }
    });
    tokio::spawn(inside(TcpListener::bind(env("WIRE_INSIDE", Some("0.0.0.0:9464"))?).await?, shared.clone()));
    let listener = TcpListener::bind(env("WIRE_LISTEN", Some("0.0.0.0:8080"))?).await?;
    log("ready");

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            c = listener.accept() => {
                let Ok((stream, _)) = c else { continue };
                shared.count.connections.fetch_add(1, Relaxed);
                let shared = shared.clone();
                tokio::spawn(async move { let _ = serve(stream, shared).await; });
            }
            _ = stop.recv() => {
                // What was accepted is in the database. What was on its way is asked again, on another machine.
                log("closing");
                shared.hub.here.lock().unwrap_or_else(PoisonError::into_inner).clear();
                tokio::time::sleep(Duration::from_secs(1)).await;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn half_a_key_is_no_key() {
        assert!(log_key(&"0a".repeat(32)).is_ok());
        for bad in ["", "0a", &"0a".repeat(31), &"0a".repeat(33), &"zz".repeat(32), &"é".repeat(32), &"+1".repeat(32)]
        {
            assert!(log_key(bad).is_err(), "{bad}");
        }
    }

    /// The server has one of these for each phone that is connected, used or not. Ten thousand of them are ten thousand times this.
    #[test]
    fn a_quiet_phone_costs_little() {
        fn size<F: std::future::Future>(_: impl Fn(TcpStream, Arc<Shared>) -> F) -> usize {
            std::mem::size_of::<F>()
        }
        let n = size(serve);
        assert!(n <= 880, "{n} bytes: what is only needed for a moment goes in a box of its own");
    }

    #[tokio::test]
    async fn a_mailbox_gives_everything_in_order_and_closes() {
        let hub = Hub::default();
        let (me, other) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let push = |n: u64| Push::Group(GroupHead { group: GroupId([7; 32]), last_seq: n });
        let (seat, mine) = hub.join(me);
        let (_, second) = hub.join(me);
        for n in 0..3 {
            hub.tell(me, &push(n));
            hub.tell(other, &push(9));
        }
        for n in 0..3 {
            assert_eq!(mine.take().await, Some(push(n)));
            assert_eq!(second.take().await, Some(push(n)));
        }
        // Somebody who was waiting is woken, and whoever stops waiting loses nothing.
        let waits = tokio::spawn({
            let mine = mine.clone();
            async move { mine.take().await }
        });
        tokio::task::yield_now().await;
        hub.tell(me, &push(3));
        assert_eq!(waits.await.unwrap(), Some(push(3)));
        assert_eq!(second.take().await, Some(push(3)));
        assert!(tokio::time::timeout(Duration::from_millis(5), mine.take()).await.is_err());
        hub.tell(me, &push(4));
        assert_eq!(mine.take().await, Some(push(4)));
        // The one that leaves is told that there is nothing more, and the other one goes on.
        hub.leave(me, seat);
        assert_eq!(mine.take().await, None);
        assert_eq!(second.take().await, Some(push(4)));
        // Whoever does not keep up is let go: nothing waits for them without end.
        for n in 0..=Mailbox::MOST as u64 {
            hub.tell(me, &push(n));
        }
        assert_eq!(second.take().await, None);
        assert!(hub.here.lock().unwrap().get(&me).is_none_or(Vec::is_empty));
    }

    /// With sixty in each one, a group of more than fifty devices could not write: the database refused it all.
    #[test]
    fn the_notices_of_a_large_group_fit() {
        for many in [0, 1, 50, 51, 52, 60, 250, 2_500] {
            let of = |i: usize| {
                let mut d = [0; 32];
                d[..8].copy_from_slice(&(i as u64).to_be_bytes());
                (DeviceId(d), Push::Group(GroupHead { group: GroupId([7; 32]), last_seq: u64::MAX }))
            };
            let all: Vec<_> = (0..many).map(of).collect();
            let some = in_notices(&all);
            assert!(some.iter().all(|b| hex(b).len() < 8_000));
            let mut there = 0;
            for b in &some {
                let mut r = Reader::new(b);
                while let (Ok(d), Ok(p)) = (DeviceId::read(&mut r), Blob::<100>::read(&mut r)) {
                    assert_eq!(Some(&(d, Push::from_bytes(&p.0).unwrap())), all.get(there));
                    there += 1;
                }
            }
            assert_eq!(there, many);
        }
    }
}
