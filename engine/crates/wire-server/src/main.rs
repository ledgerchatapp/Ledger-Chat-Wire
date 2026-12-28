//! The server of the messages: `wire-server`. Everything comes from the environment; see infra/wire/README.md.

use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, TryRngCore};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request as Http, Response as HttpResponse};
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};
use wire_server::{gate::Gate, pg, store::Tx, Service};
use wire_types::*;

/// Requests of one device: this many at once, and then this many a second.
const BURST: f64 = 200.0;
const PER_SECOND: f64 = 30.0;
const QUEUE: usize = 1_024;
const PING_EVERY: Duration = Duration::from_secs(25);
const SILENCE: Duration = Duration::from_secs(70);
/// PostgreSQL takes 8,000 bytes in one notice.
const NOTICES_AT_ONCE: usize = 60;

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

#[derive(Default)]
struct Counters {
    connections: AtomicU64,
    refused: AtomicU64,
    requests: AtomicU64,
    busy: AtomicU64,
    database_errors: AtomicU64,
    pushes: AtomicU64,
}

struct Job {
    device: DeviceId,
    account: AccountId,
    request: Request,
    done: oneshot::Sender<Response>,
}

type Mailbox = mpsc::Sender<Push>;
#[derive(Default)]
struct Hub {
    next: AtomicU64,
    here: Mutex<HashMap<DeviceId, Vec<(u64, Mailbox)>>>,
}
impl Hub {
    fn join(&self, d: DeviceId, m: Mailbox) -> u64 {
        let n = self.next.fetch_add(1, Relaxed);
        self.here.lock().unwrap_or_else(PoisonError::into_inner).entry(d).or_default().push((n, m));
        n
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
            v.retain(|x| x.1.try_send(p.clone()).is_ok());
        }
    }
}

struct Shared {
    gate: Gate,
    name: String,
    origins: Vec<String>,
    jobs: std_mpsc::SyncSender<Job>,
    hub: Hub,
    count: Counters,
}

/// One connection to the database, one request at a time, each in its own transaction.
fn work(db: &pg::Database, jobs: &Mutex<std_mpsc::Receiver<Job>>, shared: &Shared) {
    let service = Service::default();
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
        .map(|c| transact(c, &service, &job));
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
    for some in notices.chunks(NOTICES_AT_ONCE) {
        let bytes: Vec<u8> =
            some.iter().flat_map(|(d, p)| [d.to_bytes(), Blob::<100>(p.to_bytes()).to_bytes()].concat()).collect();
        tx.0.execute("SELECT pg_notify('wire', $1)", &[&hex(&bytes)])?;
    }
    tx.0.commit()?;
    Ok(response)
}

/// What any of the machines did reaches the devices of this one.
fn listen(db: &pg::Database, shared: &Shared) {
    use fallible_iterator::FallibleIterator;
    loop {
        let done = (|| -> Result<(), wire_server::store::StoreError> {
            let mut c = db.connect()?;
            c.batch_execute("LISTEN wire")?;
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
            log(&format!("stopped listening: {}", e.0));
        }
        // Whoever is connected here may have missed something. They come back and ask.
        shared.hub.here.lock().unwrap_or_else(PoisonError::into_inner).clear();
        std::thread::sleep(Duration::from_millis(500));
    }
}

async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Result<(), Fault> {
    stream.set_nodelay(true)?;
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
        .read_buffer_size(4 * 1024)
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let accept = tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(limits));
    let ws = tokio::time::timeout(Duration::from_secs(10), accept).await??;
    let (mut out, mut input) = ws.split();
    let say = |m: FromServer| Message::Binary(m.to_bytes().into());

    let mut challenge = [0; 32];
    OsRng.try_fill_bytes(&mut challenge).map_err(|_| "no randomness")?;
    let hello = Hello { server: Blob(shared.name.clone().into_bytes()), challenge };
    out.send(say(FromServer::Hello(hello.clone()))).await?;
    let first = tokio::time::timeout(Duration::from_secs(10), input.next()).await?.ok_or("gone")??;
    let auth = match FromDevice::from_bytes(&first.into_data()) {
        Ok(FromDevice::Auth(a)) if a.is_for(&hello) => {
            shared.gate.account(&a.token.0, now_ms() / 1000).map(|account| (a.device, account))
        }
        _ => None,
    };
    let Some((device, account)) = auth else {
        shared.count.refused.fetch_add(1, Relaxed);
        out.send(say(FromServer::Goodbye(Refusal::NotAllowed))).await?;
        return Ok(());
    };
    out.send(say(FromServer::Ready)).await?;

    let (mailbox, mut pushes) = mpsc::channel(256);
    let seat = shared.hub.join(device, mailbox);
    let (mut tokens, mut last) = (BURST, Instant::now());
    let (mut heard, mut ping) = (Instant::now(), tokio::time::interval(PING_EVERY));
    let done: Result<(), Fault> = async {
        loop {
            tokio::select! {
                m = input.next() => {
                    let Some(m) = m else { return Ok(()) };
                    heard = Instant::now();
                    let bytes = match m? {
                        Message::Binary(b) => b,
                        Message::Close(_) => return Ok(()),
                        Message::Ping(_) | Message::Pong(_) => continue,
                        _ => return Err("not our language".into()),
                    };
                    let FromDevice::Ask(ask) = FromDevice::from_bytes(&bytes)? else { return Err("out of turn".into()) };
                    tokens = (tokens + last.elapsed().as_secs_f64() * PER_SECOND).min(BURST) - 1.0;
                    last = Instant::now();
                    shared.count.requests.fetch_add(1, Relaxed);
                    let (done, answer) = oneshot::channel();
                    let job = Job { device, account, request: ask.request, done };
                    let response = if tokens < 0.0 {
                        Response::Refused(Refusal::TooMany)
                    } else if shared.jobs.try_send(job).is_err() {
                        shared.count.busy.fetch_add(1, Relaxed);
                        Response::Refused(Refusal::Busy)
                    } else {
                        answer.await.unwrap_or(Response::Refused(Refusal::Busy))
                    };
                    out.send(say(FromServer::Answer(Answer { n: ask.n, response }))).await?;
                }
                p = pushes.recv() => {
                    let Some(p) = p else { return Ok(()) };
                    out.send(say(FromServer::Push(p))).await?;
                }
                _ = ping.tick() => {
                    if heard.elapsed() > SILENCE { return Ok(()) }
                    out.send(Message::Ping(Vec::new().into())).await?;
                }
            }
        }
    }
    .await;
    shared.hub.leave(device, seat);
    let _ = out.close().await;
    done
}

/// Health and counters, on a port that is not published.
async fn inside(listener: TcpListener, shared: Arc<Shared>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok((mut s, _)) = listener.accept().await {
        let c = &shared.count;
        let v = |a: &AtomicU64| a.load(Relaxed);
        let body = format!(
            "wire_connections_total {}\nwire_connected_devices {}\nwire_refused_total {}\nwire_requests_total {}\nwire_busy_total {}\nwire_database_errors_total {}\nwire_pushes_total {}\n",
            v(&c.connections),
            shared.hub.here.lock().unwrap_or_else(PoisonError::into_inner).len(),
            v(&c.refused),
            v(&c.requests),
            v(&c.busy),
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
    let workers: usize = env("WIRE_WORKERS", Some("8"))?.parse()?;
    let keep: u64 = env("WIRE_KEEP_DAYS", Some("90"))?.parse()?;

    let (jobs, queue) = std_mpsc::sync_channel(QUEUE);
    let queue = Arc::new(Mutex::new(queue));
    let shared = Arc::new(Shared { gate, name, origins, jobs, hub: Hub::default(), count: Counters::default() });
    // A database that is being made, that is waking up or that has just moved is not there yet. It is waited for, and said.
    loop {
        let days = db.clone();
        let made = move || pg::keep_days(&mut days.connect()?, now_ms(), keep);
        let Err(e) = tokio::task::spawn_blocking(made).await? else { break };
        log(&format!("waiting for the database: {}", e.0));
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
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(3_600));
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
