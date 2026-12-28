//! What one connection, one person and everybody together may take of this machine. Without this, whoever wants the messages of
//! the others to stop only has to ask for a lot, or to send a lot, or to take nothing of what is given
//! (`wire-attack`, in wire-sim, tries all of it). All of it is counted by each machine on its own, and in memory.

use std::collections::{hash_map::Entry, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wire_types::*;

/// Before saying who it is, a connection can send this and no more: the greeting of the browser, a token and a signature.
const STRANGER: usize = 24 * 1024;
/// What is larger than this waits for one of the places for large things.
const SMALL: usize = 16 * 1024;
/// Large messages that can be arriving at once, of everybody and of one person.
const LARGE: usize = 24;
const LARGE_OF_ONE: usize = 2;
/// The largest answer, in KB, with what goes around it.
const ANSWER: u32 = (MAX_ANSWER as u32 >> 10) + 64;
/// Answers that are being made or that nobody has taken yet, in KB, of everybody and of one person.
const ANSWERS: usize = 32 * ANSWER as usize;
const ANSWERS_OF_ONE: usize = 2 * ANSWER as usize;
/// Connections of one person: ten devices, and those that have just been cut and have not been noticed yet.
const CONNECTIONS: usize = 40;
/// Whoever takes nothing in this time is let go.
const TAKES: Duration = Duration::from_secs(30);
/// How long somebody is remembered after leaving. If not, leaving and coming back would be a clean slate.
const REMEMBERED: Duration = Duration::from_secs(24 * 3_600);
/// Keys that one person can take of another, in an hour. A device leaves twenty.
const KEYS_OF_ONE: u32 = 12;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// So many at once, and then so many a second.
struct Bucket {
    left: f64,
    most: f64,
    per_second: f64,
    at: Instant,
}
impl Bucket {
    fn new(most: f64, per_second: f64) -> Self {
        Self { left: most, most, per_second, at: Instant::now() }
    }
    fn fill(&mut self) {
        self.left = (self.left + self.at.elapsed().as_secs_f64() * self.per_second).min(self.most);
        self.at = Instant::now();
    }
    fn take(&mut self, much: f64) -> bool {
        self.fill();
        let enough = self.left >= much;
        if enough {
            self.left -= much;
        }
        enough
    }
}

struct Spent {
    requests: Bucket,
    /// Seconds of work of this machine. What a request costs is known afterwards: a change of a large group is a hundred
    /// times a message, and a change that is no good costs the same as one that is.
    work: Bucket,
    /// What stays in the database.
    bytes: Bucket,
    groups: Bucket,
    keys: Bucket,
    keys_of: HashMap<AccountId, (u32, Instant)>,
    seen: Instant,
}
pub struct Person {
    open: AtomicUsize,
    large: Arc<Semaphore>,
    answers: Arc<Semaphore>,
    spent: Mutex<Spent>,
}
impl Person {
    fn new() -> Self {
        const DAY: f64 = 86_400.0;
        const MB: f64 = 1_048_576.0;
        Self {
            open: AtomicUsize::new(0),
            large: Arc::new(Semaphore::new(LARGE_OF_ONE)),
            answers: Arc::new(Semaphore::new(ANSWERS_OF_ONE)),
            spent: Mutex::new(Spent {
                requests: Bucket::new(600.0, 60.0),
                work: Bucket::new(15.0, 0.1),
                bytes: Bucket::new(256.0 * MB, 256.0 * MB / DAY),
                groups: Bucket::new(500.0, 500.0 / DAY),
                keys: Bucket::new(1_000.0, 1.0),
                keys_of: HashMap::new(),
                seen: Instant::now(),
            }),
        }
    }
    /// It took this to answer them.
    pub fn worked(&self, long: Duration) {
        let mut s = held(&self.spent);
        s.work.fill();
        s.work.left -= long.as_secs_f64();
    }
    /// Whether this person may ask this now. `size` is what the request takes.
    pub fn may(&self, r: &Request, size: usize) -> bool {
        let mut s = held(&self.spent);
        s.seen = Instant::now();
        s.requests.take(1.0)
            && s.work.take(0.0)
            && match r {
                Request::Publish(_) | Request::Commit(_) | Request::AddKeyPackages(_) | Request::Register(_) => {
                    s.bytes.take(size as f64)
                }
                Request::CreateGroup(_) => s.groups.take(1.0) && s.bytes.take(size as f64),
                Request::ClaimKeyPackages(whose) => s.keys.take(1.0) && s.may_take_keys_of(*whose),
                _ => true,
            }
    }
}
impl Spent {
    fn may_take_keys_of(&mut self, whose: AccountId) -> bool {
        const HOUR: Duration = Duration::from_secs(3_600);
        if self.keys_of.len() > 4_096 {
            self.keys_of.retain(|_, (_, since)| since.elapsed() < HOUR);
        }
        let (many, since) = self.keys_of.entry(whose).or_insert((0, Instant::now()));
        if since.elapsed() >= HOUR {
            (*many, *since) = (0, Instant::now());
        }
        *many += 1;
        *many <= KEYS_OF_ONE
    }
}

/// Everybody.
pub struct People {
    all: Mutex<HashMap<AccountId, Arc<Person>>>,
    large: Arc<Semaphore>,
    answers: Arc<Semaphore>,
}
impl Default for People {
    fn default() -> Self {
        Self {
            all: Mutex::default(),
            large: Arc::new(Semaphore::new(LARGE)),
            answers: Arc::new(Semaphore::new(ANSWERS)),
        }
    }
}
/// One of the connections of a person, while it lasts.
pub struct Seat(pub Arc<Person>);
impl Drop for Seat {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Relaxed);
        held(&self.0.spent).seen = Instant::now();
    }
}
impl People {
    /// Nothing if this person has too many already.
    pub fn sit(&self, account: AccountId) -> Option<Seat> {
        let mut all = held(&self.all);
        let who = match all.entry(account) {
            Entry::Occupied(e) => e.get().clone(),
            Entry::Vacant(e) => e.insert(Arc::new(Person::new())).clone(),
        };
        (who.open.fetch_add(1, Relaxed) < CONNECTIONS).then_some(()).map_or_else(
            || {
                who.open.fetch_sub(1, Relaxed);
                None
            },
            |()| Some(Seat(who.clone())),
        )
    }
    pub fn forget_the_old(&self) {
        held(&self.all).retain(|_, p| p.open.load(Relaxed) > 0 || held(&p.spent).seen.elapsed() < REMEMBERED);
    }
    /// Room for the answer to this, before looking for it: afterwards it would be here already. It waits in line, first among
    /// one's own, and whoever has not taken what they asked for only makes themselves wait.
    pub async fn room(&self, who: &Person, r: &Request) -> Option<Room> {
        let kb = match r {
            Request::Fetch(_) | Request::FetchWelcomes(_) | Request::GetJoinInfo(_) => ANSWER,
            Request::ListGroups => 1_024,
            Request::ClaimKeyPackages(_) => 96,
            _ => return Some(Room(None)),
        };
        let line = async {
            let theirs = who.answers.clone().acquire_many_owned(kb).await.ok()?;
            Some(Room(Some([theirs, self.answers.clone().acquire_many_owned(kb).await.ok()?])))
        };
        tokio::time::timeout(TAKES, line).await.ok()?
    }
}
/// What is kept for an answer until it is given.
pub struct Room(Option<[OwnedSemaphorePermit; 2]>);
impl Room {
    /// The answer is known, and it takes this. The rest is for others.
    pub fn fit(&mut self, size: usize) {
        let kb = size / 1024 + 1;
        for p in self.0.iter_mut().flatten() {
            drop(p.split(p.num_permits().saturating_sub(kb)));
        }
    }
}

/// What is known of a connection from outside of the library that reads it.
pub struct Meter {
    /// What arrived since the last whole message.
    arrived: AtomicUsize,
    who: OnceLock<Arc<Person>>,
    place: Mutex<Option<[OwnedSemaphorePermit; 2]>>,
    /// The last time that the other side took something.
    took: Mutex<Instant>,
}
impl Meter {
    pub fn is(&self, who: &Arc<Person>) {
        let _ = self.who.set(who.clone());
        self.whole();
    }
    /// A message has been read and answered: the memory that it had is free.
    pub fn whole(&self) {
        self.arrived.store(0, Relaxed);
        held(&self.place).take();
    }
    /// Gives something to the other side, and lets go of whoever does not take it.
    pub async fn give<T, E>(&self, what: impl Future<Output = Result<T, E>>) -> io::Result<T>
    where
        io::Error: From<Slow<E>>,
    {
        *held(&self.took) = Instant::now();
        tokio::pin!(what);
        loop {
            tokio::select! {
                done = &mut what => return done.map_err(|e| Slow(e).into()),
                () = tokio::time::sleep(Duration::from_secs(5)) => {
                    if held(&self.took).elapsed() > TAKES {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
            }
        }
    }
}
/// The error of whoever writes.
pub struct Slow<E>(E);
impl<E: Into<Box<dyn std::error::Error + Send + Sync>>> From<Slow<E>> for io::Error {
    fn from(e: Slow<E>) -> Self {
        Self::other(e.0)
    }
}

type Waiting = Pin<Box<dyn Future<Output = Option<[OwnedSemaphorePermit; 2]>> + Send>>;

/// The connection, counted. What does not fit is not refused: it is not read until there is room, and the other side waits.
pub struct Counted {
    tcp: TcpStream,
    meter: Arc<Meter>,
    everybody: Arc<Semaphore>,
    waiting: Option<Waiting>,
}
impl Counted {
    pub fn new(tcp: TcpStream, people: &People) -> (Self, Arc<Meter>) {
        let meter = Arc::new(Meter {
            arrived: AtomicUsize::new(0),
            who: OnceLock::new(),
            place: Mutex::new(None),
            took: Mutex::new(Instant::now()),
        });
        (Self { tcp, meter: meter.clone(), everybody: people.large.clone(), waiting: None }, meter)
    }
}
impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let arrived = me.meter.arrived.load(Relaxed);
        match me.meter.who.get() {
            None if arrived > STRANGER => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            Some(who) if arrived > SMALL && held(&me.meter.place).is_none() => {
                let (theirs, everybody) = (who.large.clone(), me.everybody.clone());
                // First the place among one's own: whoever has many does not stand in the queue of the others.
                let wait = me.waiting.get_or_insert_with(|| {
                    Box::pin(async move {
                        let one = theirs.acquire_owned().await.ok()?;
                        Some([one, everybody.acquire_owned().await.ok()?])
                    })
                });
                let Poll::Ready(place) = wait.as_mut().poll(cx) else { return Poll::Pending };
                me.waiting = None;
                *held(&me.meter.place) = place;
            }
            _ => {}
        }
        let before = out.filled().len();
        let done = Pin::new(&mut me.tcp).poll_read(cx, out);
        me.meter.arrived.fetch_add(out.filled().len() - before, Relaxed);
        done
    }
}
impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.tcp).poll_write(cx, b);
        if matches!(done, Poll::Ready(Ok(n)) if n > 0) {
            *held(&self.meter.took) = Instant::now();
        }
        done
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}
