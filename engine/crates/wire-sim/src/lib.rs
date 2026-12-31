//! Years of bad luck in a second.
//!
//! The engine and the service are the ones that people will use. What is made up is around them: a network that loses,
//! repeats, delays and reorders; a disk that stops answering in the middle of a write; a program that dies there; and
//! clocks that do not agree. After each run everything is left in peace for a while, and then the laws are checked.

#[cfg(feature = "load")]
pub mod net;

use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as AccountKey;
use rusqlite::Connection;
use std::collections::{BTreeMap, BTreeSet};
use wire_core::{Engine, Setup, State};
use wire_log::{Audit, Watch};
use wire_server::{mem::MemDb, store::Tx, Notice, Service};
use wire_types::*;

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5851_f42d_4c95_7f2d)
    }
    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.draw() % n.max(1) as u64) as usize
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.draw() % 100 < percent
    }
    fn pick<T: Clone>(&mut self, all: &[T]) -> Option<T> {
        all.get(self.below(all.len())).cloned()
    }
}

struct Person {
    key: AccountKey,
    id: AccountId,
    chain: Vec<SignedStatement>,
}
struct Device {
    person: usize,
    engine: Option<Engine>,
    id: DeviceId,
    online: bool,
    /// What it asked and has not been answered, with a number that says which time it asked.
    asked: Option<u64>,
    skew: i64,
    revoked: bool,
    seed: u64,
}
enum Packet {
    Ask(usize, u64, Request),
    Answer(usize, u64, Request, Response),
    Tell(usize, Push),
}

/// What really happened, to compare with what each device believes.
#[derive(Default)]
struct Truth {
    /// Messages that a device accepted from its person: group, author and text.
    written: BTreeMap<MessageId, (GroupId, DeviceId, Vec<u8>)>,
    /// Bytes published for each message and epoch: never two different ones.
    published: BTreeMap<(MessageId, u64), Vec<u8>>,
    /// Who was let into each channel.
    invited: BTreeMap<GroupId, BTreeSet<AccountId>>,
    banned: BTreeMap<GroupId, BTreeSet<AccountId>>,
    /// The devices where it was said, for each of them.
    banned_on: BTreeMap<(GroupId, AccountId), BTreeSet<DeviceId>>,
    left: BTreeMap<GroupId, BTreeSet<AccountId>>,
    owner: BTreeMap<GroupId, AccountId>,
    /// Who was in each group when the server was put back from a copy, and the devices of its owner that had seen them in it.
    had: BTreeMap<(GroupId, AccountId), BTreeSet<DeviceId>>,
    /// The devices that had come into it with an invitation, and the generation of its rules that it was for.
    came: BTreeMap<(GroupId, DeviceId), u32>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Counts {
    pub messages: u64,
    pub delivered: u64,
    pub commits: u64,
    pub deaths: u64,
    pub failed_writes: u64,
    pub lost: u64,
    pub repeated: u64,
    pub devices: u64,
    /// Times that the server was put back from an older copy.
    pub restored: u64,
}
impl std::ops::AddAssign for Counts {
    fn add_assign(&mut self, o: Self) {
        self.messages += o.messages;
        self.delivered += o.delivered;
        self.commits += o.commits;
        self.deaths += o.deaths;
        self.failed_writes += o.failed_writes;
        self.lost += o.lost;
        self.repeated += o.repeated;
        self.devices += o.devices;
        self.restored += o.restored;
    }
}

#[cfg(feature = "postgres")]
const TABLES: [&str; 12] = [
    "statement",
    "device",
    "key_package",
    "grp",
    "entry",
    "seat",
    "person",
    "welcome",
    "account_log",
    "log_entry",
    "log_run",
    "log_node",
];

/// Where the service keeps things: in memory, or in a real PostgreSQL.
pub enum Store {
    Mem(Box<MemDb>),
    #[cfg(feature = "postgres")]
    Pg(Box<postgres::Client>),
}
impl Store {
    /// One request in one transaction, as in production: what is refused leaves nothing behind.
    fn serve(
        &mut self,
        s: &Service,
        device: DeviceId,
        r: Request,
        now: u64,
    ) -> Result<(Response, Vec<Notice>), Broken> {
        match self {
            Self::Mem(db) => s.handle(db.as_mut(), device, r, now).map_err(|e| format!("{e:?}")),
            #[cfg(feature = "postgres")]
            Self::Pg(c) => {
                let mut tx = wire_server::pg::PgTx(c.transaction().map_err(|e| e.to_string())?);
                let done = s.handle(&mut tx, device, r, now).map_err(|e| format!("{e:?}"))?;
                if matches!(done.0, Response::Refused(_)) { tx.0.rollback() } else { tx.0.commit() }
                    .map_err(|e| e.to_string())?;
                Ok(done)
            }
        }
    }
    /// A copy of everything, inside the database itself when it is a real one.
    fn copy(&mut self) -> Option<Box<MemDb>> {
        match self {
            Self::Mem(db) => Some(db.clone()),
            #[cfg(feature = "postgres")]
            Self::Pg(c) => {
                for t in TABLES {
                    c.batch_execute(&format!("DROP TABLE IF EXISTS copy_{t}; CREATE TEMP TABLE copy_{t} AS TABLE {t}"))
                        .unwrap();
                }
                Some(Box::default())
            }
        }
    }
    fn put_back(&mut self, copy: &MemDb) {
        match self {
            Self::Mem(db) => {
                **db = copy.clone();
                db.after_restore();
            }
            #[cfg(feature = "postgres")]
            Self::Pg(c) => {
                for t in TABLES {
                    let q = format!("DELETE FROM {t}; INSERT INTO {t} OVERRIDING SYSTEM VALUE SELECT * FROM copy_{t}");
                    c.batch_execute(&q).unwrap();
                }
                c.batch_execute(include_str!("../../../../infra/wire/after-restore.sql")).unwrap();
            }
        }
    }
    fn look<T>(&mut self, f: impl FnOnce(&mut dyn Tx) -> wire_server::store::Stored<T>) -> T {
        match self {
            Self::Mem(db) => f(db.as_mut()).unwrap(),
            #[cfg(feature = "postgres")]
            Self::Pg(c) => f(&mut wire_server::pg::PgTx(c.transaction().unwrap())).unwrap(),
        }
    }
}

/// What the log of accounts is signed with in here.
pub fn log_key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

pub struct World {
    rng: Rng,
    now: u64,
    /// In three worlds of each four, devices have the key of the log of accounts.
    log: Option<[u8; 32]>,
    service: Service,
    db: Store,
    groups: BTreeSet<GroupId>,
    people: Vec<Person>,
    devices: Vec<Device>,
    net: Vec<Packet>,
    truth: Truth,
    channels: Vec<GroupId>,
    ticket_number: u64,
    copy: Option<Box<MemDb>>,
    /// Says what passes, to follow a seed that breaks a law.
    trace: bool,
    pub counts: Counts,
}

pub fn sign(key: &AccountKey, statement: Statement) -> SignedStatement {
    let (sig, id) = key.sign_prehash_recoverable(&personal_hash(&statement.text()));
    let mut signature = [27 + id.to_byte(); 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    SignedStatement { statement, signature }
}
pub fn randomness(seed: u64) -> impl FnMut(&mut [u8]) + Send + 'static {
    let mut r = Rng::new(seed);
    move |out| out.iter_mut().for_each(|b| *b = r.draw() as u8)
}

pub type Broken = String;

impl World {
    pub fn new(seed: u64, people: usize, db: Store) -> Self {
        let mut rng = Rng::new(seed);
        let people = (0..people)
            .map(|n| {
                let mut k = [n as u8 + 1; 32];
                k[..8].copy_from_slice(&rng.draw().to_be_bytes());
                let key = AccountKey::from_slice(&k).unwrap();
                Person { id: AccountId::of(&address_of(key.verifying_key())), key, chain: Vec::new() }
            })
            .collect();
        let log = (seed % 4 != 1).then(|| log_key().verifying_key().to_bytes());
        Self {
            rng,
            now: 1_800_000_000_000,
            service: if log.is_some() { Service::with_log(log_key()) } else { Service::default() },
            log,
            db,
            groups: BTreeSet::new(),
            people,
            devices: Vec::new(),
            net: Vec::new(),
            truth: Truth::default(),
            channels: Vec::new(),
            ticket_number: 0,
            copy: None,
            trace: std::env::var_os("WIRE_TRACE").is_some(),
            counts: Counts::default(),
        }
    }

    pub fn new_device(&mut self, person: usize) {
        let seed = self.rng.draw();
        let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(seed)).unwrap();
        let p = &mut self.people[person];
        let Ok(st) = setup.statement(address_of(p.key.verifying_key()), &p.chain, self.now) else { return };
        let mut chain = p.chain.clone();
        chain.push(sign(&p.key, st));
        if Devices::from_chain(p.id, &chain).is_err() {
            return; // ten already
        }
        p.chain = chain;
        let id = setup.device();
        let mut engine = setup.admit(&p.chain).unwrap();
        if let Some(k) = self.log {
            engine.trust_log(k).unwrap();
        }
        let skew = self.rng.below(240_000) as i64 - 120_000;
        self.devices.push(Device {
            person,
            engine: Some(engine),
            id,
            online: true,
            asked: None,
            skew,
            revoked: false,
            seed,
        });
        self.counts.devices += 1;
    }
    /// The account takes a device out, from another one.
    fn revoke(&mut self, d: usize) {
        let person = self.devices[d].person;
        let others = self.devices.iter().filter(|x| x.person == person && !x.revoked).count();
        if self.devices[d].revoked || others < 2 {
            return;
        }
        let p = &mut self.people[person];
        let last = p.chain.last().unwrap();
        let s = Statement {
            admit: false,
            device: self.devices[d].id,
            number: last.statement.number + 1,
            issued_at: self.now / 1000,
            previous: last.statement.hash(),
            ..last.statement.clone()
        };
        let s = sign(&p.key, s);
        let by =
            self.devices.iter().find(|x| x.person == person && !x.revoked && x.id != self.devices[d].id).unwrap().id;
        p.chain.push(s);
        self.devices[d].revoked = true;
        let (chain, by) = (p.chain.clone(), self.devices.iter().position(|x| x.id == by).unwrap());
        self.with(by, 0, |e| e.say(&chain)).expect("a chain that goes on");
    }

    fn copy(&mut self) {
        self.copy = self.db.copy();
    }
    /// The server is lost, and is put back from a copy made some time ago. What it took since then is gone, and nobody
    /// tells the devices.
    fn restore(&mut self) {
        let Some(copy) = &self.copy else { return };
        for g in self.groups.clone() {
            let seats = self.db.look(|t| t.seats(g));
            let inside: Vec<_> = seats.into_iter().filter(|s| s.until.is_none()).collect();
            let mut seen: BTreeMap<AccountId, BTreeSet<DeviceId>> = BTreeMap::new();
            for d in &mut self.devices {
                let (me, id) = (self.people[d.person].id, d.id);
                let Some(e) = d.engine.as_mut() else { continue };
                let chat = e.chats().unwrap().into_iter().find(|c| c.group == g && c.state == State::Active);
                let Some(chat) = chat else { continue };
                if chat.policy.as_ref().is_some_and(|p| p.is_owner(&me)) {
                    for m in e.members(g).unwrap() {
                        seen.entry(m.account).or_default().insert(id);
                    }
                }
                if let Some(t) = e.came_with(g).unwrap().filter(|_| inside.iter().any(|s| s.device == id)) {
                    self.truth.came.insert((g, id), t.invitation.generation);
                }
            }
            for s in &inside {
                let knew = seen.get(&s.account).cloned().unwrap_or_default();
                self.truth.had.insert((g, s.account), knew);
            }
        }
        self.db.put_back(copy);
        self.groups = self.groups.iter().copied().filter(|g| self.db.look(|t| t.lock_head(*g)).is_some()).collect();
        self.counts.restored += 1;
        if self.trace {
            eprintln!("{} THE SERVER GOES BACK", self.now);
        }
        self.now += 1_000;
        self.net.clear();
        // What was closed for a past that is no more may be closed again for another one.
        self.truth.published.clear();
        for d in 0..self.devices.len() {
            if self.devices[d].online {
                self.connect(d);
            }
        }
    }

    fn clock(&self, d: usize) -> u64 {
        self.now.saturating_add_signed(self.devices[d].skew)
    }
    fn tell(&mut self, notices: Vec<(DeviceId, Push)>) {
        for (to, push) in notices {
            if let Some(d) = self.devices.iter().position(|d| d.id == to && d.online) {
                self.net.push(Packet::Tell(d, push));
            }
        }
    }

    /// Does something with a device. Now and then its disk stops answering in the middle, and then the program either
    /// dies or goes on.
    fn with<T>(&mut self, d: usize, danger: u64, f: impl FnOnce(&mut Engine) -> wire_core::Res<T>) -> Option<T> {
        let fails = self.rng.chance(danger);
        // Where it stops: anywhere, as often near the beginning as near the end. SQLite looks up a few times in each
        // statement, so a step has from a handful of places to several hundred.
        let reach = [8, 40, 160, 640][self.rng.below(4)];
        let after = 1 + self.rng.draw() % reach;
        // Or at the very end, when everything is written and only the last word is missing.
        let at_the_end = self.rng.chance(20);
        let dies = self.rng.chance(60);
        let dev = &mut self.devices[d];
        let mut engine = dev.engine.take()?;
        if fails {
            let mut left = after;
            let stop = move || {
                left = left.saturating_sub(1);
                left == 0
            };
            if at_the_end {
                engine.disk().commit_hook(Some(|| true)).unwrap();
            } else {
                engine.disk().progress_handler(1, Some(stop)).unwrap();
            }
        }
        let done = f(&mut engine);
        engine.disk().progress_handler(0, None::<fn() -> bool>).unwrap();
        engine.disk().commit_hook(None::<fn() -> bool>).unwrap();
        let trouble = done.is_err();
        if fails && (trouble || dies) {
            if dies {
                self.counts.deaths += 1;
                let disk = engine.close();
                if !disk.is_autocommit() {
                    disk.execute_batch("ROLLBACK").unwrap();
                }
                dev.seed = dev.seed.wrapping_add(1);
                engine = Setup::open(disk, randomness(dev.seed)).unwrap().start().unwrap().unwrap();
                if let Some(k) = self.log {
                    engine.trust_log(k).unwrap();
                }
                dev.asked = None;
            } else {
                self.counts.failed_writes += 1;
            }
        } else if let Err(e) = &done {
            if !matches!(e, wire_core::Error::No(_)) {
                panic!("device {d} failed with nothing wrong around it: {e:?}");
            }
        }
        self.devices[d].engine = Some(engine);
        done.ok()
    }

    /// The device asks what it wants to ask.
    fn ask(&mut self, d: usize, danger: u64) -> bool {
        if !self.devices[d].online || self.devices[d].asked.is_some() {
            return false;
        }
        let now = self.clock(d);
        let Some(Some(r)) = self.with(d, danger, |e| e.next_request(now)) else { return false };
        // What travels is bytes.
        let r = Request::from_bytes(&r.to_bytes()).expect("a request that cannot be read");
        self.ticket_number += 1;
        self.devices[d].asked = Some(self.ticket_number);
        self.net.push(Packet::Ask(d, self.ticket_number, r));
        true
    }

    fn serve(&mut self, d: usize, n: u64, r: Request) -> Result<(), Broken> {
        if let Request::Publish(p) = &r {
            for m in &p.messages.0 {
                let epoch = epoch_of(&m.bytes.0);
                let first = self.truth.published.entry((m.id, epoch)).or_insert_with(|| m.bytes.0.clone());
                if *first != m.bytes.0 {
                    return Err("L7: one message was closed twice with the same keys".into());
                }
            }
        }
        let (answer, notices) = self.db.serve(&self.service, self.devices[d].id, r.clone(), self.now)?;
        let answer = Response::from_bytes(&answer.to_bytes()).expect("an answer that cannot be read");
        if self.trace {
            let short = |t: String| t.chars().take(260).collect::<String>();
            eprintln!("{} device {d}: {} -> {}", self.now, short(format!("{r:?}")), short(format!("{answer:?}")));
        }
        if let (Request::CreateGroup(c), Response::Accepted(_)) = (&r, &answer) {
            self.groups.insert(c.group);
        }
        self.tell(notices);
        self.net.push(Packet::Answer(d, n, r, answer));
        Ok(())
    }

    fn deliver(&mut self, at: usize, danger: u64) -> Result<(), Broken> {
        match self.net.swap_remove(at) {
            Packet::Ask(d, n, r) => self.serve(d, n, r)?,
            // An answer to something it no longer waits for is not listened to.
            Packet::Answer(d, n, r, a) if self.devices[d].online && self.devices[d].asked == Some(n) => {
                self.devices[d].asked = None;
                let now = self.clock(d);
                self.with(d, danger, |e| e.handle(&r, a, now));
            }
            Packet::Tell(d, p) if self.devices[d].online => {
                self.with(d, 0, |e| e.heard(&p));
            }
            _ => {}
        }
        Ok(())
    }

    fn groups_of(&self, d: usize) -> Vec<GroupId> {
        let chats = self.devices[d].engine.as_ref().map(|e| e.chats().unwrap()).unwrap_or_default();
        chats.into_iter().filter(|c| !matches!(c.state, State::Out | State::Halted)).map(|c| c.group).collect()
    }

    fn write(&mut self, d: usize) {
        let all = self.groups_of(d);
        let Some(g) = self.rng.pick(&all) else { return };
        let long = self.rng.chance(5);
        let body: Vec<u8> = (0..if long { 5_000 } else { 12 }).map(|_| self.rng.draw() as u8).collect();
        let now = self.clock(d);
        // If the disk failed the person sees that it was not kept, so it does not count as written.
        if let Some(id) = self.with(d, 10, |e| e.send(g, 1, &body, now)) {
            self.truth.written.insert(id, (g, self.devices[d].id, body));
            self.counts.messages += 1;
        }
    }

    /// Something that a person does.
    fn live(&mut self) {
        let d = self.rng.below(self.devices.len());
        if self.devices[d].revoked {
            return;
        }
        let me = self.people[self.devices[d].person].id;
        let now = self.clock(d);
        match self.rng.below(100) {
            0..=69 => self.write(d),
            70..=77 => {
                let other = self.rng.below(self.people.len());
                let other = self.people[other].id;
                if other != me {
                    self.with(d, 20, |e| e.open_dm(other));
                }
            }
            78..=79 => {
                if self.channels.len() < 3 {
                    if let Some(g) = self.with(d, 20, Engine::open_channel) {
                        self.channels.push(g);
                        self.truth.owner.insert(g, me);
                        self.truth.invited.entry(g).or_default().insert(me);
                    }
                }
            }
            80..=87 => self.invite(d),
            88..=89 => {
                let (Some(g), who) = (self.rng.pick(&self.channels.clone()), self.rng.below(self.people.len())) else {
                    return;
                };
                let who = self.people[who].id;
                if who != me && self.owns(d, g) {
                    if let Some(()) = self.with(d, 0, |e| e.put_out(g, who)) {
                        self.truth.banned.entry(g).or_default().insert(who);
                        self.truth.banned_on.entry((g, who)).or_default().insert(self.devices[d].id);
                    }
                }
            }
            90 => {
                let Some(g) = self.rng.pick(&self.channels.clone()) else { return };
                // The owner stays, also if they ask for it on a device that does not know yet that the channel is theirs.
                if self.groups_of(d).contains(&g)
                    && self.with(d, 0, |e| e.leave(g, now)).is_some()
                    && self.truth.owner.get(&g) != Some(&me)
                {
                    self.truth.left.entry(g).or_default().insert(me);
                }
            }
            91..=93 => {
                let mine = self.devices.iter().filter(|x| x.person == self.devices[d].person && !x.revoked).count();
                if mine < 3 {
                    self.new_device(self.devices[d].person);
                }
            }
            94 => self.revoke(d),
            95..=96 => {
                self.with(d, 20, |e| e.renew(now));
            }
            _ => {
                self.with(d, 0, Engine::open_own);
            }
        }
    }
    fn owns(&self, d: usize, g: GroupId) -> bool {
        let me = self.people[self.devices[d].person].id;
        let chats = self.devices[d].engine.as_ref().map(|e| e.chats().unwrap()).unwrap_or_default();
        chats
            .iter()
            .any(|c| c.group == g && c.state == State::Active && c.policy.as_ref().is_some_and(|p| p.is_owner(&me)))
    }
    /// The owner of a channel gives somebody a link. They use it whenever they like, with the owner there or not.
    fn invite(&mut self, d: usize) {
        let Some(g) = self.rng.pick(&self.channels.clone()) else { return };
        let who = self.rng.below(self.devices.len());
        if !self.owns(d, g) || self.devices[who].revoked || self.devices[who].person == self.devices[d].person {
            return;
        }
        let link = SigningKey::from_bytes(&std::array::from_fn(|_| self.rng.draw() as u8));
        let until = self.now / 1000 + 86_400 * 365;
        let Some(i) = self.with(d, 0, |e| e.invite(g, Audience::Link(link.verifying_key().to_bytes()), until)) else {
            return;
        };
        let ticket = Ticket::for_link(i, &link, self.devices[who].id);
        // From here on they may come in, also if the device dies before it says that it kept the invitation.
        let person = self.people[self.devices[who].person].id;
        self.truth.invited.entry(g).or_default().insert(person);
        self.with(who, 20, |e| e.accept(&ticket));
    }

    /// One step of a bad day.
    pub fn storm(&mut self) -> Result<(), Broken> {
        self.now += self.rng.draw() % 400;
        match self.rng.below(100) {
            0..=17 => self.live(),
            18..=52 => {
                let d = self.rng.below(self.devices.len());
                self.ask(d, 10);
            }
            53..=88 if !self.net.is_empty() => {
                let at = self.rng.below(self.net.len());
                self.deliver(at, 25)?;
            }
            89..=91 if !self.net.is_empty() => {
                let at = self.rng.below(self.net.len());
                self.net.swap_remove(at);
                self.counts.lost += 1;
            }
            // The same question reaches the server twice, the second time whenever it may be.
            92..=93 => {
                let asks: Vec<_> = self
                    .net
                    .iter()
                    .filter_map(|p| if let Packet::Ask(d, _, r) = p { Some((*d, r.clone())) } else { None })
                    .collect();
                if let Some((d, r)) = self.rng.pick(&asks) {
                    self.net.push(Packet::Ask(d, 0, r));
                    self.counts.repeated += 1;
                }
            }
            94..=96 => {
                let d = self.rng.below(self.devices.len());
                self.devices[d].asked = None; // it got tired of waiting
            }
            97..=98 => {
                let d = self.rng.below(self.devices.len());
                self.devices[d].online = !self.devices[d].online;
                self.connect(d);
            }
            _ => {
                self.now += self.rng.draw() % if self.rng.chance(10) { 86_400_000 * 3 } else { 120_000 };
            }
        }
        Ok(())
    }
    fn connect(&mut self, d: usize) {
        self.devices[d].asked = None;
        self.with(d, 0, |e| {
            e.connected();
            Ok(())
        });
    }

    /// Everybody is connected, nothing fails, and time goes by until nobody has anything left to say.
    pub fn calm(&mut self) -> Result<(), Broken> {
        for d in 0..self.devices.len() {
            self.devices[d].online = true;
            self.connect(d);
        }
        let mut quiet = 0;
        for _ in 0..200_000 {
            let mut busy = false;
            for d in 0..self.devices.len() {
                busy |= self.ask(d, 0);
            }
            while !self.net.is_empty() {
                let at = self.rng.below(self.net.len());
                self.deliver(at, 0)?;
                busy = true;
            }
            if busy {
                quiet = 0;
            } else {
                // Some things are tried again in a while.
                self.now += 600_000;
                quiet += 1;
                if quiet > 45 {
                    return Ok(());
                }
            }
        }
        Err("they never finish talking".into())
    }

    /// Whether anybody who is in the group has it written that this person is out.
    fn known_as_banned(&self, g: GroupId, who: AccountId) -> bool {
        self.devices.iter().filter(|d| !d.revoked).any(|d| {
            let chats = d.engine.as_ref().map(|e| e.chats().unwrap()).unwrap_or_default();
            chats.iter().any(|c| {
                c.group == g && c.state == State::Active && c.policy.as_ref().is_some_and(|p| p.banned.0.contains(&who))
            })
        })
    }

    /// The laws of docs/protocol/WIRE_SPEC.md §9.
    pub fn check(&mut self) -> Result<(), Broken> {
        for g in self.groups.clone() {
            let devices: Vec<DeviceId> = self.devices.iter().map(|d| d.id).collect();
            let log = self.db.look(|t| {
                let all = t.read(g, DeviceId([0; 32]), 0, u64::MAX, usize::MAX >> 1)?;
                all.into_iter()
                    .map(|e| {
                        // Who sent it: the one device for which the server has that name in that place.
                        for d in &devices {
                            if t.find(g, *d, e.id)? == Some(e.seq) {
                                return Ok((*d, e));
                            }
                        }
                        Ok((DeviceId([0; 32]), e))
                    })
                    .collect::<Result<Vec<_>, _>>()
            });
            for (n, (_, e)) in log.iter().enumerate() {
                if e.seq != n as u64 + 1 {
                    return Err("L5: the log has a hole".into());
                }
            }
            let commits: Vec<u64> = log.iter().filter(|x| x.1.is_commit).map(|x| epoch_of(&x.1.bytes.0)).collect();
            if commits.iter().enumerate().any(|(n, e)| n as u64 != *e) {
                return Err(format!("L5: two commits for one epoch in {g:?}: {commits:?}"));
            }
            self.counts.commits += commits.len() as u64;
            let row = self.db.look(|t| t.lock_group(g)).unwrap();
            let mut prints = BTreeSet::new();
            for s in self.db.look(|t| t.seats(g)) {
                let Some(d) = self.devices.iter().position(|d| d.id == s.device) else {
                    return Err("L11: a device from nowhere".into());
                };
                if s.until.is_none() && self.devices[d].revoked {
                    let seats = self.db.look(|t| t.seats(g));
                    let who: Vec<_> = self
                        .devices
                        .iter()
                        .filter(|x| seats.iter().any(|s| s.device == x.id && s.until.is_none()))
                        .map(|x| {
                            let e = x.engine.as_ref().unwrap();
                            (
                                x.person,
                                x.revoked,
                                e.is_signed_out(),
                                e.troubles().unwrap(),
                                e.chats().unwrap().iter().find(|c| c.group == g).map(|c| (c.state, c.cursor)),
                            )
                        })
                        .collect();
                    return Err(format!("device {d}, out of its account, is still in {g:?}: {who:?}"));
                }
                let mut e = self.devices[d].engine.take().unwrap();
                let r = self.check_seat(&mut e, g, &log, s.from, s.until, row.epoch, &mut prints);
                self.devices[d].engine = Some(e);
                r.map_err(|e| format!("{e} (device {d}, group {g:?}, revoked {})", self.devices[d].revoked))?;
                if s.until.is_none() {
                    // What was said on a device that was put out of its account before it could send it, was said to nobody.
                    // If it did reach the group, whoever is in it knows.
                    let said = self.truth.banned_on.get(&(g, s.account));
                    let banned = said.is_some_and(|on| {
                        self.devices.iter().any(|d| !d.revoked && on.contains(&d.id))
                            || self.known_as_banned(g, s.account)
                    });
                    let channel = self.truth.invited.get(&g).is_some_and(|i| !i.contains(&s.account));
                    if banned || channel {
                        return Err(format!("L11: device {d} is in {g:?} and should not be: put out {banned}, not invited {channel}, said on {said:?}"));
                    }
                }
            }
            if prints.len() > 1 {
                return Err("L4: two devices in the same epoch do not share its secret".into());
            }
        }
        self.check_log()?;
        self.check_people()
    }

    /// L13: the log of accounts is the one that comes out of reading its entries one by one, and says of everybody what the
    /// server says.
    fn check_log(&mut self) -> Result<(), Broken> {
        let (Store::Mem(db), Some(key)) = (&mut self.db, self.log) else { return Ok(()) };
        if !db.log_has_begun().unwrap() {
            return Ok(());
        }
        let mut audit: Option<Audit> = None;
        for p in &self.people {
            let q = Request::Prove(Question { account: p.id, seen: None });
            let done =
                self.service.handle(db.as_mut(), DeviceId([0; 32]), q, self.now).map_err(|e| format!("{e:?}"))?;
            let Response::Proven(proven) = done.0 else { return Err("L13: an account without a proof".into()) };
            Watch::new(key, None).check(p.id, &proven, self.now).map_err(|e| format!("L13: {e}"))?;
            let audit = audit.get_or_insert_with(|| Audit::new(proven.head.era));
            for (r, c) in &db.records()[audit.size() as usize..] {
                audit.next(r, c).map_err(|e| format!("L13: {e:?}"))?;
            }
            audit.is(&proven.head).map_err(|e| format!("L13: {e:?}"))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_seat(
        &mut self,
        e: &mut Engine,
        g: GroupId,
        log: &[(DeviceId, Entry)],
        from: u64,
        until: Option<u64>,
        epoch: u64,
        prints: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), Broken> {
        let me = e.me().device;
        let chat = e.chats().unwrap().into_iter().find(|c| c.group == g);
        if chat.is_none() && e.is_signed_out() {
            return Ok(()); // it was let in and taken out before it heard of it
        }
        let chat = chat.ok_or("a group that its device does not know")?;
        if self.counts.restored > 0 && e.is_signed_out() {
            return Ok(()); // it remembers a past that is no more, and nobody tells it anything again
        }
        if chat.state == State::Halted {
            return Err(format!("it stopped: {:?}", e.troubles().unwrap()));
        }
        // If a change of the group was lost with the server, whoever had read it comes in again, and what others wrote
        // meanwhile with the older keys is closed to them. They are told.

        let told = e.troubles().unwrap().iter().any(|t| t.group == g && t.what.starts_with("the server went back"));
        let readable = if told { from.max(chat.since) } else { from };
        let mine = e.messages(g, None, 1_000_000).unwrap();
        let seen: Vec<u64> = mine.iter().filter_map(|m| m.seq).collect();
        if seen.windows(2).any(|w| w[0] >= w[1]) {
            return Err(format!("L2, L3: repeated or out of order: {seen:?}"));
        }
        // A device that was taken out may never have heard of what was said just before.
        let last = if e.is_signed_out() { chat.cursor } else { until.unwrap_or(u64::MAX) };
        let due = log.iter().filter(|(_, x)| !x.is_commit && x.seq > readable && x.seq <= last);
        let ids: BTreeMap<MessageId, &wire_core::Message> = mine.iter().map(|m| (m.id, m)).collect();
        for (by, x) in due {
            let Some((_, author, body)) = self.truth.written.get(&x.id) else { continue }; // the engine's own, never shown
            let Some(m) = ids.get(&x.id) else {
                return Err(format!(
                    "L1: message {} of {} never arrived; from {from}, until {until:?}, cursor {}, sees {seen:?}, commits {:?}, by {by:?} me {me:?}, {:?}",
                    x.seq,
                    log.len(),
                    chat.cursor,
                    log.iter().filter(|x| x.1.is_commit).map(|x| x.1.seq).collect::<Vec<_>>(),
                    e.troubles().unwrap()
                ));
            };
            if m.seq != Some(x.seq) || m.body != *body || m.device != *author || by != author {
                return Err(format!("L1: message {} is not what was written", x.seq));
            }
            self.counts.delivered += 1;
        }
        for m in &mine {
            match m.seq {
                Some(s) if !log.iter().any(|(_, x)| x.seq == s && x.id == m.id) => {
                    return Err("L8: shown as sent, and the server does not have it".into())
                }
                Some(s) if m.device != me && (s <= from || until.is_some_and(|u| s > u)) => {
                    return Err("L6: it reads what is not for it".into())
                }
                _ => {}
            }
        }
        if until.is_none() {
            if chat.state != State::Active {
                return Err(format!("it should be in, and is {:?}: {:?}", chat.state, e.troubles().unwrap()));
            }
            let (its, print) = e.fingerprint(g).unwrap();
            if its != epoch {
                return Err(format!("it stayed behind: epoch {its} of {epoch}"));
            }
            prints.insert(print);
        }
        Ok(())
    }

    fn check_people(&mut self) -> Result<(), Broken> {
        // L9: whatever was written is somewhere the person can see it.
        for (id, (g, by, _)) in &self.truth.written {
            let d = self.devices.iter().find(|d| d.id == *by).unwrap();
            let all = d.engine.as_ref().unwrap().messages(*g, None, 1_000_000).unwrap();
            let Some(m) = all.iter().find(|m| m.id == *id) else {
                return Err("L9: a message that was written is nowhere".into());
            };
            let chat = d.engine.as_ref().unwrap().chats().unwrap().into_iter().find(|c| c.group == *g).unwrap();
            let alone = self.db.look(|t| t.seats(*g)).iter().filter(|s| s.until.is_none()).count() < 2;
            if m.seq.is_none() && !m.failed && chat.state == State::Active && !d.revoked && !alone {
                return Err(format!("L9: a message is still waiting in {g:?} with everybody there"));
            }
            let private = chat.policy.as_ref().is_some_and(|p| p.kind != wire_policy::Kind::Channel);
            if private && chat.state != State::Active && !d.revoked {
                return Err(format!(
                    "a private chat was left out: {:?} {:?}",
                    chat.state,
                    d.engine.as_ref().unwrap().troubles()
                ));
            }
            if m.failed && self.counts.restored == 0 {
                return Err("a good message was refused".into());
            }
        }
        // Whoever was in a group when the server went back is in it again, if a device of its owner had seen them there...
        for ((g, a), knew) in self.truth.had.clone() {
            let seats = self.db.look(|t| t.seats(g));
            let gone = |all: &BTreeMap<GroupId, BTreeSet<AccountId>>| all.get(&g).is_some_and(|l| l.contains(&a));
            let anybody = self.devices.iter().any(|d| !d.revoked && self.people[d.person].id == a);
            let there = seats.iter().any(|s| s.until.is_none() && s.account == a);
            if there || !anybody || gone(&self.truth.left) || gone(&self.truth.banned) {
                continue;
            }
            if self.devices.iter().any(|d| !d.revoked && knew.contains(&d.id)) {
                return Err(format!("R1: {a:?} was in {g:?} and the server went back; it is not in it any more"));
            }
            // ...or if a device of theirs had come in with an invitation that is still good, and there is a group.
            let rules = self.devices.iter().filter(|d| !d.revoked).find_map(|d| {
                let chats = d.engine.as_ref().unwrap().chats().unwrap();
                chats.into_iter().find(|c| c.group == g && c.state == State::Active).and_then(|c| c.policy)
            });
            let good =
                |d: &Device| rules.as_ref().is_some_and(|r| self.truth.came.get(&(g, d.id)) == Some(&r.generation));
            if self.devices.iter().any(|d| !d.revoked && self.people[d.person].id == a && good(d)) {
                return Err(format!(
                    "R1: {a:?} has a good invitation to {g:?}, where they were, and is not in it any more"
                ));
            }
        }
        // Every device of a person is in every group of that person, with nobody's help.
        for d in self.devices.iter().filter(|d| !d.revoked) {
            let me = self.people[d.person].id;
            for (h, _) in self.db.look(|t| t.groups_of(me)) {
                let gone = self.truth.left.get(&h.group).is_some_and(|l| l.contains(&me))
                    || self.truth.banned.get(&h.group).is_some_and(|l| l.contains(&me));
                let seat = self.db.look(|t| t.seat(h.group, d.id));
                if !gone && !seat.is_some_and(|s| s.until.is_none()) {
                    let e = d.engine.as_ref().unwrap();
                    return Err(format!(
                        "M3: a device is not in one of its groups {:?}: {:?} {:?}",
                        h.group,
                        e.chats().unwrap(),
                        e.troubles().unwrap()
                    ));
                }
            }
            // Nothing went wrong that a person should be told about, in a world where nobody cheats.
            let bad = d.engine.as_ref().unwrap().troubles().unwrap();
            let expected = |w: &str| {
                w == "this device was not let in"
                    || w == "a change that could not be made"
                    || w == "a group that is not there"
                    // A commit whose answer got lost is sent again to the server that forgot it, with the same welcome, and
                    // whoever it was for had already used it.
                    || self.counts.restored > 0
                        && (w == "the server went back to an older copy of itself"
                            || w == "the server began its log of accounts again"
                            || w == "a welcome that could not be opened")
            };
            if let Some(t) = bad.iter().find(|t| !expected(&t.what)) {
                return Err(format!("trouble without a cause: {t:?}"));
            }
        }
        Ok(())
    }

    pub fn write_somewhere(&mut self, d: usize) {
        self.write(d);
    }
}

/// The epoch of a message for MLS, read from where RFC 9420 §6 puts it: version, format, group id, epoch.
fn epoch_of(bytes: &[u8]) -> u64 {
    let id = bytes[4] as usize & 0x3f;
    u64::from_be_bytes(bytes[5 + id..13 + id].try_into().unwrap())
}

/// A whole run.
pub fn run(seed: u64, steps: usize) -> Result<Counts, Broken> {
    run_on(seed, steps, Store::Mem(Box::default()))
}
pub fn run_on(seed: u64, steps: usize, db: Store) -> Result<Counts, Broken> {
    let mut rng = Rng::new(seed ^ 0xabcd);
    let people = 2 + rng.below(3);
    let mut w = World::new(seed, people, db);
    for p in 0..people {
        w.new_device(p);
    }
    // In one world of each three the server is lost and put back from a copy, once or several times. The copy is made when
    // there are chats already, and there is time to live after it.
    let third = steps / 3;
    let (mut copy, mut back) = (third + rng.below(third), usize::MAX);
    let goes_back = seed.is_multiple_of(3);
    for n in 0..steps {
        if goes_back && n == copy {
            w.copy();
            back = n + 1 + rng.below(third);
        }
        if goes_back && n == back {
            w.restore();
            copy = n + 1 + rng.below(third);
        }
        w.storm()?;
    }
    w.calm()?;
    w.check()?;
    Ok(w.counts)
}
