use crate::content::{Content, KIND_LEAVE, MAX_BODY};
use crate::db::{self, State};
use crate::extra::{self, Profile, Setting, Settings, KIND_PROFILE, KIND_SETTINGS};
use crate::group::{has_readers, ticket_key, want, Intent, Live, Me, Random, Tools};
use crate::log::{self, Accounts, MayAdd};
use crate::{Error, Res};
use ed25519_dalek::SigningKey;
use openmls_rust_crypto::RustCrypto;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use wire_policy::{Deny, GroupPolicy, Kind, Member};
use wire_types::*;

const KEY_PACKAGES_KEPT: u32 = 10;
const KEY_PACKAGES_MADE: usize = 20;
/// They are good for 84 days.
const RENEW_KEYS_MS: u64 = 28 * 86_400_000;
/// A contact who is not here yet is looked for again after this long. They can also come in by themselves.
const LOOK_AGAIN_MS: u64 = 60_000;
const RENEW_MS: u64 = 7 * 86_400_000;
/// No copy of the server older than this is ever put back.
const NAMES_KEPT_MS: u64 = 30 * 86_400_000;
const TRIES: u8 = 3;

/// A device before its account has vouched for it.
pub struct Setup {
    db: Connection,
    key: SigningKey,
    random: Random,
}
impl std::fmt::Debug for Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a device that is not in its account")
    }
}
impl Setup {
    /// The key of this device is made the first time and stays in its database.
    pub fn open(mut db: Connection, mut random: impl FnMut(&mut [u8]) + Send + 'static) -> Res<Self> {
        db::prepare(&mut db)?;
        let key = match db::get_meta(&db, "key")?.and_then(|k| <[u8; 32]>::try_from(k).ok()) {
            Some(k) => SigningKey::from_bytes(&k),
            None => {
                let mut k = [0; 32];
                random(&mut k);
                db::set_meta(&db, "key", &k)?;
                SigningKey::from_bytes(&k)
            }
        };
        Ok(Self { db, key, random: Box::new(random) })
    }
    pub fn device(&self) -> DeviceId {
        DeviceId(self.key.verifying_key().to_bytes())
    }
    /// What the account has to sign to let this device in, after everything it has said before.
    pub fn statement(
        &self,
        address: Address,
        chain: &[SignedStatement],
        now_ms: u64,
    ) -> Result<Statement, IdentityError> {
        let known = Devices::from_chain(AccountId::of(&address), chain)?;
        let (device, issued_at) = (self.device(), now_ms / 1000);
        Ok(Statement { admit: true, address, device, number: known.count + 1, issued_at, previous: known.head })
    }
    /// The whole chain of the account, with this device in it.
    pub fn admit(self, chain: &[SignedStatement]) -> Res<Engine> {
        let account = chain.first().ok_or(Error::No("an empty chain"))?.account();
        let devices = Devices::from_chain(account, chain).map_err(|_| Error::No("a chain that does not hold"))?;
        if !devices.active.contains(&self.device()) {
            return Err(Error::No("the account did not let this device in"));
        }
        db::set_meta(&self.db, "chain", &List::<_, MAX_CHAIN>(chain.to_vec()).to_bytes())?;
        self.start()?.map_err(|_| Error::No("the account did not let this device in"))
    }
    /// The answer to the greeting of a server, before the account has let this device in.
    pub fn auth(&self, hello: &Hello, token: Vec<u8>) -> Auth {
        Auth::new(&self.key, hello, token)
    }
    /// A device that was let in before; or itself, if it was not.
    #[allow(clippy::result_large_err)]
    pub fn start(self) -> Res<Result<Engine, Self>> {
        let Some(chain) = db::get_meta(&self.db, "chain")? else { return Ok(Err(self)) };
        let chain = Chain::from_bytes(&chain).map_err(|_| Error::No("a chain that cannot be read"))?.0;
        let device = self.device();
        let Some(admission) = chain.iter().find(|s| s.statement.admit && s.statement.device == device).cloned() else {
            return Ok(Err(self));
        };
        let me = Me { key: self.key, member: Member { account: admission.account(), device }, admission };
        let tools = Tools {
            crypto: RustCrypto::default(),
            me,
            live: Live::new(),
            known: BTreeMap::new(),
            random: self.random,
            news: Vec::new(),
            log: None,
        };
        let mut e = Engine {
            db: self.db,
            tools,
            chain,
            ask: Ask::default(),
            accounts: Accounts::default(),
            heads: BTreeMap::new(),
            strikes: BTreeMap::new(),
            claim: None,
            signed_out: false,
            sign_again: false,
            sure: BTreeSet::new(),
            unknown: 0,
        };
        e.connected();
        Ok(Ok(e))
    }
}

/// Something to ask for. If news of it comes while the question is on its way, the answer may be from before the news:
/// then it is asked once more. Without this, a message can wait until somebody writes again.
#[derive(Default)]
pub(crate) struct Want {
    now: bool,
    again: bool,
}
impl Want {
    fn raise(&mut self) {
        (self.now, self.again) = (true, true);
    }
    fn asked(&mut self) {
        self.again = false;
    }
    fn answered(&mut self) {
        self.now = std::mem::take(&mut self.again);
    }
}

/// What has to be asked again after every connection.
#[derive(Default)]
pub(crate) struct Ask {
    register: bool,
    key_packages: bool,
    /// On this connection, the server has said how many it has.
    counted: bool,
    welcomes: Want,
    groups: Want,
    pub(crate) chains: BTreeMap<AccountId, Want>,
    /// Statements that take devices out, for a server that may have forgotten them.
    pub(crate) retell: Vec<SignedStatement>,
    behind: BTreeMap<GroupId, Want>,
    /// The groups that the server lost are looked for on each connection, whatever their hour is.
    seek: bool,
    /// The groups that the server spoke of while this device was coming into them.
    told: BTreeSet<GroupId>,
}
impl Ask {
    pub(crate) fn chain(&mut self, a: AccountId) {
        self.chains.entry(a).or_default().raise();
    }
    fn behind(&mut self, g: GroupId) {
        self.behind.entry(g).or_default().raise();
    }
}
/// The question was answered. It goes, unless there was news meanwhile.
fn settle<K: Ord>(all: &mut BTreeMap<K, Want>, k: &K) {
    if let Some(w) = all.get_mut(k) {
        w.answered();
        if !w.now {
            all.remove(k);
        }
    }
}

pub struct Engine {
    pub(crate) db: Connection,
    pub(crate) tools: Tools,
    chain: Vec<SignedStatement>,
    pub(crate) ask: Ask,
    pub(crate) accounts: Accounts,
    heads: BTreeMap<GroupId, u64>,
    strikes: BTreeMap<(GroupId, u64), u8>,
    /// The change that the key packages on their way are for.
    claim: Option<(GroupId, i64, AccountId)>,
    /// Groups of which the server said, on this connection, that it has all that this device read.
    sure: BTreeSet<GroupId>,
    signed_out: bool,
    sign_again: bool,
    /// Times in a row that the server did not know this device.
    unknown: u8,
}

/// A message as the app shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    pub device: DeviceId,
    pub account: AccountId,
    /// Its place in the group. Without one it is still here, waiting to go.
    pub seq: Option<u64>,
    pub sent_at: u64,
    pub accepted_at: Option<u64>,
    pub kind: u16,
    pub body: Vec<u8>,
    /// It was refused for good. It stays in sight so that the person decides.
    pub failed: bool,
}
/// Something changed, and the app may be showing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum News {
    /// A message came, or one of this device got its place.
    Message(GroupId, MessageId),
    /// The group itself: who is in it, how it is called, or whether this device is in.
    Group(GroupId),
    /// It is known now which devices an account has, or that it has none.
    Person(AccountId),
    Settings,
    /// Something about the log of accounts: [`Engine::troubles`] says what.
    Log,
}
/// Which messages of a group. The hours are those of the server, in milliseconds, and are left out of the range.
#[derive(Clone, Copy, Debug)]
pub struct Query {
    pub after: Option<u64>,
    pub before: Option<u64>,
    pub newest_first: bool,
    pub limit: usize,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chat {
    /// When this device first knew of it, in milliseconds.
    pub born: u64,
    pub group: GroupId,
    pub state: State,
    pub cursor: u64,
    /// Where this device came in the last time. What others said before, if it was not already here, it cannot read.
    pub since: u64,
    pub policy: Option<GroupPolicy>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trouble {
    pub group: GroupId,
    pub seq: u64,
    pub what: String,
}

/// The database with nothing half done in it. A step can fail so badly that not even undoing it was possible, and what
/// it left would be read as if it were true.
pub(crate) fn clean(db: &Connection) -> Res<&Connection> {
    if !db.is_autocommit() {
        db.execute_batch("ROLLBACK")?;
    }
    Ok(db)
}

/// Puts a message where it waits for its turn.
pub(crate) fn write(
    db: &Connection,
    t: &mut Tools,
    group: GroupId,
    kind: u16,
    body: &[u8],
    now_ms: u64,
) -> Res<MessageId> {
    let id = t.random();
    write_as(db, t, group, id, kind, body, now_ms)
}
fn write_as(
    db: &Connection,
    t: &mut Tools,
    group: GroupId,
    id: MessageId,
    kind: u16,
    body: &[u8],
    now_ms: u64,
) -> Res<MessageId> {
    let row = db::group(db, group)?
        .filter(|r| !matches!(r.state, State::Out | State::Halted))
        .ok_or(Error::No("writing where one is not"))?;
    let q = "UPDATE grp SET counter = counter + 1 WHERE id = ?1 RETURNING counter";
    let counter: u64 = db.query_row(q, [&row.id.0], |r| r.get(0))?;
    let c = Content { id, counter, sent_at: now_ms, kind, body: Blob(body.to_vec()) };
    db.execute("INSERT INTO outbox(grp, id, content) VALUES(?1, ?2, ?3)", params![group.0, id, c.padded()])?;
    let q = "INSERT INTO message(grp, id, device, account, counter, sent_at, kind, body) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
    let me = t.me.member;
    db.execute(q, params![group.0, id, me.device.0, me.account.0, counter, now_ms, kind, body])?;
    if kind < extra::KIND_HIDDEN {
        t.news.push(News::Message(group, id));
    }
    Ok(id)
}
fn message(r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    let (device, account) = (DeviceId(r.get(1)?), AccountId(r.get(2)?));
    Ok(Message {
        id: r.get(0)?,
        device,
        account,
        seq: r.get(3)?,
        sent_at: r.get(4)?,
        accepted_at: r.get(5)?,
        kind: r.get(6)?,
        body: r.get(7)?,
        failed: r.get(8)?,
    })
}

impl Engine {
    /// All of it is kept, or nothing is. After an error the groups are read again from the database, because what is in
    /// memory may be ahead of it.
    pub(crate) fn step<T>(&mut self, f: impl FnOnce(&Connection, &mut Tools) -> Res<T>) -> Res<T> {
        let tx = clean(&self.db)?.unchecked_transaction()?;
        let told = self.tools.news.len();
        let done = f(&self.db, &mut self.tools).and_then(|v| tx.commit().map(|()| v).map_err(Error::Db));
        if done.is_err() {
            self.tools.live.clear();
            self.tools.news.truncate(told);
        }
        done
    }

    pub fn me(&self) -> Member {
        self.tools.me.member
    }
    pub fn device_key(&self) -> &SigningKey {
        &self.tools.me.key
    }
    /// The account took this device out: it no longer sends or receives.
    pub fn is_signed_out(&self) -> bool {
        self.signed_out
    }
    /// The database itself, for whoever has to watch over it.
    pub fn disk(&mut self) -> &mut Connection {
        &mut self.db
    }
    /// Another device of the same person came in at the same moment, and its statement took this one's place in the
    /// chain. The person has to sign once more, over the chain that the server has: [`Self::start_over`] and then
    /// [`Setup::statement`] and [`Setup::admit`]. The key of this device, and what was written, stay.
    pub fn must_sign_again(&self) -> bool {
        self.sign_again
    }
    pub fn start_over(self) -> Setup {
        Setup { db: self.db, key: self.tools.me.key, random: self.tools.random }
    }
    /// Gives the database back, to open it again.
    pub fn close(self) -> Connection {
        self.db
    }

    /// Call it on every new connection: what happened meanwhile has to be asked for.
    pub fn connected(&mut self) {
        let chains = std::mem::take(&mut self.ask.chains);
        self.sure.clear();
        self.ask = Ask { register: true, key_packages: true, seek: true, chains, ..Ask::default() };
        self.ask.welcomes.raise();
        self.ask.groups.raise();
        self.ask.chain(self.me().account);
        self.claim = None;
        self.accounts.connected();
    }
    /// What the server says without being asked.
    pub fn heard(&mut self, p: &Push) -> Res<()> {
        match p {
            Push::Welcome => self.ask.welcomes.raise(),
            Push::Account(a) => self.ask.chain(*a),
            Push::Group(h) => {
                self.saw(h);
                match db::group(clean(&self.db)?, h.group)? {
                    None => self.ask.groups.raise(),
                    // It was not let in before, and somebody of this person is in now.
                    Some(r) if r.state == State::Out && r.cursor == 0 => self.ask.groups.raise(),
                    // Perhaps the same, and the answer to this device has not come yet.
                    Some(r) if matches!(r.state, State::Wanted | State::Joining) => {
                        self.ask.told.insert(h.group);
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }
    fn saw(&mut self, h: &GroupHead) {
        let known = self.heads.entry(h.group).or_default();
        if h.last_seq > *known {
            *known = h.last_seq;
            if let Some(w) = self.ask.behind.get_mut(&h.group) {
                w.again = true;
            }
        }
    }

    // ---- What the person does -------------------------------------------------------------------------------------

    /// Opens the private chat with somebody, or gives the one there is.
    pub fn open_dm(&mut self, with: AccountId) -> Res<GroupId> {
        let me = self.me().account;
        if with == me {
            return Err(Error::No("a private chat with oneself"));
        }
        let id = GroupId::dm(me, with);
        self.open(id, &GroupPolicy::dm(me, with), &[with, me])
    }
    /// The group of one's own devices.
    pub fn open_own(&mut self) -> Res<GroupId> {
        let me = self.me().account;
        self.open(GroupId::own_devices(me), &GroupPolicy::own_devices(me), &[me])
    }
    pub fn open_channel(&mut self) -> Res<GroupId> {
        self.open_channel_where(false)
    }
    /// The same, saying whether anybody who is in it can let others in, or only its admins.
    pub fn open_channel_where(&mut self, members_invite: bool) -> Res<GroupId> {
        let me = self.me().account;
        let policy = GroupPolicy { members_invite, ..GroupPolicy::channel(me, self.tools.random()) };
        self.open(policy.group_id()?, &policy, &[me])
    }
    fn open(&mut self, id: GroupId, policy: &GroupPolicy, people: &[AccountId]) -> Res<GroupId> {
        self.step(|db, t| {
            if db::group(db, id)?.is_some() {
                return Ok(id);
            }
            t.open(db, policy)?;
            people.iter().try_for_each(|a| want(db, id, &Intent::Add(*a), 0))?;
            Ok(id)
        })
    }

    pub fn send(&mut self, group: GroupId, kind: u16, body: &[u8], now_ms: u64) -> Res<MessageId> {
        let id = self.tools.random();
        self.send_as(group, id, kind, body, now_ms)
    }
    /// The same with a name given by whoever sends: asked again after a failure, it is still one message.
    pub fn send_as(&mut self, group: GroupId, id: MessageId, kind: u16, body: &[u8], now_ms: u64) -> Res<MessageId> {
        if body.len() > MAX_BODY {
            return Err(Error::No("a message this long"));
        }
        self.step(|db, t| {
            let q = "SELECT EXISTS(SELECT 1 FROM message WHERE grp = ?1 AND device = ?2 AND id = ?3)";
            if db.query_row(q, params![group.0, t.me.member.device.0, id], |r| r.get(0))? {
                return Ok(id);
            }
            write_as(db, t, group, id, kind, body, now_ms)?;
            if kind < extra::KIND_HIDDEN {
                log::tell(db, t, group, now_ms)?;
            }
            Ok(id)
        })
    }

    pub fn put_out(&mut self, group: GroupId, who: AccountId) -> Res<()> {
        self.step(|db, _| want(db, group, &Intent::PutOut(who), 0))
    }
    pub fn add(&mut self, group: GroupId, who: AccountId) -> Res<()> {
        self.step(|db, _| want(db, group, &Intent::Add(who), 0))
    }
    pub fn change_rules(&mut self, group: GroupId, change: impl FnOnce(&mut GroupPolicy)) -> Res<()> {
        self.step(|db, t| {
            let mut p = t.policy(db, group)?;
            change(&mut p);
            want(db, group, &Intent::SetRules(p), 0)
        })
    }
    /// Asks the others to take this person out. The owner of a channel stays in it.
    pub fn leave(&mut self, group: GroupId, now_ms: u64) -> Res<()> {
        let mine = self.chats()?.into_iter().find(|c| c.group == group).and_then(|c| c.policy);
        if mine.is_some_and(|p| !p.may_leave(&self.me().account)) {
            return Err(Error::No("the owner of a channel does not leave it"));
        }
        let l = Leave::new(&self.tools.me.key, group);
        self.send(group, KIND_LEAVE, &l.to_bytes(), now_ms).map(|_| ())
    }
    pub fn invite(&mut self, group: GroupId, audience: Audience, expires_at: u64) -> Res<Invitation> {
        let p = self.step(|db, t| t.policy(db, group))?;
        Ok(Invitation::new(&self.tools.me.key, group, audience, p.generation, expires_at))
    }
    /// The invitation with which this device came into a channel, if it was with one.
    pub fn came_with(&self, group: GroupId) -> Res<Option<Ticket>> {
        let used = db::get_meta(clean(&self.db)?, &crate::group::ticket_key(group))?;
        Ok(used.and_then(|t| Ticket::from_bytes(&t).ok()))
    }
    /// Comes into a channel with an invitation, whether or not anybody is there.
    pub fn accept(&mut self, t: &Ticket) -> Res<()> {
        let id = t.invitation.group;
        self.step(|db, _| {
            if db::group(db, id)?.is_some_and(|r| r.state != State::Out) {
                return Ok(());
            }
            db::put_group(db, id, State::Wanted, 0)?;
            db.execute("UPDATE grp SET ticket = ?1 WHERE id = ?2", params![t.to_bytes(), id.0])?;
            Ok(())
        })
    }

    // ---- What the app reads ---------------------------------------------------------------------------------------

    pub fn chats(&self) -> Res<Vec<Chat>> {
        let mut q = clean(&self.db)?.prepare_cached("SELECT id, policy, born FROM grp ORDER BY id")?;
        let rows: Vec<([u8; 32], Option<Vec<u8>>, u64)> =
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (id, policy, born) in rows {
            let Some(r) = db::group(clean(&self.db)?, GroupId(id))? else { continue };
            let policy = policy.and_then(|p| GroupPolicy::from_bytes(&p).ok());
            out.push(Chat { born, group: r.id, state: r.state, cursor: r.cursor, since: r.since, policy });
        }
        Ok(out)
    }
    /// In the order of the group, and at the end what has not gone yet. `before` pages back, by its place in the group.
    pub fn messages(&self, group: GroupId, before: Option<u64>, limit: usize) -> Res<Vec<Message>> {
        let mut all = self.look(group, (0, before.unwrap_or(i64::MAX as u64)), before.is_none(), true, limit)?;
        all.reverse();
        Ok(all)
    }
    /// The same by the hour.
    pub fn find(&self, group: GroupId, q: Query) -> Res<Vec<Message>> {
        let db = clean(&self.db)?;
        // The hours of a group never go back, so a range of them is a range of places.
        let edge = |at: u64, what: &str| -> Res<Option<u64>> {
            let q = format!(
                "SELECT {what} FROM message WHERE grp = ?1 AND accepted_at IS NOT NULL AND accepted_at {} ?2",
                if what == "max(seq)" { "<=" } else { ">=" }
            );
            Ok(db.query_row(&q, params![group.0, at.min(i64::MAX as u64)], |r| r.get(0))?)
        };
        let from = q.after.map(|a| edge(a, "max(seq)")).transpose()?.flatten().unwrap_or(0);
        let until = q.before.map(|b| edge(b, "min(seq)")).transpose()?.flatten().unwrap_or(i64::MAX as u64);
        let mut all = self.look(group, (from, until), true, q.newest_first, q.limit)?;
        all.retain(|m| {
            m.seq.is_some() || q.after.is_none_or(|a| m.sent_at > a) && q.before.is_none_or(|b| m.sent_at < b)
        });
        Ok(all)
    }
    fn look(
        &self,
        group: GroupId,
        range: (u64, u64),
        waiting: bool,
        newest_first: bool,
        limit: usize,
    ) -> Res<Vec<Message>> {
        const WHAT: &str = "SELECT id, device, account, seq, sent_at, accepted_at, kind, body,
            seq IS NULL AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.id = m.id) FROM message m WHERE grp = ?1 AND kind < 65280";
        let db = clean(&self.db)?;
        let limit = limit.min(1 << 20);
        let some = |tail: String, left: usize| -> Res<Vec<Message>> {
            let mut q = db.prepare_cached(&format!("{WHAT} AND {tail} LIMIT {left}"))?;
            let (from, until) = (range.0, range.1);
            let all = q.query_map(params![group.0, from, until], message)?.collect::<Result<_, _>>()?;
            Ok(all)
        };
        let way = if newest_first { "DESC" } else { "" };
        let placed = |left| some(format!("seq > ?2 AND seq < ?3 ORDER BY seq {way}"), left);
        let late = |left| {
            if waiting {
                some(format!("seq IS NULL AND ?2 <= ?3 ORDER BY sent_at {way}, counter {way}"), left)
            } else {
                Ok(Vec::new())
            }
        };
        let mut all = if newest_first { late(limit)? } else { placed(limit)? };
        let left = limit - all.len();
        if left > 0 {
            all.extend(if newest_first { placed(left)? } else { late(left)? });
        }
        Ok(all)
    }
    /// One message, wherever it is. Two devices can use the same name only on purpose: then, the first that came.
    pub fn message(&self, id: MessageId) -> Res<Option<(GroupId, Message)>> {
        let q = "SELECT id, device, account, seq, sent_at, accepted_at, kind, body,
                   seq IS NULL AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.id = m.id), grp
                 FROM message m WHERE id = ?1 AND kind < 65280 ORDER BY seq IS NULL, seq LIMIT 1";
        let row = |r: &rusqlite::Row<'_>| Ok((GroupId(r.get(9)?), message(r)?));
        Ok(clean(&self.db)?.prepare_cached(q)?.query_row([id], row).optional()?)
    }
    /// Everybody in a group, with the statement that says whose each device is.
    pub fn papers(&mut self, group: GroupId) -> Res<Vec<SignedStatement>> {
        self.step(|db, t| t.papers(db, group))
    }
    /// What happened since the last time that it was asked.
    pub fn news(&mut self) -> Vec<News> {
        let mut all = std::mem::take(&mut self.tools.news);
        let mut seen = BTreeSet::new();
        all.retain(|n| seen.insert(*n));
        all
    }
    /// When to ask again although nothing happens: something was left for later.
    pub fn wake_at(&self) -> Res<Option<u64>> {
        let q = "SELECT min(at) FROM (SELECT o.at FROM owed o JOIN grp g ON g.id = o.grp WHERE g.state = 2
                 UNION ALL SELECT i.retry_at FROM intent i JOIN grp g ON g.id = i.grp WHERE g.state = 2
                 UNION ALL SELECT at FROM overheard WHERE at > 0
                 UNION ALL SELECT s.at FROM seek s JOIN grp g ON g.id = s.grp WHERE g.state = 5)";
        let at: Option<u64> = clean(&self.db)?.query_row(q, [], |r| r.get(0))?;
        Ok(at.into_iter().chain(self.accounts.ask_again_at()).min())
    }

    // ---- How a group is called, and the settings of a person --------------------------------------------------------

    pub fn profile(&self, group: GroupId) -> Res<Option<Profile>> {
        extra::profile(clean(&self.db)?, group)
    }
    /// Only the owner and the admins. The others would not take it.
    pub fn set_profile(&mut self, group: GroupId, texts: [&str; 3], now_ms: u64) -> Res<()> {
        let me = &self.tools.me;
        let mut p = Profile::new(&me.key, me.admission.clone(), group, texts, now_ms);
        if let Some(old) = self.profile(group)?.filter(|o| o.stamp >= p.stamp) {
            p = Profile::new(&me.key, me.admission.clone(), group, texts, old.stamp + 1);
        }
        let body = p.to_bytes();
        self.step(|db, t| {
            let row = db::group(db, group)?.ok_or(Error::No("no such group"))?;
            let policy = if row.state == State::Active || row.state == State::Opening {
                t.policy(db, group)?
            } else {
                return Err(Error::No("naming where one is not"));
            };
            if !extra::take_profile(db, group, &policy, &body, now_ms)? {
                return Err(Error::No("naming without being an admin"));
            }
            t.news.push(News::Group(group));
            write(db, t, group, KIND_PROFILE, &body, now_ms).map(|_| ())
        })
    }
    pub fn setting(&self, name: &str) -> Res<Option<Vec<u8>>> {
        extra::setting(clean(&self.db)?, name)
    }
    /// The settings whose name starts like this.
    pub fn settings(&self, start: &str) -> Res<Vec<(String, Vec<u8>)>> {
        extra::settings(clean(&self.db)?, start)
    }
    /// Kept here, and told to the other devices of this person. An empty value takes it away.
    pub fn set(&mut self, some: &[(&str, &[u8])], now_ms: u64) -> Res<()> {
        self.set_at(some, None, now_ms)
    }
    /// The same with something that the person decided before now, somewhere else. What they decided later stays.
    pub fn set_before(&mut self, some: &[(&str, &[u8])], when_ms: u64, now_ms: u64) -> Res<()> {
        self.set_at(some, Some(when_ms), now_ms)
    }
    fn set_at(&mut self, some: &[(&str, &[u8])], when: Option<u64>, now_ms: u64) -> Res<()> {
        let own = self.open_own()?;
        self.step(|db, t| {
            for part in some.chunks(100) {
                let mut new = Vec::new();
                for (name, value) in part {
                    if name.len() > 200 || value.len() > 4000 {
                        return Err(Error::No("a setting this long"));
                    }
                    let q = "SELECT stamp FROM setting WHERE name = ?1";
                    let old: Option<u64> = db.query_row(q, [name.as_bytes()], |r| r.get(0)).optional()?;
                    let stamp = when.unwrap_or_else(|| now_ms.max(old.map_or(0, |o| o + 1)));
                    if when.is_some() && old.is_some_and(|o| o >= stamp) {
                        continue;
                    }
                    let s = Setting { name: Blob(name.as_bytes().to_vec()), value: Blob(value.to_vec()), stamp };
                    extra::keep_setting(db, &s)?;
                    new.push(s);
                }
                if !new.is_empty() {
                    let body = Settings { whole: false, all: List(new) }.to_bytes();
                    write(db, t, own, KIND_SETTINGS, &body, now_ms)?;
                }
            }
            Ok(())
        })
    }
    /// Says again, for whoever came in, how the group is called or how this person has things.
    fn tell_newcomers(&mut self, group: GroupId, now_ms: u64) -> Res<()> {
        self.step(|db, t| {
            db.execute("DELETE FROM owed WHERE grp = ?1", [&group.0])?;
            if t.policy(db, group)?.kind == Kind::OwnDevices {
                for some in extra::all_settings(db)? {
                    write(db, t, group, KIND_SETTINGS, &some.to_bytes(), now_ms)?;
                }
            } else if let Some(p) = extra::profile(db, group)? {
                write(db, t, group, KIND_PROFILE, &p.to_bytes(), now_ms)?;
            }
            Ok(())
        })
    }

    // ---- Other people -----------------------------------------------------------------------------------------------

    /// Asks the server which devices an account has. [`News::Person`] says that it answered.
    pub fn look_up(&mut self, account: AccountId) {
        self.ask.chain(account);
    }
    /// What the account said about its devices, the last time that it was asked. Empty: it has never been here.
    pub fn person(&self, account: AccountId) -> Res<Option<Vec<SignedStatement>>> {
        extra::person(clean(&self.db)?, &account.0)
    }

    /// What did not go as it should, to show it or to report it. No text, no names.
    pub fn troubles(&self) -> Res<Vec<Trouble>> {
        let mut q = clean(&self.db)?.prepare_cached("SELECT grp, seq, what FROM trouble ORDER BY n")?;
        let all = q.query_map([], |r| Ok(Trouble { group: GroupId(r.get(0)?), seq: r.get(1)?, what: r.get(2)? }))?;
        Ok(all.collect::<Result<_, _>>()?)
    }
    pub fn members(&mut self, group: GroupId) -> Res<Vec<Member>> {
        self.step(|db, t| t.members(db, group))
    }
    /// The epoch of a group and a value that only those in the same state share. Two people can compare it.
    pub fn fingerprint(&mut self, group: GroupId) -> Res<(u64, Vec<u8>)> {
        self.step(|db, t| t.fingerprint(db, group))
    }
    pub fn is_idle(&self) -> Res<bool> {
        let busy: bool =
            self.db
                .query_row("SELECT EXISTS(SELECT 1 FROM outbox) OR EXISTS(SELECT 1 FROM pending)", [], |r| r.get(0))?;
        Ok(!busy)
    }

    // ---- What it says to the server -------------------------------------------------------------------------------

    /// What to ask now, or nothing. Until [`Self::handle`] takes the answer, it says the same.
    pub fn next_request(&mut self, now_ms: u64) -> Res<Option<Request>> {
        if self.signed_out || self.sign_again {
            return Ok(None);
        }
        if self.ask.register {
            return Ok(Some(Request::Register(Register { chain: List(self.chain.clone()) })));
        }
        if self.ask.key_packages {
            // On a new connection, first how many there are. The ones that were on their way when the last one was cut may have
            // arrived; and if the server was put back from a copy since then, one of them may have been given to somebody, and
            // sent again it would be given twice: whoever is let in with it the second time cannot open the welcome.
            let made = if self.ask.counted { db::get_meta(clean(&self.db)?, "key_packages")? } else { None };
            let made = made.and_then(|k| KeyPackages::from_bytes(&k).ok());
            return Ok(Some(Request::AddKeyPackages(
                made.unwrap_or(KeyPackages { one_use: List::default(), last_resort: None }),
            )));
        }
        if let Some(s) = self.ask.retell.last() {
            return Ok(Some(Request::AppendStatement(s.clone())));
        }
        // Before looking at welcomes: whether this device is already in decides what they mean.
        for state in [State::Opening, State::Joining] {
            for g in db::groups_in(clean(&self.db)?, state)? {
                if let Some(r) = self.waiting(g)? {
                    return Ok(Some(r));
                }
            }
        }
        if self.ask.groups.now {
            self.ask.groups.asked();
            return Ok(Some(Request::ListGroups));
        }
        // How much of what this device read does the server still have? Before anything else is said in that group.
        while let Some((group, below)) = db::in_doubt(clean(&self.db)?)? {
            let read = db::taken_below(clean(&self.db)?, group, below)?;
            if !read.is_empty() {
                return Ok(Some(Request::Common(Places { group, read: List(read) })));
            }
            self.went_back(group, None)?;
        }
        if self.ask.welcomes.now {
            self.ask.welcomes.asked();
            return Ok(Some(Request::FetchWelcomes(self.welcome_number()?)));
        }
        self.look_them_up(now_ms)?;
        if let Some((a, w)) = self.ask.chains.iter_mut().next() {
            w.asked();
            return Ok(Some(self.accounts.ask(*a)));
        }
        if let Some(r) = self.hold(now_ms)? {
            return Ok(Some(r));
        }
        if self.ask.seek {
            self.step(|db, _| Ok(db.execute("UPDATE seek SET at = 0", [])?))?;
            self.ask.seek = false;
        }
        let q = "SELECT grp FROM seek WHERE at <= ?1 ORDER BY at LIMIT 1";
        while let Some(g) = clean(&self.db)?.query_row(q, [now_ms], |r| r.get(0).map(GroupId)).optional()? {
            self.step(|db, t| t.seek(db, g, now_ms))?;
        }
        if let Some(g) = db::groups_in(clean(&self.db)?, State::Wanted)?.first() {
            return Ok(Some(Request::GetJoinInfo(*g)));
        }
        let active = db::groups_in(clean(&self.db)?, State::Active)?;
        for g in &active {
            let (cursor, last) = db::group(clean(&self.db)?, *g)?.map_or((0, None), |r| (r.cursor, r.last));
            if self.ask.behind.contains_key(g) || self.heads.get(g).is_some_and(|h| *h > cursor) {
                self.ask.behind.entry(*g).or_default().asked();
                return Ok(Some(Request::Fetch(Fetch { group: *g, after: cursor, last: last.unwrap_or_default() })));
            }
        }
        for g in &active {
            if let Some(r) = self.waiting(*g)? {
                return Ok(Some(r));
            }
        }
        while let Some(g) = extra::owed(clean(&self.db)?, now_ms)? {
            self.tell_newcomers(g, now_ms)?;
        }
        for g in &active {
            if let Some(r) = self.next_change(*g, now_ms)? {
                return Ok(Some(r));
            }
            if let Some(r) = self.next_messages(*g)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    fn welcome_number(&self) -> Res<u64> {
        let n = db::get_meta(clean(&self.db)?, "welcome")?.and_then(|n| u64::from_bytes(&n).ok());
        Ok(n.unwrap_or(0))
    }
    fn waiting(&self, g: GroupId) -> Res<Option<Request>> {
        Ok(db::pending(clean(&self.db)?, g)?.and_then(|p| Request::from_bytes(&p.request).ok()))
    }

    fn next_change(&mut self, g: GroupId, now_ms: u64) -> Res<Option<Request>> {
        loop {
            let q = "SELECT n, what FROM intent WHERE grp = ?1 AND retry_at <= ?2 ORDER BY n LIMIT 1";
            let next: Option<(i64, Vec<u8>)> =
                clean(&self.db)?.query_row(q, params![g.0, now_ms], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let Some((n, what)) = next else { return Ok(None) };
            let what = Intent::from_bytes(&what).map_err(|_| Error::No("a change that cannot be read"))?;
            if let Intent::Add(a) = what {
                match self.may_add(a, now_ms) {
                    MayAdd::Yes => {}
                    MayAdd::AskFirst => {
                        self.ask.chain(a);
                        self.ask.chains.entry(a).or_default().asked();
                        return Ok(Some(self.accounts.ask(a)));
                    }
                    MayAdd::NotNow => {
                        self.later(n, now_ms)?;
                        continue;
                    }
                }
                self.claim = Some((g, n, a));
                return Ok(Some(Request::ClaimKeyPackages(a)));
            }
            self.make_commit(g, n, &what, &[], now_ms)?;
            if let Some(r) = self.waiting(g)? {
                return Ok(Some(r));
            }
        }
    }
    /// Turns a change into a commit, or drops it when there is nothing left to do.
    fn make_commit(
        &mut self,
        g: GroupId,
        n: i64,
        what: &Intent,
        offered: &[ClaimedKeyPackage],
        now_ms: u64,
    ) -> Res<()> {
        self.step(|db, t| {
            let done = match t.commit(db, g, n, what, offered, now_ms) {
                Err(e @ Error::Db(_)) => return Err(e),
                // It cannot be done as it is. Later perhaps: the rest does not wait for it.
                Err(_) => return Err(Error::No("later")),
                Ok(made) => made.is_none(),
            };
            if done {
                db.execute("DELETE FROM intent WHERE n = ?1", [n])?;
            }
            Ok(())
        })
        .or_else(|e| match e {
            Error::No("later") => self.later(n, now_ms),
            e => Err(e),
        })
    }
    /// Tries a change again in a while, and in the end lets it go.
    fn later(&mut self, n: i64, now_ms: u64) -> Res<()> {
        self.step(|db, _| {
            db.execute(
                // Soon at first: somebody who is coming in right now takes a few seconds to be ready.
                "UPDATE intent SET tries = tries + 1,
                   retry_at = ?2 + CASE tries WHEN 0 THEN 3000 WHEN 1 THEN 15000 ELSE ?3 * tries END WHERE n = ?1",
                params![n, now_ms, LOOK_AGAIN_MS],
            )?;
            let q = "DELETE FROM intent WHERE n = ?1 AND tries > 20 RETURNING grp";
            let gone: Option<[u8; 32]> = db.query_row(q, [n], |r| r.get(0)).optional()?;
            gone.map_or(Ok(()), |g| db::trouble(db, GroupId(g), 0, "a change that could not be made"))
        })
    }

    fn next_messages(&mut self, g: GroupId) -> Res<Option<Request>> {
        let any: bool =
            clean(&self.db)?.query_row("SELECT EXISTS(SELECT 1 FROM outbox WHERE grp = ?1)", [&g.0], |r| r.get(0))?;
        if !any {
            return Ok(None);
        }
        let sealed = self.step(|db, t| {
            let (policy, all) = (t.policy(db, g)?, t.members(db, g)?);
            // Nobody on the other side yet. It waits here, and is seen waiting.
            if has_readers(&policy, &t.me.member, &all)
                && t.is_sure(db, g, &all)?
                && t.may_speak(db, g, &policy, &all)?
            {
                t.seal(db, g)
            } else {
                Ok(Vec::new())
            }
        })?;
        if sealed.is_empty() {
            return Ok(None);
        }
        Ok(Some(Request::Publish(Publish { group: g, messages: List(sealed) })))
    }

    // ---- What the server answers ----------------------------------------------------------------------------------

    /// Takes the answer to a request that came from [`Self::next_request`]. After an error, ask again.
    pub fn handle(&mut self, asked: &Request, answer: Response, now_ms: u64) -> Res<()> {
        let known = !matches!(answer, Response::Refused(_)) && !matches!(asked, Request::Register(_));
        self.unknown = if known { 0 } else { self.unknown };
        match (asked, answer) {
            // Too many keys of the same person, or of too many. That can take an hour, and the rest does not wait for it.
            (Request::ClaimKeyPackages(_), Response::Refused(Refusal::TooMany)) => {
                self.claim.take().map_or(Ok(()), |(_, n, _)| self.later(n, now_ms))
            }
            (_, Response::Refused(Refusal::Busy | Refusal::TooMany)) => Ok(()),
            (Request::Register(_), Response::Done) => {
                self.ask.register = false;
                Ok(())
            }
            (Request::Register(_), Response::Refused(Refusal::AlreadyExists)) => {
                self.sign_again = true;
                Ok(())
            }
            (Request::Register(_), Response::Refused(Refusal::NotAllowed)) => {
                self.signed_out = true;
                Ok(())
            }
            // The server does not know this device. It may have been put back from a copy older than it: it says again
            // who it is, and if it is out of its account, the answer to that will tell.
            (_, Response::Refused(Refusal::NotAllowed)) => {
                self.unknown += 1;
                self.signed_out = self.unknown > 3;
                (self.ask.register, self.ask.key_packages) = (true, true);
                self.step(|db, _| db::drop_meta(db, "last_resort"))
            }
            (Request::AppendStatement(_), _) => {
                self.ask.retell.pop();
                Ok(())
            }
            (Request::Common(p), Response::Common(Some(n))) => self.went_back(p.group, Some(n)),
            (Request::Common(p), Response::Common(None)) => {
                let below = p.read.0.iter().map(|x| x.seq).min().unwrap_or(0);
                if below == 0 {
                    return self.went_back(p.group, None);
                }
                self.step(|db, _| db::doubt(db, p.group, below))
            }
            (Request::Common(p), _) => self.went_back(p.group, None),
            (Request::AddKeyPackages(_), Response::KeyPackageCount(n)) => self.key_packages_kept(n, now_ms),
            (Request::AddKeyPackages(_), _) => {
                self.ask.key_packages = false;
                self.step(|db, _| db::drop_meta(db, "key_packages"))
            }
            (Request::FetchWelcomes(_), Response::Welcomes(all)) => self.welcomes(&all.0),
            (Request::ListGroups, Response::Groups(all)) => self.groups(&all.0),
            (Request::GetChain(a), Response::Chain(c)) => self.chain_of(*a, &c.0),
            (Request::Prove(q), Response::Proven(p)) => self.proven(q, *p, now_ms),
            (Request::Prove(q), _) => {
                self.not_proven(q.account, "the server does not show its log of accounts", now_ms)
            }
            (Request::LogPath(s), Response::LogPath(p)) => self.path(s, Some(&p.0), now_ms),
            (Request::LogPath(s), _) => self.path(s, None, now_ms),
            (Request::GetChain(a), _) => {
                settle(&mut self.ask.chains, a);
                Ok(())
            }
            (Request::CreateGroup(c), r) => self.opened(c.group, opening(&c.group_info.0), &r, now_ms),
            (Request::GetJoinInfo(_), Response::JoinInfo(i)) => self.come_in(&i),
            (Request::GetJoinInfo(g), _) => self.step(|db, t| {
                if t.open_again(db, *g)? || t.look_again(db, *g, now_ms)? {
                    return Ok(());
                }
                db::trouble(db, *g, 0, "a group that is not there")?;
                db::put_group(db, *g, State::Out, 0)
            }),
            (Request::Commit(c), r) => self.committed(c.group, &r, now_ms),
            (Request::ClaimKeyPackages(a), r) => self.claimed(*a, r, now_ms),
            (Request::Fetch(f), Response::Entries(e)) => self.entries(f, &e, now_ms),
            (Request::Fetch(f), Response::Refused(Refusal::WentBack)) => self.doubt(f.group),
            // It was in, and the server has never heard of it.
            (Request::Fetch(f), _) => self.went_back(f.group, None),
            (Request::Publish(p), Response::Published(r)) => self.published(p, &r),
            (Request::Publish(p), _) => {
                self.ask.behind(p.group);
                Ok(())
            }
            _ => Err(Error::No("an answer to something else")),
        }
    }

    /// The server does not have what this device read last. How far back is asked next.
    fn doubt(&mut self, g: GroupId) -> Res<()> {
        self.step(|db, _| {
            let row = db::group(db, g)?.filter(|r| r.state == State::Active && r.doubt == 0);
            row.map_or(Ok(()), |r| db::doubt(db, g, r.cursor + 1))
        })
    }
    fn went_back(&mut self, g: GroupId, fork: Option<u64>) -> Res<()> {
        self.step(|db, t| t.went_back(db, g, fork))?;
        self.heads.remove(&g);
        self.ask.behind(g);
        // What accounts said about their devices may be lost too.
        self.ask.retell = db::revocations(clean(&self.db)?)?.into_values().collect();
        Ok(())
    }

    fn key_packages_kept(&mut self, n: u32, now_ms: u64) -> Res<()> {
        let made = db::get_meta(clean(&self.db)?, "last_resort")?.and_then(|at| u64::from_bytes(&at).ok());
        // They have a date, after which nobody can let this device in with them: there are new ones long before. And with none
        // left, the one of reserve may have been used, or lost with the server: another takes its place.
        let old = made.is_none_or(|at| now_ms.abs_diff(at) > RENEW_KEYS_MS);
        let first = made.is_none() || !self.ask.counted && (n == 0 || old);
        self.ask.counted = true;
        // With a new one of reserve, the server throws the others away.
        let few = first || n < KEY_PACKAGES_KEPT;
        self.step(|db, t| {
            db::drop_meta(db, "key_packages")?;
            if few {
                // Kept until the server says that it has them: they are not made twice.
                let made = t.key_packages(db, now_ms, KEY_PACKAGES_MADE, first)?;
                db::set_meta(db, "key_packages", &made.to_bytes())?;
                if first {
                    db::set_meta(db, "last_resort", &now_ms.to_bytes())?;
                }
            }
            Ok(())
        })?;
        self.ask.key_packages = few;
        Ok(())
    }

    fn welcomes(&mut self, all: &[Welcome]) -> Res<()> {
        for w in all {
            let known =
                db::group(clean(&self.db)?, w.group)?.is_some_and(|r| r.state == State::Active && r.cursor >= w.seq);
            if known && self.sure.insert(w.group) {
                // Either it came in by itself before this reached it, or the server went back and somebody opened the group
                // again: then this is the way into the new one, and what this device has is of one that is no more. The
                // welcome stays in the server until that is known.
                self.doubt(w.group)?;
                self.ask.welcomes.answered();
                self.ask.welcomes.now = true;
                return Ok(());
            }
            let came_in = known
                || match self.step(|db, t| {
                    t.welcomed(db, w)?;
                    db::set_meta(db, "welcome", &w.number.to_bytes())
                }) {
                    Ok(()) => true,
                    Err(e @ Error::Db(_)) => return Err(e),
                    Err(_) => false,
                };
            if came_in {
                self.ask.behind(w.group); // something may have been said since
            }
            if !came_in || known {
                self.step(|db, _| {
                    if !came_in {
                        // It could not be opened. If the group is this person's, the device comes in by itself.
                        db::trouble(db, w.group, w.seq, "a welcome that could not be opened")?;
                    }
                    db::set_meta(db, "welcome", &w.number.to_bytes())
                })?;
                self.ask.groups.raise();
            }
        }
        self.ask.welcomes.answered();
        self.ask.welcomes.now |= !all.is_empty();
        Ok(())
    }

    fn groups(&mut self, all: &[GroupState]) -> Res<()> {
        self.step(|db, _| {
            for g in all {
                // One that it does not have, or into which it was not let when the server did not know it yet. Out with a
                // place in the log is another thing: it read there how it was taken out.
                let row = db::group(db, g.head.group)?;
                if row.is_none_or(|r| r.state == State::Out && r.cursor == 0) {
                    db::put_group(db, g.head.group, State::Wanted, 0)?;
                }
            }
            Ok(())
        })?;
        let mut listed = BTreeSet::new();
        for g in all {
            listed.insert(g.head.group);
            if let Some(r) = db::group(clean(&self.db)?, g.head.group)?.filter(|r| r.state == State::Active) {
                let other = r.last.is_some_and(|l| l != g.last);
                if g.head.last_seq < r.cursor || g.head.last_seq == r.cursor && other {
                    self.doubt(g.head.group)?;
                } else {
                    // It has all that this device read, but perhaps not all that it took from it.
                    self.step(|db, t| t.forgot_mine(db, g.head.group, g.head.last_seq + 1))?;
                }
            }
            self.saw(&g.head);
            g.gone.0.iter().for_each(|a| self.ask.chain(*a));
        }
        // One that is not there any more: either this person was taken out, and the log says so, or the server lost it.
        for g in db::groups_in(clean(&self.db)?, State::Active)? {
            if !listed.contains(&g) {
                self.ask.behind(g);
            }
        }
        self.ask.groups.answered();
        Ok(())
    }

    pub(crate) fn forget_question(&mut self, a: &AccountId) {
        settle(&mut self.ask.chains, a);
    }
    pub(crate) fn chain_of(&mut self, a: AccountId, chain: &[SignedStatement]) -> Res<()> {
        let revoked = Devices::from_chain(a, chain).map(|d| d.revoked).unwrap_or_default();
        let papers: Vec<&SignedStatement> =
            chain.iter().filter(|s| !s.statement.admit && revoked.contains(&s.statement.device)).collect();
        let mine = papers.iter().any(|s| s.statement.device == self.me().device);
        self.step(|db, t| {
            for s in &papers {
                db::revoke(db, s)?;
            }
            extra::keep_person(db, &a.0, chain)?;
            t.news.push(News::Person(a));
            db::groups_in(db, State::Active)?.into_iter().try_for_each(|g| t.settle(db, g, false))
        })?;
        if a == self.me().account {
            self.learn(chain)?;
        }
        settle(&mut self.ask.chains, &a);
        self.signed_out |= mine;
        Ok(())
    }

    /// Keeps the longest chain of its own account: if the server ever loses the end of it, it is told again.
    fn learn(&mut self, chain: &[SignedStatement]) -> Res<()> {
        let goes_on =
            chain.len() > self.chain.len() && self.chain.iter().zip(chain).all(|(a, b)| a.statement == b.statement);
        if goes_on && Devices::from_chain(self.me().account, chain).is_ok() {
            let longer = List::<_, MAX_CHAIN>(chain.to_vec()).to_bytes();
            self.step(|db, _| db::set_meta(db, "chain", &longer))?;
            self.chain = chain.to_vec();
        }
        Ok(())
    }
    /// All that the account has said about its devices, as far as this one knows.
    pub fn chain(&self) -> &[SignedStatement] {
        &self.chain
    }
    /// The person signed something else about their devices, on this one. `chain` is all of it, with that at the end.
    pub fn say(&mut self, chain: &[SignedStatement]) -> Res<()> {
        self.learn(chain)?;
        if self.chain.len() != chain.len() {
            return Err(Error::No("a chain that does not go on from this one"));
        }
        self.ask.register = true;
        Ok(())
    }
    /// What the account has to sign to take one of its devices out.
    pub fn goodbye_to(&self, device: DeviceId, now_ms: u64) -> Res<Statement> {
        let last = self.chain.last().ok_or(Error::No("an empty chain"))?;
        let known = Devices::from_chain(self.me().account, &self.chain).map_err(|_| Error::No("a bad chain"))?;
        if !known.active.contains(&device) {
            return Err(Error::No("a device that is not there"));
        }
        let address = last.statement.address;
        let (number, issued_at) = (known.count + 1, now_ms / 1000);
        Ok(Statement { admit: false, address, device, number, issued_at, previous: known.head })
    }

    fn opened(&mut self, g: GroupId, name: MessageId, r: &Response, now_ms: u64) -> Res<()> {
        self.tools.news.push(News::Group(g));
        self.step(|db, t| match r {
            Response::Accepted(_) => {
                db::drop_pending(db, g)?;
                db::put_group(db, g, State::Active, 0)?;
                db::took(db, g, 0, name, now_ms)
            }
            // The other person opened it first. This device comes into theirs, and what was written goes there.
            Response::Refused(Refusal::AlreadyExists) => {
                t.forget(db, g)?;
                db::drop_pending(db, g)?;
                db::put_group(db, g, State::Wanted, 0)
            }
            _ => {
                db::drop_pending(db, g)?;
                db::trouble(db, g, 0, "a group that could not be opened")?;
                db::put_group(db, g, State::Out, 0)
            }
        })
    }

    fn come_in(&mut self, i: &JoinInfo) -> Res<()> {
        self.tools.news.push(News::Group(i.group));
        match self.step(|db, t| t.come_in(db, i)) {
            Err(e @ Error::Db(_)) => Err(e),
            Err(Error::Rule(Deny::Banned)) => self.step(|db, _| {
                db::found(db, i.group)?;
                db::trouble(db, i.group, 0, "this device was not let in")?;
                db::put_group(db, i.group, State::Out, 0)
            }),
            Err(why) => self.step(|db, _| {
                db::found(db, i.group)?;
                db::trouble(db, i.group, 0, &format!("a group that is not what it says: {why}"))?;
                db::put_group(db, i.group, State::Halted, 0)
            }),
            Ok(()) => Ok(()),
        }
    }

    fn committed(&mut self, g: GroupId, r: &Response, now_ms: u64) -> Res<()> {
        let Some(row) = db::group(clean(&self.db)?, g)? else { return Ok(()) };
        if db::pending(clean(&self.db)?, g)?.is_none() {
            return Ok(()); // a welcome, or somebody else's commit, came first
        }
        if row.state == State::Joining {
            match r {
                Response::Refused(Refusal::WelcomeWaiting) => self.ask.welcomes.raise(),
                Response::Accepted(_) => self.ask.behind(g), // something may have been said since
                Response::Refused(Refusal::EpochMoved | Refusal::WentBack | Refusal::NotFound) => {}
                _ if self.ask.told.remove(&g) => self.ask.groups.raise(),
                _ => {}
            }
            return self.step(|db, t| {
                if !matches!(r, Response::Accepted(_)) {
                    db::drop_pending(db, g)?;
                }
                match r {
                    Response::Accepted(a) => {
                        db.execute("DELETE FROM heard WHERE grp = ?1", [&g.0])?;
                        let id = db::pending(db, g)?.map(|p| p.id);
                        db::found(db, g)?;
                        db::put_group(db, g, State::Active, a.seq)?;
                        id.map_or(Ok(()), |id| db::took(db, g, a.seq, id, now_ms))?;
                        db::drop_pending(db, g)?;
                        if let Some(used) = row.ticket {
                            db::set_meta(db, &ticket_key(g), &used)?;
                            db.execute("UPDATE grp SET ticket = NULL WHERE id = ?1", [&g.0])?;
                        }
                        t.came_in(db, g)?;
                        t.settle(db, g, true)
                    }
                    // Not found: the server had it a moment ago, and went back to before it. It is asked for again, and whoever
                    // may opens it.
                    Response::Refused(
                        Refusal::EpochMoved | Refusal::WelcomeWaiting | Refusal::WentBack | Refusal::NotFound,
                    ) => {
                        t.forget(db, g)?;
                        db::put_group(db, g, State::Wanted, 0)
                    }
                    _ => {
                        t.forget(db, g)?;
                        db::found(db, g)?;
                        db::trouble(db, g, 0, "this device was not let in")?;
                        db::put_group(db, g, State::Out, 0)
                    }
                }
            });
        }
        match r {
            // It takes effect when it comes in the log, in its place.
            Response::Accepted(a) => self.saw(&GroupHead { group: g, last_seq: a.seq }),
            Response::Refused(why @ (Refusal::EpochMoved | Refusal::WentBack)) => {
                self.step(|db, t| t.undo_commit(db, g))?;
                self.ask.behind(g);
                if *why == Refusal::WentBack {
                    self.doubt(g)?;
                }
            }
            _ => {
                let intent = db::pending(clean(&self.db)?, g)?.and_then(|p| p.intent);
                self.step(|db, t| t.undo_commit(db, g))?;
                if let Some(n) = intent {
                    self.later(n, now_ms)?;
                }
                self.ask.behind(g);
            }
        }
        Ok(())
    }

    fn claimed(&mut self, a: AccountId, r: Response, now_ms: u64) -> Res<()> {
        let Some((g, n, whose)) = self.claim.take().filter(|c| c.2 == a) else { return Ok(()) };
        let mut offered = if let Response::KeyPackages(k) = r { k.0 } else { Vec::new() };
        self.only_proven(a, &mut offered);
        let inside = self.members(g)?.iter().any(|m| m.account == whose);
        if offered.is_empty() && !inside {
            return self.later(n, now_ms); // not here yet
        }
        self.make_commit(g, n, &Intent::Add(a), &offered, now_ms)
    }

    fn entries(&mut self, f: &Fetch, e: &Entries, now_ms: u64) -> Res<()> {
        for x in &e.entries.0 {
            if let Err(why) = self.step(|db, t| t.take(db, f.group, x, now_ms)) {
                // Once may be the device; every time, it is the entry.
                let strikes = self.strikes.entry((f.group, x.seq)).or_default();
                *strikes += 1;
                if matches!(why, Error::Db(_)) || *strikes < TRIES {
                    return Err(why);
                }
                self.step(|db, t| t.give_up(db, f.group, x))?;
            }
            self.strikes.remove(&(f.group, x.seq));
        }
        if !e.more {
            settle(&mut self.ask.behind, &f.group);
            // What was heard while this was on its way is still ahead.
            if !self.ask.behind.contains_key(&f.group) {
                self.heads.remove(&f.group);
            }
        }
        Ok(())
    }

    fn published(&mut self, p: &Publish, r: &Published) -> Res<()> {
        self.step(|db, t| {
            let me = t.me.member.device.0;
            for (m, seq) in p.messages.0.iter().zip(&r.seqs.0) {
                db.execute(
                    "UPDATE message SET seq = ?1 WHERE grp = ?2 AND id = ?3 AND device = ?4",
                    params![seq, p.group.0, m.id, me],
                )?;
                db.execute("DELETE FROM outbox WHERE id = ?1", [&m.id])?;
            }
            match (&r.stopped, p.messages.0.get(r.seqs.0.len())) {
                // Somebody came or went. The log says who, and then these are closed again for whoever is there.
                (Some(Refusal::EpochTooOld | Refusal::Busy | Refusal::TooMany | Refusal::WentBack) | None, _)
                | (_, None) => {}
                (Some(_), Some(m)) => {
                    db.execute("DELETE FROM outbox WHERE id = ?1", [&m.id])?;
                    db::trouble(db, p.group, 0, "a message that the server refused")?;
                }
            }
            Ok(())
        })?;
        if let Some(last) = r.seqs.0.last() {
            self.saw(&GroupHead { group: p.group, last_seq: *last });
        }
        if r.stopped.is_some() {
            self.ask.behind(p.group);
        }
        if r.stopped == Some(Refusal::WentBack) {
            self.doubt(p.group)?;
        }
        Ok(())
    }

    /// Changes this device's keys in every group where it is time, so that keys that leaked stop being good.
    pub fn renew(&mut self, now_ms: u64) -> Res<()> {
        self.step(|db, t| {
            db.execute("DELETE FROM taken WHERE at < ?1", [now_ms.saturating_sub(NAMES_KEPT_MS)])?;
            for g in db::groups_in(db, State::Active)? {
                let k = format!("renewed/{}", hex(&g.0));
                let last = db::get_meta(db, &k)?.and_then(|n| u64::from_bytes(&n).ok());
                if last.is_some_and(|l| now_ms < l.saturating_add(RENEW_MS)) {
                    continue;
                }
                db::set_meta(db, &k, &now_ms.to_bytes())?;
                // Not everybody at once.
                let wait = u64::from(u16::from_be_bytes(t.random())) * 50;
                want(db, g, &Intent::Renew, now_ms + wait)?;
            }
            Ok(())
        })
    }
    /// The kind of group, for whoever lists them.
    pub fn is_private(&self, g: GroupId) -> Res<bool> {
        Ok(self.chats()?.iter().any(|c| c.group == g && c.policy.as_ref().is_some_and(|p| p.kind == Kind::Dm)))
    }
}
