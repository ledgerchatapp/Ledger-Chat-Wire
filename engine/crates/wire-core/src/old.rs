//! What a person has from the network that this one takes the place of (XMTP): conversations and messages, only to be read.
//!
//! Each old conversation already has here the name that it will have in this network. The name of a private chat comes from
//! its two people, and that of a group from its old name and its owner. So the old and the new come together by
//! themselves, in every device and without asking anybody, and only the owner of a group can go on with it.
//!
//! Nothing of this is told to the server, and nothing of the old network is needed to read it.

use crate::group::{want, Intent};
use crate::{db, extra, Engine, Query, Res, State};
use rusqlite::{params, Connection, OptionalExtension};
use wire_policy::GroupPolicy;
use wire_types::{sha256, AccountId, Address, Devices, GroupId};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS old_chat(was BLOB PRIMARY KEY, grp BLOB NOT NULL, peer BLOB, owner BLOB, name TEXT NOT NULL,
  description TEXT NOT NULL, image TEXT NOT NULL, born INTEGER NOT NULL, inside INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS old_chat_group ON old_chat(grp);
CREATE TABLE IF NOT EXISTS old_member(was BLOB NOT NULL, account BLOB NOT NULL, came INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(was, account)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS old_message(id BLOB PRIMARY KEY, grp BLOB NOT NULL, account BLOB NOT NULL, device BLOB NOT NULL,
  sent INTEGER NOT NULL, gone INTEGER NOT NULL, body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS old_message_hour ON old_message(grp, sent);
CREATE TABLE IF NOT EXISTS old_person(account BLOB PRIMARY KEY, address BLOB NOT NULL) WITHOUT ROWID;
";

/// A conversation of the old network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldChat {
    pub was: [u8; 16],
    /// In a private chat, the other person.
    pub peer: Option<AccountId>,
    /// In a group, who may go on with it here.
    pub owner: Option<AccountId>,
    pub people: Vec<AccountId>,
    pub name: String,
    pub description: String,
    pub image: String,
    /// Milliseconds since 1970.
    pub born: u64,
    /// Whether this person was still in it.
    pub inside: bool,
}
/// A message of the old network, with the name that it had: others answer to it by that name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldMessage {
    pub id: [u8; 32],
    pub account: AccountId,
    pub device: [u8; 32],
    /// Nanoseconds since 1970, as they were counted there.
    pub sent: u64,
    /// Whether it left this device.
    pub gone: bool,
    pub body: Vec<u8>,
}

impl OldChat {
    /// The name that this conversation has in this network. None: there is nobody who can go on with it.
    pub fn group(&self, me: AccountId) -> GroupId {
        match (self.peer, self.owner) {
            (Some(p), _) => GroupId::dm(me, p),
            (None, Some(o)) => GroupId::channel(o, &nonce(&self.was)),
            (None, None) => GroupId(sha256(&[b"wire/nobody's/v1", &self.was])),
        }
    }
}
fn nonce(was: &[u8; 16]) -> [u8; 32] {
    sha256(&[b"wire/carried/v1", was])
}

fn chat(r: &rusqlite::Row<'_>) -> rusqlite::Result<(GroupId, OldChat)> {
    let c = OldChat {
        was: r.get(1)?,
        peer: r.get::<_, Option<_>>(2)?.map(AccountId),
        owner: r.get::<_, Option<_>>(3)?.map(AccountId),
        people: Vec::new(),
        name: r.get(4)?,
        description: r.get(5)?,
        image: r.get(6)?,
        born: r.get(7)?,
        inside: r.get(8)?,
    };
    Ok((GroupId(r.get(0)?), c))
}
fn message(r: &rusqlite::Row<'_>) -> rusqlite::Result<OldMessage> {
    let (account, device) = (AccountId(r.get(1)?), r.get(2)?);
    Ok(OldMessage { id: r.get(0)?, account, device, sent: r.get(3)?, gone: r.get(4)?, body: r.get(5)? })
}
const CHAT: &str = "SELECT grp, was, peer, owner, name, description, image, born, inside FROM old_chat";
const MESSAGE: &str = "SELECT id, account, device, sent, gone, body FROM old_message";

fn people(db: &Connection, was: &[u8; 16]) -> Res<Vec<AccountId>> {
    let mut q = db.prepare_cached("SELECT account FROM old_member WHERE was = ?1 ORDER BY account")?;
    let all = q.query_map([was], |r| r.get(0).map(AccountId))?.collect::<Result<_, _>>()?;
    Ok(all)
}

/// Whether somebody has a device in this network, as far as this one knows.
fn is_here(db: &Connection, a: AccountId) -> Res<bool> {
    let chain = extra::person(db, &a.0)?.unwrap_or_default();
    Ok(Devices::from_chain(a, &chain).is_ok_and(|d| !d.active.is_empty()))
}

/// What is said of a conversation the second time is newer: this browser had not heard yet of what had been done with it in the old network.
/// Whoever is not in it any more is not waited for, or the first one of its owner to come here would bring back somebody who was put out. Who
/// has come here already is a matter of this network. False: there is nothing of a list in it, as in a private chat.
fn heard_again(db: &Connection, c: &OldChat, id: [u8; 32]) -> Res<bool> {
    if c.peer.is_some() {
        return Ok(false);
    }
    db.execute("UPDATE old_chat SET inside = ?2 WHERE was = ?1", params![c.was, c.inside])?;
    let waited: Vec<[u8; 32]> = db
        .prepare_cached("SELECT account FROM old_member WHERE was = ?1 AND came = 0")?
        .query_map([c.was], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for a in waited.into_iter().filter(|a| !c.people.iter().any(|p| p.0 == *a)) {
        db.execute("DELETE FROM old_member WHERE was = ?1 AND account = ?2", params![c.was, a])?;
    }
    // It has another owner, so it goes on under another name. Not if this person has gone on with it already.
    let had: [u8; 32] = db.query_row("SELECT grp FROM old_chat WHERE was = ?1", [c.was], |r| r.get(0))?;
    if had != id && db::group(db, GroupId(had))?.is_none() {
        let owner = c.owner.map(|a| a.0);
        db.execute("UPDATE old_chat SET grp = ?2, owner = ?3 WHERE was = ?1", params![c.was, id, owner])?;
        db.execute("UPDATE old_message SET grp = ?2 WHERE grp = ?1", params![had, id])?;
    }
    Ok(true)
}

impl Engine {
    /// Keeps some of it. Asked again with the same, or with part of it, nothing is there twice. `mark` says how far it got.
    pub fn keep_old(
        &mut self,
        people: &[(AccountId, Address)],
        chats: &[OldChat],
        messages: &[([u8; 16], OldMessage)],
        mark: &str,
    ) -> Res<()> {
        let me = self.me().account;
        self.step(|db, _| {
            for (a, address) in people {
                db.execute("INSERT OR IGNORE INTO old_person VALUES(?1, ?2)", params![a.0, address])?;
            }
            for c in chats {
                let q = "INSERT OR IGNORE INTO old_chat VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
                let (peer, owner) = (c.peer.map(|a| a.0), c.owner.map(|a| a.0));
                let id = c.group(me).0;
                let row = params![c.was, id, peer, owner, c.name, c.description, c.image, c.born, c.inside];
                if db.execute(q, row)? == 0 && !heard_again(db, c, id)? {
                    continue;
                }
                for a in &c.people {
                    let q = "INSERT OR IGNORE INTO old_member(was, account) VALUES(?1, ?2)";
                    db.execute(q, params![c.was, a.0])?;
                }
            }
            for (was, m) in messages {
                let q =
                    "INSERT OR IGNORE INTO old_message SELECT ?1, grp, ?3, ?4, ?5, ?6, ?7 FROM old_chat WHERE was = ?2";
                db.execute(q, params![m.id, was, m.account.0, m.device, m.sent, m.gone, m.body])?;
            }
            db::set_meta(db, "old", mark.as_bytes())
        })
    }
    /// How far it got, in the words of whoever brings it. Empty if it never started.
    pub fn old_mark(&self) -> Res<String> {
        let mark = db::get_meta(self.db()?, "old")?.unwrap_or_default();
        Ok(String::from_utf8_lossy(&mark).into_owned())
    }
    /// The old conversations, each by the name that it has here. There can be several of the same two people.
    pub fn old_chats(&self) -> Res<Vec<(GroupId, OldChat)>> {
        let db = self.db()?;
        let mut q = db.prepare_cached(&format!("{CHAT} ORDER BY grp, born"))?;
        let mut all: Vec<(GroupId, OldChat)> = q.query_map([], chat)?.collect::<Result<_, _>>()?;
        for (_, c) in &mut all {
            c.people = people(db, &c.was)?;
        }
        Ok(all)
    }
    pub fn old_chat(&self, g: GroupId) -> Res<Option<OldChat>> {
        let db = self.db()?;
        let q = format!("{CHAT} WHERE grp = ?1 ORDER BY born LIMIT 1");
        let found = db.prepare_cached(&q)?.query_row([g.0], chat).optional()?;
        found.map(|(_, c)| Ok(OldChat { people: people(db, &c.was)?, ..c })).transpose()
    }
    /// The hours of the question are milliseconds, as in [`Engine::find`].
    pub fn old_messages(&self, g: GroupId, q: Query) -> Res<Vec<OldMessage>> {
        let ns = |ms: u64| ms.saturating_mul(1_000_000).min(i64::MAX as u64);
        let way = if q.newest_first { "DESC" } else { "ASC" };
        let sql = format!(
            "{MESSAGE} WHERE grp = ?1 AND sent > ?2 AND sent < ?3 ORDER BY sent {way}, id {way} LIMIT {}",
            q.limit.min(1 << 20)
        );
        let (from, until) = (q.after.map_or(0, ns), q.before.map_or(i64::MAX as u64, ns));
        let mut s = self.db()?.prepare_cached(&sql)?;
        let all = s.query_map(params![g.0, from, until], message)?.collect::<Result<_, _>>()?;
        Ok(all)
    }
    pub fn old_message(&self, id: &[u8; 32]) -> Res<Option<(GroupId, OldMessage)>> {
        let q = "SELECT id, account, device, sent, gone, body, grp FROM old_message WHERE id = ?1";
        let row = |r: &rusqlite::Row<'_>| Ok((GroupId(r.get(6)?), message(r)?));
        Ok(self.db()?.prepare_cached(q)?.query_row([id], row).optional()?)
    }
    /// The old network has been heard whole, or there is nobody there any more. Until then this browser may not know that somebody was put out of
    /// a group, and nobody is let into the groups that come from there.
    pub fn old_is_settled(&mut self) -> Res<()> {
        self.step(|db, _| db::set_meta(db, "old_settled", &[1]))
    }
    pub fn is_old_settled(&self) -> Res<bool> {
        Ok(db::get_meta(self.db()?, "old_settled")?.is_some())
    }
    /// How many messages there are, to compare with how many there were.
    pub fn old_count(&self) -> Res<u64> {
        Ok(self.db()?.query_row("SELECT count(*) FROM old_message", [], |r| r.get(0))?)
    }
    /// The address of somebody that this person knew, who perhaps is not in this network yet.
    pub fn old_address(&self, a: AccountId) -> Res<Option<Address>> {
        let q = "SELECT address FROM old_person WHERE account = ?1";
        Ok(self.db()?.query_row(q, [a.0], |r| r.get(0)).optional()?)
    }

    /// Goes on here with the groups that this person owned there: opens them, with their name, and lets in whoever was in
    /// them and is in this network already. The others are looked for, so it is asked again when one of them appears, and
    /// from time to time. Whoever came once is not brought back: they may have left. Two devices of the owner open the same
    /// group.
    /// True if there is still somebody who has not come. Before the old network is settled it does nothing.
    pub fn carry_groups(&mut self, now_ms: u64) -> Res<bool> {
        if !self.is_old_settled()? {
            return Ok(false);
        }
        let me = self.me().account;
        let mut waits = false;
        for (g, c) in self.old_chats()? {
            if c.peer.is_some() || c.owner != Some(me) || !c.inside || !c.people.iter().any(|a| *a != me) {
                continue;
            }
            let absent = self.step(|db, t| {
                match db::group(db, g)?.map(|r| r.state) {
                    None => {
                        // There, anybody who was in a group could let others in.
                        t.open(db, &GroupPolicy { members_invite: true, ..GroupPolicy::channel(me, nonce(&c.was)) })?;
                        want(db, g, &Intent::Add(me), 0)?;
                    }
                    Some(State::Active) => {}
                    // Coming in from another device of the owner, or already out: then it is not for this one.
                    Some(_) => return Ok(Vec::new()),
                }
                let (rules, inside) = (t.policy(db, g)?, t.members(db, g)?);
                let q = "SELECT account FROM old_member WHERE was = ?1 AND came = 0 AND account <> ?2";
                let mut q = db.prepare_cached(q)?;
                let waited: Vec<[u8; 32]> =
                    q.query_map(params![c.was, me.0], |r| r.get(0))?.collect::<Result<_, _>>()?;
                let mut absent = Vec::new();
                for a in waited.into_iter().map(AccountId) {
                    if inside.iter().any(|m| m.account == a) || rules.banned.0.contains(&a) {
                        let q = "UPDATE old_member SET came = 1 WHERE was = ?1 AND account = ?2";
                        db.execute(q, params![c.was, a.0])?;
                    } else if is_here(db, a)? {
                        want(db, g, &Intent::Add(a), 0)?;
                    } else {
                        absent.push(a);
                    }
                }
                Ok(absent)
            })?;
            waits |= !absent.is_empty();
            absent.into_iter().for_each(|a| self.look_up(a));
            let named = [&c.name, &c.description, &c.image].iter().any(|t| !t.is_empty());
            let state = db::group(self.db()?, g)?.map(|r| r.state);
            if named && matches!(state, Some(State::Active | State::Opening)) && self.profile(g)?.is_none() {
                self.set_profile(g, [&c.name, &c.description, &c.image], now_ms)?;
            }
        }
        Ok(waits)
    }
    /// Something changed in a private chat with somebody for whom an old group waits: perhaps they have just come. It is asked.
    pub fn perhaps_came(&mut self, g: GroupId) -> Res<()> {
        let me = self.me().account;
        let q = "SELECT account FROM old_member m JOIN old_chat c USING(was) WHERE m.came = 0 AND c.owner = ?1 AND c.inside";
        let awaited: Vec<[u8; 32]> =
            self.db()?.prepare_cached(q)?.query_map([me.0], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let other = awaited.into_iter().map(AccountId).find(|a| *a != me && GroupId::dm(me, *a) == g);
        if let Some(a) = other.filter(|a| !is_here(&self.db, *a).unwrap_or(true)) {
            self.look_up(a);
        }
        Ok(())
    }
    /// Whether the owner of an old group waits for this person, who has come.
    pub fn is_awaited(&self, a: AccountId) -> Res<bool> {
        if !is_here(self.db()?, a)? {
            return Ok(false);
        }
        let q = "SELECT EXISTS(SELECT 1 FROM old_member m JOIN old_chat c USING(was)
                   WHERE m.account = ?1 AND m.came = 0 AND c.owner = ?2 AND c.inside)";
        Ok(self.db()?.prepare_cached(q)?.query_row([a.0, self.me().account.0], |r| r.get(0))?)
    }
    fn db(&self) -> Res<&Connection> {
        crate::engine::clean(&self.db)
    }
}
