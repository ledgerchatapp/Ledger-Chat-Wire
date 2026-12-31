//! What a device does with the log of accounts (docs/protocol/WIRE_SPEC.md §12).
//!
//! The server says which devices an account has. Everything it says is signed by the account, so it cannot add one; but it can
//! keep to itself that one was taken out, or that there is another. With the key of the log, which comes with the app:
//!
//! 1. Nobody is let into a group before the log proves which devices they have, and only those are let in. If somebody comes in
//!    by another way, nothing more is written there until the log has been asked about them.
//! 2. What was proven once does not go back without being seen.
//! 3. Now and then a chat carries the last state of the log that its writer saw, where the server cannot read it. If two people
//!    were shown two logs, there are two signatures that cannot both be true.

use crate::db;
use crate::engine::{clean, write, Engine, News};
use crate::extra::{self, KIND_LOG};
use crate::group::Tools;
use crate::Res;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use wire_log::{compare, verify_since, Compared, Lie, Watch};
use wire_types::*;

/// A proof is good for letting somebody in during this time. Then it is asked for again.
const GOOD_FOR_MS: u64 = 60_000;
/// The state of the log goes to each group once a week, and to so many a day.
const TELL_AGAIN_MS: u64 = 7 * 86_400_000;
const TELL_A_DAY: u64 = 4;
/// The server may not be able to show at once that two states are of one log. In the end, not showing it says enough.
const ASK_AGAIN_MS: u64 = 3_600_000;
const ASK_TIMES: u32 = 24;
/// What did not hold is asked again after this, in case it was a fault.
const ASK_WHO_AGAIN_MS: u64 = 60_000;
/// An answer that was on its way for a day is asked for again, and not taken for a lie. Not for ever.
const LATE: u8 = 8;
/// These troubles are of no group.
const NOWHERE: GroupId = GroupId([0; 32]);

const SEEN: &str = "log/seen";
const TWO: &str = "log/two";

/// What this device knows of the log on this connection.
#[derive(Default)]
pub(crate) struct Accounts {
    watch: Option<Watch>,
    /// The devices that were proven, and when.
    proven: BTreeMap<AccountId, (BTreeSet<DeviceId>, u64)>,
    /// What the server said of them does not hold. Whoever was going to let them in leaves it for later.
    /// With the hour at which it is asked again.
    unproven: BTreeMap<AccountId, u64>,
    late: u8,
    said: BTreeSet<String>,
}
impl Accounts {
    pub fn connected(&mut self) {
        let watch = self.watch.take();
        *self = Self { watch, ..Self::default() };
    }
    /// How to ask for the devices of an account: with their proof, if there is a log.
    pub fn ask(&self, account: AccountId) -> Request {
        match &self.watch {
            Some(w) => Request::Prove(Question { account, seen: w.seen() }),
            None => Request::GetChain(account),
        }
    }
    pub fn ask_again_at(&self) -> Option<u64> {
        self.unproven.values().min().copied()
    }
    pub fn is_on(&self) -> bool {
        self.watch.is_some()
    }
}

/// What is needed to let somebody in.
pub(crate) enum MayAdd {
    Yes,
    AskFirst,
    /// They have no device, or it is not known which.
    NotNow,
}

/// The count and the hash of the last thing that the log proved of an account, and in which log.
fn proven_before(db: &Connection, a: AccountId) -> Res<Option<(u64, u32, Hash)>> {
    let q = "SELECT era, count, head FROM logged WHERE account = ?1";
    Ok(db.query_row(q, [&a.0], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?)
}

impl Engine {
    /// The key of the log of accounts. It comes with the app, and never from the server. From here on nothing that the server
    /// says of an account is believed without its proof. To be called each time that the engine is opened.
    pub fn trust_log(&mut self, key: [u8; 32]) -> Res<()> {
        let seen = db::get_meta(clean(&self.db)?, SEEN)?.and_then(|h| Head::from_bytes(&h).ok());
        let seen = seen.filter(|h| h.is_signed_by(&key));
        if seen.is_none() {
            // The first time, or with another key: then what was known is of another log.
            self.step(|db, _| {
                db.execute_batch("DELETE FROM logged; DELETE FROM overheard")?;
                db::drop_meta(db, SEEN)?;
                db::drop_meta(db, TWO)
            })?;
        }
        self.tools.log = Some(key);
        self.accounts.watch = Some(Watch::new(key, seen));
        Ok(())
    }
    /// The last state of the log that this device saw.
    pub fn log_seen(&self) -> Option<&Head> {
        self.accounts.watch.as_ref()?.seen.as_ref()
    }
    /// Two states of the log that the server signed and that cannot both be true, if this device has found them. Anybody who has
    /// the key of the log can check them.
    pub fn two_logs(&self) -> Res<Option<(Head, Head)>> {
        let both = db::get_meta(clean(&self.db)?, TWO)?.and_then(|b| List::<Head, 2>::from_bytes(&b).ok());
        Ok(both.and_then(|b| <[Head; 2]>::try_from(b.0).ok()).map(|[a, b]| (a, b)))
    }

    pub(crate) fn may_add(&mut self, a: AccountId, now_ms: u64) -> MayAdd {
        if !self.accounts.is_on() {
            return MayAdd::Yes;
        }
        if self.accounts.unproven.get(&a).is_some_and(|at| *at > now_ms) {
            return MayAdd::NotNow;
        }
        match self.accounts.proven.get(&a) {
            Some((_, at)) if now_ms.abs_diff(*at) > GOOD_FOR_MS => MayAdd::AskFirst,
            None => MayAdd::AskFirst,
            Some((devices, _)) if devices.is_empty() => {
                self.accounts.proven.remove(&a);
                MayAdd::NotNow
            }
            Some(_) => MayAdd::Yes,
        }
    }
    /// Of the keys that the server gives of an account, those of the devices that the log proves.
    pub(crate) fn only_proven(&mut self, a: AccountId, offered: &mut Vec<ClaimedKeyPackage>) {
        if self.accounts.is_on() {
            let (good, _) = self.accounts.proven.remove(&a).unwrap_or_default();
            offered.retain(|o| good.contains(&o.device));
        }
    }

    pub(crate) fn proven(&mut self, q: &Question, p: Proven, now_ms: u64) -> Res<()> {
        let a = q.account;
        let Some(mut watch) = self.accounts.watch.clone().filter(|w| w.seen() == q.seen) else {
            return Ok(()); // this device learnt more meanwhile, and asks again from there
        };
        let proof = match watch.check(a, &p, now_ms) {
            Ok(proof) => proof,
            Err(Lie::Old) if self.accounts.late < LATE => {
                self.accounts.late += 1;
                return Ok(());
            }
            Err(why) => return self.not_proven(a, &why.to_string(), now_ms),
        };
        let (era, count, head) = (p.head.era, proof.devices.count, proof.devices.head);
        let before = proven_before(clean(&self.db)?, a)?;
        let still_there = |n: u32, h: &Hash| {
            let at = p.chain.0.get((n as usize).wrapping_sub(1));
            n == 0 || at.is_some_and(|s| s.statement.hash() == *h)
        };
        if before.is_some_and(|(e, n, h)| e == era && !still_there(n, &h)) {
            // Each of the two proofs is good. Together they say that the server took something back, and only it could.
            return self.not_proven(a, "the server took back something that an account had said", now_ms);
        }
        self.step(|db, t| {
            db::set_meta(db, SEEN, &p.head.to_bytes())?;
            let q = "INSERT OR REPLACE INTO logged VALUES(?1, ?2, ?3, ?4)";
            db.execute(q, params![a.0, era, count, head])?;
            if proof.began_again {
                db::trouble(db, NOWHERE, 0, "the server began its log of accounts again")?;
                t.news.push(News::Log);
            }
            Ok(())
        })?;
        self.accounts.watch = Some(watch);
        self.accounts.unproven.remove(&a);
        self.accounts.late = 0;
        // What this device knew and the server has lost with a copy: it is signed, so anybody can tell it.
        let known = extra::person(clean(&self.db)?, &a.0)?.unwrap_or_default();
        let goes_on = known.iter().zip(&p.chain.0).all(|(k, g)| k.statement == g.statement);
        let lost = known.get(p.chain.0.len()..).filter(|l| goes_on && !l.is_empty());
        let more = lost.and_then(|l| Devices::from_chain(a, &known).ok().map(|d| (l, d)));
        let (devices, chain) = match more {
            Some((lost, devices)) => {
                // The last of the list is the first to go.
                self.ask.retell.extend(lost.iter().rev().cloned());
                (devices, &known)
            }
            None => (proof.devices, &p.chain.0),
        };
        self.accounts.proven.insert(a, (devices.active.into_iter().collect(), now_ms));
        self.chain_of(a, chain)?;
        // The last thing. If the program dies before, who is out has not been written down yet, and it has to be asked again.
        self.step(|db, _| Ok(db.execute("DELETE FROM unsure WHERE account = ?1", [&a.0]).map(drop)?))
    }
    /// Whoever came into a group and has not been looked up yet, unless the server has just said something of them that does not
    /// hold.
    pub(crate) fn look_them_up(&mut self, now_ms: u64) -> Res<()> {
        if !self.accounts.is_on() {
            return Ok(());
        }
        self.accounts.unproven.retain(|_, at| *at > now_ms);
        let who: Vec<AccountId> = {
            let mut q = clean(&self.db)?.prepare_cached("SELECT DISTINCT account FROM unsure")?;
            let all = q.query_map([], |r| r.get(0).map(AccountId))?.collect::<Result<_, _>>()?;
            all
        };
        for a in who.into_iter().filter(|a| !self.accounts.unproven.contains_key(a)) {
            if !self.ask.chains.contains_key(&a) {
                self.ask.chain(a);
            }
        }
        Ok(())
    }
    /// What the server said of this account is not used, and the person is told.
    pub(crate) fn not_proven(&mut self, a: AccountId, why: &str, now_ms: u64) -> Res<()> {
        self.accounts.unproven.insert(a, now_ms + ASK_WHO_AGAIN_MS);
        self.accounts.proven.remove(&a);
        self.forget_question(&a);
        self.complain(why)
    }
    /// Once on each connection.
    fn complain(&mut self, why: &str) -> Res<()> {
        if !self.accounts.said.insert(why.to_owned()) {
            return Ok(());
        }
        self.step(|db, t| {
            t.news.push(News::Log);
            db::trouble(db, NOWHERE, 0, why)
        })
    }

    // ---- What other people saw --------------------------------------------------------------------------------------

    /// Holds what others saw against what this device saw. What cannot be told here has to be asked.
    pub(crate) fn hold(&mut self, now_ms: u64) -> Res<Option<Request>> {
        let Some(mine) = self.log_seen().cloned() else { return Ok(None) };
        let q = "SELECT account, head FROM overheard WHERE at <= ?1 ORDER BY at LIMIT 1";
        loop {
            let row = |r: &rusqlite::Row<'_>| Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, Vec<u8>>(1)?));
            let Some((who, head)) = clean(&self.db)?.query_row(q, [now_ms], row).optional()? else { return Ok(None) };
            let Ok(theirs) = Head::from_bytes(&head) else {
                self.step(|db, _| held(db, &who))?;
                continue;
            };
            match compare(&mine, &theirs) {
                Compared::Ask(span) => return Ok(Some(Request::LogPath(span))),
                Compared::One => self.step(|db, _| held(db, &who))?,
                Compared::Two => self.two(&mine, &theirs, &who)?,
            }
        }
    }
    /// The server shows, or not, that one state goes on from another.
    pub(crate) fn path(&mut self, asked: &Span, path: Option<&[Hash]>, now_ms: u64) -> Res<()> {
        let Some(mine) = self.log_seen().cloned() else { return Ok(()) };
        let all: Vec<([u8; 32], Vec<u8>)> = {
            let mut q = clean(&self.db)?.prepare_cached("SELECT account, head FROM overheard")?;
            let all = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            all
        };
        for (who, head) in all {
            let Ok(theirs) = Head::from_bytes(&head) else { continue };
            if compare(&mine, &theirs) != Compared::Ask(asked.clone()) {
                continue;
            }
            let (short, long) = if mine.size < theirs.size { (&mine, &theirs) } else { (&theirs, &mine) };
            match path {
                Some(p) if verify_since(short.size, &short.root, long.size, &long.root, p) => {
                    self.step(|db, _| held(db, &who))?;
                }
                // It signed both, and what it shows does not lead from one to the other.
                Some(_) => self.two(&mine, &theirs, &who)?,
                None => {
                    let q = "UPDATE overheard SET tries = tries + 1, at = ?2 WHERE account = ?1 RETURNING tries";
                    let at = now_ms + ASK_AGAIN_MS;
                    let tries: u32 = self.step(|db, _| Ok(db.query_row(q, params![who, at], |r| r.get(0))?))?;
                    if tries >= ASK_TIMES {
                        self.step(|db, _| held(db, &who))?;
                        self.complain("the server does not show that its log of accounts is one")?;
                    }
                }
            }
        }
        Ok(())
    }
    fn two(&mut self, mine: &Head, theirs: &Head, who: &[u8; 32]) -> Res<()> {
        let both = List::<Head, 2>(vec![mine.clone(), theirs.clone()]).to_bytes();
        self.step(|db, _| {
            held(db, who)?;
            // The first two that were found are enough, and are not written over.
            if db::get_meta(db, TWO)?.is_none() {
                db::set_meta(db, TWO, &both)?;
            }
            Ok(())
        })?;
        self.complain("the server keeps two logs of accounts")
    }
}

fn held(db: &Connection, who: &[u8; 32]) -> Res<()> {
    db.execute("DELETE FROM overheard WHERE account = ?1", [who])?;
    Ok(())
}

/// What somebody in a chat says that they saw. Only what the server signed is kept, and only the last from each person: nobody
/// can make this up, nor fill this device with it.
pub(crate) fn overhear(db: &Connection, key: Option<[u8; 32]>, who: AccountId, body: &[u8]) -> Res<()> {
    let Some(key) = key else { return Ok(()) };
    if Head::from_bytes(body).is_ok_and(|h| h.is_signed_by(&key)) {
        let q = "INSERT INTO overheard(account, head) VALUES(?1, ?2) ON CONFLICT DO UPDATE SET head = ?2";
        db.execute(q, params![who.0, body])?;
    }
    Ok(())
}

/// Behind a message of the person, and never by itself: it says nothing to the server that the message does not say.
pub(crate) fn tell(db: &Connection, t: &mut Tools, group: GroupId, now_ms: u64) -> Res<()> {
    if t.log.is_none() {
        return Ok(());
    }
    let Some(seen) = db::get_meta(db, SEEN)? else { return Ok(()) };
    let number = |k: &str| -> Res<Option<u64>> { Ok(db::get_meta(db, k)?.and_then(|n| u64::from_bytes(&n).ok())) };
    let to_this = format!("log/told/{}", hex(&group.0));
    if number(&to_this)?.is_some_and(|at| now_ms.abs_diff(at) < TELL_AGAIN_MS) {
        return Ok(());
    }
    let (day, today) = (now_ms / 86_400_000, "log/today");
    // The day and how many: one number for both.
    let many = number(today)?.filter(|n| n / 100 == day).map_or(0, |n| n % 100);
    if many >= TELL_A_DAY {
        return Ok(());
    }
    db::set_meta(db, today, &(day * 100 + many + 1).to_bytes())?;
    db::set_meta(db, &to_this, &now_ms.to_bytes())?;
    write(db, t, group, KIND_LOG, &seen, now_ms).map(|_| ())
}
