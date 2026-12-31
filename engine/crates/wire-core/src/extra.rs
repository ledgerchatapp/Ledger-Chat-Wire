//! What devices say to each other inside a group and the person does not see as a message: how the group is called, and
//! the settings that the devices of one person share.
//!
//! The server cannot read any of it, and whoever comes in later cannot read what was said before. So somebody who is
//! already inside says it again for them.

use crate::db;
use crate::Res;
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, OptionalExtension};
use wire_policy::{GroupPolicy, Kind};
use wire_types::{sign, verify, wire_struct, Blob, GroupId, List, SignedStatement, Wire, MAX_CHAIN};

/// The app does not see messages of this kind or above.
pub const KIND_HIDDEN: u16 = 0xFF00;
pub(crate) const KIND_PROFILE: u16 = 0xFFFD;
pub(crate) const KIND_SETTINGS: u16 = 0xFFFC;
/// The last state of the log of accounts that its writer saw.
pub(crate) const KIND_LOG: u16 = 0xFFFB;
const DAY_MS: u64 = 86_400_000;
/// Settings in one message.
const MANY: usize = 256;

wire_struct! {
    /// How a group is called, signed by the device of the admin that said it: whoever repeats it cannot change it.
    pub struct Profile {
        pub name: Blob<400>,
        pub description: Blob<4000>,
        pub image: Blob<4000>,
        /// Milliseconds since 1970. The last one is good.
        pub stamp: u64,
        pub by: SignedStatement,
        pub signature: [u8; 64],
    }
    pub struct Setting {
        pub name: Blob<200>,
        /// Empty if it was taken away.
        pub value: Blob<4000>,
        pub stamp: u64,
    }
    pub struct Settings {
        /// All that a device has, for one that just came in.
        pub whole: bool,
        pub all: List<Setting, MANY>,
    }
}

impl Profile {
    fn body(&self, group: GroupId) -> Vec<u8> {
        [
            group.to_bytes(),
            self.name.to_bytes(),
            self.description.to_bytes(),
            self.image.to_bytes(),
            self.stamp.to_bytes(),
        ]
        .concat()
    }
    pub fn new(key: &SigningKey, by: SignedStatement, group: GroupId, texts: [&str; 3], stamp: u64) -> Self {
        let [name, description, image] = texts.map(|t| t.as_bytes().to_vec());
        let mut p = Self {
            name: Blob(name),
            description: Blob(description),
            image: Blob(image),
            stamp,
            by,
            signature: [0; 64],
        };
        p.signature = sign(key, "profile", &p.body(group));
        p
    }
    fn is_good(&self, group: GroupId, policy: &GroupPolicy) -> bool {
        self.by.statement.admit
            && policy.is_admin(&self.by.account())
            && self.by.verify().is_ok()
            && verify(&self.by.statement.device.0, "profile", &self.body(group), &self.signature)
    }
}

pub(crate) fn profile(db: &Connection, g: GroupId) -> Res<Option<Profile>> {
    let p: Option<Vec<u8>> =
        db.query_row("SELECT body FROM profile WHERE grp = ?1", [&g.0], |r| r.get(0)).optional()?;
    Ok(p.and_then(|p| Profile::from_bytes(&p).ok()))
}
/// True if it is new here.
pub(crate) fn take_profile(db: &Connection, g: GroupId, policy: &GroupPolicy, body: &[u8], now: u64) -> Res<bool> {
    let Ok(p) = Profile::from_bytes(body) else { return Ok(false) };
    if policy.kind != Kind::Channel || p.stamp > now.saturating_add(DAY_MS) || !p.is_good(g, policy) {
        return Ok(false);
    }
    let known = profile(db, g)?.map(|k| (k.stamp, k.signature));
    if known.is_some_and(|k| k.0 <= p.stamp) || known.is_none() {
        // Somebody said it already: nobody else has to.
        db.execute("DELETE FROM owed WHERE grp = ?1", [&g.0])?;
    }
    if known.is_some_and(|k| k >= (p.stamp, p.signature)) {
        return Ok(false);
    }
    db.execute("INSERT OR REPLACE INTO profile VALUES(?1, ?2)", params![g.0, body])?;
    Ok(true)
}

pub(crate) fn setting(db: &Connection, name: &str) -> Res<Option<Vec<u8>>> {
    let q = "SELECT value FROM setting WHERE name = ?1 AND length(value) > 0";
    Ok(db.query_row(q, [name.as_bytes()], |r| r.get(0)).optional()?)
}
pub(crate) fn settings(db: &Connection, start: &str) -> Res<Vec<(String, Vec<u8>)>> {
    let q =
        "SELECT name, value FROM setting WHERE substr(name, 1, length(?1)) = ?1 AND length(value) > 0 ORDER BY name";
    let mut q = db.prepare_cached(q)?;
    let row = |r: &rusqlite::Row<'_>| Ok((String::from_utf8_lossy(&r.get::<_, Vec<u8>>(0)?).into_owned(), r.get(1)?));
    let all = q.query_map([start.as_bytes()], row)?.collect::<Result<_, _>>()?;
    Ok(all)
}
/// The last word on each one is good. On a tie, the larger value, so that all the devices end up with the same.
pub(crate) fn keep_setting(db: &Connection, s: &Setting) -> Res<bool> {
    let q = "INSERT INTO setting VALUES(?1, ?2, ?3) ON CONFLICT(name) DO UPDATE SET value = ?2, stamp = ?3
             WHERE stamp < ?3 OR stamp = ?3 AND value < ?2";
    Ok(db.execute(q, params![s.name.0, s.value.0, s.stamp])? == 1)
}
pub(crate) fn take_settings(db: &Connection, g: GroupId, body: &[u8], now: u64) -> Res<bool> {
    let Ok(s) = Settings::from_bytes(body) else { return Ok(false) };
    if s.whole {
        db.execute("DELETE FROM owed WHERE grp = ?1", [&g.0])?;
    }
    let mut new = false;
    for s in s.all.0.iter().filter(|s| s.stamp <= now.saturating_add(DAY_MS)) {
        new |= keep_setting(db, s)?;
    }
    Ok(new)
}
/// Everything, in as many messages as it takes.
pub(crate) fn all_settings(db: &Connection) -> Res<Vec<Settings>> {
    let mut q = db.prepare_cached("SELECT name, value, stamp FROM setting ORDER BY name")?;
    let row = |r: &rusqlite::Row<'_>| Ok(Setting { name: Blob(r.get(0)?), value: Blob(r.get(1)?), stamp: r.get(2)? });
    let all: Vec<Setting> = q.query_map([], row)?.collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    let mut some: Vec<Setting> = Vec::new();
    let mut size = 0;
    for s in all {
        size += s.name.0.len() + s.value.0.len() + 16;
        if some.len() == MANY || size > 200_000 {
            out.push(std::mem::take(&mut some));
            size = 0;
        }
        some.push(s);
    }
    out.push(some);
    Ok(out.into_iter().filter(|s| !s.is_empty()).map(|s| Settings { whole: true, all: List(s) }).collect())
}

/// Somebody came in who cannot read what was said before. If nobody says it by then, this device does.
pub(crate) fn owe(db: &Connection, g: GroupId, at: u64) -> Res<()> {
    let q = "INSERT INTO owed VALUES(?1, ?2) ON CONFLICT(grp) DO UPDATE SET at = min(at, ?2)";
    db.execute(q, params![g.0, at])?;
    Ok(())
}
pub(crate) fn owed(db: &Connection, now: u64) -> Res<Option<GroupId>> {
    let q =
        "SELECT o.grp FROM owed o JOIN grp g ON g.id = o.grp WHERE o.at <= ?1 AND g.state = 2 ORDER BY o.at LIMIT 1";
    Ok(db.query_row(q, [now], |r| r.get(0).map(GroupId)).optional()?)
}

/// What is known of an account, from the statements that it signed.
pub(crate) fn person(db: &Connection, a: &[u8; 32]) -> Res<Option<Vec<SignedStatement>>> {
    let chain = db::get_meta(db, &person_key(a))?;
    Ok(chain.and_then(|c| List::<SignedStatement, MAX_CHAIN>::from_bytes(&c).ok()).map(|c| c.0))
}
pub(crate) fn keep_person(db: &Connection, a: &[u8; 32], chain: &[SignedStatement]) -> Res<()> {
    let bytes = List::<_, MAX_CHAIN>(chain.to_vec()).to_bytes();
    db::set_meta(db, &person_key(a), &bytes)
}
fn person_key(a: &[u8; 32]) -> String {
    format!("person/{}", a.iter().map(|b| format!("{b:02x}")).collect::<String>())
}
