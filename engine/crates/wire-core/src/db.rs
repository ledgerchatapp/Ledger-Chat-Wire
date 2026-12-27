//! What a device keeps. The keys of the groups and the messages are in one SQLite database, and everything that a step
//! changes is written in one transaction: the program can die anywhere, and what it finds when it opens again is either
//! all of the step or none of it.

use crate::Res;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use wire_types::{DeviceId, GroupId, SignedStatement, Wire};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS grp(id BLOB PRIMARY KEY, state INTEGER NOT NULL, cursor INTEGER NOT NULL DEFAULT 0,
  counter INTEGER NOT NULL DEFAULT 0, policy BLOB, ticket BLOB) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS intent(n INTEGER PRIMARY KEY AUTOINCREMENT, grp BLOB NOT NULL, what BLOB NOT NULL,
  retry_at INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0, UNIQUE(grp, what));
CREATE TABLE IF NOT EXISTS pending(grp BLOB PRIMARY KEY, id BLOB NOT NULL, request BLOB NOT NULL, intent INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS message(grp BLOB NOT NULL, id BLOB NOT NULL, device BLOB NOT NULL, account BLOB NOT NULL,
  counter INTEGER NOT NULL, sent_at INTEGER NOT NULL, accepted_at INTEGER, seq INTEGER, kind INTEGER NOT NULL,
  body BLOB NOT NULL, PRIMARY KEY(grp, device, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS message_order ON message(grp, seq);
CREATE TABLE IF NOT EXISTS outbox(n INTEGER PRIMARY KEY AUTOINCREMENT, grp BLOB NOT NULL, id BLOB NOT NULL UNIQUE,
  content BLOB NOT NULL, sealed BLOB, epoch INTEGER);
CREATE INDEX IF NOT EXISTS outbox_order ON outbox(grp, n);
CREATE TABLE IF NOT EXISTS heard(grp BLOB NOT NULL, device BLOB NOT NULL, counter INTEGER NOT NULL, PRIMARY KEY(grp, device)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS trouble(n INTEGER PRIMARY KEY AUTOINCREMENT, grp BLOB NOT NULL, seq INTEGER NOT NULL, what TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gone(grp BLOB NOT NULL, device BLOB NOT NULL, PRIMARY KEY(grp, device)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS revoked(device BLOB PRIMARY KEY, statement BLOB NOT NULL) WITHOUT ROWID;
";

pub(crate) fn prepare(db: &mut Connection) -> Res<()> {
    db.execute_batch("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;")?;
    SqliteStorageProvider::<Cbor, _>::new(&mut *db).run_migrations().map_err(crate::mls)?;
    db.execute_batch(SCHEMA)?;
    Ok(())
}

/// How OpenMLS's own records are written.
#[derive(Default)]
pub(crate) struct Cbor;

#[derive(Debug)]
pub(crate) struct CborError(String);
impl std::fmt::Display for CborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CborError {}

impl Codec for Cbor {
    type Error = CborError;
    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, CborError> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).map_err(|e| CborError(e.to_string()))?;
        Ok(out)
    }
    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, CborError> {
        ciborium::from_reader(slice).map_err(|e| CborError(e.to_string()))
    }
}

/// What OpenMLS works with: its cryptography, and the same connection that everything else is written through.
pub(crate) struct Provider<'a> {
    crypto: &'a RustCrypto,
    storage: SqliteStorageProvider<Cbor, &'a Connection>,
}
impl<'a> Provider<'a> {
    pub fn new(crypto: &'a RustCrypto, db: &'a Connection) -> Self {
        Self { crypto, storage: SqliteStorageProvider::new(db) }
    }
}
impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<Cbor, &'a Connection>;
    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &RustCrypto {
        self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        self.crypto
    }
}

pub(crate) fn get_meta(db: &Connection, k: &str) -> Res<Option<Vec<u8>>> {
    Ok(db.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0)).optional()?)
}
pub(crate) fn set_meta(db: &Connection, k: &str, v: &[u8]) -> Res<()> {
    db.execute("INSERT INTO meta VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = ?2", params![k, v])?;
    Ok(())
}
pub(crate) fn drop_meta(db: &Connection, k: &str) -> Res<()> {
    db.execute("DELETE FROM meta WHERE k = ?1", [k])?;
    Ok(())
}

/// Where a device stands in a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Made here. The server does not have it yet.
    Opening = 1,
    Active = 2,
    /// It belongs to this person and this device is not in: it has to come in by itself.
    Wanted = 3,
    /// Its commit to come in is on the way.
    Joining = 4,
    Out = 5,
    /// The server took a commit that breaks the rules. The device stops here and says so.
    Halted = 6,
}
impl State {
    fn from(n: i64) -> Self {
        match n {
            1 => Self::Opening,
            2 => Self::Active,
            3 => Self::Wanted,
            4 => Self::Joining,
            6 => Self::Halted,
            _ => Self::Out,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub id: GroupId,
    pub state: State,
    pub cursor: u64,
    pub ticket: Option<Vec<u8>>,
}

pub(crate) fn group(db: &Connection, id: GroupId) -> Res<Option<Row>> {
    let q = "SELECT state, cursor, ticket FROM grp WHERE id = ?1";
    let row =
        |r: &rusqlite::Row<'_>| Ok(Row { id, state: State::from(r.get(0)?), cursor: r.get(1)?, ticket: r.get(2)? });
    Ok(db.query_row(q, [&id.0], row).optional()?)
}
pub(crate) fn groups_in(db: &Connection, state: State) -> Res<Vec<GroupId>> {
    let mut q = db.prepare_cached("SELECT id FROM grp WHERE state = ?1 ORDER BY id")?;
    let ids = q.query_map([state as i64], |r| r.get(0).map(GroupId))?.collect::<Result<_, _>>()?;
    Ok(ids)
}
pub(crate) fn put_group(db: &Connection, id: GroupId, state: State, cursor: u64) -> Res<()> {
    let q =
        "INSERT INTO grp(id, state, cursor) VALUES(?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET state = ?2, cursor = ?3";
    db.execute(q, params![id.0, state as i64, cursor])?;
    Ok(())
}
pub(crate) fn trouble(db: &Connection, id: GroupId, seq: u64, what: &str) -> Res<()> {
    db.execute("INSERT INTO trouble(grp, seq, what) VALUES(?1, ?2, ?3)", params![id.0, seq, what])?;
    Ok(())
}

pub(crate) struct Pending {
    pub id: [u8; 16],
    pub request: Vec<u8>,
    pub intent: Option<i64>,
}
pub(crate) fn pending(db: &Connection, g: GroupId) -> Res<Option<Pending>> {
    let q = "SELECT id, request, intent FROM pending WHERE grp = ?1";
    let row = |r: &rusqlite::Row<'_>| Ok(Pending { id: r.get(0)?, request: r.get(1)?, intent: r.get(2)? });
    Ok(db.query_row(q, [&g.0], row).optional()?)
}
pub(crate) fn put_pending(
    db: &Connection,
    g: GroupId,
    id: [u8; 16],
    request: &impl Wire,
    intent: Option<i64>,
) -> Res<()> {
    let q = "INSERT OR REPLACE INTO pending(grp, id, request, intent) VALUES(?1, ?2, ?3, ?4)";
    db.execute(q, params![g.0, id, request.to_bytes(), intent])?;
    Ok(())
}
pub(crate) fn drop_pending(db: &Connection, g: GroupId) -> Res<()> {
    db.execute("DELETE FROM pending WHERE grp = ?1", [&g.0])?;
    Ok(())
}

/// What accounts have said about devices that are no longer theirs.
pub(crate) fn revocations(db: &Connection) -> Res<BTreeMap<DeviceId, SignedStatement>> {
    let mut q = db.prepare_cached("SELECT statement FROM revoked")?;
    let all = q.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<Result<Vec<_>, _>>()?;
    let read = all.iter().filter_map(|b| SignedStatement::from_bytes(b).ok());
    Ok(read.map(|s| (s.statement.device, s)).collect())
}
pub(crate) fn revoke(db: &Connection, s: &SignedStatement) -> Res<()> {
    let q = "INSERT INTO revoked VALUES(?1, ?2) ON CONFLICT DO NOTHING";
    db.execute(q, params![s.statement.device.0, s.to_bytes()])?;
    Ok(())
}

/// Devices that left their account and were taken out of this group for it: they never come back to it. Only what the
/// group's own log says counts. What this device hears by other ways may come before the log does, and a commit that a
/// device made while it still could is good.
pub(crate) fn gone_from(db: &Connection, g: GroupId) -> Res<BTreeSet<DeviceId>> {
    let mut q = db.prepare_cached("SELECT device FROM gone WHERE grp = ?1")?;
    let all = q.query_map([&g.0], |r| r.get(0).map(DeviceId))?.collect::<Result<_, _>>()?;
    Ok(all)
}
pub(crate) fn gone(db: &Connection, g: GroupId, d: DeviceId) -> Res<()> {
    db.execute("INSERT INTO gone VALUES(?1, ?2) ON CONFLICT DO NOTHING", params![g.0, d.0])?;
    Ok(())
}

/// Opens again, to be closed with today's keys, what was closed before `epoch` and is still here. Right only when it is
/// certain that the server did not take it and will not: the log says so, or the server has.
pub(crate) fn unseal(db: &Connection, g: GroupId, epoch: u64) -> Res<()> {
    db.execute("UPDATE outbox SET sealed = NULL, epoch = NULL WHERE grp = ?1 AND epoch < ?2", params![g.0, epoch])?;
    Ok(())
}
