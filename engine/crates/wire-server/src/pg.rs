//! The database of production: PostgreSQL.

use crate::store::*;
use postgres::{Client, NoTls, Row, Transaction};
#[cfg(feature = "server")]
use std::time::Duration;
use wire_log::{Book, Change, MapNode, Nodes};
use wire_types::*;

const DAY_MS: u64 = 86_400_000;

impl From<postgres::Error> for StoreError {
    /// The code and nothing else: the text of an error can carry what was being written.
    fn from(e: postgres::Error) -> Self {
        Self(
            e.code()
                .map_or_else(|| "the connection to the database failed".into(), |c| format!("SQLSTATE {}", c.code())),
        )
    }
}
fn odd<E>(_: E) -> StoreError {
    StoreError("a row that cannot be read".into())
}
fn n(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}
fn u(r: &Row, i: usize) -> Stored<u64> {
    u64::try_from(r.try_get::<_, i64>(i)?).map_err(odd)
}
fn id(r: &Row, i: usize) -> Stored<[u8; 32]> {
    r.try_get::<_, &[u8]>(i)?.try_into().map_err(odd)
}

/// Opens a connection and leaves the tables ready. Several servers can start at once.
pub fn connect(url: &str) -> Stored<Client> {
    ready(Client::connect(url, NoTls)?)
}
fn ready(mut c: Client) -> Stored<Client> {
    let mut t = c.transaction()?;
    t.execute("SELECT pg_advisory_xact_lock(7739)", &[])?;
    t.batch_execute(include_str!("schema.sql"))?;
    t.commit()?;
    // Nobody keeps the others waiting: what takes longer is undone, and asked again.
    c.batch_execute(
        "SET lock_timeout = '5s'; SET statement_timeout = '15s'; SET idle_in_transaction_session_timeout = '30s'",
    )?;
    Ok(c)
}

/// Where the database of a server is, and who has signed the certificate that it must show.
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct Database {
    at: postgres::Config,
    tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
}
/// The authorities that every system knows, in the image of the server (infra/wire/Dockerfile).
#[cfg(feature = "server")]
const KNOWN: &str = "/etc/ssl/certs/ca-certificates.crt";
#[cfg(feature = "server")]
impl Database {
    /// With the certificate of an authority, or with `system` for the ones that every system knows, the connection is always
    /// encrypted, whatever the address says or leaves out, and only a database that shows its own name signed by one of them
    /// will do. Without it, the address has to say `sslmode=disable`: nobody ends up in the clear by forgetting something.
    pub fn new(url: &str, authority: Option<&str>) -> Result<Self, String> {
        use postgres::config::{Host, SslMode};
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        let mut at: postgres::Config = url.parse().map_err(|_| "the address of the database cannot be read")?;
        // A database that has moved to another machine does not say goodbye. Without this the one that listens would find
        // out two hours later, and until then nobody here would be told that something came for them.
        at.connect_timeout(Duration::from_secs(10))
            .tcp_user_timeout(Duration::from_secs(30))
            .keepalives_idle(Duration::from_secs(30))
            .keepalives_interval(Duration::from_secs(10))
            .keepalives_retries(3);
        if at
            .get_hosts()
            .iter()
            .any(|h| matches!(h, Host::Tcp(name) if name.to_ascii_lowercase().starts_with("pgbouncer")))
        {
            return Err(
                "that is the address of a pooler, where the notices between servers are lost: the direct one".into()
            );
        }
        let Some(authority) = authority else {
            return match at.get_ssl_mode() {
                SslMode::Disable => Ok(Self { at, tls: None }),
                _ => Err("without WIRE_DATABASE_CA the address of the database has to say sslmode=disable".into()),
            };
        };
        if at.get_ssl_mode() == SslMode::Disable {
            return Err("WIRE_DATABASE_CA is there, and the address of the database says sslmode=disable".into());
        }
        at.ssl_mode(SslMode::Require);
        let mut roots = rustls::RootCertStore::empty();
        if authority.trim() == "system" {
            let known = CertificateDer::pem_file_iter(KNOWN).map_err(|_| format!("there is no {KNOWN}"))?;
            roots.add_parsable_certificates(known.filter_map(Result::ok));
        } else {
            for c in CertificateDer::pem_slice_iter(authority.as_bytes()) {
                roots
                    .add(c.map_err(|_| "WIRE_DATABASE_CA is not a certificate")?)
                    .map_err(|_| "a certificate of no use")?;
            }
        }
        if roots.is_empty() {
            return Err("WIRE_DATABASE_CA has no certificate".into());
        }
        let how = rustls::ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "no TLS 1.3")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self { at, tls: Some(tokio_postgres_rustls::MakeRustlsConnect::new(how)) })
    }
    pub fn connect(&self) -> Stored<Client> {
        let c = match &self.tls {
            None => self.at.connect(NoTls),
            Some(tls) => self.at.connect(tls.clone()),
        };
        ready(c.map_err(|e| StoreError(why(&e)))?)
    }
    /// Whether one connection hears what another one says. Everything that arrives for somebody who is connected depends on it, and
    /// through a pooler it is lost without an error: messages would be kept, and nobody told. A pooler can have any name, so it is
    /// tried and not guessed.
    pub fn hears(&self) -> Stored<bool> {
        use fallible_iterator::FallibleIterator;
        let (mut one, mut other) = (self.connect()?, self.connect()?);
        // A word of its own: another server may be starting at the same time.
        let word: String = other.query_one("SELECT gen_random_uuid()::text", &[])?.try_get(0)?;
        one.batch_execute("LISTEN wire_hears")?;
        other.execute("SELECT pg_notify('wire_hears', $1)", &[&word])?;
        let mut all = one.notifications();
        let mut all = all.timeout_iter(Duration::from_secs(5));
        while let Some(n) = all.next()? {
            if n.payload() == word {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Why a connection could not be opened. Nothing has been written yet, so its text can be told, and the operator needs it: a name
/// that is not found, a certificate that is not the one, a wrong password. It never has the password.
#[cfg(feature = "server")]
fn why(e: &postgres::Error) -> String {
    let mut text = e.to_string();
    let mut next = std::error::Error::source(e);
    while let Some(e) = next {
        let more = e.to_string();
        if !text.contains(&more) {
            text = format!("{text}: {more}");
        }
        next = e.source();
    }
    text
}

/// Once a day at least: makes the days to come, and drops the ones that are over.
pub fn keep_days(c: &mut Client, now_ms: u64, keep: u64) -> Stored<()> {
    let today = now_ms / DAY_MS;
    let mut t = c.transaction()?;
    t.execute("SELECT pg_advisory_xact_lock(7739)", &[])?;
    for d in today.saturating_sub(1)..today + 4 {
        t.batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS entry_{d} PARTITION OF entry FOR VALUES FROM ({d}) TO ({})",
            d + 1
        ))?;
    }
    let q = "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'entry'::regclass";
    for r in t.query(q, &[])? {
        let name: &str = r.try_get(0)?;
        let old = name.strip_prefix("entry_").and_then(|d| d.parse::<u64>().ok()).filter(|d| d + keep < today);
        if let Some(d) = old {
            t.batch_execute(&format!("DROP TABLE entry_{d}"))?;
        }
    }
    t.commit()?;
    Ok(())
}

pub struct PgTx<'a>(pub Transaction<'a>);

fn entry(r: &Row) -> Stored<Entry> {
    let id = r.try_get::<_, &[u8]>(3)?.try_into().map_err(odd)?;
    let (is_commit, yours) = (r.try_get(2)?, r.try_get(5)?);
    Ok(Entry { seq: u(r, 0)?, accepted_at: u(r, 1)?, is_commit, yours, id, bytes: Blob(r.try_get(4)?) })
}
fn seat(r: &Row) -> Stored<Seat> {
    let until = r.try_get::<_, Option<i64>>(3)?.map(u64::try_from).transpose().map_err(odd)?;
    Ok(Seat { device: DeviceId(id(r, 0)?), account: AccountId(id(r, 1)?), from: u(r, 2)?, until })
}

fn group_row(group: GroupId, r: &Row) -> Stored<GroupRow> {
    let (epoch, roster_epoch, last_seq) = (u(r, 0)?, u(r, 1)?, u(r, 2)?);
    let (by_name, opened) = (r.try_get(3)?, r.try_get::<_, &[u8]>(4)?.try_into().map_err(odd)?);
    let (group_info, tree) = (r.try_get(5)?, r.try_get(6)?);
    let last = r.try_get::<_, &[u8]>(7)?.try_into().map_err(odd)?;
    let last_at = u(r, 8)?;
    Ok(GroupRow { id: group, epoch, roster_epoch, last_seq, last, last_at, by_name, opened, group_info, tree })
}

impl Nodes for PgTx<'_> {
    type Error = StoreError;
    fn runs(&mut self, which: &[(u8, u64)]) -> Stored<Vec<Hash>> {
        if which.is_empty() {
            return Ok(Vec::new());
        }
        let levels: Vec<i16> = which.iter().map(|w| w.0.into()).collect();
        let places: Vec<i64> = which.iter().map(|w| n(w.1)).collect();
        let q = "SELECT r.hash FROM unnest($1::smallint[], $2::bigint[]) WITH ORDINALITY w(level, at, n)
                 JOIN log_run r ON r.level = w.level AND r.at = w.at ORDER BY w.n";
        let all: Vec<Hash> = self.0.query(q, &[&levels, &places])?.iter().map(|r| id(r, 0)).collect::<Stored<_>>()?;
        if all.len() == which.len() {
            Ok(all)
        } else {
            Err(odd(()))
        }
    }
    fn put_run(&mut self, level: u8, at: u64, hash: Hash) -> Stored<()> {
        self.0.execute("INSERT INTO log_run VALUES($1, $2, $3)", &[&i16::from(level), &n(at), &&hash[..]])?;
        Ok(())
    }
    fn node(&mut self, hash: &Hash) -> Stored<MapNode> {
        let r = self.0.query_opt("SELECT node FROM log_node WHERE hash = $1", &[&&hash[..]])?.ok_or(()).map_err(odd)?;
        MapNode::from_bytes(r.try_get(0)?).map_err(odd)
    }
    fn put_node(&mut self, hash: Hash, node: &MapNode) -> Stored<()> {
        self.0.execute("INSERT INTO log_node VALUES($1, $2)", &[&&hash[..], &node.to_bytes()])?;
        Ok(())
    }
    fn drop_node(&mut self, hash: &Hash) -> Stored<()> {
        self.0.execute("DELETE FROM log_node WHERE hash = $1", &[&&hash[..]])?;
        Ok(())
    }
}

/// The key of the lock of the log. Always the last one that a transaction takes.
const LOG: i64 = 7_740;

impl Tx for PgTx<'_> {
    fn chain(&mut self, account: AccountId) -> Stored<Vec<SignedStatement>> {
        let rows =
            self.0.query("SELECT bytes FROM statement WHERE account = $1 ORDER BY number", &[&&account.0[..]])?;
        rows.iter().map(|r| SignedStatement::from_bytes(r.try_get(0)?).map_err(odd)).collect()
    }
    fn lock_chain(&mut self, account: AccountId) -> Stored<()> {
        let [a, b, c, d, e, f, g, h, ..] = account.0;
        let key = i64::from_be_bytes([a, b, c, d, e, f, g, h]);
        self.0.execute("SELECT pg_advisory_xact_lock($1)", &[&key])?;
        Ok(())
    }
    fn append_statement(&mut self, account: AccountId, s: &SignedStatement) -> Stored<()> {
        let st = &s.statement;
        let number = i32::try_from(st.number).map_err(odd)?;
        self.0.execute("INSERT INTO statement VALUES($1, $2, $3)", &[&&account.0[..], &number, &s.to_bytes()])?;
        let q = "INSERT INTO device(id, account, active) VALUES($1, $2, $3) ON CONFLICT(id) DO UPDATE SET active = $3";
        self.0.execute(q, &[&&st.device.0[..], &&account.0[..], &st.admit])?;
        Ok(())
    }
    fn account_of(&mut self, device: DeviceId) -> Stored<Option<AccountId>> {
        let r = self.0.query_opt("SELECT account FROM device WHERE id = $1 AND active", &[&&device.0[..]])?;
        r.map(|r| id(&r, 0).map(AccountId)).transpose()
    }
    fn log_has_begun(&mut self) -> Stored<bool> {
        Ok(self.0.query_one("SELECT era > 0 FROM account_log", &[])?.try_get(0)?)
    }
    fn lock_log(&mut self, to_write: bool) -> Stored<Book> {
        let q = if to_write { "SELECT pg_advisory_xact_lock($1)" } else { "SELECT pg_advisory_xact_lock_shared($1)" };
        self.0.execute(q, &[&LOG])?;
        // Asked apart: what this one sees is what there was when the lock was given, and not when it was asked for.
        let r = self.0.query_one("SELECT era, size, last FROM account_log", &[])?;
        let last = r.try_get::<_, Option<&[u8]>>(2)?.map(Record::from_bytes).transpose().map_err(odd)?;
        Ok(Book { era: u(&r, 0)?, size: u(&r, 1)?, last })
    }
    fn put_log(&mut self, book: &Book, about: Option<&Change>) -> Stored<()> {
        let last = book.last.as_ref().map(Wire::to_bytes);
        self.0
            .execute("UPDATE account_log SET era = $1, size = $2, last = $3", &[&n(book.era), &n(book.size), &last])?;
        if let (Some(c), Some(at)) = (about, book.size.checked_sub(1)) {
            let number = i32::try_from(c.number).map_err(odd)?;
            let q = "INSERT INTO log_entry VALUES($1, $2, $3, $4, $5)";
            self.0.execute(q, &[&n(at), &&c.account.0[..], &number, &&c.head[..], &last])?;
        }
        Ok(())
    }
    fn not_logged(&mut self, account: AccountId) -> Stored<Vec<Change>> {
        let q = "SELECT s.bytes FROM statement s WHERE s.account = $1
                 AND NOT EXISTS(SELECT 1 FROM log_entry e WHERE e.account = s.account AND e.number = s.number) ORDER BY s.number";
        let change = |r: &Row| {
            let s = SignedStatement::from_bytes(r.try_get(0)?).map_err(odd)?.statement;
            Ok(Change { account, number: s.number, head: s.hash() })
        };
        self.0.query(q, &[&&account.0[..]])?.iter().map(change).collect()
    }
    fn add_key_package(&mut self, device: DeviceId, bytes: &[u8], last_resort: bool) -> Stored<()> {
        if last_resort {
            self.0.execute("DELETE FROM key_package WHERE device = $1 AND last_resort", &[&&device.0[..]])?;
        }
        let q = "INSERT INTO key_package(hash, device, bytes, last_resort) VALUES(sha256($2), $1, $2, $3) ON CONFLICT DO NOTHING";
        self.0.execute(q, &[&&device.0[..], &bytes, &last_resort])?;
        Ok(())
    }
    fn keep_key_packages(&mut self, device: DeviceId, these: &[&[u8]]) -> Stored<()> {
        let q = "UPDATE key_package SET bytes = NULL WHERE device = $1 AND bytes IS NOT NULL AND NOT last_resort AND bytes <> ALL($2)";
        self.0.execute(q, &[&&device.0[..], &these])?;
        Ok(())
    }
    fn key_package_count(&mut self, device: DeviceId) -> Stored<u32> {
        let q = "SELECT count(*) FROM key_package WHERE device = $1 AND bytes IS NOT NULL AND NOT last_resort";
        u32::try_from(self.0.query_one(q, &[&&device.0[..]])?.try_get::<_, i64>(0)?).map_err(odd)
    }
    fn take_key_package(&mut self, device: DeviceId) -> Stored<Option<Vec<u8>>> {
        // Two people at once get two different ones: whoever finds a row taken goes on to the next.
        let q =
            "WITH k AS (SELECT hash, bytes FROM key_package WHERE device = $1 AND bytes IS NOT NULL AND NOT last_resort
                   ORDER BY n LIMIT 1 FOR UPDATE SKIP LOCKED)
                 UPDATE key_package p SET bytes = NULL FROM k WHERE p.hash = k.hash RETURNING k.bytes";
        if let Some(r) = self.0.query_opt(q, &[&&device.0[..]])? {
            return Ok(Some(r.try_get(0)?));
        }
        let r =
            self.0.query_opt("SELECT bytes FROM key_package WHERE device = $1 AND last_resort", &[&&device.0[..]])?;
        Ok(r.map(|r| r.try_get(0)).transpose()?)
    }
    fn lock_group(&mut self, group: GroupId) -> Stored<Option<GroupRow>> {
        let q = "SELECT epoch, roster_epoch, last_seq, by_name, opened, group_info, tree, last, last_at FROM grp WHERE id = $1 FOR UPDATE";
        self.0.query_opt(q, &[&&group.0[..]])?.map(|r| group_row(group, &r)).transpose()
    }
    fn lock_head(&mut self, group: GroupId) -> Stored<Option<GroupRow>> {
        let q = "SELECT epoch, roster_epoch, last_seq, by_name, opened, ''::bytea, ''::bytea, last, last_at FROM grp WHERE id = $1 FOR UPDATE";
        self.0.query_opt(q, &[&&group.0[..]])?.map(|r| group_row(group, &r)).transpose()
    }
    fn insert_group(&mut self, g: &GroupRow) -> Stored<bool> {
        let q = "INSERT INTO grp VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING";
        let v = [n(g.epoch), n(g.roster_epoch), n(g.last_seq)];
        let id = &g.id.0[..];
        let (opened, last) = (&g.opened[..], &g.last[..]);
        let row: [&(dyn postgres::types::ToSql + Sync); 10] =
            [&id, &v[0], &v[1], &v[2], &g.by_name, &opened, &g.group_info, &g.tree, &last, &n(g.last_at)];
        Ok(self.0.execute(q, &row)? == 1)
    }
    fn update_group(&mut self, g: &GroupRow) -> Stored<()> {
        let v = [n(g.epoch), n(g.roster_epoch), n(g.last_seq)];
        let q = "UPDATE grp SET epoch = $2, roster_epoch = $3, last_seq = $4, group_info = $5, tree = $6, last = $7, last_at = $8 WHERE id = $1";
        self.0.execute(q, &[&&g.id.0[..], &v[0], &v[1], &v[2], &g.group_info, &g.tree, &&g.last[..], &n(g.last_at)])?;
        Ok(())
    }
    fn count_entries(&mut self, g: &GroupRow) -> Stored<()> {
        let q = "UPDATE grp SET last_seq = $2, last = $3, last_at = $4 WHERE id = $1";
        self.0.execute(q, &[&&g.id.0[..], &n(g.last_seq), &&g.last[..], &n(g.last_at)])?;
        Ok(())
    }
    fn append(&mut self, group: GroupId, by: DeviceId, e: &Entry) -> Stored<()> {
        let day = i32::try_from(e.accepted_at / DAY_MS).map_err(odd)?;
        let q = "INSERT INTO entry VALUES($1, $2, $3, $4, $5, $6, $7, $8)";
        let id = &group.0[..];
        self.0
            .execute(q, &[&day, &id, &n(e.seq), &n(e.accepted_at), &e.is_commit, &&e.id[..], &&by.0[..], &e.bytes.0])?;
        Ok(())
    }
    fn find(&mut self, group: GroupId, by: DeviceId, mid: MessageId) -> Stored<Option<u64>> {
        let q = "SELECT seq FROM entry WHERE grp = $1 AND device = $2 AND id = $3";
        self.0.query_opt(q, &[&&group.0[..], &&by.0[..], &&mid[..]])?.map(|r| u(&r, 0)).transpose()
    }
    fn named(&mut self, group: GroupId, seq: u64) -> Stored<Option<MessageId>> {
        let r = if seq == 0 {
            self.0.query_opt("SELECT opened FROM grp WHERE id = $1", &[&&group.0[..]])?
        } else {
            self.0.query_opt("SELECT id FROM entry WHERE grp = $1 AND seq = $2", &[&&group.0[..], &n(seq)])?
        };
        r.map(|r| r.try_get::<_, &[u8]>(0)?.try_into().map_err(odd)).transpose()
    }
    fn common(&mut self, group: GroupId, places: &[Place]) -> Stored<Option<u64>> {
        let seqs: Vec<i64> = places.iter().map(|p| n(p.seq)).collect();
        let ids: Vec<&[u8]> = places.iter().map(|p| &p.id[..]).collect();
        let q = "SELECT max(p.seq) FROM unnest($2::bigint[], $3::bytea[]) p(seq, id)
                 WHERE EXISTS(SELECT 1 FROM entry e WHERE e.grp = $1 AND e.seq = p.seq AND e.id = p.id)
                    OR p.seq = 0 AND EXISTS(SELECT 1 FROM grp g WHERE g.id = $1 AND g.opened = p.id)";
        let last = self.0.query_one(q, &[&&group.0[..], &seqs, &ids])?.try_get::<_, Option<i64>>(0)?;
        last.map(u64::try_from).transpose().map_err(odd)
    }
    fn read(&mut self, group: GroupId, who: DeviceId, after: u64, until: u64, limit: usize) -> Stored<Vec<Entry>> {
        let q = "SELECT seq, accepted_at, is_commit, id, bytes, yours FROM (
                   SELECT *, sum(size) OVER (ORDER BY seq) - size AS before FROM (
                     SELECT seq, accepted_at, is_commit, id, bytes, device = $5 AS yours, length(bytes) AS size
                     FROM entry WHERE grp = $1 AND seq > $2 AND seq <= $3 ORDER BY seq LIMIT $4) e) t
                 WHERE before <= $6 ORDER BY seq";
        let most = MAX_ANSWER as i64;
        let rows = self.0.query(q, &[&&group.0[..], &n(after), &n(until), &(limit as i64), &&who.0[..], &most])?;
        rows.iter().map(entry).collect()
    }
    fn seat(&mut self, group: GroupId, device: DeviceId) -> Stored<Option<Seat>> {
        let q = "SELECT device, account, from_seq, until_seq FROM seat WHERE grp = $1 AND device = $2";
        self.0.query_opt(q, &[&&group.0[..], &&device.0[..]])?.map(|r| seat(&r)).transpose()
    }
    fn seats(&mut self, group: GroupId) -> Stored<Vec<Seat>> {
        let q = "SELECT device, account, from_seq, until_seq FROM seat WHERE grp = $1 ORDER BY device";
        self.0.query(q, &[&&group.0[..]])?.iter().map(seat).collect()
    }
    fn put_seat(&mut self, group: GroupId, s: &Seat) -> Stored<()> {
        let q = "INSERT INTO seat VALUES($1, $2, $3, $4, $5) ON CONFLICT(grp, device) DO UPDATE SET from_seq = $4, until_seq = $5";
        self.0.execute(q, &[&&group.0[..], &&s.device.0[..], &&s.account.0[..], &n(s.from), &s.until.map(n)])?;
        Ok(())
    }
    fn add_person(&mut self, group: GroupId, account: AccountId) -> Stored<()> {
        self.0
            .execute("INSERT INTO person VALUES($1, $2) ON CONFLICT DO NOTHING", &[&&account.0[..], &&group.0[..]])?;
        Ok(())
    }
    fn remove_person(&mut self, group: GroupId, account: AccountId) -> Stored<()> {
        self.0.execute("DELETE FROM person WHERE account = $1 AND grp = $2", &[&&account.0[..], &&group.0[..]])?;
        Ok(())
    }
    fn belongs(&mut self, account: AccountId, group: GroupId) -> Stored<bool> {
        let q = "SELECT 1 FROM person WHERE account = $1 AND grp = $2";
        Ok(self.0.query_opt(q, &[&&account.0[..], &&group.0[..]])?.is_some())
    }
    fn groups_of(&mut self, account: AccountId) -> Stored<Vec<(GroupHead, MessageId)>> {
        let q = "SELECT g.id, g.last_seq, g.last FROM person p JOIN grp g ON g.id = p.grp WHERE p.account = $1 ORDER BY g.id LIMIT $2";
        let rows = self.0.query(q, &[&&account.0[..], &(MAX_GROUPS as i64)])?;
        let group = |r: &Row| {
            let last = r.try_get::<_, &[u8]>(2)?.try_into().map_err(odd)?;
            Ok((GroupHead { group: GroupId(id(r, 0)?), last_seq: u(r, 1)? }, last))
        };
        rows.iter().map(group).collect()
    }
    fn gone_of(&mut self, account: AccountId) -> Stored<Vec<(GroupId, AccountId)>> {
        let q = "SELECT DISTINCT s.grp, s.account FROM person p JOIN seat s ON s.grp = p.grp JOIN device d ON d.id = s.device
                 WHERE p.account = $1 AND s.until_seq IS NULL AND NOT d.active ORDER BY s.grp, s.account";
        self.0.query(q, &[&&account.0[..]])?.iter().map(|r| Ok((GroupId(id(r, 0)?), AccountId(id(r, 1)?)))).collect()
    }
    fn add_welcome(&mut self, device: DeviceId, w: &NewWelcome<'_>, now_ms: u64) -> Stored<()> {
        let q = "WITH d AS (UPDATE device SET welcomes = greatest(welcomes + 1, $6) WHERE id = $1 RETURNING welcomes)
                 INSERT INTO welcome SELECT $1, d.welcomes, $2, $3, $4, $5 FROM d";
        self.0.execute(q, &[&&device.0[..], &&w.group.0[..], &n(w.seq), &w.welcome, &w.tree, &n(now_ms)])?;
        Ok(())
    }
    fn has_welcome(&mut self, device: DeviceId, group: GroupId) -> Stored<bool> {
        let q = "SELECT 1 FROM welcome WHERE device = $1 AND grp = $2 LIMIT 1";
        Ok(self.0.query_opt(q, &[&&device.0[..], &&group.0[..]])?.is_some())
    }
    fn welcomes(&mut self, device: DeviceId, after: u64, limit: usize) -> Stored<Vec<Welcome>> {
        self.0.execute("DELETE FROM welcome WHERE device = $1 AND number <= $2", &[&&device.0[..], &n(after)])?;
        let q = "SELECT number, grp, seq, bytes, tree FROM (
                   SELECT *, sum(size) OVER (ORDER BY number) AS so_far FROM (
                     SELECT *, length(bytes) + length(tree) AS size FROM welcome WHERE device = $1 ORDER BY number LIMIT $2) w) t
                 WHERE so_far <= $3 OR so_far = size ORDER BY number";
        let row = |r: &Row| {
            let (welcome, tree) = (Blob(r.try_get(3)?), Blob(r.try_get(4)?));
            Ok(Welcome { number: u(r, 0)?, group: GroupId(id(r, 1)?), seq: u(r, 2)?, welcome, tree })
        };
        self.0.query(q, &[&&device.0[..], &(limit as i64), &(MAX_ANSWER as i64)])?.iter().map(row).collect()
    }
}
