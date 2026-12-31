//! A database in memory, for the simulator and the tests.

use crate::store::*;
use std::collections::{BTreeMap, BTreeSet};
use wire_log::{Book, Change, MapNode, Memory, Missing, Nodes};
use wire_types::*;

type OneUse = Vec<Vec<u8>>;
type LastResort = Option<Vec<u8>>;

#[derive(Clone, Default)]
pub struct MemDb {
    chains: BTreeMap<AccountId, Vec<SignedStatement>>,
    devices: BTreeMap<DeviceId, (AccountId, bool)>,
    key_packages: BTreeMap<DeviceId, (OneUse, LastResort)>,
    seen_key_packages: BTreeSet<Vec<u8>>,
    groups: BTreeMap<GroupId, GroupRow>,
    log: BTreeMap<(GroupId, u64), (DeviceId, Entry)>,
    ids: BTreeMap<(GroupId, DeviceId, MessageId), u64>,
    seats: BTreeMap<(GroupId, DeviceId), Seat>,
    people: BTreeSet<(AccountId, GroupId)>,
    welcomes: BTreeMap<(DeviceId, u64), Welcome>,
    welcome_number: u64,
    book: Option<Book>,
    pieces: Memory,
    records: Vec<(Record, Change)>,
}

impl From<Missing> for StoreError {
    fn from(_: Missing) -> Self {
        Self("a piece of the log of accounts is not there".into())
    }
}
impl Nodes for MemDb {
    type Error = StoreError;
    fn runs(&mut self, which: &[(u8, u64)]) -> Stored<Vec<Hash>> {
        Ok(self.pieces.runs(which)?)
    }
    fn put_run(&mut self, level: u8, at: u64, hash: Hash) -> Stored<()> {
        Ok(self.pieces.put_run(level, at, hash)?)
    }
    fn node(&mut self, hash: &Hash) -> Stored<MapNode> {
        Ok(self.pieces.node(hash)?)
    }
    fn put_node(&mut self, hash: Hash, node: &MapNode) -> Stored<()> {
        Ok(self.pieces.put_node(hash, node)?)
    }
    fn drop_node(&mut self, hash: &Hash) -> Stored<()> {
        Ok(self.pieces.drop_node(hash)?)
    }
}

impl MemDb {
    /// What the server took, in order, and who sent it. For whoever checks a simulation.
    pub fn log_of(&self, group: GroupId) -> Vec<(DeviceId, Entry)> {
        self.log.range((group, 0)..=(group, u64::MAX)).map(|(_, v)| v.clone()).collect()
    }
    /// What the operator does with a database put back from a copy: infra/wire/after-restore.sql.
    pub fn after_restore(&mut self) {
        self.key_packages.values_mut().for_each(|k| k.0.clear());
        (self.book, self.pieces, self.records) = (None, Memory::default(), Vec::new());
    }
    /// The log of accounts, whole, with what each entry is about: what an auditor reads.
    pub fn records(&self) -> &[(Record, Change)] {
        &self.records
    }
    /// For whoever tries a server that lies: it serves a device that its account has taken out.
    pub fn let_back_in(&mut self, device: DeviceId) {
        if let Some(d) = self.devices.get_mut(&device) {
            d.1 = true;
        }
    }
    /// The same: it forgets the end of what an account has said, and nothing else.
    pub fn hide_statements(&mut self, account: AccountId, from: usize) {
        if let Some(c) = self.chains.get_mut(&account) {
            c.truncate(from);
        }
    }
    pub fn group_ids(&self) -> Vec<GroupId> {
        self.groups.keys().copied().collect()
    }
}

impl Tx for MemDb {
    fn chain(&mut self, account: AccountId) -> Stored<Vec<SignedStatement>> {
        Ok(self.chains.get(&account).cloned().unwrap_or_default())
    }
    fn lock_chain(&mut self, _: AccountId) -> Stored<()> {
        Ok(())
    }
    fn append_statement(&mut self, account: AccountId, s: &SignedStatement) -> Stored<()> {
        self.chains.entry(account).or_default().push(s.clone());
        self.devices.insert(s.statement.device, (account, s.statement.admit));
        Ok(())
    }
    fn account_of(&mut self, device: DeviceId) -> Stored<Option<AccountId>> {
        Ok(self.devices.get(&device).filter(|d| d.1).map(|d| d.0))
    }
    fn log_has_begun(&mut self) -> Stored<bool> {
        Ok(self.book.is_some())
    }
    fn lock_log(&mut self, _: bool) -> Stored<Book> {
        Ok(self.book.clone().unwrap_or(Book::begin(0)))
    }
    fn put_log(&mut self, book: &Book, about: Option<&Change>) -> Stored<()> {
        if let (Some(c), Some(r)) = (about, &book.last) {
            self.records.push((r.clone(), *c));
        }
        self.book = Some(book.clone());
        Ok(())
    }
    fn not_logged(&mut self, account: AccountId) -> Stored<Vec<Change>> {
        let chain = self.chains.get(&account).map(Vec::as_slice).unwrap_or_default();
        let said = chain.iter().map(|s| Change { account, number: s.statement.number, head: s.statement.hash() });
        let there: BTreeSet<u32> = self.records.iter().filter(|r| r.1.account == account).map(|r| r.1.number).collect();
        Ok(said.filter(|c| !there.contains(&c.number)).collect())
    }
    fn add_key_package(&mut self, device: DeviceId, bytes: &[u8], last_resort: bool) -> Stored<()> {
        let k = self.key_packages.entry(device).or_default();
        if last_resort {
            k.1 = Some(bytes.to_vec());
        } else if self.seen_key_packages.insert(bytes.to_vec()) {
            k.0.push(bytes.to_vec());
        }
        Ok(())
    }
    fn keep_key_packages(&mut self, device: DeviceId, these: &[&[u8]]) -> Stored<()> {
        self.key_packages.entry(device).or_default().0.retain(|k| these.contains(&k.as_slice()));
        Ok(())
    }
    fn key_package_count(&mut self, device: DeviceId) -> Stored<u32> {
        Ok(self.key_packages.get(&device).map_or(0, |k| k.0.len() as u32))
    }
    fn take_key_package(&mut self, device: DeviceId) -> Stored<Option<Vec<u8>>> {
        Ok(self
            .key_packages
            .get_mut(&device)
            .and_then(|k| if k.0.is_empty() { k.1.clone() } else { Some(k.0.remove(0)) }))
    }
    fn lock_group(&mut self, id: GroupId) -> Stored<Option<GroupRow>> {
        Ok(self.groups.get(&id).cloned())
    }
    fn lock_head(&mut self, id: GroupId) -> Stored<Option<GroupRow>> {
        Ok(self.groups.get(&id).map(|g| GroupRow { group_info: Vec::new(), tree: Vec::new(), ..g.clone() }))
    }
    fn insert_group(&mut self, row: &GroupRow) -> Stored<bool> {
        if self.groups.contains_key(&row.id) {
            return Ok(false);
        }
        self.groups.insert(row.id, row.clone());
        Ok(true)
    }
    fn update_group(&mut self, row: &GroupRow) -> Stored<()> {
        self.groups.insert(row.id, row.clone());
        Ok(())
    }
    fn count_entries(&mut self, row: &GroupRow) -> Stored<()> {
        if let Some(g) = self.groups.get_mut(&row.id) {
            (g.last_seq, g.last, g.last_at) = (row.last_seq, row.last, row.last_at);
        }
        Ok(())
    }
    fn append(&mut self, group: GroupId, by: DeviceId, entry: &Entry) -> Stored<()> {
        self.ids.insert((group, by, entry.id), entry.seq);
        self.log.insert((group, entry.seq), (by, entry.clone()));
        Ok(())
    }
    fn find(&mut self, group: GroupId, by: DeviceId, id: MessageId) -> Stored<Option<u64>> {
        Ok(self.ids.get(&(group, by, id)).copied())
    }
    fn read(&mut self, group: GroupId, who: DeviceId, after: u64, until: u64, limit: usize) -> Stored<Vec<Entry>> {
        if after >= until {
            return Ok(Vec::new());
        }
        let some = self.log.range((group, after + 1)..=(group, until)).take(limit);
        Ok(some.map(|(_, (by, e))| Entry { yours: *by == who, ..e.clone() }).collect())
    }
    fn seat(&mut self, group: GroupId, device: DeviceId) -> Stored<Option<Seat>> {
        Ok(self.seats.get(&(group, device)).copied())
    }
    fn seats(&mut self, group: GroupId) -> Stored<Vec<Seat>> {
        let all = (group, DeviceId([0; 32]))..=(group, DeviceId([255; 32]));
        Ok(self.seats.range(all).map(|(_, s)| *s).collect())
    }
    fn put_seat(&mut self, group: GroupId, seat: &Seat) -> Stored<()> {
        self.seats.insert((group, seat.device), *seat);
        Ok(())
    }
    fn add_person(&mut self, group: GroupId, account: AccountId) -> Stored<()> {
        self.people.insert((account, group));
        Ok(())
    }
    fn remove_person(&mut self, group: GroupId, account: AccountId) -> Stored<()> {
        self.people.remove(&(account, group));
        Ok(())
    }
    fn belongs(&mut self, account: AccountId, group: GroupId) -> Stored<bool> {
        Ok(self.people.contains(&(account, group)))
    }
    fn named(&mut self, group: GroupId, seq: u64) -> Stored<Option<MessageId>> {
        let opened = self.groups.get(&group).filter(|_| seq == 0).map(|g| g.opened);
        Ok(opened.or_else(|| self.log.get(&(group, seq)).map(|e| e.1.id)))
    }
    fn common(&mut self, group: GroupId, places: &[Place]) -> Stored<Option<u64>> {
        let mut here = None;
        for p in places {
            here = here.max((self.named(group, p.seq)? == Some(p.id)).then_some(p.seq));
        }
        Ok(here)
    }
    fn groups_of(&mut self, account: AccountId) -> Stored<Vec<(GroupHead, MessageId)>> {
        let all = (account, GroupId([0; 32]))..=(account, GroupId([255; 32]));
        let ids = self.people.range(all).map(|p| p.1);
        let all = ids.filter_map(|g| self.groups.get(&g));
        Ok(all.map(|g| (GroupHead { group: g.id, last_seq: g.last_seq }, g.last)).collect())
    }
    fn gone_of(&mut self, account: AccountId) -> Stored<Vec<(GroupId, AccountId)>> {
        let mut all = BTreeSet::new();
        for (head, _) in self.groups_of(account)? {
            let seats = self.seats(head.group)?;
            let out = seats.iter().filter(|s| s.until.is_none() && !self.devices.get(&s.device).is_some_and(|d| d.1));
            all.extend(out.map(|s| (head.group, s.account)));
        }
        Ok(all.into_iter().collect())
    }
    fn add_welcome(&mut self, device: DeviceId, w: &NewWelcome<'_>, now_ms: u64) -> Stored<()> {
        self.welcome_number = now_ms.max(self.welcome_number + 1);
        let (number, group, seq) = (self.welcome_number, w.group, w.seq);
        let (welcome, tree) = (Blob(w.welcome.to_vec()), Blob(w.tree.to_vec()));
        self.welcomes.insert((device, number), Welcome { number, group, seq, welcome, tree });
        Ok(())
    }
    fn has_welcome(&mut self, device: DeviceId, group: GroupId) -> Stored<bool> {
        Ok(self.welcomes.range((device, 0)..=(device, u64::MAX)).any(|(_, w)| w.group == group))
    }
    fn welcomes(&mut self, device: DeviceId, after: u64, limit: usize) -> Stored<Vec<Welcome>> {
        self.welcomes.retain(|(d, n), _| *d != device || *n > after);
        let mut size = 0;
        let mine = self.welcomes.range((device, 0)..=(device, u64::MAX)).take(limit).map(|(_, w)| w);
        let fits = mine.enumerate().take_while(|(i, w)| {
            size += w.welcome.0.len() + w.tree.0.len();
            *i == 0 || size <= MAX_ANSWER
        });
        Ok(fits.map(|(_, w)| w.clone()).collect())
    }
}
