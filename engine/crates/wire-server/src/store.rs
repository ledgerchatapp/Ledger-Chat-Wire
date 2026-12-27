//! What the service asks of a database. Everything a request does happens inside one transaction, or not at all.

use wire_types::*;

/// The database did not answer, or refused. The request is undone and the device tries again.
#[derive(Debug)]
pub struct StoreError(pub String);
pub type Stored<T> = Result<T, StoreError>;

/// A group as the server sees it: enough to check the next commit and to let somebody in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub id: GroupId,
    pub epoch: u64,
    /// The last epoch in which somebody came, went, or a rule changed.
    pub roster_epoch: u64,
    pub last_seq: u64,
    /// A channel: whoever has its name, which cannot be guessed, may ask how to come in.
    pub by_name: bool,
    /// Who opened it: if the answer got lost, it is told again.
    pub creator: DeviceId,
    pub group_info: Vec<u8>,
    pub tree: Vec<u8>,
}

/// A device in a group, and the part of the log that is for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seat {
    pub device: DeviceId,
    pub account: AccountId,
    /// It reads from here…
    pub from: u64,
    /// …up to here, once it is out.
    pub until: Option<u64>,
}

pub trait Tx {
    fn chain(&mut self, account: AccountId) -> Stored<Vec<SignedStatement>>;
    /// Nobody else changes this chain until the transaction ends.
    fn lock_chain(&mut self, account: AccountId) -> Stored<()>;
    fn append_statement(&mut self, account: AccountId, s: &SignedStatement) -> Stored<()>;
    /// The account that a device speaks for, if it still does.
    fn account_of(&mut self, device: DeviceId) -> Stored<Option<AccountId>>;

    /// The same bytes twice are one, even if somebody was already given them.
    fn add_key_package(&mut self, device: DeviceId, bytes: &[u8], last_resort: bool) -> Stored<()>;
    fn key_package_count(&mut self, device: DeviceId) -> Stored<u32>;
    /// One that nobody was given before; or, when there are none left, the last resort.
    fn take_key_package(&mut self, device: DeviceId) -> Stored<Option<Vec<u8>>>;

    /// Nobody else changes this group until the transaction ends. That is what puts its log in order.
    fn lock_group(&mut self, id: GroupId) -> Stored<Option<GroupRow>>;
    /// The same without the tree and the way in, which are large and which a message has no use for: they come empty.
    fn lock_head(&mut self, id: GroupId) -> Stored<Option<GroupRow>>;
    /// False if somebody opened it first.
    fn insert_group(&mut self, row: &GroupRow) -> Stored<bool>;
    fn update_group(&mut self, row: &GroupRow) -> Stored<()>;
    /// Only the number of the last entry: writing a message does not rewrite the tree.
    fn count_entries(&mut self, row: &GroupRow) -> Stored<()>;
    fn append(&mut self, group: GroupId, by: DeviceId, entry: &Entry) -> Stored<()>;
    /// What this device already sent with this name. By its name alone, somebody else could silence a message by being
    /// first with its name, which the server sees.
    fn find(&mut self, group: GroupId, by: DeviceId, id: MessageId) -> Stored<Option<u64>>;
    /// What is in the log after a point, as `who` has to see it.
    fn read(&mut self, group: GroupId, who: DeviceId, after: u64, until: u64, limit: usize) -> Stored<Vec<Entry>>;

    fn seat(&mut self, group: GroupId, device: DeviceId) -> Stored<Option<Seat>>;
    fn seats(&mut self, group: GroupId) -> Stored<Vec<Seat>>;
    fn put_seat(&mut self, group: GroupId, seat: &Seat) -> Stored<()>;
    /// People who belong to a group, whatever their devices.
    fn add_person(&mut self, group: GroupId, account: AccountId) -> Stored<()>;
    fn remove_person(&mut self, group: GroupId, account: AccountId) -> Stored<()>;
    fn belongs(&mut self, account: AccountId, group: GroupId) -> Stored<bool>;
    fn groups_of(&mut self, account: AccountId) -> Stored<Vec<GroupHead>>;
    /// Accounts with a device still in the group that no longer speaks for them.
    fn gone(&mut self, group: GroupId) -> Stored<Vec<AccountId>>;

    fn add_welcome(&mut self, device: DeviceId, group: GroupId, seq: u64, welcome: &[u8], tree: &[u8]) -> Stored<()>;
    /// Whether this device has a welcome to this group that it has not taken.
    fn has_welcome(&mut self, device: DeviceId, group: GroupId) -> Stored<bool>;
    /// Drops the ones up to `after` and gives the next.
    fn welcomes(&mut self, device: DeviceId, after: u64, limit: usize) -> Stored<Vec<Welcome>>;
}
