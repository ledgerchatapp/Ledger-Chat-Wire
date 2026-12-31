//! What the service asks of a database. Everything a request does happens inside one transaction, or not at all.

use wire_log::{Book, Change, Nodes};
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
    /// The name of the last entry.
    pub last: MessageId,
    /// The hour of the last entry. The next one is never earlier, even if another machine's clock is behind.
    pub last_at: u64,
    /// A channel: whoever has its name, which cannot be guessed, may ask how to come in.
    pub by_name: bool,
    /// The name of its opening. If the answer got lost it is told again; another group with the same name,
    /// even from the same device, is another group.
    pub opened: MessageId,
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

pub struct NewWelcome<'a> {
    pub group: GroupId,
    pub seq: u64,
    pub welcome: &'a [u8],
    pub tree: &'a [u8],
}

pub trait Tx: Nodes<Error = StoreError> {
    fn chain(&mut self, account: AccountId) -> Stored<Vec<SignedStatement>>;
    /// Nobody else changes this chain until the transaction ends.
    fn lock_chain(&mut self, account: AccountId) -> Stored<()>;
    fn append_statement(&mut self, account: AccountId, s: &SignedStatement) -> Stored<()>;
    /// The account that a device speaks for, if it still does.
    fn account_of(&mut self, device: DeviceId) -> Stored<Option<AccountId>>;

    /// Whether the log of accounts has begun. A server put back from a copy begins another.
    fn log_has_begun(&mut self) -> Stored<bool>;
    /// The log of accounts. With `to_write` nobody else reads it or writes in it until the transaction ends; without it,
    /// nobody writes in it meanwhile.
    fn lock_log(&mut self, to_write: bool) -> Stored<Book>;
    /// How the log is now, and what its last entry is about, if there is a new one.
    fn put_log(&mut self, book: &Book, about: Option<&Change>) -> Stored<()>;
    /// What this account has said and has no entry in the log, in order.
    fn not_logged(&mut self, account: AccountId) -> Stored<Vec<Change>>;

    /// The same bytes twice are one, even if somebody was already given them.
    fn add_key_package(&mut self, device: DeviceId, bytes: &[u8], last_resort: bool) -> Stored<()>;
    /// Of the ones that nobody was given, only these are left.
    fn keep_key_packages(&mut self, device: DeviceId, these: &[&[u8]]) -> Stored<()>;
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
    /// Only the number and the name of the last entry: writing a message does not rewrite the tree.
    fn count_entries(&mut self, row: &GroupRow) -> Stored<()>;
    fn append(&mut self, group: GroupId, by: DeviceId, entry: &Entry) -> Stored<()>;
    /// What this device already sent with this name. By its name alone, somebody else could silence a message by being
    /// first with its name, which the server sees.
    fn find(&mut self, group: GroupId, by: DeviceId, id: MessageId) -> Stored<Option<u64>>;
    /// What is in the log after a point, as `who` has to see it. It stops at the first entry that goes over
    /// `MAX_ANSWER`, which is the last one it gives.
    /// The name of the entry in a place, if it is still kept. In place 0 is the opening.
    fn named(&mut self, group: GroupId, seq: u64) -> Stored<Option<MessageId>>;
    /// The last of these entries that is here, if there is any.
    fn common(&mut self, group: GroupId, places: &[Place]) -> Stored<Option<u64>>;
    fn read(&mut self, group: GroupId, who: DeviceId, after: u64, until: u64, limit: usize) -> Stored<Vec<Entry>>;

    fn seat(&mut self, group: GroupId, device: DeviceId) -> Stored<Option<Seat>>;
    fn seats(&mut self, group: GroupId) -> Stored<Vec<Seat>>;
    fn put_seat(&mut self, group: GroupId, seat: &Seat) -> Stored<()>;
    /// People who belong to a group, whatever their devices.
    fn add_person(&mut self, group: GroupId, account: AccountId) -> Stored<()>;
    fn remove_person(&mut self, group: GroupId, account: AccountId) -> Stored<()>;
    fn belongs(&mut self, account: AccountId, group: GroupId) -> Stored<bool>;
    /// Each with the name of its last entry.
    fn groups_of(&mut self, account: AccountId) -> Stored<Vec<(GroupHead, MessageId)>>;
    /// In the groups of this person, accounts with a device still there that no longer speaks for them. All at once: one
    /// question for each group would be thousands for whoever has thousands.
    fn gone_of(&mut self, account: AccountId) -> Stored<Vec<(GroupId, AccountId)>>;

    /// Its number is the hour, or one more than the last: a server put back from a copy never gives again a number that
    /// a device already confirmed.
    fn add_welcome(&mut self, device: DeviceId, w: &NewWelcome<'_>, now_ms: u64) -> Stored<()>;
    /// Whether this device has a welcome to this group that it has not taken.
    fn has_welcome(&mut self, device: DeviceId, group: GroupId) -> Stored<bool>;
    /// Drops the ones up to `after` and gives the next: as many as fit in an answer, and one at least.
    fn welcomes(&mut self, device: DeviceId, after: u64, limit: usize) -> Stored<Vec<Welcome>>;
}
