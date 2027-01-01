//! Reading the whole log again, entry by entry.
//!
//! A proof says what the map is now. It does not say that nobody was shown an older map for ten minutes, between two proofs,
//! and that it was put right afterwards: each of those maps is in the log, and each entry by itself is good. Whoever reads
//! them all sees it. For that they need what the entries are about, which the log itself does not say.

use crate::{map, tree, Book, Change, Memory};
use std::collections::BTreeMap;
use wire_types::{AccountId, Hash, Head, Record};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// An account does not go on from where it was: something was put back, repeated or left out.
    OutOfOrder { entry: u64 },
    /// The entry is not about what it is said to be, or its map is not the one of before with this change.
    AnotherMap { entry: u64 },
    /// The server signed another log than this one.
    AnotherLog,
}

/// Makes the log again from what each entry is about, and compares.
pub struct Audit {
    memory: Memory,
    book: Book,
    accounts: BTreeMap<AccountId, u32>,
}
impl Audit {
    pub fn new(era: u64) -> Self {
        Self { memory: Memory::default(), book: Book::begin(era), accounts: BTreeMap::new() }
    }
    pub fn size(&self) -> u64 {
        self.book.size
    }
    /// The next entry, as the server has it, and what it says that it is about.
    pub fn next(&mut self, record: &Record, about: &Change) -> Result<(), AuditError> {
        let entry = self.book.size;
        let before = self.accounts.insert(about.account, about.number).unwrap_or(0);
        if Some(about.number) != before.checked_add(1) {
            return Err(AuditError::OutOfOrder { entry });
        }
        let made = self.book.write(&mut self.memory, about);
        if made.is_err() || self.book.last.as_ref() != Some(record) {
            return Err(AuditError::AnotherMap { entry });
        }
        Ok(())
    }
    pub fn accounts(&self) -> usize {
        self.accounts.len()
    }
    /// The root at the size that has been read so far.
    pub fn root(&mut self) -> Hash {
        // The pieces are here because this same code has just put them.
        tree::root(&mut self.memory, self.book.size).unwrap_or_default()
    }
    /// Whether the server signed this same log, at the size that has been read so far.
    pub fn is(&mut self, head: &Head) -> Result<(), AuditError> {
        let root = self.root();
        let same = (head.era, head.size, head.root) == (self.book.era, self.book.size, root);
        same.then_some(()).ok_or(AuditError::AnotherLog)
    }
    /// What the log says of an account at this point.
    pub fn value_of(&mut self, account: AccountId) -> Option<Hash> {
        let root = self.book.last.as_ref()?.map;
        let p = map::prove(&mut self.memory, root, &account.0).ok()?;
        p.end.filter(|e| e.index == account.0).map(|e| e.value)
    }
}
