//! The side of the server: writing in the log, and proving what it says.

use crate::{map, tree, value, Nodes, NOTHING};
use ed25519_dalek::SigningKey;
use wire_types::{sha256, AccountId, Hash, Head, List, MapProof, Record, Seen, Span, Wire};

/// Something that an account has said about its devices: the statement with this number, whose hash is this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub account: AccountId,
    pub number: u32,
    pub head: Hash,
}
impl Change {
    /// What an entry says of it.
    pub(crate) fn what(&self) -> Hash {
        sha256(&[b"wire/log/what/v1", &self.account.0, &self.number.to_be_bytes(), &self.head])
    }
}

/// Where a log is. Whoever writes in it has it for itself until the transaction ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    /// Zero: it has not begun.
    pub era: u64,
    pub size: u64,
    pub last: Option<Record>,
}

/// All that a head and an account need to be believed, but for the chain itself.
pub struct Page {
    pub head: Head,
    pub last: Option<Record>,
    pub path: Vec<Hash>,
    pub map: MapProof,
    pub since: Vec<Hash>,
}

impl Book {
    /// An empty log that begins now. After a copy is put back the era is a later one, whatever the copy said.
    pub fn begin(era: u64) -> Self {
        Self { era, size: 0, last: None }
    }
    fn map(&self) -> Hash {
        self.last.as_ref().map_or(NOTHING, |r| r.map)
    }

    pub fn write<N: Nodes + ?Sized>(&mut self, nodes: &mut N, c: &Change) -> Result<(), N::Error> {
        let map = map::set(nodes, self.map(), c.account.0, value(c.number, &c.head))?;
        let record = Record { what: c.what(), map };
        tree::append(nodes, self.size, tree::leaf(&record.to_bytes()))?;
        (self.size, self.last) = (self.size + 1, Some(record));
        Ok(())
    }

    /// What the log says of an account now, if it says anything.
    pub fn value_of<N: Nodes + ?Sized>(&self, nodes: &mut N, account: AccountId) -> Result<Option<Hash>, N::Error> {
        let p = map::prove(nodes, self.map(), &account.0)?;
        Ok(p.end.filter(|e| e.index == account.0).map(|e| e.value))
    }

    /// The proof of what the log says of an account, for a device that had seen this much of it.
    pub fn page<N: Nodes + ?Sized>(
        &self,
        nodes: &mut N,
        key: &SigningKey,
        account: AccountId,
        seen: Option<&Seen>,
        now_ms: u64,
    ) -> Result<Page, N::Error> {
        let root = tree::root(nodes, self.size)?;
        let path = if self.size == 0 { Vec::new() } else { tree::inclusion(nodes, self.size - 1, self.size)? };
        let from = seen.filter(|s| s.era == self.era).map_or(0, |s| s.size);
        Ok(Page {
            head: Head::new(key, self.era, self.size, root, now_ms),
            last: self.last.clone(),
            path,
            map: map::prove(nodes, self.map(), &account.0)?,
            since: tree::since(nodes, from, self.size)?,
        })
    }

    /// That one size is the beginning of the other. Nothing for another log, or for sizes that this one has not had.
    pub fn between<N: Nodes + ?Sized>(&self, nodes: &mut N, s: &Span) -> Result<Option<Vec<Hash>>, N::Error> {
        if s.era != self.era || s.from > s.to || s.to > self.size {
            return Ok(None);
        }
        tree::since(nodes, s.from, s.to).map(Some)
    }
}

impl Page {
    pub fn with(self, chain: wire_types::Chain) -> wire_types::Proven {
        let Self { head, last, path, map, since } = self;
        wire_types::Proven { chain, head, last, path: List(path), map, since: List(since) }
    }
}
