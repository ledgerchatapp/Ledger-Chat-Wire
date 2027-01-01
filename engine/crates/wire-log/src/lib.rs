//! The log of accounts.
//!
//! The chain of an account cannot be invented, because the account signs it. But a server can keep its end to itself, and
//! then somebody writes to a device that its owner took out. This makes that visible: everything that any account says is an
//! entry of a log that can only grow, each entry holds the map of all the accounts after it, and the server signs the whole.
//! For one signature there is one answer for each account. To give two people two answers it has to sign two logs, and when
//! those two people compare what they were given, inside a chat that the server cannot read, both signatures are the proof.
//!
//! Nothing here is new. The log is the one of Certificate Transparency (RFC 9162) and the map is a sparse Merkle tree whose
//! branches with one single entry are that entry, as in CONIKS and in the Merkle trees of Jellyfish. It is the construction
//! that `lib/transparency` of Ledger Chat uses for the names of people.
//!
//! No network, no disk, no clock and no randomness in here.

mod audit;
mod book;
mod map;
mod memory;
mod tree;
mod watch;

pub use audit::{Audit, AuditError};
pub use book::{Book, Change, Page};
pub use map::{read_map, set as set_in_map, Fork, MapNode, NOTHING};
pub use memory::{Memory, Missing};
pub use tree::{root_of_leaves, verify_inclusion, verify_since};
pub use watch::{compare, Compared, Lie, Proof, Watch};

use wire_types::{sha256, Hash};

/// Where the pieces of a log are kept. Everything that one call changes is kept, or nothing is: the caller opens and closes
/// the transaction.
pub trait Nodes {
    type Error;
    /// The hashes of whole runs of entries: 2^level of them, from `at * 2^level` on. In the order in which they are asked
    /// for, and it is an error if one is missing.
    fn runs(&mut self, which: &[(u8, u64)]) -> Result<Vec<Hash>, Self::Error>;
    fn put_run(&mut self, level: u8, at: u64, hash: Hash) -> Result<(), Self::Error>;
    /// A piece of the map by its hash. It is an error if it is not there.
    fn node(&mut self, hash: &Hash) -> Result<MapNode, Self::Error>;
    fn put_node(&mut self, hash: Hash, node: &MapNode) -> Result<(), Self::Error>;
    fn drop_node(&mut self, hash: &Hash) -> Result<(), Self::Error>;
}

/// What the map says of an account that has said this many things, the last of which has this hash.
pub fn value(count: u32, head: &Hash) -> Hash {
    sha256(&[b"wire/log/value/v1", &count.to_be_bytes(), head])
}
