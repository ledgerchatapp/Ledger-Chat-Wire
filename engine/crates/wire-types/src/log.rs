//! What travels of the log of accounts (docs/protocol/WIRE_SPEC.md §12). How it is made and checked is in `wire-log`.

use crate::{sign, verify, wire_struct, AccountId, Chain, List, Wire};
use ed25519_dalek::SigningKey;

pub type Hash = [u8; 32];
/// A log of 2^64 entries has no longer proof than this.
pub const MAX_PATH: usize = 64;
/// An index has this many bits, and a map no more levels.
pub const MAX_DEPTH: usize = 256;

wire_struct! {
    /// What the server signs: this is my log, whole, at this hour.
    pub struct Head {
        /// When this log began, in milliseconds since 1970. It only changes when the server is put back from a copy, and
        /// then everybody sees that it began again.
        pub era: u64,
        /// How many entries it has.
        pub size: u64,
        pub root: Hash,
        /// Milliseconds since 1970, by the server's clock.
        pub at: u64,
        pub signature: [u8; 64],
    }
    /// An entry. The accounts and the map of all of them after it.
    pub struct Record {
        /// The hash of what changed. An account can be recognised by whoever already knows its chain, and not read.
        pub what: Hash,
        pub map: Hash,
    }
    pub struct MapEntry { pub index: Hash, pub value: Hash }
    /// The way from the root of the map down to where an account is, or would be.
    pub struct MapProof {
        /// What there is on the other side at each level, from the root down.
        pub siblings: List<Hash, MAX_DEPTH>,
        /// What the way ends in: nothing, this account, or another one that stands in its place.
        pub end: Option<MapEntry>,
    }
    /// How far a device has seen the log.
    pub struct Seen { pub era: u64, pub size: u64 }
    pub struct Question { pub account: AccountId, pub seen: Option<Seen> }
    /// The chain of an account, and why it is the one that everybody else is given.
    pub struct Proven {
        pub chain: Chain,
        pub head: Head,
        /// The last entry, which has the map; and that it is the last one. An empty log has none.
        pub last: Option<Record>,
        pub path: List<Hash, MAX_PATH>,
        pub map: MapProof,
        /// That what the device had seen is still there. Empty if it had seen nothing, or a log from before.
        pub since: List<Hash, MAX_PATH>,
    }
    /// Is the log at `from` the beginning of the log at `to`?
    pub struct Span { pub era: u64, pub from: u64, pub to: u64 }
}

impl Head {
    fn signed_part(&self) -> Vec<u8> {
        Self { signature: [0; 64], ..self.clone() }.to_bytes()
    }
    pub fn new(key: &SigningKey, era: u64, size: u64, root: Hash, at: u64) -> Self {
        let mut h = Self { era, size, root, at, signature: [0; 64] };
        h.signature = sign(key, "log/head", &h.signed_part());
        h
    }
    pub fn is_signed_by(&self, key: &[u8; 32]) -> bool {
        verify(key, "log/head", &self.signed_part(), &self.signature)
    }
    pub fn seen(&self) -> Seen {
        Seen { era: self.era, size: self.size }
    }
}
