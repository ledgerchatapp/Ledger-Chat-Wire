//! The pieces of a log in memory: for the simulator, for the tests and for whoever reads a whole log.

use crate::{MapNode, Nodes};
use std::collections::BTreeMap;
use wire_types::Hash;

#[derive(Clone, Debug, Default)]
pub struct Memory {
    runs: BTreeMap<(u8, u64), Hash>,
    nodes: BTreeMap<Hash, MapNode>,
}
/// Something that has to be there is not. It does not happen in a log that this same code has written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing;

impl Memory {
    /// How many pieces the map has.
    pub fn pieces(&self) -> usize {
        self.nodes.len()
    }
}
impl Nodes for Memory {
    type Error = Missing;
    fn runs(&mut self, which: &[(u8, u64)]) -> Result<Vec<Hash>, Missing> {
        which.iter().map(|w| self.runs.get(w).copied().ok_or(Missing)).collect()
    }
    fn put_run(&mut self, level: u8, at: u64, hash: Hash) -> Result<(), Missing> {
        self.runs.insert((level, at), hash);
        Ok(())
    }
    fn node(&mut self, hash: &Hash) -> Result<MapNode, Missing> {
        self.nodes.get(hash).cloned().ok_or(Missing)
    }
    fn put_node(&mut self, hash: Hash, node: &MapNode) -> Result<(), Missing> {
        self.nodes.insert(hash, node.clone());
        Ok(())
    }
    fn drop_node(&mut self, hash: &Hash) -> Result<(), Missing> {
        self.nodes.remove(hash).map(drop).ok_or(Missing)
    }
}
