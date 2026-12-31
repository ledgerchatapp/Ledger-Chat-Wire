//! A map from indexes of 256 bits to values of 256 bits, with proofs that an index has a value or that it has none.
//!
//! The place of an index is given by its own bits, and the hash of an entry covers its whole index, so an entry in a place
//! that is not its own proves nothing. A branch with a single entry is that entry: for n accounts the way is some log2(n)
//! steps and not 256.
//!
//! The pieces are kept by their hash. Two different places never share one, because every piece covers the indexes below it:
//! that is why the ones that a change leaves behind can be thrown away.

use crate::Nodes;
use wire_types::{sha256, wire_enum, wire_struct, Hash, List, MapEntry, MapProof};

/// The root of a map with nothing in it, and of every branch with nothing below.
pub const NOTHING: Hash = [0; 32];

wire_struct! {
    pub struct Fork { pub left: Hash, pub right: Hash }
}
wire_enum! {
    pub enum MapNode {
        1 => Entry(MapEntry),
        2 => Fork(Fork),
    }
}
impl MapNode {
    pub fn hash(&self) -> Hash {
        match self {
            Self::Entry(e) => sha256(&[&[0x10], &e.index, &e.value]),
            Self::Fork(f) => fork(&f.left, &f.right),
        }
    }
}
fn fork(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[0x11], left, right])
}
/// Whether the way of an index goes to the right at this level.
fn right(index: &Hash, level: usize) -> bool {
    index.get(level / 8).is_some_and(|b| b >> (7 - level % 8) & 1 == 1)
}
fn put<N: Nodes + ?Sized>(nodes: &mut N, node: &MapNode) -> Result<Hash, N::Error> {
    let h = node.hash();
    nodes.put_node(h, node)?;
    Ok(h)
}
fn above<N: Nodes + ?Sized>(
    nodes: &mut N,
    index: &Hash,
    level: usize,
    mine: Hash,
    other: Hash,
) -> Result<Hash, N::Error> {
    let (left, right) = if right(index, level) { (other, mine) } else { (mine, other) };
    put(nodes, &MapNode::Fork(Fork { left, right }))
}

/// The root after giving this index a value.
pub fn set<N: Nodes + ?Sized>(nodes: &mut N, root: Hash, index: Hash, value: Hash) -> Result<Hash, N::Error> {
    let (mut way, mut old, mut here) = (Vec::new(), Vec::new(), root);
    let end = loop {
        if here == NOTHING {
            break None;
        }
        match nodes.node(&here)? {
            MapNode::Entry(e) => break Some(e),
            MapNode::Fork(f) => {
                old.push(here);
                let (next, other) = if right(&index, way.len()) { (f.right, f.left) } else { (f.left, f.right) };
                way.push(other);
                here = next;
            }
        }
    };
    let new = MapNode::Entry(MapEntry { index, value });
    let mut h = match &end {
        Some(e) if e.index == index && e.value == value => return Ok(root),
        Some(e) if e.index != index => {
            // Two entries meet. They go down together until their bits part.
            let parted = (way.len()..256).find(|l| right(&e.index, *l) != right(&index, *l)).unwrap_or(255);
            let mine = put(nodes, &new)?;
            let mut h = above(nodes, &index, parted, mine, here)?;
            for l in (way.len()..parted).rev() {
                h = above(nodes, &index, l, h, NOTHING)?;
            }
            h
        }
        same => {
            if same.is_some() {
                old.push(here);
            }
            put(nodes, &new)?
        }
    };
    for (l, other) in way.iter().enumerate().rev() {
        h = above(nodes, &index, l, h, *other)?;
    }
    old.iter().try_for_each(|o| nodes.drop_node(o))?;
    Ok(h)
}

pub(crate) fn prove<N: Nodes + ?Sized>(nodes: &mut N, root: Hash, index: &Hash) -> Result<MapProof, N::Error> {
    let (mut siblings, mut here) = (Vec::new(), root);
    let end = loop {
        if here == NOTHING {
            break None;
        }
        match nodes.node(&here)? {
            MapNode::Entry(e) => break Some(e),
            MapNode::Fork(f) => {
                let (next, other) = if right(index, siblings.len()) { (f.right, f.left) } else { (f.left, f.right) };
                siblings.push(other);
                here = next;
            }
        }
    };
    Ok(MapProof { siblings: List(siblings), end })
}

/// What a map says of an index: `Some(None)` when the proof shows that it says nothing, and `None` when it proves nothing.
pub fn read_map(root: &Hash, index: &Hash, proof: &MapProof) -> Option<Option<Hash>> {
    let way = &proof.siblings.0;
    let mut h = match &proof.end {
        None => NOTHING,
        Some(e) => {
            // Another entry shows that this one is not there only if it stands on this one's own way.
            if (0..way.len()).any(|l| right(&e.index, l) != right(index, l)) {
                return None;
            }
            MapNode::Entry(e.clone()).hash()
        }
    };
    for (l, other) in way.iter().enumerate().rev() {
        h = if right(index, l) { fork(other, &h) } else { fork(&h, other) };
    }
    if h != *root {
        return None;
    }
    Some(proof.end.as_ref().filter(|e| e.index == *index).map(|e| e.value))
}
