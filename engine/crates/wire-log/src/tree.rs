//! The Merkle tree of RFC 9162 §2.1, with SHA-256.
//!
//! What is kept are the hashes of the runs that are whole: 2^level entries that begin at a multiple of 2^level. They never
//! change. Any other hash that a proof needs is made from at most 64 of them.

use crate::Nodes;
use wire_types::{sha256, Hash};

pub(crate) fn leaf(bytes: &[u8]) -> Hash {
    sha256(&[&[0], bytes])
}
fn inner(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[1], l, r])
}
/// The largest power of two that is less than `n`, for `n` > 1.
fn split(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// The runs that together are `size` entries from `start`, the largest first. `start` is a multiple of the power of two that
/// is not less than `size`, as in every range that these trees are cut into.
fn cut(mut start: u64, mut size: u64, out: &mut Vec<(u8, u64)>) -> usize {
    let mut n = 0;
    while size > 0 {
        let level = 63 - size.leading_zeros();
        out.push((level as u8, start >> level));
        start += 1 << level;
        size -= 1 << level;
        n += 1;
    }
    n
}
/// The hash of a range from the ones of its runs: the smallest two first.
fn join(runs: &[Hash]) -> Hash {
    let mut all = runs.iter().rev();
    let last = all.next().copied().unwrap_or_else(|| sha256(&[]));
    all.fold(last, |acc, h| inner(h, &acc))
}
/// The hash of each of these ranges, with one single question to the disk.
fn ranges<N: Nodes + ?Sized>(nodes: &mut N, all: &[(u64, u64)]) -> Result<Vec<Hash>, N::Error> {
    let mut which = Vec::new();
    let counts: Vec<usize> = all.iter().map(|(start, size)| cut(*start, *size, &mut which)).collect();
    let runs = nodes.runs(&which)?;
    let mut rest = runs.as_slice();
    Ok(counts
        .into_iter()
        .map(|n| {
            let (these, others) = rest.split_at_checked(n).unwrap_or((rest, &[]));
            rest = others;
            join(these)
        })
        .collect())
}

pub(crate) fn root<N: Nodes + ?Sized>(nodes: &mut N, size: u64) -> Result<Hash, N::Error> {
    Ok(ranges(nodes, &[(0, size)])?.first().copied().unwrap_or_default())
}

/// Writes entry number `at`, which is the next one.
pub(crate) fn append<N: Nodes + ?Sized>(nodes: &mut N, at: u64, hash: Hash) -> Result<(), N::Error> {
    // Each bit at the end of `at` that is a one closes a larger run, whose left half is already there.
    let whole = at.trailing_ones() as u8;
    let left: Vec<(u8, u64)> = (0..whole).map(|l| (l, (at >> l) - 1)).collect();
    let left = nodes.runs(&left)?;
    let mut h = hash;
    nodes.put_run(0, at, h)?;
    for (l, other) in (0..whole).zip(left) {
        h = inner(&other, &h);
        nodes.put_run(l + 1, at >> (l + 1), h)?;
    }
    Ok(())
}

/// PATH(at, D[size]) of RFC 9162 §2.1.3.1. `at` is less than `size`.
pub(crate) fn inclusion<N: Nodes + ?Sized>(nodes: &mut N, at: u64, size: u64) -> Result<Vec<Hash>, N::Error> {
    let (mut start, mut n, mut m, mut parts) = (0, size, at, Vec::new());
    while n > 1 {
        let k = split(n);
        if m < k {
            parts.push((start + k, n - k));
            n = k;
        } else {
            parts.push((start, k));
            (start, m, n) = (start + k, m - k, n - k);
        }
    }
    parts.reverse();
    ranges(nodes, &parts)
}

/// PROOF(from, D[to]) of RFC 9162 §2.1.4.1. Empty when there is nothing to prove: from an empty log, or from the same one.
pub(crate) fn since<N: Nodes + ?Sized>(nodes: &mut N, from: u64, to: u64) -> Result<Vec<Hash>, N::Error> {
    if from == 0 || from >= to {
        return Ok(Vec::new());
    }
    let (mut start, mut n, mut m, mut whole, mut parts) = (0, to, from, true, Vec::new());
    while m != n {
        let k = split(n);
        if m <= k {
            parts.push((start + k, n - k));
            n = k;
        } else {
            parts.push((start, k));
            (start, m, n, whole) = (start + k, m - k, n - k, false);
        }
    }
    if !whole {
        parts.push((start, n));
    }
    parts.reverse();
    ranges(nodes, &parts)
}

/// Whether `leaf` is entry number `at` of the log of this size and root (RFC 9162 §2.1.3.2).
pub fn verify_inclusion(leaf: &Hash, at: u64, size: u64, path: &[Hash], root: &Hash) -> bool {
    if at >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (at, size - 1, *leaf);
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = inner(p, &r);
            while f & 1 == 0 && f != 0 {
                (f, s) = (f >> 1, s >> 1);
            }
        } else {
            r = inner(&r, p);
        }
        (f, s) = (f >> 1, s >> 1);
    }
    s == 0 && r == *root
}

/// Whether the log of size `from` is the beginning of the one of size `to` (RFC 9162 §2.1.4.2).
pub fn verify_since(from: u64, old: &Hash, to: u64, new: &Hash, path: &[Hash]) -> bool {
    if from > to {
        return false;
    }
    if from == to {
        return path.is_empty() && old == new;
    }
    if from == 0 {
        return path.is_empty() && *old == sha256(&[]);
    }
    let whole = from.is_power_of_two();
    let mut path = whole.then_some(old).into_iter().chain(path);
    let Some(first) = path.next() else { return false };
    let (mut f, mut s) = (from - 1, to - 1);
    while f & 1 == 1 {
        (f, s) = (f >> 1, s >> 1);
    }
    let (mut a, mut b) = (*first, *first);
    for c in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            (a, b) = (inner(c, &a), inner(c, &b));
            while f & 1 == 0 && f != 0 {
                (f, s) = (f >> 1, s >> 1);
            }
        } else {
            b = inner(&b, c);
        }
        (f, s) = (f >> 1, s >> 1);
    }
    s == 0 && a == *old && b == *new
}

/// The root of a log from the hashes of all its entries, as the definition says it (RFC 9162 §2.1.1). For whoever has them all.
pub fn root_of_leaves(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => sha256(&[]),
        [one] => *one,
        all => {
            let (l, r) = all.split_at_checked(split(all.len() as u64) as usize).unwrap_or((all, &[]));
            inner(&root_of_leaves(l), &root_of_leaves(r))
        }
    }
}
