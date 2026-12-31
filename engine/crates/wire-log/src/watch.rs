//! The side of a device: believing nothing that is not proven, and comparing with others.

use crate::{read_map, tree, value, verify_inclusion, verify_since, NOTHING};
use wire_types::{AccountId, Devices, Hash, Head, Proven, Seen, Span, Wire};

/// The hour of a head is the one at which it was asked for. One of long ago would hide what came after it.
const FRESH_MS: u64 = 86_400_000;
/// Two machines of the same server do not have the same clock to the second.
const CLOCKS_MS: u64 = 600_000;

/// What the server said cannot be true, or does not follow from what it had said before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lie {
    /// Not signed with the key of the log.
    NotSigned,
    /// The state of the log is of another day.
    Old,
    /// A shorter log, or one from before, when a later one was already seen.
    WentBack,
    /// What was seen before is not in this log.
    Rewritten,
    /// The entry with the map is not the last one of the log.
    NotTheLast,
    /// The proof of what the map says of this account proves nothing.
    NoProof,
    /// The chain that was given is not the one that is in the log.
    AnotherChain,
    /// The chain does not hold by itself.
    BadChain,
}
impl std::fmt::Display for Lie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotSigned => "the log of accounts is not signed with its key",
            Self::Old => "the server showed the log of accounts of another day",
            Self::WentBack => "the log of accounts got shorter",
            Self::Rewritten => "the log of accounts is not the one of before",
            Self::NotTheLast => "the end of the log of accounts was not shown",
            Self::NoProof => "the log of accounts does not prove what the server said",
            Self::AnotherChain => "the devices that the server gave are not the ones in the log of accounts",
            Self::BadChain => "the devices that the server gave are not signed by their account",
        })
    }
}
impl std::error::Error for Lie {}

/// What a device keeps of the log: the key that it trusts, which comes with the app and not from the server, and the last
/// head that it saw.
#[derive(Clone, Debug)]
pub struct Watch {
    pub key: [u8; 32],
    pub seen: Option<Head>,
}

/// An answer that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub devices: Devices,
    /// The log is not the one that this device knew: the server began another. It happens when it is put back from a copy, and
    /// never in silence.
    pub began_again: bool,
}

impl Watch {
    pub fn new(key: [u8; 32], seen: Option<Head>) -> Self {
        Self { key, seen }
    }
    pub fn seen(&self) -> Option<Seen> {
        self.seen.as_ref().map(Head::seen)
    }

    /// Checks an answer from one end to the other, and only then remembers it.
    pub fn check(&mut self, account: AccountId, p: &Proven, now_ms: u64) -> Result<Proof, Lie> {
        let h = &p.head;
        if !h.is_signed_by(&self.key) {
            return Err(Lie::NotSigned);
        }
        if h.at.abs_diff(now_ms) > FRESH_MS {
            return Err(Lie::Old);
        }
        let began_again = match &self.seen {
            Some(s) if h.era < s.era || h.era == s.era && h.size < s.size => return Err(Lie::WentBack),
            Some(s) if h.era == s.era => {
                if !verify_since(s.size, &s.root, h.size, &h.root, &p.since.0) {
                    return Err(Lie::Rewritten);
                }
                false
            }
            Some(_) => true,
            None => false,
        };
        let map = match (&p.last, h.size.checked_sub(1)) {
            (Some(r), Some(at)) if verify_inclusion(&tree::leaf(&r.to_bytes()), at, h.size, &p.path.0, &h.root) => {
                r.map
            }
            (None, None) if h.root == crate::root_of_leaves(&[]) => NOTHING,
            _ => return Err(Lie::NotTheLast),
        };
        let says = read_map(&map, &account.0, &p.map).ok_or(Lie::NoProof)?;
        let devices = Devices::from_chain(account, &p.chain.0).map_err(|_| Lie::BadChain)?;
        let given: Option<Hash> = (devices.count > 0).then(|| value(devices.count, &devices.head));
        if says != given {
            return Err(Lie::AnotherChain);
        }
        self.seen = Some(h.clone());
        Ok(Proof { devices, began_again })
    }
}

/// What comes out of holding two heads one against the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compared {
    /// They are the same log, or one began when the other was over.
    One,
    /// The server signed two histories. The two heads are the proof, for anybody who has the key of the log.
    Two,
    /// Only the server can show it: the first of these sizes has to be the beginning of the second.
    Ask(Span),
}

/// Two heads that the server signed. Whoever calls has checked both signatures.
pub fn compare(a: &Head, b: &Head) -> Compared {
    let (short, long) = if (a.era, a.size) <= (b.era, b.size) { (a, b) } else { (b, a) };
    if short.era != long.era {
        // The older log was still signed after the newer one had begun: both were kept, one for each.
        return if short.at > long.era.saturating_add(CLOCKS_MS) { Compared::Two } else { Compared::One };
    }
    match short.size == long.size {
        true if short.root == long.root => Compared::One,
        true => Compared::Two,
        // Nothing is the beginning of everything.
        false if short.size == 0 => Compared::One,
        false => Compared::Ask(Span { era: short.era, from: short.size, to: long.size }),
    }
}
