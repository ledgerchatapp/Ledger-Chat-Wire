//! Who a person is, and which devices speak for them.
//!
//! An account is an Ethereum address. Its key signs a short text for each device, in words that a person can read in
//! their wallet: that text is what lets a device in, or out. The texts of an account form a chain, each one holding the
//! hash of the one before, so none can be dropped or slipped in between without it showing.

use crate::{wire_struct, List, Wire};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::fmt;

/// Part of every signed text: a signature made for one network means nothing on another.
pub const NETWORK: &str = "org.ledgerchat.wire/1";
pub const MAX_DEVICES: usize = 10;
/// Devices come and go for years. Long enough for that, short enough to check on a phone.
pub const MAX_CHAIN: usize = 1_000;

pub type Address = [u8; 20];

macro_rules! id {
    ($(#[$m:meta])* $n:ident) => {
        $(#[$m])* #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $n(pub [u8; 32]);
        impl Wire for $n {
            fn write(&self, out: &mut Vec<u8>) { self.0.write(out); }
            fn read(from: &mut crate::Reader<'_>) -> Result<Self, crate::DecodeError> { Ok(Self(from.array()?)) }
        }
        impl fmt::Debug for $n {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&hex(&self.0).chars().take(8).collect::<String>()) }
        }
    };
}
id!(
    /// `sha256(address in lower case + "1")`: the identifier that every person of Ledger Chat already has, so what was
    /// signed with it before still holds.
    AccountId
);
id!(
    /// The Ed25519 public key of a device, the one that signs in its groups.
    DeviceId
);
id!(GroupId);

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The name of the opening of a group: that of its entry 0.
pub fn opening(group_info: &[u8]) -> [u8; 16] {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, ..] = sha256(&[group_info]);
    [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p]
}
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

impl AccountId {
    pub fn of(address: &Address) -> Self {
        Self(sha256(&[format!("0x{}1", hex(address)).as_bytes()]))
    }
}

impl GroupId {
    /// The only private chat that two people can have: the same whoever opens it.
    pub fn dm(a: AccountId, b: AccountId) -> Self {
        Self(sha256(&[b"wire/dm/v1", &a.min(b).0, &a.max(b).0]))
    }
    /// The group of a person's own devices.
    pub fn own_devices(a: AccountId) -> Self {
        Self(sha256(&[b"wire/own/v1", &a.0]))
    }
    /// A channel. The nonce is random, and the owner is part of the name: nobody can open it in their place.
    pub fn channel(owner: AccountId, nonce: &[u8; 32]) -> Self {
        Self(sha256(&[b"wire/channel/v1", &owner.0, nonce]))
    }
}

wire_struct! {
    /// What an account says about one of its devices.
    pub struct Statement {
        /// True lets the device in, false takes it out for good.
        pub admit: bool,
        pub address: Address,
        pub device: DeviceId,
        /// 1, 2, 3… in the chain of the account.
        pub number: u32,
        /// Seconds since 1970, by the clock of who signs.
        pub issued_at: u64,
        /// Hash of the statement before, or zeros in the first.
        pub previous: [u8; 32],
    }
    pub struct SignedStatement {
        pub statement: Statement,
        /// r, s and v, as `personal_sign` gives them.
        pub signature: [u8; 65],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    BadSignature,
    BrokenChain,
    TooManyDevices,
    /// Already in, or taken out before: a device that left does not come back with the same key.
    DeviceUsed,
    DeviceUnknown,
}
impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for IdentityError {}

/// `2026-12-27 09:53 UTC`. Days to a date as in Howard Hinnant's `civil_from_days`.
fn date(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rest / 3_600, rest % 3_600 / 60)
}

impl Statement {
    /// What the person reads and signs. Every field is in it.
    pub fn text(&self) -> String {
        let what = if self.admit {
            "Let this device read and send my messages."
        } else {
            "Take this device out of my account. It will no longer read or send my messages."
        };
        format!(
            "Ledger Chat\n\n{what}\n\nAccount: 0x{}\nDevice: {}\nNumber: {}\nDate: {} ({})\nPrevious: {}\nNetwork: {NETWORK}",
            hex(&self.address), hex(&self.device.0), self.number, date(self.issued_at.min(253_402_300_799)), self.issued_at, hex(&self.previous)
        )
    }
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[b"wire/statement/v1", &self.to_bytes()])
    }
}

/// The hash that `personal_sign` signs (EIP-191).
pub fn personal_hash(text: &str) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(format!("\x19Ethereum Signed Message:\n{}", text.len()).as_bytes());
    h.update(text.as_bytes());
    h.finalize().into()
}

/// The address of a public key.
pub fn address_of(key: &VerifyingKey) -> Address {
    let point = key.to_sec1_point(false);
    let hash: [u8; 32] = Keccak256::digest(point.as_bytes().get(1..).unwrap_or_default()).into();
    let mut a = [0; 20];
    a.iter_mut().zip(hash.iter().skip(12)).for_each(|(to, from)| *to = *from);
    a
}

impl SignedStatement {
    pub fn account(&self) -> AccountId {
        AccountId::of(&self.statement.address)
    }
    /// The account's own key signed it. A contract wallet cannot be checked without a network: it is not accepted here.
    pub fn verify(&self) -> Result<(), IdentityError> {
        let bad = IdentityError::BadSignature;
        let (rs, v) = self.signature.split_at(64);
        let v = match v {
            [v @ (0 | 1)] => *v,
            [v @ (27 | 28)] => *v - 27,
            _ => return Err(bad),
        };
        let sig = EcdsaSignature::from_slice(rs).map_err(|_| bad)?;
        // The other half of the curve gives a second valid signature for the same text. Only one is taken.
        if sig.normalize_s() != sig {
            return Err(bad);
        }
        let hash = personal_hash(&self.statement.text());
        let id = RecoveryId::from_byte(v).ok_or(bad)?;
        let key = VerifyingKey::recover_from_prehash(&hash, &sig, id).map_err(|_| bad)?;
        if address_of(&key) == self.statement.address {
            Ok(())
        } else {
            Err(bad)
        }
    }
}

/// The devices of an account, after checking everything it has said about them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    pub active: Vec<DeviceId>,
    pub revoked: Vec<DeviceId>,
    pub count: u32,
    pub head: [u8; 32],
}

pub type Chain = List<SignedStatement, MAX_CHAIN>;

impl Devices {
    pub fn from_chain(account: AccountId, chain: &[SignedStatement]) -> Result<Self, IdentityError> {
        chain.iter().try_fold(Self::default(), |d, s| d.then(account, s))
    }
    /// The devices after one more statement, or why it does not fit.
    pub fn then(mut self, account: AccountId, s: &SignedStatement) -> Result<Self, IdentityError> {
        let st = &s.statement;
        if s.account() != account || Some(st.number) != self.count.checked_add(1) || st.previous != self.head {
            return Err(IdentityError::BrokenChain);
        }
        if self.count as usize >= MAX_CHAIN {
            return Err(IdentityError::TooManyDevices);
        }
        s.verify()?;
        let at = self.active.iter().position(|d| *d == st.device);
        match (st.admit, at) {
            (true, None) if !self.revoked.contains(&st.device) => {
                if self.active.len() >= MAX_DEVICES {
                    return Err(IdentityError::TooManyDevices);
                }
                self.active.push(st.device);
            }
            (true, _) => return Err(IdentityError::DeviceUsed),
            (false, Some(i)) => {
                self.active.remove(i);
                self.revoked.push(st.device);
            }
            (false, None) => return Err(IdentityError::DeviceUnknown),
        }
        self.count = st.number;
        self.head = st.hash();
        Ok(self)
    }
}
