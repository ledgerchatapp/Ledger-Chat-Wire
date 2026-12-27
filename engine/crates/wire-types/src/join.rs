//! What a commit carries to show that it is allowed. It travels in the open part of the commit, so every member checks
//! the same proof as the server does.

use crate::{wire_enum, wire_struct, AccountId, DeviceId, GroupId, List, SignedStatement, Wire};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

wire_enum! {
    /// Who an invitation is for.
    pub enum Audience {
        1 => Account(AccountId),
        /// Whoever holds the private half of this key: it goes in the link, after the `#`, and no server sees it.
        2 => Link([u8; 32]),
    }
}
wire_struct! {
    pub struct Invitation {
        pub group: GroupId,
        pub audience: Audience,
        /// Has to be the group's own number, which goes up when somebody is put out: older invitations end there.
        pub generation: u32,
        /// Seconds since 1970, by the server's clock.
        pub expires_at: u64,
        pub inviter: DeviceId,
        pub signature: [u8; 64],
    }
    pub struct Ticket {
        pub invitation: Invitation,
        /// For a link: its key signs the group and the device that comes in, so a ticket seen by others is no use to them.
        pub proof: Option<[u8; 64]>,
    }
    /// A device says that its person leaves. A member cannot take itself out in MLS, so somebody else does it with this.
    pub struct Leave {
        pub group: GroupId,
        pub device: DeviceId,
        pub signature: [u8; 64],
    }
    /// The open part of every commit.
    pub struct Evidence {
        /// Names the commit, so that sending it twice does it once.
        pub id: [u8; 16],
        pub ticket: Option<Ticket>,
        pub leaves: List<Leave, 16>,
        /// Statements that take devices out of their accounts.
        pub revocations: List<SignedStatement, 16>,
    }
}

/// Signed bytes always start with what they are for, so a signature for one thing is never good for another.
pub fn sign(key: &SigningKey, purpose: &str, message: &[u8]) -> [u8; 64] {
    key.sign(&labelled(purpose, message)).to_bytes()
}
pub fn verify(key: &[u8; 32], purpose: &str, message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(key)
        .is_ok_and(|k| k.verify_strict(&labelled(purpose, message), &Signature::from_bytes(signature)).is_ok())
}
fn labelled(purpose: &str, message: &[u8]) -> Vec<u8> {
    [b"ledger-wire/v1/", purpose.as_bytes(), b"\0", message].concat()
}

impl Invitation {
    fn signed_part(&self) -> Vec<u8> {
        Invitation { signature: [0; 64], ..self.clone() }.to_bytes()
    }
    pub fn new(key: &SigningKey, group: GroupId, audience: Audience, generation: u32, expires_at: u64) -> Self {
        let inviter = DeviceId(key.verifying_key().to_bytes());
        let mut i = Self { group, audience, generation, expires_at, inviter, signature: [0; 64] };
        i.signature = sign(key, "invitation", &i.signed_part());
        i
    }
    pub fn signature_is_good(&self) -> bool {
        verify(&self.inviter.0, "invitation", &self.signed_part(), &self.signature)
    }
}
impl Ticket {
    pub fn for_link(invitation: Invitation, link_key: &SigningKey, device: DeviceId) -> Self {
        let proof = sign(link_key, "join", &(invitation.group.0, device.0).concat());
        Self { invitation, proof: Some(proof) }
    }
    /// It lets this person in, on this device.
    pub fn is_for(&self, account: AccountId, device: DeviceId) -> bool {
        match (&self.invitation.audience, &self.proof) {
            (Audience::Account(a), None) => *a == account,
            (Audience::Link(k), Some(p)) => verify(k, "join", &(self.invitation.group.0, device.0).concat(), p),
            _ => false,
        }
    }
}
trait Concat {
    fn concat(&self) -> Vec<u8>;
}
impl Concat for ([u8; 32], [u8; 32]) {
    fn concat(&self) -> Vec<u8> {
        [self.0, self.1].as_flattened().to_vec()
    }
}
impl Leave {
    pub fn new(key: &SigningKey, group: GroupId) -> Self {
        Self { group, device: DeviceId(key.verifying_key().to_bytes()), signature: sign(key, "leave", &group.0) }
    }
    pub fn is_good(&self, group: GroupId) -> bool {
        self.group == group && verify(&self.device.0, "leave", &group.0, &self.signature)
    }
}
