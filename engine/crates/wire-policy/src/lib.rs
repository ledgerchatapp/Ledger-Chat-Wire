//! Who may do what in a group.
//!
//! OpenMLS makes sure that a commit is well formed and signed by a member. It does not know who the members are, or what
//! they are allowed to do: that is decided here. The same functions run on every device and on the server, over nothing
//! but the group and the commit, so all of them reach the same answer. If a server ever let through what this refuses,
//! the devices would stop at that point and say so, instead of following it.

use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, Credential, CredentialType, Extension, ExtensionType, Extensions,
    GroupContext, LeafNode, Proposal, ProposalOrRefType, RequiredCapabilitiesExtension, Sender, StagedCommit,
    UnknownExtension,
};
use std::collections::BTreeSet;
use wire_types::{wire_enum, wire_struct, AccountId, DeviceId, Evidence, GroupId, List, SignedStatement, Wire};

/// X25519 with ML-KEM-768, AES-256-GCM, SHA-384 and Ed25519. No group has any other.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;
/// Where the rules of a group live inside it. From the range for private use (RFC 9420 §17.3).
pub const POLICY_EXTENSION: u16 = 0xF0A1;
pub const MAX_GROUP_DEVICES: usize = 250;
/// Room for a phone whose clock, or whose reading of an old commit, is not exact.
const EXPIRY_SLACK_SECS: u64 = 120;

wire_enum! {
    pub enum Kind {
        /// Two people. Any device of either comes in by itself.
        1 => Dm,
        /// One person's own devices.
        2 => OwnDevices,
        /// An owner, admins and members.
        3 => Channel,
    }
}
wire_struct! {
    /// The rules, kept in the group's own state: changing them takes a commit, and every member checks it.
    pub struct GroupPolicy {
        pub kind: Kind,
        /// Two in a private chat, one everywhere else.
        pub owners: List<AccountId, 2>,
        /// What was drawn to name a channel; zeros in the others.
        pub nonce: [u8; 32],
        pub admins: List<AccountId, 50>,
        pub banned: List<AccountId, 2000>,
        /// Goes up when somebody is put out. An invitation from before no longer works.
        pub generation: u32,
        pub members_invite: bool,
        /// Only the owner and the admins write.
        pub announcements: bool,
    }
}

/// Why a commit, or a whole group, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    WrongSuite,
    NoPolicy,
    /// The rules contradict themselves, or are not those of the group's name.
    BadPolicy,
    /// A leaf without a good signature from its account.
    BadDevice,
    /// A kind of proposal, or a way to send it, that nobody uses here.
    ForbiddenProposal,
    NotAllowedToAdd,
    NotAllowedToRemove,
    NotAllowedToChange,
    Banned,
    TooManyDevices,
    /// An invitation that is not good, not for this person, or not any more.
    BadTicket,
    /// A device changes who it is in the middle of a group.
    IdentityChanged,
    /// Somebody was put out and could still come back.
    HalfExpelled,
    NotAllowedToWrite,
}
impl std::fmt::Display for Deny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Deny {}

/// One device in a group, already checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub account: AccountId,
    pub device: DeviceId,
}

/// What every device says it understands: this suite, these rules, and nothing more.
pub fn capabilities() -> Capabilities {
    let rules = [ExtensionType::Unknown(POLICY_EXTENSION), ExtensionType::LastResort];
    Capabilities::new(None, Some(&[SUITE]), Some(&rules), None, Some(&[CredentialType::Basic]))
}

/// A device's credential: the statement with which its account let it in.
pub fn credential(admission: &SignedStatement) -> Credential {
    BasicCredential::new(admission.to_bytes()).into()
}

/// Who a leaf is. OpenMLS has checked that the leaf holds this key; this checks that the account vouches for the key.
pub fn member(credential: &Credential, signature_key: &[u8]) -> Result<Member, Deny> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|_| Deny::BadDevice)?;
    let s = SignedStatement::from_bytes(basic.identity()).map_err(|_| Deny::BadDevice)?;
    if !s.statement.admit || s.statement.device.0 != signature_key || s.verify().is_err() {
        return Err(Deny::BadDevice);
    }
    Ok(Member { account: s.account(), device: s.statement.device })
}
fn leaf_member(leaf: &LeafNode) -> Result<Member, Deny> {
    member(leaf.credential(), leaf.signature_key().as_slice())
}

impl GroupPolicy {
    pub fn dm(a: AccountId, b: AccountId) -> Self {
        Self::with(Kind::Dm, vec![a.min(b), a.max(b)], [0; 32])
    }
    pub fn own_devices(a: AccountId) -> Self {
        Self::with(Kind::OwnDevices, vec![a], [0; 32])
    }
    pub fn channel(owner: AccountId, nonce: [u8; 32]) -> Self {
        Self::with(Kind::Channel, vec![owner], nonce)
    }
    fn with(kind: Kind, owners: Vec<AccountId>, nonce: [u8; 32]) -> Self {
        let (admins, banned) = (List::default(), List::default());
        Self {
            kind,
            owners: List(owners),
            nonce,
            admins,
            banned,
            generation: 0,
            members_invite: false,
            announcements: false,
        }
    }
    /// Everything that a group keeps in its state: these rules, and that every member has to understand them.
    pub fn extensions(&self) -> Result<Extensions<GroupContext>, Deny> {
        let needs = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(POLICY_EXTENSION)], &[], &[]);
        let rules = UnknownExtension(self.to_bytes());
        Extensions::from_vec(vec![Extension::RequiredCapabilities(needs), Extension::Unknown(POLICY_EXTENSION, rules)])
            .map_err(|_| Deny::BadPolicy)
    }
    fn from_extensions(all: &Extensions<GroupContext>) -> Result<Self, Deny> {
        let raw = all.unknown(POLICY_EXTENSION).ok_or(Deny::NoPolicy)?;
        let policy = Self::from_bytes(&raw.0).map_err(|_| Deny::BadPolicy)?;
        // Nothing else fits in the state of a group: what one client does not know, it cannot pass over in silence.
        if policy.extensions()? == *all {
            Ok(policy)
        } else {
            Err(Deny::BadPolicy)
        }
    }
    pub fn of(context: &GroupContext) -> Result<Self, Deny> {
        Self::from_extensions(context.extensions())
    }
    /// The name that a group with these owners has to have.
    pub fn group_id(&self) -> Result<GroupId, Deny> {
        match (&self.kind, self.owners.0.as_slice()) {
            (Kind::Dm, [a, b]) if a < b => Ok(GroupId::dm(*a, *b)),
            (Kind::OwnDevices, [a]) => Ok(GroupId::own_devices(*a)),
            (Kind::Channel, [a]) => Ok(GroupId::channel(*a, &self.nonce)),
            _ => Err(Deny::BadPolicy),
        }
    }
    /// Whether the others take this person out when they ask for it. The owner of a channel stays.
    pub fn may_leave(&self, a: &AccountId) -> bool {
        self.kind != Kind::Channel || !self.is_owner(a)
    }
    pub fn is_owner(&self, a: &AccountId) -> bool {
        self.owners.0.contains(a)
    }
    pub fn is_admin(&self, a: &AccountId) -> bool {
        self.is_owner(a) || self.admins.0.contains(a)
    }
    pub fn may_write(&self, a: &AccountId) -> bool {
        !self.announcements || self.is_admin(a)
    }
    fn may_invite(&self, a: &AccountId) -> bool {
        self.kind == Kind::Channel && (self.members_invite || self.is_admin(a))
    }
    /// The change from these rules to `new`, made by `who`.
    fn check_change(&self, new: &Self, who: &AccountId) -> Result<(), Deny> {
        let fixed = self.kind == new.kind && self.owners == new.owners && self.nonce == new.nonce;
        let admins_kept = self.admins == new.admins || self.is_owner(who);
        // An admin cannot put the owner out by writing their name in the list.
        let nobody_above = !new.banned.0.iter().any(|b| self.is_owner(b));
        if fixed
            && admins_kept
            && nobody_above
            && new.generation >= self.generation
            && self.is_admin(who)
            && self.kind == Kind::Channel
        {
            Ok(())
        } else {
            Err(Deny::NotAllowedToChange)
        }
    }
}

/// A group as it stands: what a device checks before it comes in, and the server before it opens it.
pub fn check_group(id: GroupId, context: &GroupContext, members: &[Member]) -> Result<GroupPolicy, Deny> {
    if context.ciphersuite() != SUITE {
        return Err(Deny::WrongSuite);
    }
    let policy = GroupPolicy::of(context)?;
    if context.group_id().as_slice() != id.0 || policy.group_id()? != id {
        return Err(Deny::BadPolicy);
    }
    if members.len() > MAX_GROUP_DEVICES {
        return Err(Deny::TooManyDevices);
    }
    for m in members {
        if policy.kind != Kind::Channel && !policy.is_owner(&m.account) {
            return Err(Deny::NotAllowedToAdd);
        }
        if policy.banned.0.contains(&m.account) {
            return Err(Deny::Banned);
        }
    }
    Ok(policy)
}

/// What a commit does to the people in the group, once it is known to be allowed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub added: Vec<Member>,
    pub removed: Vec<Member>,
    pub policy: Option<GroupPolicy>,
}
impl Change {
    /// Nobody came or went and no rule changed: only keys were renewed.
    pub fn is_only_keys(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.policy.is_none()
    }
}

pub struct CommitView<'a> {
    pub group: GroupId,
    /// The group before the commit.
    pub context: &'a GroupContext,
    /// Everybody before the commit, by the index of their leaf.
    pub members: &'a dyn Fn(u32) -> Option<Member>,
    pub all: &'a [Member],
    pub sender: &'a Sender,
    pub staged: &'a StagedCommit,
    pub evidence: &'a Evidence,
    /// Seconds since 1970, when the server took it.
    pub accepted_at: u64,
    /// Devices that an earlier commit of this group took out because their account did. They never come back.
    pub revoked: &'a dyn Fn(&DeviceId) -> bool,
}

pub fn check_commit(v: &CommitView<'_>) -> Result<Change, Deny> {
    let policy = &GroupPolicy::of(v.context)?;
    let mut change = Change::default();
    let mut left: BTreeSet<AccountId> = BTreeSet::new();
    for l in &v.evidence.leaves.0 {
        let who = v.all.iter().find(|m| m.device == l.device).ok_or(Deny::NotAllowedToRemove)?;
        // The owner of a channel does not go: nobody could let anybody in, put anybody out or open it again.
        if !l.is_good(v.group) || !policy.may_leave(&who.account) {
            return Err(Deny::NotAllowedToRemove);
        }
        left.insert(who.account);
    }
    let mut out: BTreeSet<Member> = BTreeSet::new();
    for s in &v.evidence.revocations.0 {
        if s.statement.admit || s.verify().is_err() {
            return Err(Deny::NotAllowedToRemove);
        }
        out.insert(Member { account: s.account(), device: s.statement.device });
    }

    // Who makes it.
    let new_leaf = v.staged.update_path_leaf_node().map(leaf_member).transpose()?;
    let (author, joins) = match v.sender {
        Sender::Member(i) => {
            let m = (v.members)(i.u32()).ok_or(Deny::BadDevice)?;
            if new_leaf.is_some_and(|n| n != m) {
                return Err(Deny::IdentityChanged);
            }
            (m, false)
        }
        Sender::NewMemberCommit => (new_leaf.ok_or(Deny::BadDevice)?, true),
        _ => return Err(Deny::ForbiddenProposal),
    };
    if (v.revoked)(&author.device) || out.contains(&author) {
        return Err(Deny::NotAllowedToAdd);
    }

    // What it proposes. Only what the author writes in the commit itself: nothing is taken from somebody else's proposal.
    for q in v.staged.queued_proposals() {
        if q.proposal_or_ref_type() != ProposalOrRefType::Proposal {
            return Err(Deny::ForbiddenProposal);
        }
        match q.proposal() {
            Proposal::Add(a) if !joins => change.added.push(leaf_member(a.key_package().leaf_node())?),
            Proposal::Remove(r) => {
                let m = (v.members)(r.removed().u32()).ok_or(Deny::NotAllowedToRemove)?;
                // Who comes in from outside can only take out their own older self.
                if joins && m != author {
                    return Err(Deny::NotAllowedToRemove);
                }
                change.removed.push(m);
            }
            Proposal::GroupContextExtensions(g) if !joins => {
                let new = GroupPolicy::from_extensions(g.extensions())?;
                policy.check_change(&new, &author.account)?;
                change.policy = Some(new);
            }
            Proposal::ExternalInit(_) if joins => {}
            _ => return Err(Deny::ForbiddenProposal),
        }
    }
    let after = change.policy.as_ref().unwrap_or(policy);
    let belongs = |a: &AccountId| v.all.iter().any(|m| m.account == *a);

    // Who goes.
    for m in &change.removed {
        let own_older_self = joins && *m == author;
        if own_older_self || out.contains(m) || left.contains(&m.account) {
            continue;
        }
        let above = policy.is_owner(&m.account) || (policy.is_admin(&m.account) && !policy.is_owner(&author.account));
        if policy.kind != Kind::Channel || !policy.is_admin(&author.account) || above {
            return Err(Deny::NotAllowedToRemove);
        }
        // Put out means all of their devices, no way back in, and no older invitation left.
        let still_in = v.all.iter().any(|o| o.account == m.account && !change.removed.contains(o));
        if still_in || !after.banned.0.contains(&m.account) || after.generation <= policy.generation {
            return Err(Deny::HalfExpelled);
        }
    }

    // Who comes.
    let comes: Vec<Member> = if joins { vec![author] } else { change.added.clone() };
    for m in &comes {
        if after.banned.0.contains(&m.account) {
            return Err(Deny::Banned);
        }
        if (v.revoked)(&m.device) || out.contains(m) {
            return Err(Deny::BadDevice);
        }
        let allowed = match policy.kind {
            Kind::Dm | Kind::OwnDevices => policy.is_owner(&m.account),
            Kind::Channel => {
                belongs(&m.account) && !left.contains(&m.account)
                    || policy.is_owner(&m.account)
                    || (!joins && policy.may_invite(&author.account))
                    || (joins && ticket_lets_in(v, policy, m)?)
            }
        };
        if !allowed {
            return Err(Deny::NotAllowedToAdd);
        }
    }
    if joins {
        change.added = comes;
    }
    if v.all.len() + change.added.len() - change.removed.len().min(v.all.len()) > MAX_GROUP_DEVICES {
        return Err(Deny::TooManyDevices);
    }
    Ok(change)
}

fn ticket_lets_in(v: &CommitView<'_>, policy: &GroupPolicy, m: &Member) -> Result<bool, Deny> {
    let Some(t) = &v.evidence.ticket else { return Ok(false) };
    let i = &t.invitation;
    let inviter = v.all.iter().find(|x| x.device == i.inviter).ok_or(Deny::BadTicket)?;
    let good = i.group == v.group
        && i.generation == policy.generation
        && i.expires_at.saturating_add(EXPIRY_SLACK_SECS) >= v.accepted_at
        && policy.may_invite(&inviter.account)
        && i.signature_is_good()
        && t.is_for(m.account, m.device);
    if good {
        Ok(true)
    } else {
        Err(Deny::BadTicket)
    }
}
