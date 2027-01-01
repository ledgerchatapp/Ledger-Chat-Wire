//! What a device asks of the server, and what it answers. The server knows which device is asking: it has checked its
//! signature before (docs/protocol/WIRE_SPEC.md §7).

use crate::{
    wire_enum, wire_struct, AccountId, Blob, Chain, DeviceId, GroupId, Hash, List, Proven, Question, SignedStatement,
    Span, MAX_PATH,
};

pub const MAX_COMMIT: usize = 1 << 20;
pub const MAX_WELCOME: usize = 1 << 20;
pub const MAX_TREE: usize = 2 << 20;
/// A sealed message. Files travel apart.
pub const MAX_MESSAGE: usize = 516 * 1024;
/// The entries of one answer stop here: a phone with a bad connection gets them in pieces, and what it has got is kept.
pub const MAX_ANSWER: usize = 4 << 20;
pub const MAX_KEY_PACKAGE: usize = 8 * 1024;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_BATCH: usize = 8;
pub const MAX_GROUPS: usize = 10_000;
pub const MAX_KEY_PACKAGES: usize = 50;
/// Entries that a device names at once to find where its past and the server's part.
pub const MAX_PLACES: usize = 512;
/// The largest request or answer there is: a batch of messages, or a commit with its welcome and the way in, and what goes around.
pub const MAX_FRAME: usize = 5 << 20;

pub type MessageId = [u8; 16];

wire_struct! {
    pub struct Register { pub chain: Chain }
    pub struct KeyPackages {
        pub one_use: List<Blob<MAX_KEY_PACKAGE>, MAX_KEY_PACKAGES>,
        /// Handed out when the others run out, as many times as it takes. When there is one here, the device begins again:
        /// those of before, which are about to be past their date, are not given to anybody any more.
        pub last_resort: Option<Blob<MAX_KEY_PACKAGE>>,
    }
    /// Its own name, that of entry 0, is the beginning of the SHA-256 of its `group_info`.
    pub struct CreateGroup {
        pub group: GroupId,
        pub group_info: Blob<MAX_COMMIT>,
        pub tree: Blob<MAX_TREE>,
        /// What the owner drew to name a channel.
        pub nonce: [u8; 32],
    }
    pub struct Commit {
        pub group: GroupId,
        /// The same as in its evidence.
        pub id: MessageId,
        pub commit: Blob<MAX_COMMIT>,
        /// For the devices that come in with it.
        pub welcome: Option<Blob<MAX_WELCOME>>,
        /// How to come in after it.
        pub group_info: Blob<MAX_COMMIT>,
    }
    pub struct Sealed {
        pub id: MessageId,
        pub bytes: Blob<MAX_MESSAGE>,
    }
    pub struct Publish {
        pub group: GroupId,
        pub messages: List<Sealed, MAX_BATCH>,
    }
    pub struct Fetch {
        pub group: GroupId,
        pub after: u64,
        /// The name of the entry at `after`, or zeros if the device came in there and did not see it. If the server has
        /// another in that place, it went back to an old copy of itself and wrote on from there.
        pub last: MessageId,
    }
    /// An entry that a device has read, and where.
    pub struct Place { pub seq: u64, pub id: MessageId }
    pub struct Places { pub group: GroupId, pub read: List<Place, MAX_PLACES> }
    pub struct Entry {
        /// 1, 2, 3… in its group, with no gaps.
        pub seq: u64,
        /// Milliseconds since 1970, by the server's clock.
        pub accepted_at: u64,
        /// True for a commit, false for a message.
        pub is_commit: bool,
        /// Whether the device that asks is the one that sent it, as the server saw it. Inside, anybody in the group can
        /// write that an envelope is from somebody else: who sends it is closed with a key that they all have.
        pub yours: bool,
        pub id: MessageId,
        pub bytes: Blob<MAX_COMMIT>,
    }
    pub struct Entries {
        pub group: GroupId,
        pub entries: List<Entry, MAX_ENTRIES>,
        pub more: bool,
    }
    pub struct ClaimedKeyPackage { pub device: DeviceId, pub key_package: Blob<MAX_KEY_PACKAGE> }
    pub struct JoinInfo {
        pub group: GroupId,
        pub group_info: Blob<MAX_COMMIT>,
        pub tree: Blob<MAX_TREE>,
    }
    pub struct Welcome {
        /// Its place in the queue of this device.
        pub number: u64,
        pub group: GroupId,
        /// The commit that let the device in. What comes after it is for the device.
        pub seq: u64,
        pub welcome: Blob<MAX_WELCOME>,
        pub tree: Blob<MAX_TREE>,
    }
    pub struct GroupHead { pub group: GroupId, pub last_seq: u64 }
    /// A group of this person, for a device that comes back.
    pub struct GroupState {
        pub head: GroupHead,
        /// The name of its last entry. Before the first, that of its opening: two groups opened with the same name, one of
        /// them lost, are not the same group.
        pub last: MessageId,
        /// Accounts with a device in it that is no longer theirs. Somebody has to take it out.
        pub gone: List<AccountId, 16>,
    }
    pub struct Accepted { pub group: GroupId, pub seq: u64 }
    pub struct Published {
        pub group: GroupId,
        /// One for each message taken, in order.
        pub seqs: List<u64, MAX_BATCH>,
        /// Why it stopped, if it did not take them all.
        pub stopped: Option<Refusal>,
    }
}

wire_enum! {
    pub enum Request {
        /// The first thing a device says, and again whenever its account's chain grows.
        1 => Register(Register),
        2 => AddKeyPackages(KeyPackages),
        3 => ClaimKeyPackages(AccountId),
        4 => GetChain(AccountId),
        5 => CreateGroup(CreateGroup),
        6 => Commit(Commit),
        7 => Publish(Publish),
        8 => Fetch(Fetch),
        /// The groups this person belongs to, on any device.
        9 => ListGroups,
        10 => GetJoinInfo(GroupId),
        /// Welcomes after this number; the ones up to it can go.
        11 => FetchWelcomes(u64),
        12 => AppendStatement(SignedStatement),
        /// Which of these entries does the server still have? Asked when it seems to have gone back.
        13 => Common(Places),
        /// The same as `GetChain`, with the proof that everybody else is given the same.
        14 => Prove(Question),
        /// Two devices saw the log at two sizes. Is it one log?
        15 => LogPath(Span),
    }
}
wire_enum! {
    pub enum Refusal {
        /// The device is not in its account's chain, or was taken out of it.
        1 => NotAllowed,
        2 => Malformed,
        /// Somebody else's commit came first. Read it and try again.
        3 => EpochMoved,
        /// Sealed before people came or went. It was not taken and never will be: seal it again.
        4 => EpochTooOld,
        5 => NotFound,
        6 => AlreadyExists,
        /// The commit breaks a rule of the group.
        7 => AgainstPolicy,
        8 => Busy,
        9 => TooMany,
        /// Somebody already let this device in, and its welcome is here. Coming in by itself now would skip what was said since.
        10 => WelcomeWaiting,
        /// The device is ahead of the server, or read something else in that place: the server was put back from a copy.
        11 => WentBack,
    }
}
wire_enum! {
    pub enum Response {
        1 => Done,
        2 => Refused(Refusal),
        3 => KeyPackages(List<ClaimedKeyPackage, 10>),
        4 => Chain(Chain),
        5 => Accepted(Accepted),
        6 => Published(Published),
        7 => Entries(Entries),
        8 => Groups(List<GroupState, MAX_GROUPS>),
        9 => JoinInfo(JoinInfo),
        10 => Welcomes(List<Welcome, 16>),
        /// How many of its one-use key packages are left.
        11 => KeyPackageCount(u32),
        /// The last of those entries that the server has, if it has any.
        12 => Common(Option<u64>),
        13 => Proven(Box<Proven>),
        14 => LogPath(List<Hash, MAX_PATH>),
    }
}
wire_enum! {
    /// What the server says without being asked. It only says where to look.
    pub enum Push {
        1 => Group(GroupHead),
        2 => Welcome,
        3 => Account(AccountId),
    }
}
