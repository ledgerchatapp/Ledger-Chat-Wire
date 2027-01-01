//! The delivery service: it puts the messages of each group in order, checks that every commit follows the rules, and
//! keeps sealed envelopes until they are read. It never holds a key that opens one.
//!
//! This file has no network and no database in it: it works on a [`store::Tx`], so the simulator runs exactly what
//! production runs.

#[cfg(feature = "server")]
pub mod gate;
pub mod mem;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod store;

use ed25519_dalek::SigningKey;
use openmls::prelude::{tls_codec::DeserializeBytes, tls_codec::Serialize, *};
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use store::{GroupRow, NewWelcome, Seat, StoreError, Tx};
use wire_log::Book;
use wire_policy::{check_commit, check_group, member, Change, CommitView, GroupPolicy, Kind, Member, SUITE};
use wire_types::{Commit, GroupId, KeyPackages, *};

/// How many epochs back a message may have been sealed, when only keys were renewed since.
pub const PAST_EPOCHS: u64 = 5;

/// Something to tell a device that is connected.
pub type Notice = (DeviceId, Push);

enum Stop {
    Refuse(Refusal),
    Store(StoreError),
}
impl From<Refusal> for Stop {
    fn from(r: Refusal) -> Self {
        Self::Refuse(r)
    }
}
impl From<StoreError> for Stop {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
type Done<T> = Result<T, Stop>;

fn malformed<E>(_: E) -> Refusal {
    Refusal::Malformed
}

#[derive(Default)]
pub struct Service {
    crypto: RustCrypto,
    /// What the log of accounts is signed with. Without it there is no log, and whoever asks is told so.
    log: Option<SigningKey>,
}

/// A group rebuilt from what the server hands to whoever joins: one single copy of the truth, checked every time.
struct Standing {
    group: PublicGroup,
    policy: GroupPolicy,
    seats: Vec<(u32, Member)>,
}

impl Service {
    /// The same, with a log of accounts.
    pub fn with_log(key: SigningKey) -> Self {
        Self { log: Some(key), ..Self::default() }
    }

    /// One request. On `Err` the caller undoes the transaction; a refusal changes nothing either.
    pub fn handle(
        &self,
        tx: &mut dyn Tx,
        device: DeviceId,
        r: Request,
        now_ms: u64,
    ) -> Result<(Response, Vec<Notice>), StoreError> {
        let mut notices = Vec::new();
        match self.answer(tx, device, r, now_ms, &mut notices) {
            Ok(response) => Ok((response, notices)),
            Err(Stop::Refuse(why)) => Ok((Response::Refused(why), Vec::new())),
            Err(Stop::Store(e)) => Err(e),
        }
    }

    fn answer(
        &self,
        tx: &mut dyn Tx,
        device: DeviceId,
        r: Request,
        now_ms: u64,
        notices: &mut Vec<Notice>,
    ) -> Done<Response> {
        if let Request::Register(r) = r {
            return self.register(tx, device, &r.chain.0, now_ms, notices);
        }
        if let Request::GetChain(whose) = r {
            // Also for a device that is not in its account yet: it has to know what the account has said to go on from
            // there. A chain is no secret, and anybody who is signed in can ask for it.
            return Ok(Response::Chain(List(tx.chain(whose)?)));
        }
        if let Request::AppendStatement(s) = r {
            // Its account signed it, and that is enough: a device that is not in yet makes room for itself like this, and
            // anybody can tell a server that lost it.
            return self.append(tx, &s, now_ms, notices);
        }
        if let Request::Prove(q) = r {
            return self.prove(tx, &q, now_ms); // for whoever can ask for a chain
        }
        let account = tx.account_of(device)?.ok_or(Refusal::NotAllowed)?;
        let me = Member { account, device };
        Ok(match r {
            Request::Register(_) | Request::GetChain(_) | Request::AppendStatement(_) | Request::Prove(_) => {
                Response::Done
            }
            Request::LogPath(s) => {
                self.log.as_ref().ok_or(Refusal::NotFound)?;
                let book = tx.lock_log(false)?;
                Response::LogPath(List(book.between(tx, &s)?.ok_or(Refusal::NotFound)?))
            }
            Request::AddKeyPackages(k) => self.add_key_packages(tx, me, &k, now_ms)?,
            Request::ClaimKeyPackages(whose) => {
                let mut out = Vec::new();
                for d in Devices::from_chain(whose, &tx.chain(whose)?).map_err(malformed)?.active {
                    if let Some(k) = tx.take_key_package(d)? {
                        out.push(ClaimedKeyPackage { device: d, key_package: Blob(k) });
                    }
                }
                Response::KeyPackages(List(out))
            }
            Request::CreateGroup(c) => self.create(tx, me, &c, notices)?,
            Request::Commit(c) => self.commit(tx, me, &c, now_ms, notices)?,
            Request::Publish(p) => self.publish(tx, me, p, now_ms, notices)?,
            Request::Fetch(f) => {
                let seat = tx.seat(f.group, device)?.ok_or(Refusal::NotFound)?;
                let last = seat.until.unwrap_or(u64::MAX);
                let knows = f.last != MessageId::default();
                if knows && tx.named(f.group, f.after)?.is_some_and(|here| here != f.last) {
                    return Err(Refusal::WentBack.into());
                }
                let mut entries = tx.read(f.group, device, f.after.max(seat.from), last, MAX_ENTRIES + 1)?;
                let mut size = 0;
                let fits = entries.iter().take(MAX_ENTRIES).take_while(|e| {
                    size += e.bytes.0.len();
                    size <= MAX_ANSWER
                });
                // One at least, whatever its size: it is never larger than a frame.
                let fits = fits.count().max(1);
                let more = entries.len() > fits;
                entries.truncate(fits);
                Response::Entries(Entries { group: f.group, entries: List(entries), more })
            }
            Request::ListGroups => {
                let mut gone = std::collections::BTreeMap::<_, Vec<_>>::new();
                for (group, who) in tx.gone_of(account)? {
                    gone.entry(group).or_default().push(who);
                }
                let all = tx.groups_of(account)?.into_iter().map(|(head, last)| {
                    let mut gone = gone.remove(&head.group).unwrap_or_default();
                    gone.truncate(16);
                    GroupState { head, last, gone: List(gone) }
                });
                Response::Groups(List(all.collect()))
            }
            Request::GetJoinInfo(group) => {
                let row = self.visible(tx, group, me, true)?;
                Response::JoinInfo(JoinInfo { group, group_info: Blob(row.group_info), tree: Blob(row.tree) })
            }
            Request::Common(p) => {
                let seat = tx.seat(p.group, device)?.ok_or(Refusal::NotFound)?;
                let until = seat.until.unwrap_or(u64::MAX);
                let mut read = p.read.0;
                read.retain(|x| x.seq >= seat.from && x.seq <= until);
                Response::Common(tx.common(p.group, &read)?)
            }
            Request::FetchWelcomes(after) => Response::Welcomes(List(tx.welcomes(device, after, 16)?)),
        })
    }

    /// Writes in the log what an account has said and is not in it. It is done together with keeping a statement, and before
    /// answering about an account from which something is missing: from before there was a log, or from a copy.
    fn write_down(&self, tx: &mut dyn Tx, account: AccountId, now_ms: u64) -> Done<Book> {
        let mut book = tx.lock_log(true)?;
        if book.era == 0 {
            book = Book::begin(now_ms);
            tx.put_log(&book, None)?;
        }
        for c in tx.not_logged(account)? {
            book.write(tx, &c)?;
            tx.put_log(&book, Some(&c))?;
        }
        Ok(book)
    }
    /// The chain of an account as everybody is given it, or nothing. If the log and the chain are not the same, that is told as
    /// it is: whoever asks will see that they are not.
    fn prove(&self, tx: &mut dyn Tx, q: &Question, now_ms: u64) -> Done<Response> {
        let key = self.log.as_ref().ok_or(Refusal::NotFound)?;
        // Looked at before having the log, so that it is only taken to write when there is something to write.
        let book = if tx.log_has_begun()? && tx.not_logged(q.account)?.is_empty() {
            tx.lock_log(false)?
        } else {
            self.write_down(tx, q.account, now_ms)?
        };
        let chain = tx.chain(q.account)?;
        if !tx.not_logged(q.account)?.is_empty() {
            return Err(Refusal::Busy.into()); // somebody said something at this very moment
        }
        let page = book.page(tx, key, q.account, q.seen.as_ref(), now_ms)?;
        Ok(Response::Proven(Box::new(page.with(List(chain)))))
    }

    fn append(&self, tx: &mut dyn Tx, s: &SignedStatement, now_ms: u64, notices: &mut Vec<Notice>) -> Done<Response> {
        let account = s.account();
        tx.lock_chain(account)?;
        let chain = tx.chain(account)?;
        if !chain.iter().any(|k| k.statement == s.statement) {
            Devices::from_chain(account, &chain).map_err(malformed)?.then(account, s).map_err(malformed)?;
            if s.statement.admit && tx.account_of(s.statement.device)?.is_some() {
                return Err(Refusal::NotAllowed.into());
            }
            self.said(tx, s, notices)?;
            if self.log.is_some() {
                self.write_down(tx, account, now_ms)?;
            }
        }
        Ok(Response::Done)
    }

    /// Keeps a statement that was checked. If it takes a device out, whoever shares a group with it has to know.
    fn said(&self, tx: &mut dyn Tx, s: &SignedStatement, notices: &mut Vec<Notice>) -> Done<()> {
        let account = s.account();
        tx.append_statement(account, s)?;
        // The person's other devices hear at once that there is a new one, or one less.
        for d in Devices::from_chain(account, &tx.chain(account)?).map_err(malformed)?.active {
            if d != s.statement.device {
                notices.push((d, Push::Account(account)));
            }
        }
        if !s.statement.admit {
            for (g, _) in tx.groups_of(account)? {
                let there = tx.seats(g.group)?;
                notices.extend(there.iter().filter(|s| s.until.is_none()).map(|s| (s.device, Push::Account(account))));
            }
        }
        Ok(())
    }

    fn register(
        &self,
        tx: &mut dyn Tx,
        device: DeviceId,
        chain: &[SignedStatement],
        now_ms: u64,
        notices: &mut Vec<Notice>,
    ) -> Done<Response> {
        let account = chain.first().ok_or(Refusal::Malformed)?.account();
        tx.lock_chain(account)?;
        let known = tx.chain(account)?;
        // One of the two is the beginning of the other. If they part, somebody signed two different pasts.
        if known.iter().zip(chain).any(|(a, b)| a.statement != b.statement) {
            return Err(Refusal::AlreadyExists.into());
        }
        let longest = if chain.len() > known.len() { chain } else { &known };
        let devices = Devices::from_chain(account, longest).map_err(malformed)?;
        if !devices.active.contains(&device) {
            return Err(Refusal::NotAllowed.into());
        }
        let new = chain.get(known.len()..).unwrap_or_default();
        for s in new {
            if s.statement.admit && tx.account_of(s.statement.device)?.is_some() {
                return Err(Refusal::NotAllowed.into()); // that device already speaks for somebody
            }
        }
        for s in new {
            self.said(tx, s, notices)?;
        }
        if self.log.is_some() && !new.is_empty() {
            self.write_down(tx, account, now_ms)?;
        }
        Ok(Response::Done)
    }

    fn add_key_packages(&self, tx: &mut dyn Tx, me: Member, k: &KeyPackages, now_ms: u64) -> Done<Response> {
        if k.last_resort.is_some() {
            let these: Vec<_> = k.one_use.0.iter().map(|b| b.0.as_slice()).collect();
            tx.keep_key_packages(me.device, &these)?;
        }
        let offered = k.one_use.0.iter().map(|b| (b, false)).chain(k.last_resort.iter().map(|b| (b, true)));
        for (bytes, last_resort) in offered {
            let parsed = KeyPackageIn::tls_deserialize_exact_bytes(&bytes.0).map_err(malformed)?;
            let now = LeafNodeLifetimePolicy::VerifyAt(now_ms / 1000);
            let kp =
                parsed.validate_with_lifetime_policy(&self.crypto, ProtocolVersion::Mls10, now).map_err(malformed)?;
            let leaf = kp.leaf_node();
            if kp.ciphersuite() != SUITE || member(leaf.credential(), leaf.signature_key().as_slice()) != Ok(me) {
                return Err(Refusal::Malformed.into());
            }
            tx.add_key_package(me.device, &bytes.0, last_resort)?;
        }
        Ok(Response::KeyPackageCount(tx.key_package_count(me.device)?))
    }

    /// A group, for somebody who may know that it exists. The name of a private chat can be worked out from two
    /// addresses, so for a stranger it is not there: otherwise anybody could ask who talks to whom.
    fn visible(&self, tx: &mut dyn Tx, group: GroupId, me: Member, whole: bool) -> Done<GroupRow> {
        let row = if whole { tx.lock_group(group)? } else { tx.lock_head(group)? };
        let row = row.ok_or(Refusal::NotFound)?;
        if row.by_name || tx.belongs(me.account, group)? {
            Ok(row)
        } else {
            Err(Refusal::NotFound.into())
        }
    }

    /// The group that this information and this tree describe, with everybody in it checked.
    fn standing(&self, id: GroupId, group_info: &[u8], tree: &[u8]) -> Result<Standing, Refusal> {
        let message = MlsMessageIn::tls_deserialize_exact_bytes(group_info).map_err(malformed)?;
        let MlsMessageBodyIn::GroupInfo(info) = message.extract() else { return Err(Refusal::Malformed) };
        let tree = RatchetTreeIn::tls_deserialize_exact_bytes(tree).map_err(malformed)?;
        let (group, info) = PublicGroup::from_external_with_lifetime_policy(
            &self.crypto,
            &MemoryStorage::default(),
            tree,
            info,
            ProposalStore::new(),
            // How long a key package may wait is checked when it comes in, not years later.
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(malformed)?;
        if info.extensions().external_pub().is_none() {
            return Err(Refusal::Malformed); // nobody could come in by themselves
        }
        let seats = group.members().map(|m| Ok((m.index.u32(), member(&m.credential, &m.signature_key)?)));
        let seats = seats.collect::<Result<Vec<_>, wire_policy::Deny>>().map_err(|_| Refusal::AgainstPolicy)?;
        let all: Vec<Member> = seats.iter().map(|s| s.1).collect();
        let policy = check_group(id, group.group_context(), &all).map_err(|_| Refusal::AgainstPolicy)?;
        Ok(Standing { group, policy, seats })
    }

    fn create(&self, tx: &mut dyn Tx, me: Member, c: &CreateGroup, notices: &mut Vec<Notice>) -> Done<Response> {
        let s = self.standing(c.group, &c.group_info.0, &c.tree.0)?;
        let alone = matches!(s.seats.as_slice(), [(_, m)] if *m == me);
        if !alone || s.group.group_context().epoch().as_u64() != 0 || !s.policy.is_owner(&me.account) {
            return Err(Refusal::AgainstPolicy.into());
        }
        let opened = opening(&c.group_info.0);
        let (group_info, tree) = (c.group_info.0.clone(), c.tree.0.clone());
        let by_name = s.policy.kind == Kind::Channel;
        let row = GroupRow {
            id: c.group,
            epoch: 0,
            roster_epoch: 0,
            last_seq: 0,
            last: opened,
            last_at: 0,
            by_name,
            opened,
            group_info,
            tree,
        };
        if !tx.insert_group(&row)? {
            let mine = tx.lock_group(c.group)?.is_some_and(|r| r.opened == opened);
            // The answer got lost the first time; or somebody else opened it before.
            return if mine {
                Ok(Response::Accepted(Accepted { group: c.group, seq: 0 }))
            } else {
                Err(Refusal::AlreadyExists.into())
            };
        }
        tx.put_seat(c.group, &Seat { device: me.device, account: me.account, from: 0, until: None })?;
        for a in &s.policy.owners.0 {
            tx.add_person(c.group, *a)?;
            // Their devices can already come in by themselves.
            for d in Devices::from_chain(*a, &tx.chain(*a)?).map_err(malformed)?.active {
                if d != me.device {
                    notices.push((d, Push::Group(GroupHead { group: c.group, last_seq: 0 })));
                }
            }
        }
        Ok(Response::Accepted(Accepted { group: c.group, seq: 0 }))
    }

    fn commit(
        &self,
        tx: &mut dyn Tx,
        me: Member,
        c: &Commit,
        now_ms: u64,
        notices: &mut Vec<Notice>,
    ) -> Done<Response> {
        let mut row = self.visible(tx, c.group, me, true)?;
        if let Some(seq) = tx.find(c.group, me.device, c.id)? {
            // The answer got lost the first time.
            return Ok(Response::Accepted(Accepted { group: c.group, seq }));
        }
        let message = MlsMessageIn::tls_deserialize_exact_bytes(&c.commit.0).map_err(malformed)?;
        let message = message.try_into_protocol_message().map_err(malformed)?;
        match message.epoch().as_u64() {
            e if e < row.epoch => return Err(Refusal::EpochMoved.into()),
            e if e > row.epoch => return Err(Refusal::WentBack.into()),
            _ => {}
        }
        let now = now_ms / 1000;
        let Standing { mut group, seats, .. } = self.standing(c.group, &row.group_info, &row.tree)?;
        let processed = group
            .process_message_with_lifetime_policy(&self.crypto, message, LeafNodeLifetimePolicy::VerifyAt(now))
            .map_err(malformed)?;
        let evidence = Evidence::from_bytes(processed.aad()).map_err(malformed)?;
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(Refusal::Malformed.into());
        };
        let author = match &sender {
            Sender::Member(i) => seats.iter().find(|s| s.0 == i.u32()).map(|s| s.1),
            _ => staged.update_path_leaf_node().and_then(|l| member(l.credential(), l.signature_key().as_slice()).ok()),
        };
        if evidence.id != c.id || author != Some(me) {
            return Err(Refusal::Malformed.into());
        }
        let all: Vec<Member> = seats.iter().map(|s| s.1).collect();
        let change = check_commit(&CommitView {
            group: c.group,
            context: group.group_context(),
            members: &|i| seats.iter().find(|s| s.0 == i).map(|s| s.1),
            all: &all,
            sender: &sender,
            staged: &staged,
            evidence: &evidence,
            accepted_at: now,
            revoked: &|_| false, // asked below, of the chains themselves
        })
        .map_err(|_| Refusal::AgainstPolicy)?;
        if matches!(sender, Sender::NewMemberCommit) && tx.has_welcome(me.device, c.group)? {
            return Err(Refusal::WelcomeWaiting.into());
        }
        for m in &change.added {
            if tx.account_of(m.device)? != Some(m.account) {
                return Err(Refusal::AgainstPolicy.into());
            }
        }

        // What it hands to whoever comes next has to be this very group.
        group.merge_commit(&MemoryStorage::default(), *staged).map_err(malformed)?;
        let tree = RatchetTreeIn::from(group.export_ratchet_tree()).tls_serialize_detached().map_err(malformed)?;
        let next = self.standing(c.group, &c.group_info.0, &tree)?;
        let same = next.group.group_context() == group.group_context()
            && next.group.confirmation_tag() == group.confirmation_tag();
        let invites = matches!(sender, Sender::Member(_)) && !change.added.is_empty();
        if !same || invites != c.welcome.is_some() {
            return Err(Refusal::Malformed.into());
        }

        (row.last_seq, row.last, row.last_at) = (row.last_seq + 1, c.id, now_ms.max(row.last_at));
        row.epoch = group.group_context().epoch().as_u64();
        if !change.is_only_keys() {
            row.roster_epoch = row.epoch;
        }
        (row.group_info, row.tree) = (c.group_info.0.clone(), tree);
        let entry = Entry {
            seq: row.last_seq,
            accepted_at: row.last_at,
            is_commit: true,
            yours: true,
            id: c.id,
            bytes: Blob(c.commit.0.clone()),
        };
        tx.append(c.group, me.device, &entry)?;
        self.seat_people(tx, &row, &next.policy, &change, c.welcome.as_ref().map(|w| w.0.as_slice()), now_ms, notices)?;
        tx.update_group(&row)?;
        tell(tx, &row, me.device, notices)?;
        Ok(Response::Accepted(Accepted { group: c.group, seq: row.last_seq }))
    }

    #[allow(clippy::too_many_arguments)]
    fn seat_people(
        &self,
        tx: &mut dyn Tx,
        row: &GroupRow,
        policy: &GroupPolicy,
        change: &Change,
        welcome: Option<&[u8]>,
        now_ms: u64,
        notices: &mut Vec<Notice>,
    ) -> Done<()> {
        for m in &change.removed {
            if let Some(mut s) = tx.seat(row.id, m.device)? {
                s.until = Some(row.last_seq);
                tx.put_seat(row.id, &s)?;
                notices.push((m.device, Push::Group(GroupHead { group: row.id, last_seq: row.last_seq })));
            }
        }
        // Always in the same order, so that two commits that let in the same devices never wait for each other.
        let mut added = change.added.clone();
        added.sort();
        for m in &added {
            // Who comes back without having left keeps what was already theirs.
            let seated = tx.seat(row.id, m.device)?.filter(|s| s.until.is_none_or(|u| u == row.last_seq));
            let from = seated.map_or(row.last_seq - 1, |s| s.from);
            tx.put_seat(row.id, &Seat { device: m.device, account: m.account, from, until: None })?;
            tx.add_person(row.id, m.account)?;
            // The person's other devices come in by themselves, once they know.
            for d in Devices::from_chain(m.account, &tx.chain(m.account)?).map_err(malformed)?.active {
                if !tx.seat(row.id, d)?.is_some_and(|s| s.until.is_none()) {
                    notices.push((d, Push::Group(GroupHead { group: row.id, last_seq: row.last_seq })));
                }
            }
            if let Some(w) = welcome {
                let new = NewWelcome { group: row.id, seq: row.last_seq, welcome: w, tree: &row.tree };
                tx.add_welcome(m.device, &new, now_ms)?;
                notices.push((m.device, Push::Welcome));
            }
        }
        if policy.kind == Kind::Channel {
            let seats = tx.seats(row.id)?;
            for m in &change.removed {
                if !policy.is_owner(&m.account) && !seats.iter().any(|s| s.account == m.account && s.until.is_none()) {
                    tx.remove_person(row.id, m.account)?;
                }
            }
        }
        Ok(())
    }

    fn publish(
        &self,
        tx: &mut dyn Tx,
        me: Member,
        p: Publish,
        now_ms: u64,
        notices: &mut Vec<Notice>,
    ) -> Done<Response> {
        let mut row = self.visible(tx, p.group, me, false)?;
        if !tx.seat(p.group, me.device)?.is_some_and(|s| s.until.is_none()) {
            return Err(Refusal::NotFound.into());
        }
        let (before, mut seqs, mut stopped) = (row.last_seq, Vec::new(), None);
        for m in p.messages.0 {
            // First this and then the epoch: one that was taken, and whose answer got lost, is not refused for being old.
            if let Some(seq) = tx.find(p.group, me.device, m.id)? {
                seqs.push(seq);
                continue;
            }
            if let Err(why) = check_sealed(&row, &m.bytes.0) {
                stopped = Some(why);
                break;
            }
            (row.last_seq, row.last, row.last_at) = (row.last_seq + 1, m.id, now_ms.max(row.last_at));
            seqs.push(row.last_seq);
            let entry = Entry {
                seq: row.last_seq,
                accepted_at: row.last_at,
                is_commit: false,
                yours: true,
                id: m.id,
                bytes: Blob(m.bytes.0),
            };
            tx.append(p.group, me.device, &entry)?;
        }
        if row.last_seq > before {
            tx.count_entries(&row)?;
            tell(tx, &row, me.device, notices)?;
        }
        Ok(Response::Published(Published { group: p.group, seqs: List(seqs), stopped }))
    }
}

/// All that can be said of a message without opening it: that it is one, for this group, and that everybody who is in
/// the group now has the key. If anybody came or went since it was sealed, it has to be sealed again.
fn check_sealed(row: &GroupRow, bytes: &[u8]) -> Result<(), Refusal> {
    let m = MlsMessageIn::tls_deserialize_exact_bytes(bytes).map_err(malformed)?;
    let m = m.try_into_protocol_message().map_err(malformed)?;
    let epoch = m.epoch().as_u64();
    let sealed = matches!(m, ProtocolMessage::PrivateMessage(_)) && m.content_type() == ContentType::Application;
    if !sealed || m.group_id().as_slice() != row.id.0 {
        return Err(Refusal::Malformed);
    }
    if epoch > row.epoch {
        return Err(Refusal::WentBack);
    }
    if epoch < row.roster_epoch || epoch + PAST_EPOCHS < row.epoch {
        return Err(Refusal::EpochTooOld);
    }
    Ok(())
}

fn tell(tx: &mut dyn Tx, row: &GroupRow, except: DeviceId, notices: &mut Vec<Notice>) -> Done<()> {
    let head = GroupHead { group: row.id, last_seq: row.last_seq };
    let seats = tx.seats(row.id)?;
    let to = seats.iter().filter(|s| s.until.is_none() && s.device != except);
    notices.extend(to.map(|s| (s.device, Push::Group(head.clone()))));
    Ok(())
}
