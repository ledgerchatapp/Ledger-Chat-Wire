//! What is done to a group: opening it, coming in, changing who is in it, writing and reading. Each function runs inside
//! one transaction that its caller opens.

use crate::content::{Content, KIND_LEAVE};
use crate::db::{self, Provider, State};
use crate::engine::News;
use crate::extra::{self, KIND_HIDDEN, KIND_LOG, KIND_PROFILE, KIND_SETTINGS};
use crate::{mls, Error, Res};
use ed25519_dalek::{Signer as _, SigningKey};
use openmls::prelude::{tls_codec::DeserializeBytes, tls_codec::Serialize, *};
use openmls_rust_crypto::RustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::storage::StorageProvider as _;
use openmls_traits::{types::SignatureScheme, OpenMlsProvider};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use wire_policy::{
    capabilities, check_commit, check_group, credential, member, CommitView, GroupPolicy, Kind, Member,
    MAX_GROUP_DEVICES, SUITE,
};
use wire_types::{wire_enum, wire_struct, Commit, GroupId, KeyPackages, Welcome, *};

/// Epochs whose keys are kept for what was sealed just before a renewal. The server uses the same number.
const PAST_EPOCHS: usize = 5;
const KEY_PACKAGE_DAYS: u64 = 84;
/// A group that the server lost is looked for after a minute, five, half an hour, and then four times a day for a month.
const SEEK_MS: [u64; 4] = [60_000, 300_000, 1_800_000, 21_600_000];
const SEEK_FOR_MS: u64 = 30 * 86_400_000;
/// Whoever came in by itself is told what the group is called after a while that grows with the devices in it. Even in the
/// largest one it is less than what the chat waits for a name, ten seconds (NAMELESS_MS in lib/wire/client.ts).
const TELL_EACH_MS: u64 = 100;
const TELL_MS: u64 = 8_000;
/// With the second in which they were made behind, the names of the keys that were left for others.
const KEYS_MADE: &str = "keys/";
type KeyNames = List<Blob<64>, 64>;

wire_enum! {
    /// A change that this device wants. It stays until a commit with it is in the group, whatever happens to the first try.
    pub enum Intent {
        1 => Add(AccountId),
        2 => Renew,
        /// Out, and not back.
        3 => PutOut(AccountId),
        /// A device that its own account took out.
        4 => TakeOut(SignedStatement),
        5 => LetGo(Leave),
        6 => SetRules(GroupPolicy),
    }
}

wire_struct! {
    /// How a group was when the server went back to a copy from before. With this the group is put right again, and what
    /// was written for those people does not reach others.
    pub struct Before {
        pub people: List<AccountId, MAX_GROUP_DEVICES>,
        pub policy: GroupPolicy,
        /// This device already asked for the changes that are missing.
        pub asked: bool,
    }
}
fn before_key(id: GroupId) -> String {
    format!("before/{}", hex(&id.0))
}
pub(crate) fn ticket_key(id: GroupId) -> String {
    format!("ticket/{}", hex(&id.0))
}

pub(crate) struct Me {
    pub key: SigningKey,
    pub member: Member,
    pub admission: SignedStatement,
}
impl Signer for Me {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.key.sign(m).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}
impl Me {
    fn credential(&self) -> CredentialWithKey {
        let signature_key = self.member.device.0.to_vec().into();
        CredentialWithKey { credential: credential(&self.admission), signature_key }
    }
}

pub(crate) type Live = BTreeMap<GroupId, MlsGroup>;
pub(crate) type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// Everything but the database.
pub(crate) struct Tools {
    pub crypto: RustCrypto,
    pub me: Me,
    pub live: Live,
    /// Devices whose statement was already checked: a signature does not go bad.
    pub known: BTreeMap<(DeviceId, [u8; 65]), Member>,
    pub random: Random,
    /// What the app has to look at again.
    pub news: Vec<News>,
    /// The key of the log of accounts, if the app has given it.
    pub log: Option<[u8; 32]>,
}

fn mls_id(id: GroupId) -> openmls::prelude::GroupId {
    openmls::prelude::GroupId::from_slice(&id.0)
}
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 100_000))
        .use_ratchet_tree_extension(false)
        .build()
}
fn bytes(m: &impl Serialize) -> Res<Vec<u8>> {
    m.tls_serialize_detached().map_err(mls)
}

impl Tools {
    pub fn random<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0; N];
        (self.random)(&mut b);
        b
    }
    fn who(known: &mut BTreeMap<(DeviceId, [u8; 65]), Member>, c: &Credential, key: &[u8]) -> Res<Member> {
        let id = BasicCredential::try_from(c.clone()).ok().and_then(|b| SignedStatement::from_bytes(b.identity()).ok());
        let id =
            id.filter(|s| s.statement.device.0 == key).map(|s| (s.statement.device, s.signature, s.statement.address));
        if let Some((device, signature, address)) = &id {
            if let Some(m) = known.get(&(*device, *signature)).filter(|m| m.account == AccountId::of(address)) {
                return Ok(*m);
            }
        }
        let m = member(c, key)?;
        if let Some((device, signature, _)) = id {
            known.insert((device, signature), m);
        }
        Ok(m)
    }
    fn seats<'a>(
        known: &mut BTreeMap<(DeviceId, [u8; 65]), Member>,
        all: impl Iterator<Item = openmls::prelude::Member> + 'a,
    ) -> Res<Vec<(u32, Member)>> {
        all.map(|m| Ok((m.index.u32(), Self::who(known, &m.credential, &m.signature_key)?))).collect()
    }
    fn load<'a>(live: &'a mut Live, p: &Provider<'_>, id: GroupId) -> Res<&'a mut MlsGroup> {
        use std::collections::btree_map::Entry::{Occupied, Vacant};
        match live.entry(id) {
            Occupied(g) => Ok(g.into_mut()),
            Vacant(v) => Ok(v.insert(
                MlsGroup::load(p.storage(), &mls_id(id)).map_err(Error::Db)?.ok_or(Error::No("no such group"))?,
            )),
        }
    }
    /// Everybody in the group, with the statement that says whose each device is.
    pub fn papers(&mut self, db: &Connection, id: GroupId) -> Res<Vec<SignedStatement>> {
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        let read = |m: openmls::prelude::Member| {
            let c = BasicCredential::try_from(m.credential).map_err(mls)?;
            SignedStatement::from_bytes(c.identity()).map_err(|_| Error::No("a member without papers"))
        };
        g.members().map(read).collect()
    }
    pub fn members(&mut self, db: &Connection, id: GroupId) -> Res<Vec<Member>> {
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        Ok(Self::seats(&mut self.known, g.members())?.into_iter().map(|s| s.1).collect())
    }
    pub fn policy(&mut self, db: &Connection, id: GroupId) -> Res<GroupPolicy> {
        let p = Provider::new(&self.crypto, db);
        Ok(GroupPolicy::of(Self::load(&mut self.live, &p, id)?.public_group().group_context())?)
    }
    pub fn fingerprint(&mut self, db: &Connection, id: GroupId) -> Res<(u64, Vec<u8>)> {
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        Ok((g.epoch().as_u64(), g.epoch_authenticator().as_slice().to_vec()))
    }
    pub fn forget(&mut self, db: &Connection, id: GroupId) -> Res<()> {
        self.news.push(News::Group(id));
        let p = Provider::new(&self.crypto, db);
        if let Ok(g) = Self::load(&mut self.live, &p, id) {
            g.delete(p.storage()).map_err(Error::Db)?;
        }
        self.live.remove(&id);
        Ok(())
    }

    pub fn key_packages(&mut self, db: &Connection, now: u64, how_many: usize, last_resort: bool) -> Res<KeyPackages> {
        let p = Provider::new(&self.crypto, db);
        self.forget_old_keys(db, now)?;
        let mut names = Vec::new();
        let mut make = |last: bool| -> Res<Blob<MAX_KEY_PACKAGE>> {
            let life = Lifetime::init((now / 1000).saturating_sub(3_600), now / 1000 + KEY_PACKAGE_DAYS * 86_400);
            let mut b = KeyPackage::builder().key_package_lifetime(life).leaf_node_capabilities(capabilities());
            if last {
                b = b.mark_as_last_resort();
            }
            let made = b.build(SUITE, &p, &self.me, self.me.credential()).map_err(mls)?;
            names.push(Blob(bytes(&made.key_package().hash_ref(p.crypto()).map_err(mls)?)?));
            Ok(Blob(bytes(made.key_package())?))
        };
        let one_use = (0..how_many).map(|_| make(false)).collect::<Res<Vec<_>>>()?;
        let last_resort = last_resort.then(|| make(true)).transpose()?;
        db::set_meta(db, &format!("{KEYS_MADE}{:012}", now / 1000), &List::<Blob<64>, 64>(names).to_bytes())?;
        Ok(KeyPackages { one_use: List(one_use), last_resort })
    }
    /// The private halves of what nobody can use any more: they are past their date, and some weeks more for whoever took one
    /// on its last day and has not been able to say so.
    fn forget_old_keys(&self, db: &Connection, now: u64) -> Res<()> {
        let p = Provider::new(&self.crypto, db);
        let limit = format!("{KEYS_MADE}{:012}", (now / 1000).saturating_sub(2 * KEY_PACKAGE_DAYS * 86_400));
        let mut q = db.prepare_cached("SELECT k, v FROM meta WHERE k >= ?1 AND k < ?2")?;
        let old = q.query_map(params![KEYS_MADE, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        for (k, names) in old.collect::<Result<Vec<(String, Vec<u8>)>, _>>()? {
            for n in KeyNames::from_bytes(&names).map(|n| n.0).unwrap_or_default() {
                let name = KeyPackageRef::tls_deserialize_exact_bytes(&n.0).map_err(mls)?;
                p.storage().delete_key_package(&name).map_err(Error::Db)?;
            }
            db::drop_meta(db, &k)?;
        }
        Ok(())
    }

    /// Makes a group with only this device in it. The server does not know yet.
    pub fn open(&mut self, db: &Connection, policy: &GroupPolicy) -> Res<GroupId> {
        let id = policy.group_id()?;
        let p = Provider::new(&self.crypto, db);
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(capabilities())
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(PAST_EPOCHS)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 100_000))
            .use_ratchet_tree_extension(false)
            .with_group_context_extensions(policy.extensions()?)
            .build();
        let g = MlsGroup::new_with_group_id(&p, &self.me, &config, mls_id(id), self.me.credential()).map_err(mls)?;
        let group_info = Blob(bytes(&g.export_group_info(p.crypto(), &self.me, false).map_err(mls)?)?);
        let tree = Blob(bytes(&g.export_ratchet_tree())?);
        self.live.insert(id, g);
        self.news.push(News::Group(id));
        db::put_group(db, id, State::Opening, 0)?;
        db.execute("UPDATE grp SET policy = ?1 WHERE id = ?2", params![policy.to_bytes(), id.0])?;
        let request = Request::CreateGroup(CreateGroup { group: id, group_info, tree, nonce: policy.nonce });
        db::put_pending(db, id, [0; 16], &request, None).map(|()| id)
    }

    /// Prepares the commit with which this device comes in by itself, or comes back after losing the thread.
    pub fn come_in(&mut self, db: &Connection, info: &JoinInfo) -> Res<()> {
        let id = info.group;
        let ticket = db::group(db, id)?.and_then(|r| r.ticket);
        // The one it came in with the first time is good again if the server forgot that it had come in.
        let ticket = if ticket.is_none() && Self::before(db, id)?.is_some() {
            db::get_meta(db, &ticket_key(id))?
        } else {
            ticket
        };
        let ticket = ticket
            .map(|t| Ticket::from_bytes(&t))
            .transpose()
            .map_err(|_| Error::No("a ticket that cannot be read"))?;
        let evidence = Evidence { id: self.random(), ticket, leaves: List::default(), revocations: List::default() };
        self.forget(db, id)?;
        let p = Provider::new(&self.crypto, db);
        let message = MlsMessageIn::tls_deserialize_exact_bytes(&info.group_info.0).map_err(mls)?;
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else { return Err(Error::No("not a group")) };
        let tree = RatchetTreeIn::tls_deserialize_exact_bytes(&info.tree.0).map_err(mls)?;
        let builder = MlsGroup::external_commit_builder()
            .with_ratchet_tree(tree)
            .with_config(join_config())
            .with_aad(evidence.to_bytes())
            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
            .verify_group(&p, group_info)
            .map_err(mls)?;
        let context = builder.group_context().clone();
        let build = builder.build_group(&p, self.me.credential()).map_err(mls)?;
        let (g, bundle) = build
            .leaf_node_parameters(LeafNodeParameters::builder().with_capabilities(capabilities()).build())
            .load_psks(p.storage())
            .map_err(mls)?
            .create_group_info(true)
            .build(p.rand(), p.crypto(), &self.me, |_| true)
            .map_err(mls)?
            .finalize(&p)
            .map_err(mls)?;
        // Who is inside, and whether this is the group that its name says, before anything is written in it.
        let all: Vec<Member> = Self::seats(&mut self.known, g.members())?.into_iter().map(|s| s.1).collect();
        check_group(id, &context, &all)?;
        let (commit, _, group_info) = bundle.into_messages();
        let group_info = group_info.ok_or(Error::No("no way in for the next one"))?;
        let request = Commit {
            group: id,
            id: evidence.id,
            commit: Blob(bytes(&commit)?),
            welcome: None,
            group_info: Blob(bytes(&group_info)?),
        };
        self.live.insert(id, g);
        db::put_group(db, id, State::Joining, 0)?;
        db::put_pending(db, id, evidence.id, &Request::Commit(request), None)
    }

    /// Somebody let this device in.
    pub fn welcomed(&mut self, db: &Connection, w: &Welcome) -> Res<()> {
        let p = Provider::new(&self.crypto, db);
        let message = MlsMessageIn::tls_deserialize_exact_bytes(&w.welcome.0).map_err(mls)?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else { return Err(Error::No("not a welcome")) };
        let tree = RatchetTreeIn::tls_deserialize_exact_bytes(&w.tree.0).map_err(mls)?;
        let staged = StagedWelcome::build_from_welcome(&p, &join_config(), welcome)
            .map_err(mls)?
            .with_ratchet_tree(tree)
            .replace_old_group()
            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
            .build()
            .map_err(mls)?;
        let all: Vec<Member> = Self::seats(&mut self.known, staged.members())?.into_iter().map(|s| s.1).collect();
        check_group(w.group, staged.group_context(), &all)?;
        self.live.insert(w.group, staged.into_group(&p).map_err(mls)?);
        db::put_group(db, w.group, State::Active, w.seq)?;
        self.came_in(db, w.group)?;
        self.settle(db, w.group, true)
    }

    /// This device came into a group. In a private chat it looks up the other person. In a channel those who were there have
    /// looked at each other when they came: if each new one asked about all, a group of n would be n² questions.
    pub fn came_in(&mut self, db: &Connection, id: GroupId) -> Res<()> {
        if self.log.is_some() && self.policy(db, id)?.kind == Kind::Dm {
            let all = self.members(db, id)?;
            all.iter().try_for_each(|m| doubt_them(db, id, &self.me, m.account))?;
        }
        Ok(())
    }
    /// Whether everybody who would read what is written here now is somebody who may: nobody is waiting to be looked up, and no
    /// device is in that its account has taken out, as far as this one knows.
    pub fn is_sure(&mut self, db: &Connection, id: GroupId, all: &[Member]) -> Res<bool> {
        let q = "SELECT EXISTS(SELECT 1 FROM unsure WHERE grp = ?1)";
        if self.log.is_some() && db.query_row(q, [&id.0], |r| r.get(0))? {
            return Ok(false);
        }
        let out = db::revocations(db)?;
        Ok(!all.iter().any(|m| out.get(&m.device).is_some_and(|s| s.account() == m.account)))
    }

    /// A commit with one change. `None` when there is nothing left to change.
    pub fn commit(
        &mut self,
        db: &Connection,
        id: GroupId,
        n: i64,
        what: &Intent,
        offered: &[ClaimedKeyPackage],
        now: u64,
    ) -> Res<Option<()>> {
        let mut evidence =
            Evidence { id: self.random(), ticket: None, leaves: List::default(), revocations: List::default() };
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        let seats = Self::seats(&mut self.known, g.members())?;
        let policy = GroupPolicy::of(g.public_group().group_context())?;
        let of = |a: &AccountId| {
            seats.iter().filter(|s| s.1.account == *a).map(|s| LeafNodeIndex::new(s.0)).collect::<Vec<_>>()
        };
        let (mut adds, mut out, mut rules) = (Vec::new(), Vec::new(), None);
        match what {
            Intent::Renew => {}
            Intent::Add(account) => {
                let new = offered.iter().filter(|o| !seats.iter().any(|s| s.1.device == o.device));
                let any = new.clone().next().is_some();
                for o in new {
                    let k = KeyPackageIn::tls_deserialize_exact_bytes(&o.key_package.0).map_err(mls)?;
                    let time = LeafNodeLifetimePolicy::VerifyAt(now / 1000);
                    let Ok(k) = k.validate_with_lifetime_policy(p.crypto(), ProtocolVersion::Mls10, time) else {
                        continue;
                    };
                    let leaf = k.leaf_node();
                    // The server says whose it is; the account's own signature has to say the same.
                    let m = Self::who(&mut self.known, leaf.credential(), leaf.signature_key().as_slice())?;
                    if m == (Member { account: *account, device: o.device }) {
                        adds.push(k);
                    }
                }
                if adds.is_empty() {
                    // There is a device to let in and its keys are no good now, for instance because they are past their date. It
                    // leaves others when it connects.
                    return if any { Err(Error::No("no good key for a device")) } else { Ok(None) };
                }
            }
            Intent::PutOut(account) => {
                out = of(account);
                let mut new = policy.clone();
                if !new.banned.0.contains(account) {
                    new.banned.0.push(*account);
                } else if out.is_empty() {
                    return Ok(None);
                }
                new.admins.0.retain(|a| a != account || !policy.is_owner(&self.me.member.account));
                new.generation += 1;
                rules = Some(new);
            }
            Intent::TakeOut(s) => {
                let gone = seats.iter().find(|x| x.1.device == s.statement.device && x.1.account == s.account());
                let Some(gone) = gone else { return Ok(None) };
                out.push(LeafNodeIndex::new(gone.0));
                evidence.revocations.0.push(s.clone());
            }
            Intent::LetGo(l) => {
                let Some(who) = seats.iter().find(|s| s.1.device == l.device) else { return Ok(None) };
                // A member cannot take itself out, and the owner of a channel stays in it.
                if who.1.account == self.me.member.account || !policy.may_leave(&who.1.account) {
                    return Ok(None);
                }
                out = of(&who.1.account);
                evidence.leaves.0.push(l.clone());
            }
            Intent::SetRules(new) => {
                if *new == policy {
                    return Ok(None);
                }
                rules = Some(new.clone());
            }
        }
        let mut b = g
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now / 1000))
            .with_aad(evidence.to_bytes())
            .propose_adds(adds)
            .propose_removals(out);
        if let Some(r) = rules {
            b = b.propose_group_context_extensions(r.extensions()?).map_err(mls)?;
        }
        let bundle = b
            .load_psks(p.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(p.rand(), p.crypto(), &self.me, |_| true)
            .map_err(mls)?
            .stage_commit(&p)
            .map_err(mls)?;
        let (commit, welcome, group_info) = bundle.into_messages();
        let group_info = group_info.ok_or(Error::No("no way in for the next one"))?;
        let request = Commit {
            group: id,
            id: evidence.id,
            commit: Blob(bytes(&commit)?),
            welcome: welcome.map(|w| bytes(&w).map(Blob)).transpose()?,
            group_info: Blob(bytes(&group_info)?),
        };
        db::put_pending(db, id, evidence.id, &Request::Commit(request), Some(n))?;
        Ok(Some(()))
    }

    /// Drops the commit that did not make it. What it was for stays.
    pub fn undo_commit(&mut self, db: &Connection, id: GroupId) -> Res<()> {
        let p = Provider::new(&self.crypto, db);
        Self::load(&mut self.live, &p, id)?.clear_pending_commit(p.storage()).map_err(Error::Db)?;
        db::drop_pending(db, id)
    }

    /// Closes the next messages that wait, and returns them with those already closed. Each one is closed once: what is
    /// sent again is the same bytes.
    pub fn seal(&mut self, db: &Connection, id: GroupId) -> Res<Vec<Sealed>> {
        let mut q =
            db.prepare_cached("SELECT n, id, content, sealed FROM outbox WHERE grp = ?1 ORDER BY n LIMIT ?2")?;
        type Waiting = (i64, MessageId, Vec<u8>, Option<Vec<u8>>);
        let rows =
            q.query_map(params![id.0, MAX_BATCH as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let rows: Vec<Waiting> = rows.collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (n, message, content, sealed) in rows {
            let sealed = match sealed {
                Some(s) => s,
                None => {
                    let p = Provider::new(&self.crypto, db);
                    let g = Self::load(&mut self.live, &p, id)?;
                    g.set_aad(message.to_vec());
                    let s = bytes(&g.create_message(&p, &self.me, &content).map_err(mls)?)?;
                    let epoch = g.epoch().as_u64();
                    db.execute("UPDATE outbox SET sealed = ?1, epoch = ?2 WHERE n = ?3", params![s, epoch, n])?;
                    s
                }
            };
            out.push(Sealed { id: message, bytes: Blob(sealed) });
        }
        Ok(out)
    }

    /// The next entry of the log of a group.
    pub fn take(&mut self, db: &Connection, id: GroupId, e: &Entry, now: u64) -> Res<()> {
        let Some(row) = db::group(db, id)?.filter(|r| r.state == State::Active && e.seq > r.cursor) else {
            return Ok(());
        };
        if e.seq != row.cursor + 1 {
            db::trouble(db, id, row.cursor + 1, "the server left out part of the log")?;
        }
        // Something of this device was in this place. The server does not give a place twice: it went back, and lost it.
        let q = "SELECT EXISTS(SELECT 1 FROM message WHERE grp = ?1 AND device = ?2 AND seq = ?3 AND id <> ?4)";
        if db.query_row(q, params![id.0, self.me.member.device.0, e.seq, e.id], |r| r.get(0))? {
            self.forgot_mine(db, id, e.seq)?;
        }
        db::took(db, id, e.seq, e.id, e.accepted_at)?;
        if e.is_commit {
            self.news.push(News::Group(id));
            self.take_commit(db, id, e, now)?;
            db.execute(
                "UPDATE grp SET changed = ?1 WHERE id = ?2 AND state = 2 AND cursor = ?1",
                params![e.seq, id.0],
            )?;
            Ok(())
        } else {
            self.take_message(db, id, e, now)
        }
    }

    fn take_commit(&mut self, db: &Connection, id: GroupId, e: &Entry, now: u64) -> Res<()> {
        let mine = db::pending(db, id)?;
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        if let Some(m) = mine.as_ref().filter(|m| m.id == e.id) {
            g.merge_pending_commit(&p).map_err(mls)?;
            let q = "DELETE FROM intent WHERE n = ?1 RETURNING what";
            let what: Option<Vec<u8>> = db.query_row(q, [m.intent], |r| r.get(0)).optional()?;
            let what = what.and_then(|w| Intent::from_bytes(&w).ok());
            if let Some(Intent::TakeOut(s)) = &what {
                db::gone(db, id, s.statement.device)?;
            }
            if let Some(Intent::LetGo(l)) = &what {
                Self::farewell(db, id, l)?;
            }
            db::drop_pending(db, id)?;
            if let Some(Intent::Add(a)) = what {
                Self::is_here(db, a)?;
                extra::owe(db, id, now)?; // whoever lets somebody in tells them
            }
            return self.settle(db, id, !matches!(what, Some(Intent::Renew)));
        }
        let read = MlsMessageIn::tls_deserialize_exact_bytes(&e.bytes.0)
            .map_err(mls)
            .and_then(|m| m.try_into_protocol_message().map_err(mls));
        let processed = match read {
            Ok(m) => match g.process_message_with_lifetime_policy(
                &p,
                m,
                LeafNodeLifetimePolicy::VerifyAt(e.accepted_at / 1000),
            ) {
                Ok(p) => Some(p),
                Err(e) => match mls(&e) {
                    why @ Error::Db(_) => return Err(why),
                    why if matches!(e, ProcessMessageError::LibraryError(_)) => return Err(why),
                    // OpenMLS also says this when the database did not answer as it read its keys, and keeps that to itself.
                    // It is read again before taking it for a change that is not for this device.
                    why if matches!(e, ProcessMessageError::InvalidCommit(StageCommitError::MissingDecryptionKey)) => {
                        return Err(why)
                    }
                    _ => None,
                },
            },
            Err(_) => None,
        };
        let Some(processed) = processed else {
            // The rest of the group goes on without this device. It comes back in by itself.
            return self.lost(db, id, e.seq, "a change that this device could not read");
        };
        let (sender, aad) = (processed.sender().clone(), processed.aad().to_vec());
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return self.halt(db, id, e.seq, "not a commit");
        };
        let Ok(evidence) = Evidence::from_bytes(&aad) else {
            return self.halt(db, id, e.seq, "a commit without its evidence");
        };
        let seats = Self::seats(&mut self.known, g.members())?;
        let all: Vec<Member> = seats.iter().map(|s| s.1).collect();
        let gone = db::gone_from(db, id)?;
        let change = check_commit(&CommitView {
            group: id,
            context: g.public_group().group_context(),
            members: &|i| seats.iter().find(|s| s.0 == i).map(|s| s.1),
            all: &all,
            sender: &sender,
            staged: &staged,
            evidence: &evidence,
            accepted_at: e.accepted_at / 1000,
            revoked: &|d| gone.contains(d),
        });
        if evidence.id != e.id {
            return self.halt(db, id, e.seq, "a commit with another name inside");
        }
        let (only_keys, by_itself) = match change {
            Ok(c) => {
                for m in &c.added {
                    Self::is_here(db, m.account)?;
                    if self.log.is_some() {
                        doubt_them(db, id, &self.me, m.account)?;
                    }
                }
                (c.is_only_keys(), !c.added.is_empty() && matches!(sender, Sender::NewMemberCommit))
            }
            Err(why) => {
                return self.halt(db, id, e.seq, &format!("a change that the rules of the group do not allow: {why}"))
            }
        };
        if mine.is_some() {
            g.clear_pending_commit(p.storage()).map_err(Error::Db)?;
            db::drop_pending(db, id)?;
        }
        let out = staged.self_removed();
        g.merge_staged_commit(&p, *staged).map_err(mls)?;
        if out {
            self.forget(db, id)?;
            return db::put_group(db, id, State::Out, e.seq);
        }
        if by_itself {
            // Nobody let it in, so nobody in particular tells it. Not all of them at once: the more they are, the longer.
            let longest = TELL_MS.min(TELL_EACH_MS * all.len().max(1) as u64);
            let wait = u64::from(u16::from_be_bytes(self.random())) % longest;
            extra::owe(db, id, now + 500 + wait)?;
        }
        for l in &evidence.leaves.0 {
            Self::farewell(db, id, l)?;
        }
        for s in &evidence.revocations.0 {
            db::revoke(db, s)?;
            db::gone(db, id, s.statement.device)?;
        }
        self.settle(db, id, !only_keys)
    }

    /// After any change: the rules are kept where the app reads them, and if a device is in the group that its account
    /// has taken out, this one wants it gone. It is looked at here, and not when the news comes, because the news may
    /// come before the group.
    ///
    /// `people_changed`: what was closed before and has not come in the log never will. The server refuses it from this
    /// commit on, and everything it took earlier is behind this point of the log.
    pub fn settle(&mut self, db: &Connection, id: GroupId, people_changed: bool) -> Res<()> {
        self.news.push(News::Group(id));
        let policy = self.policy(db, id)?;
        let (epoch, _) = self.fingerprint(db, id)?;
        db::unseal(db, id, if people_changed { epoch } else { epoch.saturating_sub(PAST_EPOCHS as u64) })?;
        db.execute("UPDATE grp SET policy = ?1 WHERE id = ?2", params![policy.to_bytes(), id.0])?;
        let papers = db::revocations(db)?;
        for m in self.members(db, id)? {
            if let Some(s) = papers.get(&m.device).filter(|s| s.account() == m.account) {
                want(db, id, &Intent::TakeOut(s.clone()), 0)?;
            }
        }
        self.mend(db, id, &policy)
    }

    // ---- When the server is put back from a copy ------------------------------------------------------------------

    fn farewell(db: &Connection, id: GroupId, l: &Leave) -> Res<()> {
        db.execute("INSERT OR REPLACE INTO farewell VALUES(?1, ?2, ?3)", params![id.0, l.device.0, l.to_bytes()])?;
        Ok(())
    }
    pub fn before(db: &Connection, id: GroupId) -> Res<Option<Before>> {
        Ok(db::get_meta(db, &before_key(id))?.and_then(|b| Before::from_bytes(&b).ok()))
    }

    /// What this device wrote and the server had from this place on goes again, in the order in which it was written and
    /// before whatever was waiting. What others wrote is theirs to send: here it waits for its new place.
    pub fn say_again(&mut self, db: &Connection, id: GroupId, lost: u64) -> Res<()> {
        let me = self.me.member.device.0;
        let mut q = db.prepare_cached(
            "SELECT id, counter, sent_at, kind, body FROM message WHERE grp = ?1 AND device = ?2 AND seq >= ?3 ORDER BY counter",
        )?;
        let content = |r: &rusqlite::Row<'_>| {
            Ok(Content {
                id: r.get(0)?,
                counter: r.get(1)?,
                sent_at: r.get(2)?,
                kind: r.get(3)?,
                body: Blob(r.get(4)?),
            })
        };
        let again: Vec<Content> = q.query_map(params![id.0, me, lost], content)?.collect::<Result<_, _>>()?;
        let mut q = db.prepare_cached("SELECT id, content, again FROM outbox WHERE grp = ?1 ORDER BY n")?;
        type Waiting = (MessageId, Vec<u8>, i64);
        let waiting: Vec<Waiting> =
            q.query_map([&id.0], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        db.execute("DELETE FROM outbox WHERE grp = ?1", [&id.0])?;
        let all = again.iter().map(|c| (c.id, c.padded(), 1)).chain(waiting);
        for (name, content, again) in all {
            let q = "INSERT INTO outbox(grp, id, content, again) VALUES(?1, ?2, ?3, ?4)";
            db.execute(q, params![id.0, name, content, again])?;
        }
        db.execute(
            "UPDATE message SET seq = NULL, accepted_at = NULL WHERE grp = ?1 AND seq >= ?2",
            params![id.0, lost],
        )?;
        Ok(())
    }
    /// The server took something of this device from this place on, and has forgotten it.
    pub fn forgot_mine(&mut self, db: &Connection, id: GroupId, from: u64) -> Res<()> {
        let q = "SELECT EXISTS(SELECT 1 FROM message WHERE grp = ?1 AND device = ?2 AND seq >= ?3)";
        if db.query_row(q, params![id.0, self.me.member.device.0, from], |r| r.get(0))? {
            db::trouble(db, id, from, "the server went back to an older copy of itself")?;
            self.say_again(db, id, from)?;
        }
        Ok(())
    }

    /// The server has nothing of what this device read after `fork`. What this device wrote since goes again, and if a
    /// change of the group was lost, the device comes in again from what the server has. Without a `fork`, the server has
    /// nothing of it: it does not have the group, or it has another one with the same name.
    pub fn went_back(&mut self, db: &Connection, id: GroupId, fork: Option<u64>) -> Res<()> {
        let Some(row) = db::group(db, id)?.filter(|r| r.state == State::Active) else { return Ok(()) };
        if fork.is_some_and(|f| f >= row.cursor) {
            return db::doubt(db, id, 0); // it has it all
        }
        let known = fork;
        let fork = fork.unwrap_or(0);
        db::trouble(db, id, fork, "the server went back to an older copy of itself")?;
        if db::pending(db, id)?.is_some() {
            self.undo_commit(db, id)?;
        }
        // Before the oldest name that is kept nothing is known, and it is not taken for lost.
        let q = "SELECT min(seq) FROM taken WHERE grp = ?1";
        let oldest: Option<u64> = db.query_row(q, [&id.0], |r| r.get(0))?;
        let lost = (fork + 1).max(oldest.unwrap_or(row.cursor + 1));
        self.say_again(db, id, lost)?;
        db.execute("DELETE FROM taken WHERE grp = ?1 AND seq > ?2", params![id.0, fork])?;
        // The keys of this device are still those of the group, if every change they come from is there.
        if known.is_some() && fork >= row.changed {
            let q = "UPDATE grp SET cursor = ?1, last = (SELECT id FROM taken WHERE grp = ?2 AND seq = ?1), doubt = 0 WHERE id = ?2";
            db.execute(q, params![fork, id.0])?;
            return Ok(());
        }
        let mut people: BTreeSet<AccountId> = self.members(db, id)?.iter().map(|m| m.account).collect();
        let mut policy = self.policy(db, id)?;
        if let Some(b) = Self::before(db, id)? {
            // It went back again before this was over.
            people.extend(b.people.0);
            policy = if b.policy.generation > policy.generation { b.policy } else { policy };
        }
        let b = Before { people: List(people.into_iter().collect()), policy, asked: false };
        db::set_meta(db, &before_key(id), &b.to_bytes())?;
        self.forget(db, id)?;
        db::put_group(db, id, State::Wanted, 0)
    }

    /// Somebody came into a group: whoever waits for them in another one does not have to wait any more.
    fn is_here(db: &Connection, a: AccountId) -> Res<()> {
        db.execute("UPDATE intent SET retry_at = 0 WHERE what = ?1", [Intent::Add(a).to_bytes()])?;
        Ok(())
    }
    /// It was in a channel that the server no longer has, and came in with an invitation. When its owner opens it again they may
    /// not know of this person, but the invitation is still good: it goes on looking for a month. False if it was not so.
    pub fn look_again(&mut self, db: &Connection, id: GroupId, now: u64) -> Res<bool> {
        let was_in = Self::before(db, id)?.is_some_and(|b| b.policy.kind == Kind::Channel);
        let came = was_in && db::get_meta(db, &ticket_key(id))?.is_some();
        if !came && db::group(db, id)?.is_none_or(|r| r.ticket.is_none()) {
            return Ok(false);
        }
        let new =
            db.execute("INSERT OR IGNORE INTO seek VALUES(?1, ?2, ?3, 0)", params![id.0, now, now + SEEK_MS[0]])?;
        if new == 1 {
            db::trouble(db, id, 0, "a group that is not there")?;
        }
        db::put_group(db, id, State::Out, 0)?;
        Ok(true)
    }
    /// One of those that it is time to look for.
    pub fn seek(&mut self, db: &Connection, id: GroupId, now: u64) -> Res<()> {
        let q = "SELECT since, tries FROM seek WHERE grp = ?1";
        let (since, tries): (u64, usize) = db.query_row(q, [&id.0], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let still = db::group(db, id)?.is_some_and(|r| r.state == State::Out && r.cursor == 0);
        if !still || now.saturating_sub(since) > SEEK_FOR_MS {
            return db::found(db, id);
        }
        let next = now + SEEK_MS.get(tries + 1).or(SEEK_MS.last()).copied().unwrap_or(SEEK_FOR_MS);
        db.execute("UPDATE seek SET at = ?1, tries = tries + 1 WHERE grp = ?2", params![next, id.0])?;
        db::put_group(db, id, State::Wanted, 0)
    }

    /// Opens again a group that the server no longer has at all. Only its owner can, because the name says whose it is.
    /// False if this person is not.
    pub fn open_again(&mut self, db: &Connection, id: GroupId) -> Res<bool> {
        let me = self.me.member.account;
        let Some(mut b) = Self::before(db, id)? else {
            // It was opened here and in another device at the same time, and the other one was first. Then the server went
            // back to before both. This device never came into it, and knows what it was going to be.
            let q = "SELECT policy FROM grp WHERE id = ?1";
            let policy: Option<Vec<u8>> = db.query_row(q, [&id.0], |r| r.get(0)).optional()?.flatten();
            let policy = policy.and_then(|p| GroupPolicy::from_bytes(&p).ok()).filter(|p| p.is_owner(&me));
            let Some(policy) = policy else { return Ok(false) };
            self.open(db, &policy)?;
            policy.owners.0.iter().try_for_each(|a| want(db, id, &Intent::Add(*a), 0))?;
            return Ok(true);
        };
        if !b.policy.is_owner(&me) {
            return Ok(false);
        }
        self.open(db, &b.policy)?;
        for a in b.people.0.iter().chain([&me]).filter(|a| !b.policy.banned.0.contains(a)) {
            want(db, id, &Intent::Add(*a), 0)?;
        }
        b.asked = true;
        db::set_meta(db, &before_key(id), &b.to_bytes())?;
        Ok(true)
    }

    /// Who is in the group now although this device saw them go.
    fn not_out_yet(db: &Connection, id: GroupId, b: &Before, all: &[Member]) -> Res<Vec<AccountId>> {
        let mut q = db.prepare_cached("SELECT device FROM farewell WHERE grp = ?1")?;
        let left: BTreeSet<DeviceId> = q.query_map([&id.0], |r| r.get(0).map(DeviceId))?.collect::<Result<_, _>>()?;
        let out = |m: &&Member| {
            b.policy.banned.0.contains(&m.account) || left.contains(&m.device) && !b.people.0.contains(&m.account)
        };
        Ok(all.iter().filter(out).map(|m| m.account).collect())
    }

    /// Asks again for the changes that the server lost, as far as this device may.
    fn mend(&mut self, db: &Connection, id: GroupId, now: &GroupPolicy) -> Res<()> {
        let all = self.members(db, id)?;
        let Some(mut b) = Self::before(db, id)? else {
            // Somebody who left and came back is no longer somebody who left.
            for m in &all {
                db.execute("DELETE FROM farewell WHERE grp = ?1 AND device = ?2", params![id.0, m.device.0])?;
            }
            return Ok(());
        };
        if b.asked || now.kind != Kind::Channel {
            return Ok(());
        }
        let me = self.me.member.account;
        let inside: BTreeSet<AccountId> = all.iter().map(|m| m.account).collect();
        if now.is_admin(&me) {
            let missing = b.policy.banned.0.iter().filter(|a| !now.banned.0.contains(a) && !now.is_owner(a));
            missing.copied().collect::<Vec<_>>().iter().try_for_each(|a| want(db, id, &Intent::PutOut(*a), 0))?;
            for a in b.people.0.iter().filter(|a| !inside.contains(a)) {
                if !b.policy.banned.0.contains(a) && !now.banned.0.contains(a) {
                    want(db, id, &Intent::Add(*a), 0)?;
                }
            }
        }
        if now.is_owner(&me) && b.policy.generation > now.generation {
            let mut rules = b.policy.clone();
            rules.banned.0.extend(now.banned.0.iter().filter(|a| !b.policy.banned.0.contains(a)));
            want(db, id, &Intent::SetRules(rules), 0)?;
        }
        let mut q = db.prepare_cached("SELECT leave FROM farewell WHERE grp = ?1")?;
        let left: Vec<Vec<u8>> = q.query_map([&id.0], |r| r.get(0))?.collect::<Result<_, _>>()?;
        for l in left.iter().filter_map(|l| Leave::from_bytes(l).ok()) {
            if all.iter().any(|m| m.device == l.device && !b.people.0.contains(&m.account) && now.may_leave(&m.account))
            {
                want(db, id, &Intent::LetGo(l), 0)?;
            }
        }
        b.asked = true;
        db::set_meta(db, &before_key(id), &b.to_bytes())
    }

    /// Whether the group is as it was when its people wrote what waits here. While somebody that this device saw go is
    /// still inside, nothing is said there. If there is somebody new, what was already said once is not said to them: it
    /// stays in sight as not arrived, and the person decides.
    pub fn may_speak(&mut self, db: &Connection, id: GroupId, policy: &GroupPolicy, all: &[Member]) -> Res<bool> {
        let Some(b) = Self::before(db, id)? else { return Ok(true) };
        if policy.kind == Kind::Channel {
            if !Self::not_out_yet(db, id, &b, all)?.is_empty() {
                return Ok(false);
            }
            if all.iter().any(|m| !b.people.0.contains(&m.account)) {
                db.execute("DELETE FROM outbox WHERE grp = ?1 AND again = 1", [&id.0])?;
            }
        }
        db::drop_meta(db, &before_key(id))?;
        Ok(true)
    }

    fn take_message(&mut self, db: &Connection, id: GroupId, e: &Entry, now: u64) -> Res<()> {
        let own = "UPDATE message SET seq = ?1, accepted_at = ?2 WHERE grp = ?3 AND id = ?4 AND device = ?5";
        if e.yours && db.execute(own, params![e.seq, e.accepted_at, id.0, e.id, self.me.member.device.0])? == 1 {
            db.execute("DELETE FROM outbox WHERE id = ?1", [&e.id])?;
            self.news.push(News::Message(id, e.id));
            return Ok(());
        }
        let p = Provider::new(&self.crypto, db);
        let g = Self::load(&mut self.live, &p, id)?;
        let read = MlsMessageIn::tls_deserialize_exact_bytes(&e.bytes.0)
            .map_err(mls)
            .and_then(|m| m.try_into_protocol_message().map_err(mls));
        let Ok(message) = read else { return db::trouble(db, id, e.seq, "a message that cannot be read") };
        let processed = match g.process_message(&p, message) {
            Ok(p) => p,
            Err(why) => match mls(&why) {
                w @ Error::Db(_) => return Err(w),
                w if matches!(why, ProcessMessageError::LibraryError(_)) => return Err(w),
                _ => return db::trouble(db, id, e.seq, "a message that could not be opened"),
            },
        };
        // OpenMLS has checked the signature against the leaf of that epoch, and that leaf was checked when it came in.
        let statement = BasicCredential::try_from(processed.credential().clone()).ok();
        let key = statement.and_then(|c| SignedStatement::from_bytes(c.identity()).ok()).map(|s| s.statement.device.0);
        let who = key.and_then(|k| Self::who(&mut self.known, processed.credential(), &k).ok());
        let Some(who) = who else { return db::trouble(db, id, e.seq, "a message from nobody") };
        let policy = GroupPolicy::of(g.public_group().group_context())?;
        let outside = processed.aad().to_vec();
        let m = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => m,
            // This device wrote it and does not remember: its database is an old copy, and writing on would use the
            // same keys twice. It comes back in as new.
            ProcessedMessageContent::OwnPrivateMessage if e.yours => {
                return self.lost(db, id, e.seq, "this device's memory is older than what it wrote");
            }
            // Somebody in the group sent a copy of what this device wrote, or an envelope that says to be from it.
            ProcessedMessageContent::OwnPrivateMessage => {
                return db::trouble(db, id, e.seq, "somebody else sent this in the name of this device");
            }
            _ => return db::trouble(db, id, e.seq, "not a message"),
        };
        let c = match Content::from_padded(&m.into_bytes()) {
            Ok(c) if c.id == e.id && outside == e.id => c,
            _ => return db::trouble(db, id, e.seq, "an envelope with another name inside"),
        };
        if !policy.may_write(&who.account) && c.kind != KIND_LEAVE {
            return db::trouble(db, id, e.seq, "written by somebody who only reads here");
        }
        self.count(db, id, e.seq, who.device, c.counter)?;
        if c.kind == KIND_LEAVE {
            // A device of the owner that was not in yet did not know that the channel is theirs, and said that they go.
            let good = |l: &Leave| l.device == who.device && l.is_good(id) && policy.may_leave(&who.account);
            if let Some(l) = Leave::from_bytes(&c.body.0).ok().filter(good) {
                want(db, id, &Intent::LetGo(l), now)?;
            }
            return Ok(());
        }
        match c.kind {
            KIND_PROFILE if extra::take_profile(db, id, &policy, &c.body.0, e.accepted_at)? => {
                self.news.push(News::Group(id));
            }
            KIND_SETTINGS
                if policy.kind == Kind::OwnDevices && extra::take_settings(db, id, &c.body.0, e.accepted_at)? =>
            {
                self.news.push(News::Settings);
            }
            KIND_LOG => crate::log::overhear(db, self.log, who.account, &c.body.0)?,
            _ => {}
        }
        if c.kind >= KIND_HIDDEN {
            return Ok(()); // for the engine, or from one that knows more than this one
        }
        self.news.push(News::Message(id, c.id));
        let q = "INSERT INTO message(grp, id, device, account, counter, sent_at, accepted_at, seq, kind, body)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT DO UPDATE SET seq = ?8, accepted_at = ?7 WHERE seq IS NULL";
        db.execute(
            q,
            params![
                id.0,
                c.id,
                who.device.0,
                who.account.0,
                c.counter,
                c.sent_at,
                e.accepted_at,
                e.seq,
                c.kind,
                c.body.0
            ],
        )?;
        Ok(())
    }

    /// Each device numbers what it writes in a group. A number that is missing is a message that somebody kept back.
    fn count(&self, db: &Connection, id: GroupId, seq: u64, device: DeviceId, counter: u64) -> Res<()> {
        let q = "SELECT counter FROM heard WHERE grp = ?1 AND device = ?2";
        let last: Option<u64> = db.query_row(q, params![id.0, device.0], |r| r.get(0)).optional()?;
        if last.is_some_and(|l| counter > l + 1) {
            db::trouble(db, id, seq, "a message before this one did not arrive")?;
        }
        let q = "INSERT INTO heard VALUES(?1, ?2, ?3) ON CONFLICT DO UPDATE SET counter = max(counter, ?3)";
        db.execute(q, params![id.0, device.0, counter])?;
        Ok(())
    }

    /// An entry that fails every time cannot stop the ones behind it.
    pub fn give_up(&mut self, db: &Connection, id: GroupId, e: &Entry) -> Res<()> {
        self.live.remove(&id);
        if e.is_commit {
            return self.lost(db, id, e.seq, "a change that this device could not follow");
        }
        db.execute("UPDATE grp SET cursor = ?1 WHERE id = ?2", params![e.seq, id.0])?;
        db::trouble(db, id, e.seq, "a message that could not be opened")
    }

    fn lost(&mut self, db: &Connection, id: GroupId, seq: u64, why: &str) -> Res<()> {
        db::trouble(db, id, seq, why)?;
        db::drop_pending(db, id)?;
        self.forget(db, id)?;
        db::unseal(db, id, i64::MAX as u64)?;
        db::put_group(db, id, State::Wanted, 0)
    }
    fn halt(&mut self, db: &Connection, id: GroupId, seq: u64, why: &str) -> Res<()> {
        self.news.push(News::Group(id));
        db::trouble(db, id, seq, why)?;
        db::put_group(db, id, State::Halted, seq)
    }
}

/// Somebody came into a group, and all that says that the device is still theirs is the server. Nothing is written there until
/// the log of accounts says it too.
fn doubt_them(db: &Connection, id: GroupId, me: &Me, who: AccountId) -> Res<()> {
    if who != me.member.account {
        db.execute("INSERT INTO unsure VALUES(?1, ?2) ON CONFLICT DO NOTHING", params![id.0, who.0])?;
    }
    Ok(())
}

pub(crate) fn want(db: &Connection, id: GroupId, what: &Intent, when: u64) -> Res<()> {
    let q = "INSERT INTO intent(grp, what, retry_at) VALUES(?1, ?2, ?3) ON CONFLICT DO NOTHING";
    db.execute(q, params![id.0, what.to_bytes(), when])?;
    Ok(())
}
/// Whether there is anybody else to read what is written here.
pub(crate) fn has_readers(policy: &GroupPolicy, me: &Member, all: &[Member]) -> bool {
    policy.kind != Kind::Dm || all.iter().any(|m| m.account != me.account)
}
