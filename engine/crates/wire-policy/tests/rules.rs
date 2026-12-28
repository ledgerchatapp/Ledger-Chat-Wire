//! The rules, tried on real groups: each test is somebody doing what they should not, with a client of their own that
//! skips every check. What counts is what `check_commit` answers to the others.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ed25519_dalek::{Signer as _, SigningKey};
use k256::ecdsa::SigningKey as AccountKey;
use openmls::prelude::{tls_codec::*, *};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{
    signatures::{Signer, SignerError},
    types::SignatureScheme,
    OpenMlsProvider,
};
use wire_policy::Member;
use wire_policy::*;
use wire_types::*;

struct Key(SigningKey);
impl Signer for Key {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.sign(m).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}
struct Device {
    account: AccountKey,
    key: Key,
    admission: SignedStatement,
    provider: OpenMlsRustCrypto,
}

fn statement(account: &AccountKey, admit: bool, device: DeviceId) -> SignedStatement {
    let address = address_of(account.verifying_key());
    let statement = Statement { admit, address, device, number: 1, issued_at: 0, previous: [0; 32] };
    let (sig, id) = account.sign_prehash_recoverable(&personal_hash(&statement.text()));
    let mut signature = [27 + id.to_byte(); 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    SignedStatement { statement, signature }
}
impl Device {
    fn new(account: u8, device: u8) -> Self {
        let account = AccountKey::from_slice(&[account; 32]).unwrap();
        let key = SigningKey::from_bytes(&[device; 32]);
        let admission = statement(&account, true, DeviceId(key.verifying_key().to_bytes()));
        Self { account, key: Key(key), admission, provider: OpenMlsRustCrypto::default() }
    }
    fn id(&self) -> DeviceId {
        self.admission.statement.device
    }
    fn person(&self) -> AccountId {
        self.admission.account()
    }
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey { credential: credential(&self.admission), signature_key: self.id().0.to_vec().into() }
    }
    fn key_package(&self) -> KeyPackage {
        KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(SUITE, &self.provider, &self.key, self.credential())
            .unwrap()
            .key_package()
            .clone()
    }
    fn open(&self, policy: &GroupPolicy) -> MlsGroup {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(capabilities())
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .with_group_context_extensions(policy.extensions().unwrap())
            .build();
        let id = openmls::prelude::GroupId::from_slice(&policy.group_id().unwrap().0);
        MlsGroup::new_with_group_id(&self.provider, &self.key, &config, id, self.credential()).unwrap()
    }
    /// A commit with whatever is asked for. `by_the_book` false changes nothing in the group of the author.
    fn commit(
        &self,
        g: &mut MlsGroup,
        evidence: &Evidence,
        add: &[&Device],
        remove: &[&Device],
        policy: Option<GroupPolicy>,
    ) -> (MlsMessageOut, Option<MlsMessageOut>) {
        g.set_aad(evidence.to_bytes());
        let gone = g
            .members()
            .filter(|m| remove.iter().any(|d| d.id().0 == m.signature_key.as_slice()))
            .map(|m| m.index)
            .collect::<Vec<_>>();
        let mut b = g.commit_builder().propose_adds(add.iter().map(|d| d.key_package())).propose_removals(gone);
        if let Some(p) = policy {
            b = b.propose_group_context_extensions(p.extensions().unwrap()).unwrap();
        }
        let bundle = b
            .load_psks(self.provider.storage())
            .unwrap()
            .build(self.provider.rand(), self.provider.crypto(), &self.key, |_| true)
            .unwrap()
            .stage_commit(&self.provider)
            .unwrap();
        let (c, w, _) = bundle.into_messages();
        (c, w)
    }
    fn join(&self, g: &MlsGroup, by: &Device, evidence: &Evidence) -> MlsMessageOut {
        let info = g.export_group_info(by.provider.crypto(), &by.key, true).unwrap().tls_serialize_detached().unwrap();
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact_bytes(&info).unwrap().extract()
        else {
            panic!()
        };
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let (_, bundle) = MlsGroup::external_commit_builder()
            .with_config(config)
            .with_aad(evidence.to_bytes())
            .build_group(&self.provider, info, self.credential())
            .unwrap()
            .leaf_node_parameters(LeafNodeParameters::builder().with_capabilities(capabilities()).build())
            .load_psks(self.provider.storage())
            .unwrap()
            .build(self.provider.rand(), self.provider.crypto(), &self.key, |_| true)
            .unwrap()
            .finalize(&self.provider)
            .unwrap();
        bundle.into_contents().0
    }
}
fn nothing() -> Evidence {
    Evidence { id: [0; 16], ticket: None, leaves: List::default(), revocations: List::default() }
}
fn people(g: &MlsGroup) -> Vec<(u32, Member)> {
    g.members().map(|m| (m.index.u32(), member(&m.credential, &m.signature_key).unwrap())).collect()
}
/// What a member who follows the rules answers to a commit; if it is good, their group moves on.
fn judge_at(
    d: &Device,
    g: &mut MlsGroup,
    commit: &MlsMessageOut,
    now: u64,
    revoked: &[DeviceId],
) -> Result<Change, Deny> {
    let m = MlsMessageIn::tls_deserialize_exact_bytes(&commit.tls_serialize_detached().unwrap()).unwrap();
    let before = people(g);
    let all: Vec<Member> = before.iter().map(|m| m.1).collect();
    let p = g.process_message(&d.provider, m.try_into_protocol_message().unwrap()).unwrap();
    let evidence = Evidence::from_bytes(p.aad()).unwrap();
    let sender = p.sender().clone();
    let ProcessedMessageContent::StagedCommitMessage(staged) = p.into_content() else { panic!("not a commit") };
    let answer = check_commit(&CommitView {
        group: wire_types::GroupId(g.group_id().as_slice().try_into().unwrap()),
        context: g.public_group().group_context(),
        members: &|i| before.iter().find(|m| m.0 == i).map(|m| m.1),
        all: &all,
        sender: &sender,
        staged: &staged,
        evidence: &evidence,
        accepted_at: now,
        revoked: &|d| revoked.contains(d),
    });
    if answer.is_ok() {
        g.merge_staged_commit(&d.provider, *staged).unwrap();
    }
    answer
}
fn judge(d: &Device, g: &mut MlsGroup, commit: &MlsMessageOut) -> Result<Change, Deny> {
    judge_at(d, g, commit, 1_000, &[])
}

/// Owner 1 (device 1), admin 2 (device 2) and member 3 (devices 3 and 33), in a channel. Everybody has their own view.
struct Room {
    d: Vec<Device>,
    g: Vec<MlsGroup>,
    policy: GroupPolicy,
}
const OWNER: usize = 0;
const ADMIN: usize = 1;
const MEMBER: usize = 2;
const PHONE_OF_MEMBER: usize = 3;
fn room() -> Room {
    let d = vec![Device::new(1, 1), Device::new(2, 2), Device::new(3, 3), Device::new(3, 33)];
    let mut policy = GroupPolicy::channel(d[0].person(), [9; 32]);
    policy.admins.0.push(d[1].person());
    let mut mine = d[0].open(&policy);
    let (_, w) = d[0].commit(&mut mine, &nothing(), &[&d[1], &d[2], &d[3]], &[], None);
    mine.merge_pending_commit(&d[0].provider).unwrap();
    let w = w.unwrap().tls_serialize_detached().unwrap();
    let mut g = vec![mine];
    for x in &d[1..] {
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact_bytes(&w).unwrap().extract() else {
            panic!()
        };
        let c = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        g.push(StagedWelcome::new_from_welcome(&x.provider, &c, w, None).unwrap().into_group(&x.provider).unwrap());
    }
    Room { d, g, policy }
}
impl Room {
    /// `who` commits; `judge` is another member with the rules in hand.
    fn tries(
        &mut self,
        who: usize,
        e: &Evidence,
        add: &[&Device],
        remove: &[usize],
        policy: Option<GroupPolicy>,
    ) -> Result<Change, Deny> {
        let gone: Vec<&Device> = remove.iter().map(|i| &self.d[*i]).collect();
        let (c, _) = self.d[who].commit(&mut self.g[who], e, add, &gone, policy);
        let j = if who == OWNER { ADMIN } else { OWNER };
        judge(&self.d[j], &mut self.g[j], &c)
    }
    fn expelled(&self, who: usize) -> GroupPolicy {
        let mut p = self.policy.clone();
        p.banned.0.push(self.d[who].person());
        p.generation += 1;
        p
    }
}

#[test]
fn an_admin_invites_and_a_member_does_not() {
    let guest = Device::new(5, 5);
    assert_eq!(room().tries(ADMIN, &nothing(), &[&guest], &[], None).unwrap().added.len(), 1);
    assert_eq!(room().tries(MEMBER, &nothing(), &[&guest], &[], None), Err(Deny::NotAllowedToAdd));
    // Another device of somebody who is already in comes with anybody.
    assert!(room().tries(MEMBER, &nothing(), &[&Device::new(2, 22)], &[], None).is_ok());
}

#[test]
fn a_device_nobody_vouches_for_does_not_come_in() {
    let mut forged = Device::new(5, 5);
    // The server puts a device of its own in somebody else's name.
    forged.admission.statement.address = address_of(AccountKey::from_slice(&[2; 32]).unwrap().verifying_key());
    assert_eq!(room().tries(ADMIN, &nothing(), &[&forged], &[], None), Err(Deny::BadDevice));
    // Somebody else's good statement, with another key.
    let mut borrowed = Device::new(5, 5);
    borrowed.admission = Device::new(2, 22).admission;
    let good = borrowed.credential();
    assert_eq!(member(&good.credential, &[7; 32]), Err(Deny::BadDevice));
}

#[test]
fn putting_somebody_out() {
    let mut r = room();
    let p = r.expelled(MEMBER);
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[MEMBER, PHONE_OF_MEMBER], Some(p.clone())).unwrap().removed.len(),
        2
    );
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[MEMBER], Some(p.clone())),
        Err(Deny::HalfExpelled),
        "their phone stays"
    );
    assert_eq!(
        r.tries(ADMIN, &nothing(), &[], &[MEMBER, PHONE_OF_MEMBER], None),
        Err(Deny::HalfExpelled),
        "they could come back"
    );
    let mut old = p;
    old.generation -= 1;
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[MEMBER, PHONE_OF_MEMBER], Some(old)),
        Err(Deny::HalfExpelled),
        "old invitations work"
    );
    assert_eq!(room().tries(MEMBER, &nothing(), &[], &[ADMIN], None), Err(Deny::NotAllowedToRemove));
    let r = room();
    let p = r.expelled(OWNER);
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[], Some(p)),
        Err(Deny::NotAllowedToChange),
        "an admin bans the owner"
    );
}

#[test]
fn the_rules_change_only_by_who_may() {
    let mut p = room().policy;
    p.members_invite = true;
    assert!(room().tries(ADMIN, &nothing(), &[], &[], Some(p.clone())).is_ok());
    assert_eq!(room().tries(MEMBER, &nothing(), &[], &[], Some(p)), Err(Deny::NotAllowedToChange));
    let mut p = room().policy;
    p.admins.0.push(room().d[MEMBER].person());
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[], Some(p.clone())),
        Err(Deny::NotAllowedToChange),
        "an admin names another"
    );
    assert!(room().tries(OWNER, &nothing(), &[], &[], Some(p)).is_ok());
    let mut p = room().policy;
    p.owners = List(vec![room().d[ADMIN].person()]);
    assert_eq!(
        room().tries(ADMIN, &nothing(), &[], &[], Some(p)),
        Err(Deny::NotAllowedToChange),
        "an admin takes the channel"
    );
}

#[test]
fn a_device_out_of_its_account_goes_with_the_proof() {
    let r = room();
    let phone = &r.d[PHONE_OF_MEMBER];
    let mut e = nothing();
    e.revocations.0.push(statement(&phone.account, false, phone.id()));
    assert_eq!(room().tries(ADMIN, &e, &[], &[PHONE_OF_MEMBER], None).unwrap().removed.len(), 1);
    // The same paper, signed by somebody else, or for another device.
    let mut fake = nothing();
    fake.revocations.0.push(statement(&r.d[ADMIN].account, false, phone.id()));
    assert_eq!(room().tries(MEMBER, &fake, &[], &[ADMIN], None), Err(Deny::NotAllowedToRemove));
    assert_eq!(room().tries(MEMBER, &e, &[], &[ADMIN], None), Err(Deny::NotAllowedToRemove));
}

#[test]
fn who_leaves_is_taken_out_by_anybody() {
    let r = room();
    let mut e = nothing();
    e.leaves.0.push(Leave::new(&r.d[ADMIN].key.0, r.policy.group_id().unwrap()));
    assert!(room().tries(MEMBER, &e, &[], &[ADMIN], None).is_ok());
    let mut elsewhere = nothing();
    elsewhere.leaves.0.push(Leave::new(&r.d[ADMIN].key.0, wire_types::GroupId([1; 32])));
    assert_eq!(
        room().tries(MEMBER, &elsewhere, &[], &[ADMIN], None),
        Err(Deny::NotAllowedToRemove),
        "it left another group"
    );
    let mut owner = nothing();
    owner.leaves.0.push(Leave::new(&r.d[OWNER].key.0, r.policy.group_id().unwrap()));
    assert_eq!(
        room().tries(MEMBER, &owner, &[], &[OWNER], None),
        Err(Deny::NotAllowedToRemove),
        "a channel without its owner"
    );
}

/// Coming in with nobody there to open the door.
#[test]
fn coming_in_alone() {
    let enter = |who: &Device, e: &Evidence, now: u64| {
        let mut r = room();
        let c = who.join(&r.g[OWNER], &r.d[OWNER], e);
        judge_at(&r.d[ADMIN], &mut r.g[ADMIN], &c, now, &[])
    };
    let r = room();
    let g = r.policy.group_id().unwrap();
    let guest = Device::new(5, 5);
    // A new device of somebody who is in needs nothing else.
    assert!(enter(&Device::new(3, 34), &nothing(), 1_000).is_ok());
    assert_eq!(enter(&guest, &nothing(), 1_000), Err(Deny::NotAllowedToAdd));

    let with = |t: Ticket| Evidence { ticket: Some(t), ..nothing() };
    let named = |by: usize, generation| {
        Invitation::new(&r.d[by].key.0, g, Audience::Account(guest.person()), generation, 2_000)
    };
    let ticket = |i: Invitation| with(Ticket { invitation: i, proof: None });
    assert!(enter(&guest, &ticket(named(ADMIN, 0)), 1_000).is_ok());
    assert_eq!(enter(&guest, &ticket(named(MEMBER, 0)), 1_000), Err(Deny::BadTicket), "a member may not invite");
    assert_eq!(enter(&guest, &ticket(named(ADMIN, 0)), 3_000), Err(Deny::BadTicket), "too late");
    assert_eq!(enter(&guest, &ticket(named(ADMIN, 1)), 1_000), Err(Deny::BadTicket), "of another generation");
    assert_eq!(enter(&Device::new(6, 6), &ticket(named(ADMIN, 0)), 1_000), Err(Deny::BadTicket), "for somebody else");
    let mut forged = named(ADMIN, 0);
    forged.expires_at = 9_000;
    assert_eq!(enter(&guest, &ticket(forged), 3_000), Err(Deny::BadTicket), "with the date changed");

    let link = SigningKey::from_bytes(&[77; 32]);
    let open = Invitation::new(&r.d[ADMIN].key.0, g, Audience::Link(link.verifying_key().to_bytes()), 0, 2_000);
    let mine = Ticket::for_link(open, &link, guest.id());
    assert!(enter(&guest, &with(mine.clone()), 1_000).is_ok());
    assert_eq!(
        enter(&Device::new(6, 6), &with(mine), 1_000),
        Err(Deny::BadTicket),
        "a ticket copied from another's commit"
    );
}

#[test]
fn who_was_put_out_does_not_come_back() {
    let mut r = room();
    let g = r.policy.group_id().unwrap();
    let before = Invitation::new(&r.d[OWNER].key.0, g, Audience::Account(r.d[MEMBER].person()), 0, 9_000);
    let p = r.expelled(MEMBER);
    r.tries(ADMIN, &nothing(), &[], &[MEMBER, PHONE_OF_MEMBER], Some(p)).unwrap();
    r.g[ADMIN].merge_pending_commit(&r.d[ADMIN].provider).unwrap();
    let e = Evidence { ticket: Some(Ticket { invitation: before.clone(), proof: None }), ..nothing() };
    let c = Device::new(3, 35).join(&r.g[OWNER], &r.d[OWNER], &e);
    assert_eq!(judge(&r.d[ADMIN], &mut r.g[ADMIN], &c), Err(Deny::Banned));
    // Nor with another account and the invitation from before.
    let other = Device::new(8, 8);
    let i = Invitation::new(&r.d[OWNER].key.0, g, Audience::Account(other.person()), 0, 9_000);
    let c = other.join(
        &r.g[OWNER],
        &r.d[OWNER],
        &Evidence { ticket: Some(Ticket { invitation: i, proof: None }), ..nothing() },
    );
    assert_eq!(judge(&r.d[ADMIN], &mut r.g[ADMIN], &c), Err(Deny::BadTicket));
}

#[test]
fn a_private_chat_is_for_two() {
    let (a, b) = (Device::new(1, 1), Device::new(2, 2));
    let policy = GroupPolicy::dm(a.person(), b.person());
    let mut g = a.open(&policy);
    let (_, w) = a.commit(&mut g, &nothing(), &[&b], &[], None);
    g.merge_pending_commit(&a.provider).unwrap();
    let MlsMessageBodyIn::Welcome(w) =
        MlsMessageIn::tls_deserialize_exact_bytes(&w.unwrap().tls_serialize_detached().unwrap()).unwrap().extract()
    else {
        panic!()
    };
    let c = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut h = StagedWelcome::new_from_welcome(&b.provider, &c, w, None).unwrap().into_group(&b.provider).unwrap();
    // The server, or either of them, brings a third.
    let c = Device::new(3, 3).join(&g, &a, &nothing());
    assert_eq!(judge(&b, &mut h, &c), Err(Deny::NotAllowedToAdd));
    // A new device of one of them comes in by itself; one that its account took out, no.
    let c = Device::new(1, 11).join(&g, &a, &nothing());
    assert_eq!(judge_at(&b, &mut h, &c, 0, &[Device::new(1, 11).id()]), Err(Deny::NotAllowedToAdd));
    assert!(judge(&b, &mut h, &c).is_ok());
}

/// The name of a group says whose it is: a stranger cannot open it first and wait inside.
#[test]
fn a_group_is_what_its_name_says() {
    let (a, b, c) = (Device::new(1, 1), Device::new(2, 2), Device::new(3, 3));
    let policy = GroupPolicy::dm(a.person(), b.person());
    let id = policy.group_id().unwrap();
    let all = |g: &MlsGroup| people(g).into_iter().map(|m| m.1).collect::<Vec<_>>();
    let mine = a.open(&policy);
    assert_eq!(check_group(id, mine.public_group().group_context(), &all(&mine)), Ok(policy.clone()));
    let intruder = c.open(&policy);
    assert_eq!(check_group(id, intruder.public_group().group_context(), &all(&intruder)), Err(Deny::NotAllowedToAdd));
    assert_eq!(
        check_group(wire_types::GroupId([1; 32]), mine.public_group().group_context(), &all(&mine)),
        Err(Deny::BadPolicy)
    );
}
