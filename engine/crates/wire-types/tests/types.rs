#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as AccountKey;
use wire_types::*;

fn sign(key: &AccountKey, mut st: Statement) -> SignedStatement {
    st.address = address_of(key.verifying_key());
    let (sig, id) = key.sign_prehash_recoverable(&personal_hash(&st.text()));
    let mut signature = [0; 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    signature[64] = 27 + id.to_byte();
    SignedStatement { statement: st, signature }
}
fn st(admit: bool, device: u8, number: u32, previous: [u8; 32]) -> Statement {
    Statement { admit, address: [0; 20], device: DeviceId([device; 32]), number, issued_at: 1_798_358_000, previous }
}
fn account(n: u8) -> AccountKey {
    AccountKey::from_slice(&[n; 32]).unwrap()
}
fn bytes<const N: usize>(h: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
}

/// The identifier people already have: measured with the two SDKs in test/unit/xmtp/inbox-id.test.ts.
#[test]
fn everybody_keeps_their_identifier() {
    let a = AccountId::of(&bytes("d8da6bf26964af9d7eed9e03e53415d37aa96045"));
    assert_eq!(&hex(&a.0)[..16], "673c5ae5f584c8f1");
}

/// The example of the web3.js manual, made by another implementation.
#[test]
fn personal_sign_is_the_one_wallets_use() {
    assert_eq!(hex(&personal_hash("Some data")), "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655");
    let key = AccountKey::from_slice(&bytes::<32>("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"))
        .unwrap();
    assert_eq!(hex(&address_of(key.verifying_key())), "2c7536e3605d9c16a7a3d7b1898e529396a65c23");
}

#[test]
fn the_text_says_everything_and_nothing_twice() {
    let a = sign(&account(1), st(true, 7, 1, [0; 32]));
    let text = a.statement.text();
    for part in
        ["Let this device read and send my messages.", "Number: 1", "2026-12-27 07:53 UTC", NETWORK, &hex(&[7; 32])]
    {
        assert!(text.contains(part), "{part} is not in:\n{text}");
    }
    // Every field changes the text, so no signature is good for two statements.
    let base = &a.statement;
    let others = [
        Statement { admit: false, ..base.clone() },
        Statement { address: [9; 20], ..base.clone() },
        Statement { device: DeviceId([8; 32]), ..base.clone() },
        Statement { number: 2, ..base.clone() },
        Statement { issued_at: base.issued_at + 1, ..base.clone() },
        Statement { previous: [1; 32], ..base.clone() },
    ];
    others.iter().for_each(|o| assert_ne!(o.text(), text));
}

#[test]
fn only_the_account_speaks_for_its_devices() {
    let good = sign(&account(1), st(true, 7, 1, [0; 32]));
    assert_eq!(good.verify(), Ok(()));
    let mut other = good.clone();
    other.statement.address = address_of(account(2).verifying_key());
    assert_eq!(other.verify(), Err(IdentityError::BadSignature));
    for at in 0..65 {
        let mut b = good.clone();
        b.signature[at] ^= 1;
        assert!(b.verify().is_err(), "byte {at}");
    }
    // The twin signature, on the other half of the curve.
    let n = k256::ecdsa::Signature::from_slice(&good.signature[..64]).unwrap();
    let (r, s) = n.split_scalars();
    let twin = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    let mut t = good.clone();
    t.signature[..64].copy_from_slice(&twin.to_bytes());
    t.signature[64] ^= 7; // 27 <-> 28
    assert!(t.verify().is_err());
}

#[test]
fn a_chain_holds_together() {
    let (k, id) = (account(1), AccountId::of(&address_of(account(1).verifying_key())));
    let one = sign(&k, st(true, 1, 1, [0; 32]));
    let two = sign(&k, st(true, 2, 2, one.statement.hash()));
    let three = sign(&k, st(false, 1, 3, two.statement.hash()));
    let chain = [one.clone(), two.clone(), three.clone()];
    let d = Devices::from_chain(id, &chain).unwrap();
    assert_eq!((d.active.as_slice(), d.revoked.as_slice()), (&[DeviceId([2; 32])][..], &[DeviceId([1; 32])][..]));

    let broken = Err(IdentityError::BrokenChain);
    assert_eq!(Devices::from_chain(id, &[one.clone(), three.clone()]), broken, "one left out");
    assert_eq!(Devices::from_chain(id, &[two.clone(), one.clone()]), broken, "out of order");
    let stranger = AccountId([3; 32]);
    assert_eq!(Devices::from_chain(stranger, &chain), broken, "somebody else's");
    let back = sign(&k, st(true, 1, 4, three.statement.hash()));
    assert_eq!(d.clone().then(id, &back), Err(IdentityError::DeviceUsed), "a key that left does not come back");
    let unknown = sign(&k, st(false, 9, 4, three.statement.hash()));
    assert_eq!(d.then(id, &unknown), Err(IdentityError::DeviceUnknown));
}

#[test]
fn ten_devices_and_no_more() {
    let (k, id) = (account(1), AccountId::of(&address_of(account(1).verifying_key())));
    let mut d = Devices::default();
    for n in 1..=10 {
        d = d.clone().then(id, &sign(&k, st(true, n, n.into(), d.head))).unwrap();
    }
    assert_eq!(d.clone().then(id, &sign(&k, st(true, 11, 11, d.head))), Err(IdentityError::TooManyDevices));
}

#[test]
fn a_ticket_is_for_one_person_or_one_link() {
    let [inviter, link, thief] = [1u8, 2, 3].map(|n| SigningKey::from_bytes(&[n; 32]));
    let g = GroupId([5; 32]);
    let (me, other) = (DeviceId([7; 32]), DeviceId([8; 32]));
    let i = Invitation::new(&inviter, g, Audience::Link(link.verifying_key().to_bytes()), 0, 100);
    assert!(i.signature_is_good());
    let t = Ticket::for_link(i.clone(), &link, me);
    assert!(t.is_for(AccountId([0; 32]), me));
    assert!(!t.is_for(AccountId([0; 32]), other), "seen by somebody else, it is no use to them");
    assert!(!Ticket::for_link(i.clone(), &thief, other).is_for(AccountId([0; 32]), other));
    for changed in [
        Invitation { generation: 1, ..i.clone() },
        Invitation { expires_at: 101, ..i.clone() },
        Invitation { group: GroupId([6; 32]), ..i },
    ] {
        assert!(!changed.signature_is_good());
    }
}

/// Lengths that lie, bytes left over, tags that do not exist: an error, and no memory set aside.
#[test]
fn bad_bytes_are_an_error() {
    let mut huge = vec![6]; // Commit
    huge.extend([0; 32]); // group
    huge.extend([0; 16]); // id
    huge.extend(u32::MAX.to_be_bytes());
    assert_eq!(Request::from_bytes(&huge), Err(DecodeError::TooLong));
    let mut said = vec![6];
    said.extend([0; 32]);
    said.extend([0; 16]);
    said.extend((1u32 << 20).to_be_bytes());
    assert_eq!(Request::from_bytes(&said), Err(DecodeError::Short));
    let mut extra = Request::ListGroups.to_bytes();
    extra.push(0);
    assert_eq!(Request::from_bytes(&extra), Err(DecodeError::Trailing));
    assert_eq!(Request::from_bytes(&[200]), Err(DecodeError::Invalid));
    assert_eq!(Request::from_bytes(&[]), Err(DecodeError::Short));
}

/// Whatever the bytes, reading them never stops the program; and what can be read is written back the same.
#[test]
fn any_bytes_can_be_tried() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut read = 0;
    for _ in 0..200_000 {
        let len = (next() % 90) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| (next() % 5) as u8).collect();
        if let Some(tag) = b.first_mut() {
            *tag = (next() % 14) as u8;
        }
        if let Ok(r) = Request::from_bytes(&b) {
            assert_eq!(r.to_bytes(), b);
            read += 1;
        }
        if let Ok(r) = Response::from_bytes(&b) {
            assert_eq!(r.to_bytes(), b);
            read += 1;
        }
    }
    assert!(read > 1_000, "only {read} could be read: the test looks at nothing");
}
