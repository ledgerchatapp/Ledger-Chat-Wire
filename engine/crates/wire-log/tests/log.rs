//! The log of accounts against its definition, against another implementation and against a server that cheats.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as AccountKey;
use std::collections::BTreeMap;
use wire_log::*;
use wire_types::*;

const NOW: u64 = 1_800_000_000_000;
const ERA: u64 = NOW;

fn bytes(h: &str) -> Vec<u8> {
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}
fn hash(s: &str) -> Hash {
    sha256(&[s.as_bytes()])
}
fn key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}
fn public() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

/// The tree of Certificate Transparency's own tests: eight entries, and the root after each one.
#[test]
fn the_tree_is_the_one_of_rfc_9162() {
    let leaves = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
    let roots = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let leaves: Vec<Hash> = leaves.iter().map(|l| sha256(&[&[0], &bytes(l)])).collect();
    for (n, root) in roots.iter().enumerate() {
        assert_eq!(hex(&root_of_leaves(&leaves[..=n])), *root);
    }
    assert_eq!(hex(&root_of_leaves(&[])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

fn change(n: u64) -> Change {
    Change { account: AccountId(hash(&format!("account {n}"))), number: 1, head: hash(&format!("said {n}")) }
}
/// A log, its pieces, and the hash of each of its entries.
fn log(size: u64) -> (Book, Memory, Vec<Hash>) {
    let (mut book, mut m, mut leaves) = (Book::begin(ERA), Memory::default(), Vec::new());
    for n in 0..size {
        book.write(&mut m, &change(n)).unwrap();
        leaves.push(sha256(&[&[0], &book.last.as_ref().unwrap().to_bytes()]));
    }
    (book, m, leaves)
}

/// Every pair of sizes up to a hundred: the proof holds, and stops holding with any other size, root or piece.
#[test]
fn one_size_is_the_beginning_of_another_and_of_no_other() {
    const MOST: u64 = 100;
    let (book, mut m, leaves) = log(MOST);
    let root: Vec<Hash> = (0..=MOST as usize).map(|n| root_of_leaves(&leaves[..n])).collect();
    let at = |n: u64| &root[n as usize];
    for to in 0..=MOST {
        for from in 0..=to {
            let path = book.between(&mut m, &Span { era: ERA, from, to }).unwrap().unwrap();
            assert!(verify_since(from, at(from), to, at(to), &path), "{from} {to}");
            if from == to || from == 0 {
                assert!(path.is_empty());
                assert!(!verify_since(from, &hash("x"), to, at(to), &path));
                continue;
            }
            assert!(!verify_since(from, at(from - 1), to, at(to), &path), "{from} {to}");
            assert!(!verify_since(from, at(from), to, at(to - 1), &path), "{from} {to}");
            assert!(!verify_since(to, at(to), from, at(from), &path));
            for i in 0..path.len() {
                let mut bad = path.clone();
                bad[i][7] ^= 1;
                assert!(!verify_since(from, at(from), to, at(to), &bad), "{from} {to} {i}");
                bad.remove(i);
                assert!(!verify_since(from, at(from), to, at(to), &bad), "{from} {to} {i}");
            }
            let longer = [path.as_slice(), &[hash("more")]].concat();
            assert!(!verify_since(from, at(from), to, at(to), &longer), "{from} {to}");
        }
    }
    assert_eq!(book.between(&mut m, &Span { era: ERA, from: 1, to: MOST + 1 }).unwrap(), None);
    assert_eq!(book.between(&mut m, &Span { era: ERA + 1, from: 1, to: 2 }).unwrap(), None);
    assert_eq!(book.between(&mut m, &Span { era: ERA, from: 3, to: 2 }).unwrap(), None);
}

/// Three hundred changes to two hundred indexes give the same root in the TypeScript of Ledger Chat (lib/transparency/map.ts).
#[test]
fn the_map_is_the_one_of_the_app() {
    // Straight on the map: the book gives it accounts, and here the indexes are those of the other program.
    let roots = BTreeMap::from([
        (1, "918ad5a8625b7e99b02bbe15c0437a893546b5066e4b810f7ef376d9d93661f8"),
        (2, "31b10428e2957d2887557a270ff13b3b25aef5d722a0a46e4e00479911c60271"),
        (10, "b007ebf8f4d3da8d6a418ac9871f0062da7f2692e02e10bd905a8a2b90d5a528"),
        (200, "9d501828865873094b5c41360a8e9c0844c4739c81301711efba34b3fa2711eb"),
        (300, "a68501812d6d6b36c82b8428ce8ebff56c12777ae75cecd2e987e25c723ec903"),
    ]);
    let (mut m, mut root) = (Memory::default(), NOTHING);
    for i in 0..300 {
        root = set_in_map(&mut m, root, hash(&format!("index {}", i % 200)), hash(&format!("value {i}"))).unwrap();
        if let Some(r) = roots.get(&(i + 1)) {
            assert_eq!(hex(&root), *r, "after {}", i + 1);
        }
    }
}

/// The map says of every account what it has, of the others that it has nothing, and keeps no piece that is of no use.
#[test]
fn the_map_says_what_there_is_and_what_there_is_not() {
    let (mut book, mut m, _) = log(0);
    let mut truth: BTreeMap<AccountId, Hash> = BTreeMap::new();
    for n in 0..400u64 {
        let c = Change { number: 1 + (n / 130) as u32, ..change(n % 130) };
        let c = Change { head: hash(&format!("{n}")), ..c };
        book.write(&mut m, &c).unwrap();
        truth.insert(c.account, value(c.number, &c.head));
    }
    let map = book.last.as_ref().unwrap().map;
    let ask = |m: &mut Memory, a: AccountId| book.page(m, &key(), a, None, NOW).unwrap().map;
    for n in 0..200 {
        let a = change(n).account;
        let p = ask(&mut m, a);
        assert_eq!(read_map(&map, &a.0, &p), Some(truth.get(&a).copied()), "{n}");
        assert_eq!(book.value_of(&mut m, a).unwrap(), truth.get(&a).copied());
        // The proof of one says nothing false of another: at most, that it is not there, if it is not.
        for other in 0..200 {
            let o = change(other).account;
            match read_map(&map, &o.0, &p) {
                None => {}
                Some(said) => assert_eq!(said, truth.get(&o).copied(), "{n} for {other}"),
            }
        }
        for i in 0..p.siblings.0.len() {
            let mut bad = p.clone();
            bad.siblings.0[i][0] ^= 1;
            assert_eq!(read_map(&map, &a.0, &bad), None);
        }
        let mut bad = p.clone();
        bad.end = None;
        assert!(p.end.is_none() || read_map(&map, &a.0, &bad).is_none());
    }
    // What can be reached from the root is all that is kept.
    let (mut left, mut reached) = (vec![map], 0);
    while let Some(h) = left.pop() {
        reached += 1;
        if let MapNode::Fork(f) = m.node(&h).unwrap() {
            left.extend([f.left, f.right].into_iter().filter(|h| *h != NOTHING));
        }
    }
    assert_eq!(m.pieces(), reached);
}

struct Person {
    key: AccountKey,
    chain: Vec<SignedStatement>,
}
impl Person {
    fn new(n: u8) -> Self {
        Self { key: AccountKey::from_slice(&[n; 32]).unwrap(), chain: Vec::new() }
    }
    fn address(&self) -> Address {
        address_of(self.key.verifying_key())
    }
    fn id(&self) -> AccountId {
        AccountId::of(&self.address())
    }
    fn say(&mut self, admit: bool, device: u8) -> Change {
        let known = Devices::from_chain(self.id(), &self.chain).unwrap();
        let (address, device, number, previous) = (self.address(), DeviceId([device; 32]), known.count + 1, known.head);
        let statement = Statement { admit, address, device, number, issued_at: 0, previous };
        let (sig, id) = self.key.sign_prehash_recoverable(&personal_hash(&statement.text()));
        let mut signature = [27 + id.to_byte(); 65];
        signature[..64].copy_from_slice(&sig.to_bytes());
        let head = statement.hash();
        self.chain.push(SignedStatement { statement, signature });
        Change { account: self.id(), number, head }
    }
}
#[derive(Clone)]
struct Server {
    book: Book,
    memory: Memory,
}
impl Server {
    fn new(era: u64) -> Self {
        Self { book: Book::begin(era), memory: Memory::default() }
    }
    fn write(&mut self, c: Change) {
        self.book.write(&mut self.memory, &c).unwrap();
    }
    fn answer(&mut self, whose: AccountId, chain: &[SignedStatement], w: &Watch, now: u64) -> Proven {
        let page = self.book.page(&mut self.memory, &key(), whose, w.seen().as_ref(), now).unwrap();
        page.with(List(chain.to_vec()))
    }
}

#[test]
fn an_honest_server_is_believed_all_the_way() {
    let (mut s, mut w) = (Server::new(ERA), Watch::new(public(), None));
    let mut people: Vec<Person> = (1..9).map(Person::new).collect();
    // Of an empty log: nobody is here.
    let nobody = people[0].id();
    let p = s.answer(nobody, &[], &w, NOW);
    assert_eq!(w.check(nobody, &p, NOW).unwrap().devices, Devices::default());
    for turn in 0..40u8 {
        let who = turn as usize % people.len();
        let c = people[who].say(true, turn + 1);
        s.write(c);
        let p = s.answer(c.account, &people[who].chain, &w, NOW + u64::from(turn));
        // What travels is bytes.
        let p = Proven::from_bytes(&p.to_bytes()).unwrap();
        let good = w.check(c.account, &p, NOW).unwrap();
        assert_eq!((good.devices.active.len(), good.began_again), (people[who].chain.len(), false));
        assert_eq!(w.seen(), Some(Seen { era: ERA, size: u64::from(turn) + 1 }));
        // Somebody who is not here, with the same log.
        let nobody = Person::new(99).id();
        let p = s.answer(nobody, &[], &w, NOW);
        assert!(w.check(nobody, &p, NOW).unwrap().devices.active.is_empty());
    }
}

/// Whatever is changed in an answer, it is refused; and what was refused is not remembered.
#[test]
fn no_byte_of_an_answer_can_be_another() {
    let (mut s, mut w) = (Server::new(ERA), Watch::new(public(), None));
    let mut people: Vec<Person> = (1..6).map(Person::new).collect();
    for p in &mut people {
        s.write(p.say(true, 1));
    }
    let (a, chain) = (people[2].id(), people[2].chain.clone());
    let p = s.answer(a, &chain, &w, NOW);
    w.check(a, &p, NOW).unwrap();
    s.write(people[4].say(true, 2));
    s.write(people[4].say(false, 2));
    let good = s.answer(a, &chain, &w, NOW).to_bytes();
    let before = w.seen();
    let mut tried = 0;
    for at in 0..good.len() {
        for bit in [1, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= bit;
            let Ok(p) = Proven::from_bytes(&bad) else { continue };
            tried += 1;
            assert!(w.check(a, &p, NOW).is_err(), "byte {at} of {}", good.len());
            assert_eq!(w.seen(), before);
        }
    }
    assert!(tried > good.len());
    w.check(a, &Proven::from_bytes(&good).unwrap(), NOW).unwrap();
}

/// W3: the server keeps to itself that a device was taken out.
#[test]
fn an_end_that_is_kept_back_is_seen() {
    let (mut s, mut w) = (Server::new(ERA), Watch::new(public(), None));
    let mut a = Person::new(1);
    s.write(a.say(true, 1));
    s.write(a.say(true, 2));
    let short = a.chain.clone();
    s.write(a.say(false, 1));
    let p = s.answer(a.id(), &short, &w, NOW);
    assert_eq!(w.check(a.id(), &p, NOW), Err(Lie::AnotherChain));
    // Or that there is nobody at all.
    let p = s.answer(a.id(), &[], &w, NOW);
    assert_eq!(w.check(a.id(), &p, NOW), Err(Lie::AnotherChain));
    // With the proof of somebody who is not here, it proves nothing of this one.
    let mut p = s.answer(a.id(), &[], &w, NOW);
    p.map = MapProof { siblings: List::default(), end: None };
    assert_eq!(w.check(a.id(), &p, NOW), Err(Lie::NoProof));
}

/// W3: to keep it back for good, it has to sign another log. A device that had seen the true one does not follow it, and two
/// people who compare have the proof.
#[test]
fn two_logs_are_two_signatures_that_cannot_both_be_true() {
    let mut s = Server::new(ERA);
    let (mut a, mut others) = (Person::new(1), Person::new(2));
    s.write(a.say(true, 1));
    s.write(a.say(true, 2));
    let short = a.chain.clone();
    let mut fork = s.clone();
    s.write(a.say(false, 1));
    let (mut one, mut two) = (Watch::new(public(), None), Watch::new(public(), None));
    let p = s.answer(a.id(), &a.chain, &one, NOW);
    one.check(a.id(), &p, NOW).unwrap();
    // In the other one something else happened, so that the size is the same.
    fork.write(others.say(true, 9));
    let p = fork.answer(a.id(), &short, &two, NOW);
    assert_eq!(two.check(a.id(), &p, NOW).unwrap().devices.active.len(), 2, "alone it cannot be told");

    let (mine, theirs) = (one.seen.clone().unwrap(), two.seen.clone().unwrap());
    assert!(mine.is_signed_by(&public()) && theirs.is_signed_by(&public()));
    assert_eq!(compare(&mine, &theirs), Compared::Two);

    // With another size the server has to show that one goes on from the other, and it cannot, whichever log it asks.
    fork.write(others.say(true, 10));
    let p = fork.answer(a.id(), &short, &two, NOW);
    two.check(a.id(), &p, NOW).unwrap();
    let theirs = two.seen.clone().unwrap();
    let Compared::Ask(span) = compare(&mine, &theirs) else { panic!() };
    assert_eq!((span.from, span.to), (3, 4));
    s.write(others.say(true, 11));
    for server in [&mut s, &mut fork] {
        let path = server.book.between(&mut server.memory, &span).unwrap().unwrap();
        assert!(!verify_since(span.from, &mine.root, span.to, &theirs.root, &path));
    }
    // And whoever saw the true one is not taken to the other.
    let p = fork.answer(a.id(), &short, &one, NOW);
    assert_eq!(one.check(a.id(), &p, NOW), Err(Lie::Rewritten));
}

#[test]
fn it_does_not_go_back_nor_stay_still() {
    let (mut s, mut w) = (Server::new(ERA), Watch::new(public(), None));
    let mut a = Person::new(1);
    s.write(a.say(true, 1));
    let (old, short) = (s.clone(), a.chain.clone());
    s.write(a.say(true, 2));
    let p = s.answer(a.id(), &a.chain, &w, NOW);
    w.check(a.id(), &p, NOW).unwrap();
    let p = old.clone().answer(a.id(), &short, &w, NOW);
    assert_eq!(w.check(a.id(), &p, NOW), Err(Lie::WentBack));
    // Two days without news of the log is a log that somebody holds still.
    let p = s.answer(a.id(), &a.chain, &w, NOW);
    assert_eq!(w.check(a.id(), &p, NOW + 2 * 86_400_000), Err(Lie::Old));
    // Another key is not this log.
    let mut other = Watch::new([7; 32], None);
    assert_eq!(other.check(a.id(), &p, NOW), Err(Lie::NotSigned));
}

/// The server is put back from a copy: the log begins again, everybody sees it, and it cannot go on with both.
#[test]
fn a_log_that_begins_again_says_so() {
    let (mut s, mut w) = (Server::new(ERA), Watch::new(public(), None));
    let mut a = Person::new(1);
    let first = a.say(true, 1);
    s.write(first);
    s.write(a.say(true, 2));
    let p = s.answer(a.id(), &a.chain, &w, NOW);
    w.check(a.id(), &p, NOW).unwrap();
    let before = w.seen.clone().unwrap();

    let later = NOW + 3_600_000;
    let mut again = Server::new(later);
    again.write(first);
    let p = again.answer(a.id(), &a.chain[..1], &w, later);
    let good = w.check(a.id(), &p, later).unwrap();
    assert!(good.began_again);
    assert_eq!(compare(&before, w.seen.as_ref().unwrap()), Compared::One);
    // The one of before is over: it is not taken again...
    let p = s.answer(a.id(), &a.chain, &w, later);
    assert_eq!(w.check(a.id(), &p, later), Err(Lie::WentBack));
    // ...and if somebody else is still given it, it shows.
    let (mut other, much_later) = (Watch::new(public(), None), later + 3_600_000);
    let p = s.answer(a.id(), &a.chain, &other, much_later);
    other.check(a.id(), &p, much_later).unwrap();
    assert_eq!(compare(other.seen.as_ref().unwrap(), w.seen.as_ref().unwrap()), Compared::Two);
}

/// For ten minutes the server shows an older map, and then puts it right. Each answer holds, and only whoever reads the whole
/// log sees it.
#[test]
fn whoever_reads_it_all_sees_what_was_put_back_and_forth() {
    let mut s = Server::new(ERA);
    let (mut a, mut b) = (Person::new(1), Person::new(2));
    let mut about = vec![a.say(true, 1), b.say(true, 1), a.say(false, 1)];
    let mut records = Vec::new();
    for c in &about {
        s.write(*c);
        records.push(s.book.last.clone().unwrap());
    }
    let read = |records: &[Record], about: &[Change]| {
        let mut audit = Audit::new(ERA);
        records.iter().zip(about).try_for_each(|(r, c)| audit.next(r, c)).map(|()| audit)
    };
    let head = |s: &mut Server| s.book.page(&mut s.memory, &key(), AccountId([0; 32]), None, NOW).unwrap().head;
    let mut good = read(&records, &about).unwrap();
    assert_eq!((good.size(), good.is(&head(&mut s))), (3, Ok(())));
    assert_eq!(good.value_of(a.id()), Some(value(2, &a.chain[1].statement.hash())));

    // The device that was out is back for a while, and then out again.
    for c in [about[0], about[2]] {
        s.write(c);
        records.push(s.book.last.clone().unwrap());
        about.push(c);
    }
    let mut w = Watch::new(public(), None);
    let p = s.answer(a.id(), &a.chain, &w, NOW);
    w.check(a.id(), &p, NOW).unwrap();
    assert_eq!(read(&records, &about).err(), Some(AuditError::OutOfOrder { entry: 3 }));
    // Whatever the server says that those entries are about, they do not come out.
    about[3] = b.say(true, 2);
    assert_eq!(read(&records, &about).err(), Some(AuditError::AnotherMap { entry: 3 }));
    // And what was read is not what it signed, if it leaves the rest out.
    assert_eq!(good.is(&head(&mut s)), Err(AuditError::AnotherLog));
}

/// With twenty thousand accounts an answer is still small.
#[test]
fn a_proof_is_small() {
    let (mut book, mut m) = (Book::begin(ERA), Memory::default());
    for n in 0..20_000 {
        book.write(&mut m, &change(n)).unwrap();
    }
    let seen = Seen { era: ERA, size: 777 };
    let largest = (0..200).map(|n| {
        let p = book.page(&mut m, &key(), change(n * 97).account, Some(&seen), NOW).unwrap();
        p.with(List(Vec::new())).to_bytes().len()
    });
    let largest = largest.max().unwrap();
    assert!(largest < 2_500, "{largest} bytes");
}
