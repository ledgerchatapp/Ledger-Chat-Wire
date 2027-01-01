//! Reads the whole log of accounts again and says what its root is, so that somebody who does not look after the server can hold
//! it against what their own devices were shown.
//!
//!   psql "$WIRE_DATABASE_URL" -XAtF ' ' -c "SELECT encode(account, 'hex'), number, encode(head, 'hex'), encode(record, 'hex')
//!     FROM log_entry ORDER BY n" | wire-audit [size root]
//!
//! With a size and a root, which a device gives (`log` in `wire-app`), it says whether they are of this log. It fails if they are
//! not, if an account does not go on from where it was, or if an entry is not about what the database says.
use std::io::BufRead;
use wire_log::{Audit, Change};
use wire_types::{hex, AccountId, Record, Wire};

type Fault = Box<dyn std::error::Error>;

fn bytes(text: &str) -> Option<Vec<u8>> {
    let whole = text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = (0..text.len()).step_by(2).map(|i| text.get(i..i + 2).and_then(|d| u8::from_str_radix(d, 16).ok()));
    digits.collect::<Option<_>>().filter(|_| whole)
}
fn hash(text: &str) -> Option<[u8; 32]> {
    bytes(text)?.try_into().ok()
}
fn entry(line: &str) -> Option<(Record, Change)> {
    let mut all = line.split_whitespace();
    let (account, number) = (AccountId(hash(all.next()?)?), all.next()?.parse().ok()?);
    let (head, record) = (hash(all.next()?)?, Record::from_bytes(&bytes(all.next()?)?).ok()?);
    all.next().is_none().then_some((record, Change { account, number, head }))
}

fn main() -> Result<(), Fault> {
    let mut args = std::env::args().skip(1);
    let wanted = match (args.next(), args.next()) {
        (Some(size), Some(root)) => {
            Some((size.parse::<u64>()?, hash(&root).ok_or("a root has 64 hexadecimal digits")?))
        }
        (None, _) => None,
        _ => return Err("wire-audit [size root]".into()),
    };
    let mut audit = Audit::new(0);
    let mut found = wanted.is_some_and(|w| w == (0, audit.root()));
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let (record, about) = entry(&line).ok_or_else(|| format!("entry {} cannot be read", audit.size()))?;
        audit.next(&record, &about).map_err(|e| format!("{e:?}"))?;
        found |= wanted.is_some_and(|w| w.0 == audit.size() && w.1 == audit.root());
    }
    println!("{} entries of {} accounts, root {}", audit.size(), audit.accounts(), hex(&audit.root()));
    match wanted {
        Some((size, _)) if !found => {
            Err(format!("the device was shown another log: this one is not that at size {size}").into())
        }
        Some((size, _)) => {
            println!("what the device was shown at size {size} is of this log");
            Ok(())
        }
        None => Ok(()),
    }
}
