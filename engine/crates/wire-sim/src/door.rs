//! `wire-door`: the service with its database in memory, as a program that speaks JSON on its standard input and output.
//! For the tests of `lib/wire`: they need no PostgreSQL and no network. It does not look at the tokens; the real door
//! does (`wire-server`).
//!
//! `{"do": "open", "c": 1}`, `{"do": "bytes", "c": 1, "bytes": "…"}`, `{"do": "close", "c": 1}`. Each answers with a line:
//! what has to be sent, `[[c, "…"], …]`, or `null` where a connection ends.
//!
//! `{"do": "copy"}` keeps how everything is, and `{"do": "restore"}` puts it back as an operator does. `{"do": "lie"}` puts it back
//! and says nothing: a server that hides what has happened since. With `log` as its first argument it has a log of accounts,
//! signed with the key of the simulator.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use wire_server::{mem::MemDb, Service};
use wire_types::*;

fn main() {
    let log = std::env::args().nth(1).as_deref() == Some("log");
    let service = if log { Service::with_log(wire_sim::log_key()) } else { Service::default() };
    let mut db = MemDb::default();
    let mut copy = db.clone();
    let mut who: BTreeMap<u64, Option<DeviceId>> = BTreeMap::new();
    let clock = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    // Made once for each connection: what is signed has to be the same that was said.
    let start = clock();
    let hello = |c: u64| Hello { server: Blob(b"test".to_vec()), challenge: [c as u8; 32], now: start };
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let c = q["c"].as_u64().unwrap_or(0);
        let mut out: Vec<(u64, Option<FromServer>)> = Vec::new();
        match q["do"].as_str().unwrap() {
            "open" => {
                who.insert(c, None);
                out.push((c, Some(FromServer::Hello(hello(c)))));
            }
            "close" => {
                who.remove(&c);
            }
            "copy" => copy = db.clone(),
            "restore" => {
                db = copy.clone();
                db.after_restore();
                out.extend(std::mem::take(&mut who).into_keys().map(|c| (c, None)));
            }
            "lie" => db = copy.clone(),
            _ => {
                let hex = q["bytes"].as_str().unwrap();
                let bytes: Vec<u8> =
                    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
                match (FromDevice::from_bytes(&bytes).unwrap(), who.get(&c).copied().flatten()) {
                    (FromDevice::Auth(a), None) if a.is_for(&hello(c)) => {
                        who.insert(c, Some(a.device));
                        out.push((c, Some(FromServer::Ready)));
                    }
                    (FromDevice::Ask(a), Some(device)) => {
                        let now = clock();
                        let (response, notices) = service.handle(&mut db, device, a.request, now).unwrap();
                        out.push((c, Some(FromServer::Answer(Answer { n: a.n, response }))));
                        for (d, p) in notices {
                            let to = who.iter().filter(|w| *w.1 == Some(d));
                            out.extend(to.map(|w| (*w.0, Some(FromServer::Push(p.clone())))));
                        }
                    }
                    _ => out.push((c, None)),
                }
            }
        }
        let out: Vec<Value> = out.iter().map(|(c, m)| json!([c, m.as_ref().map(|m| hex(&m.to_bytes()))])).collect();
        println!("{}", Value::Array(out));
        std::io::stdout().flush().unwrap();
    }
}
