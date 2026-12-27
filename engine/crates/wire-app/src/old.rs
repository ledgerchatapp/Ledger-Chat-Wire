//! What the person has from the network of before (wire_core's `old`), as the app sees it: one conversation with what was
//! written there and what is written here.

use crate::ask::{accounts, at, bytes, string};
use crate::{text, Fail};
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use wire_core::{Engine, OldChat, OldMessage, Query};
use wire_types::{hex, AccountId, GroupId};

const NOBODY: [u8; 32] = [0; 32];

fn message(g: GroupId, m: &OldMessage) -> Value {
    let ms = m.sent / 1_000_000;
    json!({
        "id": hex(&m.id), "group": hex(&g.0), "account": hex(&m.account.0), "device": hex(&m.device), "seq": null,
        "at": ms, "sentAt": ms, "ns": m.sent.to_string(), "state": if m.gone { "sent" } else { "failed" },
        "kind": 1, "text": String::from_utf8_lossy(&m.body),
    })
}
fn chat(g: GroupId, c: &OldChat) -> Value {
    let say = |t: &String| (!t.is_empty()).then(|| t.clone());
    json!({
        "id": hex(&g.0), "born": c.born, "peer": c.peer.map(|a| hex(&a.0)), "state": "old",
        "kind": if c.peer.is_some() { "private" } else { "group" },
        "name": say(&c.name), "description": say(&c.description), "image": say(&c.image),
        "owner": c.owner.map(|a| hex(&a.0)), "admins": [], "announcements": false, "membersInvite": true,
        // Whether this person was still in it when the old network was left.
        "inside": c.inside,
        // What this conversation was called there: the app may have it written somewhere.
        "was": [hex(&c.was)],
    })
}

/// The conversations of here, and those that only are from before.
pub(crate) fn join_chats(e: &Engine, here: Vec<Value>) -> Result<Vec<Value>, Fail> {
    let named = |c: Value| (at(&c, "id").as_str().unwrap_or_default().to_owned(), c);
    let mut all: BTreeMap<String, Value> = here.into_iter().map(named).collect();
    for (g, old) in e.old_chats().map_err(text)? {
        let old = chat(g, &old);
        let Some(Value::Object(c)) = all.get_mut(&hex(&g.0)) else {
            all.insert(hex(&g.0), old);
            continue;
        };
        for texts in ["name", "description", "image"] {
            if c.get(texts).is_none_or(Value::is_null) {
                c.insert(texts.into(), at(&old, texts).clone());
            }
        }
        let born = |v: Option<&Value>| v.and_then(Value::as_u64).unwrap_or(u64::MAX);
        c.insert("born".into(), json!(born(c.get("born")).min(born(old.get("born")))));
        let was = |v: Option<&Value>| v.and_then(Value::as_array).cloned().unwrap_or_default();
        c.insert("was".into(), Value::Array([was(c.get("was")), was(old.get("was"))].concat()));
    }
    Ok(all.into_values().collect())
}
/// In the order of the hours, which between two networks is the only one that there is.
pub(crate) fn join_messages(e: &Engine, g: GroupId, q: Query, here: Vec<Value>) -> Result<Vec<Value>, Fail> {
    let (first, limit) = (q.newest_first, q.limit);
    let old = e.old_messages(g, q).map_err(text)?;
    if old.is_empty() {
        return Ok(here);
    }
    let mut all: Vec<Value> = old.iter().map(|m| message(g, m)).chain(here).collect();
    let waits = |m: &Value| at(m, "state") == "waiting";
    let hour = |m: &Value| if waits(m) { u64::MAX } else { at(m, "at").as_u64().unwrap_or(0) };
    // A sort that leaves equals as they were: what waits to go stays last.
    if first {
        all.sort_by_key(|m| Reverse(hour(m)));
    } else {
        all.sort_by_key(hour);
    }
    all.truncate(limit);
    Ok(all)
}
pub(crate) fn find(e: &Engine, id: &Value) -> Result<Option<Value>, Fail> {
    let Ok(id) = bytes::<32>(id) else { return Ok(None) };
    Ok(e.old_message(&id).map_err(text)?.map(|(g, m)| message(g, &m)))
}
pub(crate) fn members(e: &Engine, g: GroupId) -> Result<Vec<Value>, Fail> {
    let Some(c) = e.old_chat(g).map_err(text)? else { return Ok(Vec::new()) };
    let one = |a: &AccountId| {
        let address = e.old_address(*a).map_err(text)?.map(|x| format!("0x{}", hex(&x)));
        let role = if c.owner == Some(*a) { "owner" } else { "member" };
        Ok(json!({ "account": hex(&a.0), "address": address, "devices": [], "role": role }))
    };
    c.people.iter().map(one).collect()
}

/// Some of the old history, from whoever reads it. Everything that comes is from a file that this person had, and even so a
/// line that does not hold is left out and does not stop the rest.
pub(crate) fn keep(e: &mut Engine, a: &Value) -> Result<Value, Fail> {
    let list = |n: &str| at(a, n).as_array().cloned().unwrap_or_default();
    let account = |v: &Value| bytes(v).map(AccountId).ok();
    let some = |v: &Value, n: &str| at(v, n).as_str().unwrap_or_default().to_owned();
    let mut left_out = 0u32;
    let mut take = |ok: bool| left_out += u32::from(!ok);
    let mut people = Vec::new();
    for p in list("people") {
        let address = at(&p, "address").as_str().unwrap_or_default().trim_start_matches("0x").to_owned();
        let one = account(at(&p, "account")).zip(bytes::<20>(&json!(address)).ok());
        take(one.is_some());
        people.extend(one);
    }
    let mut chats = Vec::new();
    for c in list("chats") {
        let one = bytes::<16>(at(&c, "was")).ok().map(|was| OldChat {
            was,
            peer: account(at(&c, "peer")),
            owner: account(at(&c, "owner")),
            people: accounts(&c, "people").unwrap_or_default(),
            name: some(&c, "name"),
            description: some(&c, "description"),
            image: some(&c, "image"),
            born: at(&c, "born").as_u64().unwrap_or(0),
            inside: at(&c, "inside").as_bool().unwrap_or(false),
        });
        take(one.is_some());
        chats.extend(one);
    }
    let mut messages = Vec::new();
    for m in list("messages") {
        let one = || -> Result<_, Fail> {
            let sent = string(&m, "ns")?.parse::<u64>().map_err(|_| "an hour that is not a number")?;
            let body = string(&m, "text")?.as_bytes().to_vec();
            let account = AccountId(bytes(at(&m, "account"))?);
            let device = bytes(at(&m, "device")).unwrap_or(NOBODY);
            let gone = at(&m, "gone").as_bool().unwrap_or(true);
            let sent = sent.min(i64::MAX as u64);
            Ok((
                bytes::<16>(at(&m, "was"))?,
                OldMessage { id: bytes(at(&m, "id"))?, account, device, sent, gone, body },
            ))
        };
        let one = one().ok();
        take(one.is_some());
        messages.extend(one);
    }
    e.keep_old(&people, &chats, &messages, string(a, "mark")?).map_err(text)?;
    Ok(json!({ "leftOut": left_out, "messages": e.old_count().map_err(text)? }))
}
