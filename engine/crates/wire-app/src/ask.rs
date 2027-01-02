//! What the app can ask. Names and numbers go in hexadecimal, texts as they are, and hours in milliseconds.

use crate::{old, text, App, Fail, Who};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use wire_core::{Chat, Message, OldChat, Query, State};
use wire_policy::Kind;
use wire_types::*;

/// A message of the app. What it carries is a text, and only the app knows what it means.
const TEXT: u16 = 1;
const MANY: u64 = 100_000;

pub(crate) fn bytes<const N: usize>(v: &Value) -> Result<[u8; N], Fail> {
    let s = v.as_str().filter(|s| s.len() == N * 2).ok_or("a name of another length")?;
    let digits = (0..N).map(|i| s.get(i * 2..i * 2 + 2).and_then(|d| u8::from_str_radix(d, 16).ok()));
    let all: Vec<u8> = digits.collect::<Option<_>>().ok_or("a name that is not hexadecimal")?;
    all.try_into().map_err(|_| "a name of another length".into())
}
pub(crate) fn at<'a>(v: &'a Value, name: &str) -> &'a Value {
    v.get(name).unwrap_or(&Value::Null)
}
pub(crate) fn string<'a>(v: &'a Value, name: &str) -> Result<&'a str, Fail> {
    at(v, name).as_str().ok_or_else(|| format!("{name} is missing"))
}
fn group(v: &Value) -> Result<GroupId, Fail> {
    bytes(at(v, "group")).map(GroupId)
}
pub(crate) fn accounts(v: &Value, name: &str) -> Result<Vec<AccountId>, Fail> {
    at(v, name).as_array().map_or(Ok(Vec::new()), |a| a.iter().map(|x| bytes(x).map(AccountId)).collect())
}
fn message(g: GroupId, m: &Message) -> Value {
    json!({
        "id": hex(&m.id), "group": hex(&g.0), "account": hex(&m.account.0), "device": hex(&m.device.0),
        "seq": m.seq, "at": m.accepted_at.unwrap_or(m.sent_at), "sentAt": m.sent_at,
        "state": if m.failed { "failed" } else if m.seq.is_some() { "sent" } else { "waiting" },
        "kind": m.kind, "text": String::from_utf8_lossy(&m.body),
    })
}

impl App {
    /// The devices of this account, whether or not this one is in it.
    pub(crate) fn devices(&self) -> Value {
        match &self.who {
            Who::New(_, Some(c)) => devices(self.account(), c),
            Who::In(e) => devices(self.account(), e.chain()),
            _ => json!([]),
        }
    }

    fn chat(&mut self, c: &Chat) -> Result<Value, Fail> {
        let me = self.account();
        let e = self.engine()?;
        let kind = c.policy.as_ref().map(|p| p.kind.clone());
        let peer = c.policy.as_ref().filter(|_| kind == Some(Kind::Dm));
        let peer = peer.and_then(|p| p.owners.0.iter().find(|a| **a != me)).map(|a| hex(&a.0));
        let profile = e.profile(c.group).map_err(text)?;
        let say = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        Ok(json!({
            "id": hex(&c.group.0), "born": c.born, "peer": peer,
            "kind": match kind { Some(Kind::Dm) => "private", Some(Kind::OwnDevices) => "own", Some(Kind::Channel) => "group", None => "unknown" },
            "state": match c.state {
                State::Opening => "opening", State::Active => "in", State::Wanted | State::Joining => "coming in",
                State::Out => "out", State::Halted => "stopped",
            },
            "name": profile.as_ref().map(|p| say(&p.name.0)),
            "description": profile.as_ref().map(|p| say(&p.description.0)),
            "image": profile.as_ref().map(|p| say(&p.image.0)),
            "owner": c.policy.as_ref().and_then(|p| p.owners.0.first()).map(|a| hex(&a.0)),
            "admins": c.policy.as_ref().map(|p| p.admins.0.iter().map(|a| hex(&a.0)).collect::<Vec<_>>()),
            "announcements": c.policy.as_ref().is_some_and(|p| p.announcements),
            "membersInvite": c.policy.as_ref().is_some_and(|p| p.members_invite),
        }))
    }

    /// One question or one order. What an order starts goes on by itself: [`App::news`] says how it ends.
    pub fn call(&mut self, name: &str, a: &Value, now: u64) -> Result<Value, Fail> {
        let now = self.hour(now);
        // These, also before the device is in.
        match name {
            "me" => {
                return Ok(json!({
                    "account": hex(&self.account().0), "address": format!("0x{}", hex(&self.address)),
                    "device": self.device().map(|d| hex(&d.0)), "devices": self.devices(),
                    "in": matches!(self.who, Who::In(_)) && !self.out_of_account, "on": self.is_on(), "idle": self.is_idle(),
                }));
            }
            // The person wants this device in. Also after they did not sign: it is asked again.
            "signIn" => {
                self.wants_in = true;
                self.say_what_to_sign(now);
                return Ok(Value::Null);
            }
            "trustLog" => return self.trust_log(bytes(at(a, "key"))?).map(|()| Value::Null),
            "goodbyeText" | "goodbye" => return self.goodbye(name == "goodbye", a, now),
            "verify" => {
                let signature: [u8; 64] = bytes(at(a, "signature"))?;
                return Ok(json!(verify(&bytes(at(a, "key"))?, "app", string(a, "text")?.as_bytes(), &signature)));
            }
            _ => {}
        }
        let me = self.account();
        let e = self.engine()?;
        Ok(match name {
            "chats" => {
                let all = e.chats().map_err(text)?;
                let here = all.iter().map(|c| self.chat(c)).collect::<Result<_, _>>()?;
                Value::Array(old::join_chats(self.engine()?, here)?)
            }
            "chat" => {
                let g = group(a)?;
                let c = e.chats().map_err(text)?.into_iter().find(|c| c.group == g);
                let here = c.map(|c| self.chat(&c)).transpose()?.into_iter().collect();
                let all = old::join_chats(self.engine()?, here)?;
                all.into_iter().find(|c| at(c, "id") == &hex(&g.0)).unwrap_or(Value::Null)
            }
            "messages" => {
                let q = Query {
                    after: at(a, "after").as_u64(),
                    before: at(a, "before").as_u64(),
                    newest_first: at(a, "newestFirst").as_bool().unwrap_or(false),
                    limit: at(a, "limit").as_u64().unwrap_or(MANY).min(MANY) as usize,
                };
                let g = group(a)?;
                let here = e.find(g, q).map_err(text)?.iter().map(|m| message(g, m)).collect();
                Value::Array(old::join_messages(e, g, q, here)?)
            }
            // By its name here, or by the one it had in the network of before.
            "message" => match old::find(e, at(a, "id"))? {
                Some(m) => m,
                None => match bytes(at(a, "id")) {
                    Ok(id) => e.message(id).map_err(text)?.map_or(Value::Null, |(g, m)| message(g, &m)),
                    Err(_) => Value::Null,
                },
            },
            "send" => {
                let (g, body) = (group(a)?, string(a, "text")?.as_bytes());
                go_on(e, g, now)?;
                // With a name of its own it can be asked again, by another window for one.
                json!(hex(&if at(a, "id").is_string() {
                    e.send_as(g, bytes(at(a, "id"))?, TEXT, body, now).map_err(text)?
                } else {
                    e.send(g, TEXT, body, now).map_err(text)?
                }))
            }
            "openPrivate" => json!(hex(&e.open_dm(AccountId(bytes(at(a, "account"))?)).map_err(text)?.0)),
            "openGroup" => {
                let people = accounts(a, "people")?;
                let g = e.open_channel_where(at(a, "membersInvite").as_bool().unwrap_or(false)).map_err(text)?;
                for p in people.into_iter().filter(|p| *p != me) {
                    e.add(g, p).map_err(text)?;
                }
                if ["name", "description", "image"].iter().any(|n| at(a, n).is_string()) {
                    name_it(e, g, a, now)?;
                }
                json!(hex(&g.0))
            }
            "name" => {
                name_it(e, group(a)?, a, now)?;
                Value::Null
            }
            "add" => {
                let g = group(a)?;
                accounts(a, "people")?.into_iter().try_for_each(|p| e.add(g, p)).map_err(text)?;
                Value::Null
            }
            "putOut" => {
                let g = group(a)?;
                accounts(a, "people")?.into_iter().try_for_each(|p| e.put_out(g, p)).map_err(text)?;
                Value::Null
            }
            "leave" => {
                e.leave(group(a)?, now).map_err(text)?;
                Value::Null
            }
            "rules" => {
                let admins = at(a, "admins").is_array().then(|| accounts(a, "admins")).transpose()?;
                let only_admins = at(a, "announcements").as_bool();
                let members_invite = at(a, "membersInvite").as_bool();
                e.change_rules(group(a)?, |p| {
                    if let Some(all) = admins {
                        p.admins = List(all);
                    }
                    p.announcements = only_admins.unwrap_or(p.announcements);
                    p.members_invite = members_invite.unwrap_or(p.members_invite);
                })
                .map_err(text)?;
                Value::Null
            }
            "members" => {
                let g = group(a)?;
                let here = e.chats().map_err(text)?.into_iter().find(|c| c.group == g);
                if here.is_none() {
                    return Ok(Value::Array(old::members(e, g)?));
                }
                let rules = here.and_then(|c| c.policy);
                let mut all: BTreeMap<AccountId, (Address, Vec<String>)> = BTreeMap::new();
                for s in e.papers(g).map_err(text)? {
                    let of = all.entry(s.account()).or_insert((s.statement.address, Vec::new()));
                    of.1.push(hex(&s.statement.device.0));
                }
                let role = |a: &AccountId| match &rules {
                    Some(p) if p.is_owner(a) => "owner",
                    Some(p) if p.is_admin(a) => "admin",
                    _ => "member",
                };
                let one = |(a, (address, devices)): (&AccountId, &(Address, Vec<String>))| json!({ "account": hex(&a.0), "address": format!("0x{}", hex(address)), "devices": devices, "role": role(a) });
                Value::Array(all.iter().map(one).collect())
            }
            "fingerprint" => {
                let (epoch, print) = e.fingerprint(group(a)?).map_err(text)?;
                json!({ "epoch": epoch, "print": hex(&print) })
            }
            "lookUp" => {
                e.look_up(AccountId(bytes(at(a, "account"))?));
                Value::Null
            }
            "person" => {
                let who = AccountId(bytes(at(a, "account"))?);
                let chain = if who == me { Some(e.chain().to_vec()) } else { e.person(who).map_err(text)? };
                let known = e.old_address(who).map_err(text)?.map(|a| format!("0x{}", hex(&a)));
                if chain.as_ref().is_none_or(Vec::is_empty) && known.is_some() {
                    return Ok(json!({ "account": hex(&who.0), "address": known, "devices": [] }));
                }
                chain.map_or(Value::Null, |c| {
                    let address = c.first().map(|s| format!("0x{}", hex(&s.statement.address)));
                    json!({ "account": hex(&who.0), "address": address, "devices": devices(who, &c) })
                })
            }
            "set" => {
                let all = at(a, "all").as_object().ok_or("nothing to set")?;
                let some: Vec<(&str, &[u8])> =
                    all.iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap_or_default().as_bytes())).collect();
                match at(a, "at").as_u64() {
                    Some(when) => e.set_before(&some, when.min(now), now).map_err(text)?,
                    None => e.set(&some, now).map_err(text)?,
                }
                Value::Null
            }
            "settings" => {
                let all = e.settings(at(a, "start").as_str().unwrap_or_default()).map_err(text)?;
                all.into_iter().map(|(k, v)| (k, json!(String::from_utf8_lossy(&v)))).collect()
            }
            "sign" => json!(hex(&sign(e.device_key(), "app", string(a, "text")?.as_bytes()))),
            "keepOld" => {
                let kept = old::keep(e, a)?;
                self.carry |= !at(a, "chats").is_null();
                kept
            }
            // Now it is known who is in the groups of before, and they can go on here.
            "oldSettled" => {
                e.old_is_settled().map_err(text)?;
                self.carry = true;
                Value::Null
            }
            "oldMark" => json!({ "mark": e.old_mark().map_err(text)?, "messages": e.old_count().map_err(text)? }),
            "renew" => {
                e.renew(now).map_err(text)?;
                Value::Null
            }
            // How far this device has seen the log of accounts, and the two states of it that cannot both be true, if it found them.
            "log" => {
                let head = |h: &Head| json!({ "era": h.era, "size": h.size, "root": hex(&h.root), "at": h.at, "signature": hex(&h.signature) });
                let two = e.two_logs().map_err(text)?.map(|(a, b)| json!([head(&a), head(&b)]));
                json!({ "seen": e.log_seen().map(head), "two": two })
            }
            "troubles" => {
                let all = e.troubles().map_err(text)?;
                all.iter().map(|t| json!({ "group": hex(&t.group.0), "seq": t.seq, "what": t.what })).collect()
            }
            _ => return Err(format!("nobody knows how to «{name}»")),
        })
    }

    /// The person takes one of their devices out: the text to sign, and then the signature.
    fn goodbye(&mut self, signed: bool, a: &Value, now: u64) -> Result<Value, Fail> {
        let device = DeviceId(bytes(at(a, "device"))?);
        let when = at(a, "at").as_u64().unwrap_or(now);
        let address = self.address;
        let chain = match &self.who {
            Who::New(_, Some(c)) => c.clone(),
            Who::In(e) => e.chain().to_vec(),
            _ => return Err("the server has not said yet which devices there are".into()),
        };
        let known = Devices::from_chain(self.account(), &chain).map_err(text)?;
        if !known.active.contains(&device) {
            return Err("that device is not there".into());
        }
        let (number, issued_at) = (known.count + 1, when / 1000);
        let statement = Statement { admit: false, address, device, number, issued_at, previous: known.head };
        if !signed {
            return Ok(json!({ "text": statement.text(), "at": when }));
        }
        let s = SignedStatement { statement, signature: bytes(at(a, "signature"))? };
        s.verify().map_err(|_| "the signature is not of this account")?;
        let longer = [chain.as_slice(), &[s]].concat();
        match &mut self.who {
            // Said to the server at once: until this device is in, nothing of it is kept here.
            Who::New(..) => {
                if let Some(s) = longer.last() {
                    self.errands.push_back(Request::AppendStatement(s.clone()));
                }
            }
            Who::In(e) => e.say(&longer).map_err(text)?,
            Who::Nobody => {}
        }
        Ok(Value::Null)
    }
}

/// A conversation that is only from before goes on here with the first thing that is written in it.
fn go_on(e: &mut wire_core::Engine, g: GroupId, now: u64) -> Result<(), Fail> {
    if e.chats().map_err(text)?.iter().any(|c| c.group == g) {
        return Ok(());
    }
    match e.old_chat(g).map_err(text)? {
        Some(OldChat { peer: Some(p), .. }) => e.open_dm(p).map(|_| ()).map_err(text),
        // Opened now, what is written would reach nobody who came later: who is in it is not known yet.
        Some(_) if !e.is_old_settled().map_err(text)? => Err("the old network has not been heard whole yet".into()),
        // Only its owner can. For anybody else the group is not here, and the engine says so.
        Some(_) => e.carry_groups(now).map(|_| ()).map_err(text),
        None => Ok(()),
    }
}
fn name_it(e: &mut wire_core::Engine, g: GroupId, a: &Value, now: u64) -> Result<(), Fail> {
    let old = e.profile(g).map_err(text)?;
    let old = |f: fn(&wire_core::Profile) -> &[u8]| {
        old.as_ref().map(|p| String::from_utf8_lossy(f(p)).into_owned()).unwrap_or_default()
    };
    // What is not said stays as it was.
    let say = |n: &str, before: String| at(a, n).as_str().map_or(before, str::to_owned);
    let (name, description, image) = (
        say("name", old(|p| &p.name.0)),
        say("description", old(|p| &p.description.0)),
        say("image", old(|p| &p.image.0)),
    );
    e.set_profile(g, [&name, &description, &image], now).map_err(text)
}

/// The devices that an account has now, and since when.
fn devices(a: AccountId, chain: &[SignedStatement]) -> Value {
    let active = Devices::from_chain(a, chain).map(|d| d.active).unwrap_or_default();
    let mine = chain.iter().filter(|s| s.statement.admit && active.contains(&s.statement.device));
    mine.map(|s| json!({ "id": hex(&s.statement.device.0), "since": s.statement.issued_at * 1000 })).collect()
}
