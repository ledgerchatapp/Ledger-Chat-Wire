//! One device of one person, as the app uses it.
//!
//! [`App`] holds the engine and the conversation with the server: whoever runs it only opens a socket, hands over the
//! bytes that come and sends the ones that go. The app asks in JSON and is told in JSON what changed. In a browser this
//! runs in a worker (`wire-wasm`); in the tests and in the agent, as a program (`host.rs`).

mod ask;
mod old;

use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::VecDeque;
use wire_core::{Engine, News, Setup};
use wire_types::*;

pub type Fail = String;

enum Who {
    /// Its account has not let it in yet, or has to do it again. With the chain of the account, once it is known.
    New(Box<Setup>, Option<Vec<SignedStatement>>),
    In(Box<Engine>),
    /// Only inside a change that did not end.
    Nobody,
}
enum Link {
    Off,
    /// The socket is open and the server has to say hello.
    Open(Vec<u8>),
    /// It was answered.
    Shown,
    On,
}

/// How often the owner of an old group looks whether somebody who was in it has come.
const LOOK_FOR_THEM_MS: u64 = 3_600_000;
/// A server that says «not now» is asked again after this, then twice as long, and so on.
const FIRST_PAUSE_MS: u64 = 250;
const LONGEST_PAUSE_MS: u64 = 30_000;

pub struct App {
    address: Address,
    who: Who,
    link: Link,
    out: VecDeque<Vec<u8>>,
    n: u32,
    asked: Option<(u32, Request)>,
    /// How many times in a row the server said «not now», and until when nothing is asked.
    not_now: (u32, u64),
    /// How much the clock of this device is ahead of the server's, or behind if it is less than zero. Everything that has an
    /// hour in here has the server's: what this device signs, what it leaves for others and what it writes.
    ahead: i64,
    notes: Vec<Value>,
    out_of_account: bool,
    /// Connected, and with nothing left to ask: what the server has is here.
    idle: bool,
    /// For a device that is not in: whether it asked, on this connection, what its account has signed.
    chain_asked: bool,
    /// The person wants this device in, so the text to sign is shown. Until then it can only make room.
    wants_in: bool,
    /// What a device that is not in has to tell the server: that others are out.
    errands: VecDeque<Request>,
    /// The owner of old groups has to see whether those who were in them have come: now, or at some hour.
    carry: bool,
    carry_at: Option<u64>,
    /// The key of the log of accounts, which the app brings.
    log: Option<[u8; 32]>,
}

fn text(e: impl std::fmt::Display) -> Fail {
    e.to_string()
}

impl App {
    /// `random` has to be good: the keys come from it.
    pub fn open(
        db: Connection,
        address: Address,
        random: impl FnMut(&mut [u8]) + Send + 'static,
    ) -> Result<Self, Fail> {
        let who = match Setup::open(db, random).map_err(text)?.start().map_err(text)? {
            Ok(engine) if engine.me().account != AccountId::of(&address) => {
                return Err("this database is of another account".into());
            }
            Ok(engine) => Who::In(Box::new(engine)),
            Err(setup) => Who::New(Box::new(setup), None),
        };
        let (link, out) = (Link::Off, VecDeque::new());
        Ok(Self {
            address,
            who,
            link,
            out,
            n: 0,
            asked: None,
            not_now: (0, 0),
            ahead: 0,
            notes: Vec::new(),
            out_of_account: false,
            carry: false,
            carry_at: None,
            idle: false,
            chain_asked: false,
            wants_in: false,
            errands: VecDeque::new(),
            log: None,
        })
    }
    pub fn account(&self) -> AccountId {
        AccountId::of(&self.address)
    }
    /// The key of the log of accounts. From here on, what the server says about the devices of anybody is believed only with its
    /// proof. It comes with the app: a key that the server gave would prove nothing.
    pub fn trust_log(&mut self, key: [u8; 32]) -> Result<(), Fail> {
        self.log = Some(key);
        match &mut self.who {
            Who::In(e) => e.trust_log(key).map_err(text),
            _ => Ok(()), // when it comes in
        }
    }
    pub fn device(&self) -> Option<DeviceId> {
        match &self.who {
            Who::New(s, _) => Some(s.device()),
            Who::In(e) => Some(e.me().device),
            Who::Nobody => None,
        }
    }
    fn engine(&mut self) -> Result<&mut Engine, Fail> {
        match &mut self.who {
            Who::In(e) => Ok(e),
            _ => Err("this device is not in yet".into()),
        }
    }

    // ---- The connection -------------------------------------------------------------------------------------------

    /// A socket is open, and this is the token that the web app gave for it.
    pub fn opened(&mut self, token: Vec<u8>) {
        self.closed();
        (self.link, self.chain_asked, self.carry) = (Link::Open(token), false, true);
    }
    pub fn closed(&mut self) {
        (self.link, self.asked, self.idle) = (Link::Off, None, false);
        self.out.clear();
    }
    pub(crate) fn is_idle(&self) -> bool {
        self.idle
    }
    pub fn is_on(&self) -> bool {
        matches!(self.link, Link::On)
    }

    /// Something that the server said. After an error, close the socket and open another.
    pub fn received(&mut self, bytes: &[u8], now_ms: u64) -> Result<(), Fail> {
        let said = FromServer::from_bytes(bytes).map_err(text)?;
        if let FromServer::Hello(h) = &said {
            let ahead = i64::try_from(i128::from(now_ms) - i128::from(h.now)).unwrap_or(0);
            // Less than a minute is the way that the greeting has come, and clocks as they are.
            self.ahead = if ahead.unsigned_abs() > 60_000 { ahead } else { 0 };
        }
        let now_ms = self.hour(now_ms);
        match said {
            FromServer::Hello(hello) => {
                let Link::Open(token) = std::mem::replace(&mut self.link, Link::Shown) else {
                    return Err("a greeting out of turn".into());
                };
                let auth = match &self.who {
                    Who::New(s, _) => s.auth(&hello, token),
                    Who::In(e) => Auth::new(e.device_key(), &hello, token),
                    Who::Nobody => return Err("nobody is here".into()),
                };
                self.out.push_back(FromDevice::Auth(auth).to_bytes());
            }
            FromServer::Ready => {
                self.link = Link::On;
                if let Who::In(e) = &mut self.who {
                    e.connected();
                }
                self.notes.push(json!({ "kind": "on" }));
            }
            FromServer::Answer(a) => {
                let Some((_, asked)) = self.asked.take().filter(|(n, _)| *n == a.n) else {
                    return Err("an answer to nothing".into());
                };
                self.answered(&asked, a.response, now_ms)?;
            }
            FromServer::Push(p) => {
                if let Who::In(e) = &mut self.who {
                    e.heard(&p).map_err(text)?;
                }
            }
            FromServer::Goodbye(_) => {
                self.closed();
                self.notes.push(json!({ "kind": "refused" }));
            }
        }
        self.look_at_news();
        Ok(())
    }

    fn answered(&mut self, asked: &Request, answer: Response, now_ms: u64) -> Result<(), Fail> {
        if matches!(answer, Response::Refused(Refusal::Busy | Refusal::TooMany)) {
            // Asking again at once, all of them, is what keeps a server that cannot cope from coping. Half of the wait is by
            // chance, or they would all come back at the same instant.
            let wait = (FIRST_PAUSE_MS << self.not_now.0.min(10)).min(LONGEST_PAUSE_MS);
            let chance =
                self.device().map_or(0, |d| u64::from(u16::from_le_bytes([d.0[0], d.0[1]])) ^ u64::from(self.n));
            self.not_now = (self.not_now.0 + 1, now_ms + wait / 2 + chance % (wait / 2 + 1));
        } else {
            self.not_now = (0, 0);
        }
        match &mut self.who {
            Who::New(_, known) => {
                match (asked, answer) {
                    (Request::AppendStatement(_), Response::Refused(Refusal::Busy | Refusal::TooMany)) => {}
                    // Taken, or refused because somebody signed something else meanwhile: what the server has now says it.
                    (Request::AppendStatement(_), _) => {
                        self.errands.pop_front();
                        self.chain_asked = false;
                    }
                    (_, Response::Chain(c)) => {
                        *known = Some(c.0);
                        self.say_what_to_sign(now_ms);
                    }
                    // Not now: it is asked again.
                    _ => self.chain_asked = false,
                }
                Ok(())
            }
            Who::In(e) => {
                e.handle(asked, answer, now_ms).map_err(text)?;
                if e.must_sign_again() {
                    // Another device came in at the same moment. The person signs again, over what the server has now.
                    if let Who::In(e) = std::mem::replace(&mut self.who, Who::Nobody) {
                        (self.who, self.chain_asked) = (Who::New(Box::new(e.start_over()), None), false);
                    }
                }
                Ok(())
            }
            Who::Nobody => Err("nobody is here".into()),
        }
    }

    /// What has to be sent now.
    pub fn outgoing(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, Fail> {
        let now_ms = self.hour(now_ms);
        self.look_at_news();
        if self.is_on() && self.asked.is_none() && !self.waits(now_ms) {
            let me = self.account();
            let hour = self.carry || self.carry_at.is_some_and(|at| at <= now_ms);
            if let (true, Who::In(e)) = (hour, &mut self.who) {
                self.carry = false;
                let waits = e.carry_groups(now_ms).map_err(text)?;
                self.carry_at = waits.then_some(now_ms + LOOK_FOR_THEM_MS);
            }
            let next = match &mut self.who {
                Who::New(..) if !self.errands.is_empty() => self.errands.front().cloned(),
                Who::New(..) if !self.chain_asked => {
                    self.chain_asked = true;
                    Some(Request::GetChain(me))
                }
                Who::In(e) => e.next_request(now_ms).map_err(text)?,
                _ => None,
            };
            let idle = next.is_none() && matches!(self.who, Who::In(_));
            if idle && !self.idle {
                self.notes.push(json!({ "kind": "idle" }));
            }
            self.idle = idle;
            if next.is_none() {
                self.not_now = (0, 0);
            }
            if let Some(request) = next {
                self.n = self.n.wrapping_add(1);
                self.out.push_back(FromDevice::Ask(Ask { n: self.n, request: request.clone() }).to_bytes());
                self.asked = Some((self.n, request));
            }
        }
        self.look_at_news();
        Ok(self.out.drain(..).collect())
    }
    /// The server said «not now» a moment ago. If the clock of the phone goes back, it does not wait for ever.
    fn waits(&self, now_ms: u64) -> bool {
        now_ms < self.not_now.1 && self.not_now.1 - now_ms <= LONGEST_PAUSE_MS
    }
    /// When to ask for [`Self::outgoing`] again although nothing comes.
    pub fn wake_at(&self) -> Option<u64> {
        // By the clock of the device, which is the one that will wake it.
        self.wakes().map(|at| at.saturating_add_signed(self.ahead))
    }
    /// The hour of the server, from that of this device.
    pub(crate) fn hour(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add_signed(self.ahead.saturating_neg())
    }
    fn wakes(&self) -> Option<u64> {
        if self.is_on() && self.asked.is_none() && self.not_now.0 > 0 {
            return Some(self.not_now.1);
        }
        match &self.who {
            Who::In(e) if self.is_on() && self.asked.is_none() => {
                e.wake_at().ok().flatten().into_iter().chain(self.carry_at).min()
            }
            _ => None,
        }
    }

    // ---- Coming in --------------------------------------------------------------------------------------------------

    /// The text that the person has to sign for this device to come in, once the server said what the account had signed.
    pub fn to_sign(&self, now_ms: u64) -> Result<Option<String>, Fail> {
        let Who::New(setup, Some(chain)) = &self.who else { return Ok(None) };
        if Devices::from_chain(self.account(), chain).map_err(text)?.active.len() >= MAX_DEVICES {
            return Err("the account has as many devices as it can".into());
        }
        setup.statement(self.address, chain, now_ms).map(|s| Some(s.text())).map_err(text)
    }
    pub(crate) fn say_what_to_sign(&mut self, now_ms: u64) {
        let note = match self.to_sign(now_ms) {
            Ok(None) => return,
            Ok(Some(_)) if !self.wants_in => json!({ "kind": "room" }),
            Ok(Some(text)) => json!({ "kind": "sign", "text": text, "at": now_ms }),
            // Ten devices already. One has to go before this one comes in.
            Err(why) => json!({ "kind": "full", "why": why, "devices": self.devices() }),
        };
        self.notes.push(note);
    }
    /// `at` is the hour that came with the text.
    pub fn signed(&mut self, signature: &[u8], at: u64) -> Result<(), Fail> {
        let signature: [u8; 65] = signature.try_into().map_err(|_| "a signature has 65 bytes")?;
        let Who::New(setup, Some(mut chain)) = std::mem::replace(&mut self.who, Who::Nobody) else {
            return Err("nobody asked for a signature".into());
        };
        let done = setup.statement(self.address, &chain, at).map_err(text).and_then(|statement| {
            let s = SignedStatement { statement, signature };
            s.verify().map(|()| s).map_err(|_| "the signature is not of this account".to_string())
        });
        match done {
            Ok(s) => {
                chain.push(s);
                let mut engine = setup.admit(&chain).map_err(text)?;
                self.log.map_or(Ok(()), |k| engine.trust_log(k)).map_err(text)?;
                engine.connected();
                self.who = Who::In(Box::new(engine));
                self.notes.push(json!({ "kind": "in" }));
                Ok(())
            }
            Err(why) => {
                self.who = Who::New(setup, Some(chain));
                Err(why)
            }
        }
    }

    // ---- What it tells ----------------------------------------------------------------------------------------------

    fn look_at_news(&mut self) {
        let Who::In(e) = &mut self.who else { return };
        for n in e.news() {
            match n {
                News::Person(a) => self.carry |= e.is_awaited(a).unwrap_or(false),
                // Not being able to look now is not a failure: there will be another time.
                News::Group(g) => drop(e.perhaps_came(g)),
                _ => {}
            }
            self.notes.push(match n {
                News::Message(g, id) => json!({ "kind": "message", "group": hex(&g.0), "id": hex(&id) }),
                News::Group(g) => json!({ "kind": "group", "group": hex(&g.0) }),
                News::Person(a) => json!({ "kind": "person", "account": hex(&a.0) }),
                News::Settings => json!({ "kind": "settings" }),
                News::Log => json!({ "kind": "log" }),
            });
        }
        if e.is_signed_out() && !self.out_of_account {
            self.out_of_account = true;
            self.notes.push(json!({ "kind": "out" }));
        }
    }
    /// What changed since the last time that it was asked.
    pub fn news(&mut self) -> Vec<Value> {
        self.look_at_news();
        std::mem::take(&mut self.notes)
    }
}
