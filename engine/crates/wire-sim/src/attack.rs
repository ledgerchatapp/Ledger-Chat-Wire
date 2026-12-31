//! Somebody with bad intentions against the real server, over a real connection:
//!
//! `wire-attack <ws url> <http url of the counters> <pid of the server> <its log>`, with `WIRE_DATABASE_URL`.
//!
//! Each attack is one that `docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md` (part 9) asks to be tried, and says which. It ends with
//! an error if any of them works. `engine/attack-the-server.sh` starts what it needs. The rules of the groups and the server that lies are
//! tried elsewhere, with thousands of worlds (`tests/attacks.rs` and `wire-sim`).

use futures_util::{future::join_all, SinkExt, StreamExt};
use k256::ecdsa::SigningKey as AccountKey;
use rusqlite::Connection;
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use wire_core::{Engine, Setup};
use wire_sim::{
    net::{forged, hex, now, token, token_that_ends, Forged},
    randomness, sign, Rng,
};
use wire_types::*;

type Fault = Box<dyn std::error::Error + Send + Sync>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Try = Result<String, Fault>;

const MB: usize = 1 << 20;

struct Place {
    url: String,
    counters: String,
    pid: u32,
    log: String,
    database: String,
}

/// What the server has of memory now, in KB.
fn memory(pid: u32) -> Result<u64, Fault> {
    let all = std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| "the server is not running")?;
    let line = all.lines().find(|l| l.starts_with("VmRSS")).ok_or("the server is not running")?;
    Ok(line.split_whitespace().nth(1).ok_or("no number")?.parse()?)
}
/// The most it has while something is done, over what it had, in MB.
async fn grows<T>(pid: u32, what: impl std::future::Future<Output = T>) -> Result<(T, u64), Fault> {
    let before = memory(pid)?;
    let mut most = before;
    tokio::pin!(what);
    loop {
        tokio::select! {
            r = &mut what => {
                most = most.max(memory(pid)?);
                return Ok((r, (most - before) >> 10));
            }
            () = sleep(Duration::from_millis(50)) => most = most.max(memory(pid)?),
        }
    }
}
async fn counter(p: &Place, name: &str) -> Result<u64, Fault> {
    let mut s = TcpStream::connect(&p.counters).await?;
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
    let mut all = String::new();
    s.read_to_string(&mut all).await?;
    let line = all.lines().find_map(|l| l.strip_prefix(name)).ok_or("no such counter")?;
    Ok(line.trim().parse()?)
}

async fn hello(url: &str) -> Result<(Socket, Hello), Fault> {
    let (mut ws, _) = timeout(Duration::from_secs(10), connect_async(url)).await??;
    match FromServer::from_bytes(&timeout(Duration::from_secs(10), ws.next()).await?.ok_or("gone")??.into_data())? {
        FromServer::Hello(h) => Ok((ws, h)),
        _ => Err("no greeting".into()),
    }
}
/// What the server says next, unasked or not.
async fn next(ws: &mut Socket) -> Result<FromServer, Fault> {
    loop {
        let m = timeout(Duration::from_secs(20), ws.next()).await?.ok_or("gone")??;
        if m.is_binary() {
            return Ok(FromServer::from_bytes(&m.into_data())?);
        }
        if m.is_close() {
            return Err("closed".into());
        }
    }
}
async fn let_in(ws: &mut Socket, auth: Auth) -> Result<bool, Fault> {
    ws.send(Message::Binary(FromDevice::Auth(auth).to_bytes().into())).await?;
    Ok(matches!(next(ws).await, Ok(FromServer::Ready)))
}
async fn enter(url: &str, key: &ed25519_dalek::SigningKey, account: AccountId) -> Result<Socket, Fault> {
    let (mut ws, h) = hello(url).await?;
    if let_in(&mut ws, Auth::new(key, &h, token(account))).await? {
        Ok(ws)
    } else {
        Err("not let in".into())
    }
}
async fn ask(ws: &mut Socket, request: Request) -> Result<Response, Fault> {
    ws.send(Message::Binary(FromDevice::Ask(Ask { n: 1, request }).to_bytes().into())).await?;
    loop {
        if let FromServer::Answer(a) = next(ws).await? {
            return Ok(a.response);
        }
    }
}

struct Person {
    engine: Engine,
    key: AccountKey,
}
impl Person {
    fn new(rng: &mut Rng) -> Self {
        let mut k = [0; 32];
        randomness(rng.draw())(&mut k);
        let key = AccountKey::from_slice(&k).unwrap();
        let setup = Setup::open(Connection::open_in_memory().unwrap(), randomness(rng.draw())).unwrap();
        let st = setup.statement(address_of(key.verifying_key()), &[], now()).unwrap();
        let mut engine = setup.admit(&[sign(&key, st)]).unwrap();
        if std::env::var_os("WIRE_LOG_KEY").is_some() {
            engine.trust_log(wire_sim::log_key().verifying_key().to_bytes()).unwrap();
        }
        Self { engine, key }
    }
    fn account(&self) -> AccountId {
        self.engine.me().account
    }
    async fn enter(&self, url: &str) -> Result<Socket, Fault> {
        enter(url, self.engine.device_key(), self.account()).await
    }
    /// As when it has just connected: everything that its engine has to ask, until it has nothing left.
    async fn settle(&mut self, ws: &mut Socket) -> Result<(), Fault> {
        self.engine.connected();
        self.go_on(ws).await
    }
    async fn go_on(&mut self, ws: &mut Socket) -> Result<(), Fault> {
        while let Some(r) = self.engine.next_request(now())? {
            let answer = ask(ws, r.clone()).await?;
            if matches!(answer, Response::Refused(Refusal::Busy | Refusal::TooMany)) {
                sleep(Duration::from_millis(100)).await;
            }
            self.engine.handle(&r, answer, now())?;
        }
        Ok(())
    }
    /// Somebody that the server knows.
    async fn known(url: &str, rng: &mut Rng) -> Result<Self, Fault> {
        let mut me = Self::new(rng);
        let mut ws = me.enter(url).await?;
        me.settle(&mut ws).await?;
        Ok(me)
    }
}

/// A message that says it is large and never ends: its head, and this much of it.
async fn half_a_message(ws: &mut Socket, says: usize, sends: usize) -> Result<(), Fault> {
    let s = ws.get_mut();
    s.write_all(&[&[0x82, 0xFF][..], &(says as u64).to_be_bytes(), &[1, 2, 3, 4]].concat()).await?;
    let part = vec![7; 64 * 1024];
    for _ in 0..sends / part.len() {
        // The server may stop reading, or let go: both are good answers.
        timeout(Duration::from_secs(3), s.write_all(&part)).await??;
    }
    Ok(())
}

/// W12, V-16, V-20. Without having said who they are.
async fn strangers_fill_the_memory(p: &Place) -> Try {
    let (_open, most) = grows(p.pid, async {
        join_all((0..60).map(|_| async {
            let (mut ws, _) = hello(&p.url).await.ok()?;
            let _ = half_a_message(&mut ws, 24 * MB, 23 * MB).await;
            Some(ws)
        }))
        .await
    })
    .await?;
    if most > 24 {
        return Err(format!("sixty strangers made the server keep {most} MB").into());
    }
    Ok(format!("sixty strangers, 1,380 MB: the server kept {most} MB"))
}

/// The same, once signed in.
async fn one_person_fills_the_memory(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let (_open, most) = grows(p.pid, async {
        join_all((0..60).map(|_| async {
            let mut ws = me.enter(&p.url).await.ok()?;
            let _ = half_a_message(&mut ws, MAX_FRAME, MAX_FRAME - MB).await;
            Some(ws)
        }))
        .await
    })
    .await?;
    if most > 48 {
        return Err(format!("one person made the server keep {most} MB").into());
    }
    Ok(format!("one person with sixty connections: the server kept {most} MB"))
}

/// V-20. They ask for all there is, and never take it.
async fn nobody_reads_the_answers(p: &Place, rng: &mut Rng) -> Try {
    let mut me = Person::known(&p.url, rng).await?;
    let mut ws = me.enter(&p.url).await?;
    let group = me.engine.open_own()?;
    me.settle(&mut ws).await?;
    for _ in 0..8 {
        me.engine.send(group, 1, &vec![b'x'; 490 * 1024], now())?;
    }
    me.settle(&mut ws).await?;
    drop(ws);
    let ((), most) = grows(p.pid, async {
        let all = join_all((0..60).map(|_| async {
            let mut ws = me.enter(&p.url).await.ok()?;
            let f = Request::Fetch(Fetch { group, after: 0, last: [0; 16] });
            for n in 0..4 {
                let m = FromDevice::Ask(Ask { n, request: f.clone() });
                ws.send(Message::Binary(m.to_bytes().into())).await.ok()?;
            }
            Some(ws)
        }))
        .await;
        sleep(Duration::from_secs(4)).await;
        drop(all);
    })
    .await?;
    // Two answers of theirs at a time, and what the six that read the database have in their hands.
    if most > 40 {
        return Err(format!("one person who does not read made the server keep {most} MB").into());
    }
    // One alone, who does not take anything for a minute, is let go.
    sleep(Duration::from_secs(1)).await;
    let before = counter(p, "wire_connected_devices").await?;
    let mut ws = me.enter(&p.url).await?;
    let f = Request::Fetch(Fetch { group, after: 0, last: [0; 16] });
    for n in 0..4 {
        ws.send(Message::Binary(FromDevice::Ask(Ask { n, request: f.clone() }).to_bytes().into())).await?;
    }
    let start = Instant::now();
    sleep(Duration::from_secs(1)).await;
    while counter(p, "wire_connected_devices").await? > before {
        if start.elapsed() > Duration::from_secs(75) {
            return Err("whoever does not read stays for ever".into());
        }
        sleep(Duration::from_secs(1)).await;
    }
    Ok(format!("sixty connections: {most} MB. One that takes nothing is let go after {} s", start.elapsed().as_secs()))
}

/// V-18. One account, all the connections of the machine.
async fn one_person_is_a_crowd(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let mut open = Vec::new();
    for _ in 0..10 {
        open.extend(join_all((0..40).map(|_| async { me.enter(&p.url).await.ok() })).await.into_iter().flatten());
    }
    if open.len() > 64 {
        return Err(format!("one account has {} connections at once", open.len()).into());
    }
    let mut other = Person::known(&p.url, rng).await?;
    let mut ws = other.enter(&p.url).await?;
    other.settle(&mut ws).await?;
    Ok(format!("of four hundred connections it keeps {}, and another person comes in", open.len()))
}

/// V-18. One account asks as fast as it can by all its connections, and another person writes meanwhile.
async fn one_person_asks_without_end(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let mut other = Person::known(&p.url, rng).await?;
    let mut theirs = other.enter(&p.url).await?;
    let group = other.engine.open_own()?;
    other.settle(&mut theirs).await?;
    let until = Instant::now() + Duration::from_secs(6);
    let greedy = join_all((0..30).map(|_| async {
        let mut done = 0u32;
        let Ok(mut ws) = me.enter(&p.url).await else { return 0 };
        while Instant::now() < until {
            match ask(&mut ws, Request::ListGroups).await {
                Ok(Response::Refused(_)) => {}
                Ok(_) => done += 1,
                Err(_) => break,
            }
        }
        done
    }));
    let calm = async {
        let mut waits = Vec::new();
        while Instant::now() < until {
            other.engine.send(group, 1, b"hello", now())?;
            let t = Instant::now();
            other.go_on(&mut theirs).await?;
            waits.push(t.elapsed().as_millis());
            sleep(Duration::from_millis(100)).await;
        }
        waits.sort_unstable();
        Ok::<_, Fault>(waits)
    };
    let (greedy, calm) = tokio::join!(greedy, calm);
    let (served, waits) = (greedy.iter().sum::<u32>(), calm?);
    let worst = waits[waits.len() * 95 / 100];
    if served > 1_600 {
        return Err(format!("one account was served {served} times in six seconds").into());
    }
    if worst > 200 {
        return Err(format!("and the others waited {worst} ms").into());
    }
    Ok(format!("served {served} times in six seconds; another person waits {worst} ms at most, 95 times of 100"))
}

/// W5, V-17. Changes of a large group that are almost good: the server has to look at all of it to see that they are not.
async fn one_person_gives_hard_work(p: &Place, rng: &mut Rng) -> Try {
    const MANY: usize = 150;
    let mut me = Person::known(&p.url, rng).await?;
    let mut ws = me.enter(&p.url).await?;
    let group = me.engine.open_channel()?;
    me.settle(&mut ws).await?;
    let mut people = Vec::new();
    for _ in 0..MANY {
        people.push(Person::known(&p.url, rng).await?.account());
        me.engine.add(group, people[people.len() - 1])?;
    }
    me.settle(&mut ws).await?;
    // What could not be done at the first try is tried again a few seconds later, and here nobody has to wait for more than that.
    let patience = Instant::now() + Duration::from_secs(90);
    while me.engine.members(group)?.len() <= MANY && Instant::now() < patience {
        sleep(Duration::from_millis(500)).await;
        me.go_on(&mut ws).await?;
    }
    let inside = me.engine.members(group)?;
    if inside.len() <= MANY {
        let out = people.iter().position(|a| !inside.iter().any(|m| m.account == *a));
        let (when, why) = (me.engine.wake_at()?, me.engine.troubles()?);
        return Err(
            format!("the group was not made: {}. Out is {out:?}, next try {when:?}, {why:?}", inside.len()).into()
        );
    }
    let inside = inside.len();
    me.engine.change_rules(group, |r| r.members_invite = !r.members_invite)?;
    let bad = loop {
        match me.engine.next_request(now())?.ok_or("no change")? {
            Request::Commit(mut c) if c.group == group => {
                // Something that is signed. The very end is only for the members, and the server cannot check it (WIRE_SPEC §8).
                let middle = c.commit.0.len() / 2;
                c.commit.0[middle] ^= 1;
                break Request::Commit(c);
            }
            r => {
                let answer = ask(&mut ws, r.clone()).await?;
                me.engine.handle(&r, answer, now())?;
            }
        }
    };
    let t = Instant::now();
    let first = ask(&mut ws, bad.clone()).await?;
    let each = t.elapsed().as_millis();
    if !matches!(first, Response::Refused(Refusal::Malformed | Refusal::AgainstPolicy | Refusal::NotAllowed)) {
        return Err(format!("a broken change: {first:?}").into());
    }
    let mut other = Person::known(&p.url, rng).await?;
    let mut theirs = other.enter(&p.url).await?;
    let own = other.engine.open_own()?;
    other.settle(&mut theirs).await?;
    let until = Instant::now() + Duration::from_secs(40);
    let greedy = join_all((0..30).map(|_| async {
        let mut done = 0u32;
        let Ok(mut ws) = me.enter(&p.url).await else { return 0 };
        while Instant::now() < until {
            match ask(&mut ws, bad.clone()).await {
                Ok(Response::Refused(Refusal::TooMany | Refusal::Busy)) => sleep(Duration::from_millis(100)).await,
                Ok(_) => done += 1,
                Err(_) => break,
            }
        }
        done
    }));
    let calm = async {
        let mut waits = Vec::new();
        while Instant::now() < until {
            other.engine.send(own, 1, b"hello", now())?;
            let t = Instant::now();
            other.go_on(&mut theirs).await?;
            // The last quarter: once the server knows who it is dealing with.
            if until.saturating_duration_since(Instant::now()) < Duration::from_secs(10) {
                waits.push(t.elapsed().as_millis());
            }
            sleep(Duration::from_millis(100)).await;
        }
        waits.sort_unstable();
        Ok::<_, Fault>(waits)
    };
    let (greedy, calm) = tokio::join!(greedy, calm);
    let (served, waits) = (greedy.iter().sum::<u32>(), calm?);
    let worst = waits[waits.len() * 95 / 100];
    if worst > 200 {
        return Err(format!("{inside} devices, {each} ms each, {served} times: the others wait {worst} ms").into());
    }
    Ok(format!("{inside} devices, {each} ms each: looked at {served} times in 40 s, and the others wait {worst} ms at most, 95 times of 100"))
}

/// W11, V-19. The keys that a person leaves for whoever wants to write to them, all taken by one.
async fn the_keys_of_a_person_run_out(p: &Place, rng: &mut Rng) -> Try {
    let mut victim = Person::known(&p.url, rng).await?;
    let bad = Person::known(&p.url, rng).await?;
    let mut ws = bad.enter(&p.url).await?;
    let mut taken = std::collections::BTreeSet::new();
    for _ in 0..120 {
        if let Response::KeyPackages(k) = ask(&mut ws, Request::ClaimKeyPackages(victim.account())).await? {
            taken.extend(k.0.into_iter().map(|k| k.key_package.0));
        }
    }
    // A different one each time while there are of one use; then always the same.
    if taken.len() >= 20 {
        return Err(format!("one person took {} different keys of another", taken.len()).into());
    }
    // And somebody else can still write to them.
    let mut friend = Person::known(&p.url, rng).await?;
    let mut ws = friend.enter(&p.url).await?;
    let dm = friend.engine.open_dm(victim.account())?;
    friend.settle(&mut ws).await?;
    friend.engine.send(dm, 1, b"hello", now())?;
    friend.settle(&mut ws).await?;
    let mut theirs = victim.enter(&p.url).await?;
    victim.settle(&mut theirs).await?;
    if !victim.engine.messages(dm, None, 10)?.iter().any(|m| m.body == b"hello") {
        return Err("nobody can write to them any more".into());
    }
    Ok(format!("one person took {} of 20, and a friend writes to them as always", taken.len()))
}

/// V-18. One account writes to itself until the disk is full.
async fn one_person_fills_the_disk(p: &Place, rng: &mut Rng) -> Try {
    let mut me = Person::known(&p.url, rng).await?;
    let mut ws = me.enter(&p.url).await?;
    let group = me.engine.open_own()?;
    me.settle(&mut ws).await?;
    let body = vec![b'x'; 490 * 1024];
    for taken in (0..).step_by(8) {
        for _ in 0..8 {
            me.engine.send(group, 1, &body, now())?;
        }
        me.engine.connected();
        while let Some(r) = me.engine.next_request(now())? {
            let answer = ask(&mut ws, r.clone()).await?;
            let stop = match &answer {
                Response::Refused(why) => Some(why.clone()),
                Response::Published(d) => d.stopped.clone(),
                _ => None,
            };
            if stop == Some(Refusal::TooMany) {
                return Ok(format!("stopped after {} MB", taken / 2));
            }
            me.engine.handle(&r, answer, now())?;
        }
        if taken > 1_200 {
            return Err(format!("it wrote {} MB and nobody stopped it", taken / 2).into());
        }
    }
    unreachable!()
}

/// W10, V-01, V-02, V-03.
async fn bad_papers(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let (key, account) = (me.engine.device_key(), me.account());
    let mut tried = 0;
    for how in Forged::ALL {
        let (mut ws, h) = hello(&p.url).await?;
        if let_in(&mut ws, Auth::new(key, &h, forged(account, how))).await? {
            return Err(format!("it let in a token that is {how:?}").into());
        }
        tried += 1;
    }
    let (mut ws, h) = hello(&p.url).await?;
    let good = Auth::new(key, &h, token(account));
    // Copied from one connection to another: the greeting is not the same.
    let (mut other, theirs) = hello(&p.url).await?;
    if let_in(&mut other, good.clone()).await? {
        return Err("a proof of another connection opened the door".into());
    }
    // Signed for a server with another name, that stands in the middle and passes it on.
    let middle = Hello { server: Blob(b"org.example.wire".to_vec()), ..h.clone() };
    if let_in(&mut ws, Auth::new(key, &middle, token(account))).await? {
        return Err("a proof for another server opened the door".into());
    }
    // The token of one, and the device of another.
    let bad = Person::new(rng);
    let (mut ws, h) = hello(&p.url).await?;
    let stolen = Auth { device: me.engine.me().device, ..Auth::new(bad.engine.device_key(), &h, token(account)) };
    if let_in(&mut ws, stolen).await? {
        return Err("a device was let in with the signature of another".into());
    }
    // Its own device with a stolen token gets as far as the door: it is in no account.
    let mut ws = enter(&p.url, bad.engine.device_key(), account).await?;
    let got = ask(&mut ws, Request::ListGroups).await?;
    if got != Response::Refused(Refusal::NotAllowed) {
        return Err("a stolen token alone was of use".into());
    }
    // Before saying who one is, nothing can be asked.
    let (mut ws, _) = hello(&p.url).await?;
    if ask(&mut ws, Request::ListGroups).await.is_ok_and(|r| !matches!(r, Response::Refused(_))) {
        return Err("it answered to somebody who had not said who they were".into());
    }
    let _ = theirs;
    Ok(format!("{} tries, none got in", tried + 5))
}

/// V-05. All that can be asked of a chat of others, and the same of one that does not exist.
async fn somebody_elses_chat(p: &Place, rng: &mut Rng) -> Try {
    let (mut ana, mut ben) = (Person::known(&p.url, rng).await?, Person::known(&p.url, rng).await?);
    let (mut a, mut b) = (ana.enter(&p.url).await?, ben.enter(&p.url).await?);
    let dm = ana.engine.open_dm(ben.account())?;
    ana.settle(&mut a).await?;
    ana.engine.send(dm, 1, b"only for you", now())?;
    ana.settle(&mut a).await?;
    ben.settle(&mut b).await?;
    let mut eve = Person::known(&p.url, rng).await?;
    let mut e = eve.enter(&p.url).await?;
    eve.settle(&mut e).await?;
    let nothing = GroupId([9; 32]);
    let all = |g: GroupId| {
        vec![
            Request::Fetch(Fetch { group: g, after: 0, last: [0; 16] }),
            Request::GetJoinInfo(g),
            Request::Common(Places { group: g, read: List(vec![wire_types::Place { seq: 1, id: [0; 16] }]) }),
            Request::Publish(Publish {
                group: g,
                messages: List(vec![Sealed { id: [3; 16], bytes: Blob(vec![0; 256]) }]),
            }),
            Request::Commit(Commit {
                group: g,
                id: [3; 16],
                commit: Blob(vec![1; 64]),
                welcome: None,
                group_info: Blob(vec![1; 64]),
            }),
        ]
    };
    for (there, not) in all(dm).into_iter().zip(all(nothing)) {
        let what = format!("{there:?}");
        let (x, y) = (ask(&mut e, there).await?, ask(&mut e, not).await?);
        if x != y || !matches!(x, Response::Refused(_)) {
            let what = &what[..what.find('(').unwrap_or(what.len())];
            return Err(format!("{what}: a chat of others answers {x:?}, and one that does not exist {y:?}").into());
        }
    }
    Ok("five kinds of request: the same answer as for a chat that does not exist".into())
}

/// V-06. A page of somebody else, in the browser of the person.
async fn another_page(p: &Place) -> Try {
    for origin in ["https://evil.example", "https://ledgerchat.org.evil.example", "http://ledgerchat.org", "null", ""] {
        let mut r = p.url.as_str().into_client_request()?;
        r.headers_mut().insert("origin", origin.parse()?);
        if connect_async(r).await.is_ok() {
            return Err(format!("a page of «{origin}» can connect").into());
        }
    }
    let mut r = p.url.as_str().into_client_request()?;
    r.headers_mut().insert("origin", "https://ledgerchat.org".parse()?);
    connect_async(r).await.map_err(|e| format!("and ours cannot: {e}"))?;
    Ok("five other pages stay out, ours comes in".into())
}

/// V-25. Anything at all, before and after saying who one is.
async fn rubbish(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let (mut sent, start) = (0, Instant::now());
    let good: Vec<Vec<u8>> = [
        Request::ListGroups,
        Request::GetChain(me.account()),
        Request::Register(Register { chain: List(me.engine.chain().to_vec()) }),
        Request::Fetch(Fetch { group: GroupId([1; 32]), after: 1, last: [2; 16] }),
        Request::CreateGroup(CreateGroup {
            group: GroupId([1; 32]),
            group_info: Blob(vec![1; 900]),
            tree: Blob(vec![2; 900]),
            nonce: [0; 32],
        }),
        Request::AddKeyPackages(KeyPackages { one_use: List(vec![Blob(vec![1; 2_000])]), last_resort: None }),
    ]
    .into_iter()
    .map(|request| FromDevice::Ask(Ask { n: 1, request }).to_bytes())
    .collect();
    while start.elapsed() < Duration::from_secs(10) {
        let inside = rng.chance(70);
        let ws = if inside { me.enter(&p.url).await.ok() } else { hello(&p.url).await.ok().map(|x| x.0) };
        let Some(mut ws) = ws else {
            sleep(Duration::from_millis(200)).await;
            continue;
        };
        for _ in 0..8 {
            let mut m = good[rng.below(good.len())].clone();
            match rng.below(4) {
                0 => randomness(rng.draw())(&mut m),
                1 => m.truncate(rng.below(m.len())),
                2 => {
                    for _ in 0..1 + rng.below(4) {
                        let i = rng.below(m.len());
                        m[i] = rng.draw() as u8;
                    }
                }
                // A length that lies.
                _ => {
                    let i = rng.below(m.len().min(60));
                    m[i] = 0xFF;
                }
            }
            sent += 1;
            let m = if rng.chance(5) { Message::Text("hello".into()) } else { Message::Binary(m.into()) };
            if ws.send(m).await.is_err() || timeout(Duration::from_secs(10), next(&mut ws)).await?.is_err() {
                break;
            }
        }
    }
    memory(p.pid).map_err(|_| "the server died")?;
    Person::known(&p.url, rng).await.map_err(|e| format!("afterwards nobody can come in: {e}"))?;
    Ok(format!("{sent} messages without sense, and the server goes on"))
}

fn sql(p: &Place, what: &'static str) -> impl std::future::Future<Output = Result<(), Fault>> {
    let at = p.database.clone();
    async move {
        let done = tokio::task::spawn_blocking(move || {
            let mut c = postgres::Client::connect(&at, postgres::NoTls).map_err(|e| e.to_string())?;
            c.batch_execute("SET default_transaction_read_only = off").map_err(|e| e.to_string())?;
            c.batch_execute(what).map_err(|e| e.to_string())
        });
        Ok(done.await??)
    }
}
const CUT: &str = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()";
const CLOSE: &str = "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET default_transaction_read_only = on', current_database()); END $$";
const OPEN: &str =
    "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I RESET default_transaction_read_only', current_database()); END $$";

/// V-24, L8. The database goes away again and again, and then takes nothing. What the server said that it had, it has.
async fn the_database_fails(p: &Place, rng: &mut Rng) -> Try {
    let done = the_database_fails_inside(p, rng).await;
    // Whatever happened, it is left as it was.
    sql(p, OPEN).await?;
    sql(p, CUT).await?;
    done
}
async fn the_database_fails_inside(p: &Place, rng: &mut Rng) -> Try {
    let mut me = Person::known(&p.url, rng).await?;
    let group = me.engine.open_own()?;
    let mut ws = me.enter(&p.url).await?;
    me.settle(&mut ws).await?;
    let (mut said, mut round, mut cuts, mut back, start) = (Vec::new(), 0, 0, 0, Instant::now());
    while start.elapsed() < Duration::from_secs(8) {
        round += 1;
        me.engine.send(group, 1, format!("{round}").as_bytes(), now())?;
        if round % 9 == 4 {
            sql(p, CUT).await?;
            cuts += 1;
        }
        // Whoever is here is let go once the server hears again. They come back, as a device does.
        while me.settle(&mut ws).await.is_err() {
            back += 1;
            sleep(Duration::from_millis(300)).await;
            if let Ok(again) = me.enter(&p.url).await {
                ws = again;
            }
            if start.elapsed() > Duration::from_secs(30) {
                return Err("it does not come back".into());
            }
        }
        said = me.engine.messages(group, None, 100_000)?.into_iter().filter(|m| m.seq.is_some()).collect();
    }
    sql(p, CLOSE).await?;
    sql(p, CUT).await?;
    sleep(Duration::from_secs(1)).await;
    ws = me.enter(&p.url).await?;
    me.engine.send(group, 1, b"while it takes nothing", now())?;
    me.engine.connected();
    for _ in 0..12 {
        let Some(r) = me.engine.next_request(now())? else { break };
        let answer =
            ask(&mut ws, r.clone()).await.map_err(|e| format!("closed to writing, it also throws people out: {e}"))?;
        if matches!(&answer, Response::Published(d) if !d.seqs.0.is_empty()) {
            return Err("it said that it had a message that nobody wrote down".into());
        }
        me.engine.handle(&r, answer, now())?;
        sleep(Duration::from_millis(250)).await;
    }
    sql(p, OPEN).await?;
    sql(p, CUT).await?;
    sleep(Duration::from_secs(2)).await;
    ws = me.enter(&p.url).await?;
    me.settle(&mut ws).await?;
    // All of it, asked by a connection that knows nothing.
    let mut there = std::collections::BTreeSet::new();
    let mut after = 0;
    loop {
        let Response::Entries(e) = ask(&mut ws, Request::Fetch(Fetch { group, after, last: [0; 16] })).await? else {
            return Err("it does not answer".into());
        };
        there.extend(e.entries.0.iter().map(|x| x.id));
        after = e.entries.0.last().map_or(after, |x| x.seq);
        if !e.more {
            break;
        }
    }
    let lost = said.iter().filter(|m| !there.contains(&m.id)).count();
    if lost > 0 {
        return Err(format!("{lost} messages that it said it had are not there").into());
    }
    Ok(format!("cut {cuts} times ({back} returns) and then closed to writing: {} said, none missing", said.len()))
}

/// V-04. A device that its owner takes out while it is connected.
async fn a_device_taken_out_goes_on(p: &Place, rng: &mut Rng) -> Try {
    let me = Person::known(&p.url, rng).await?;
    let mut ws = me.enter(&p.url).await?;
    if !matches!(ask(&mut ws, Request::ListGroups).await?, Response::Groups(_)) {
        return Err("it did not work before".into());
    }
    let out = sign(&me.key, me.engine.goodbye_to(me.engine.me().device, now())?);
    let start = Instant::now();
    let mut other = enter(&p.url, Person::new(rng).engine.device_key(), me.account()).await?;
    if ask(&mut other, Request::AppendStatement(out)).await? != Response::Done {
        return Err("it could not be taken out".into());
    }
    if ask(&mut ws, Request::ListGroups).await? != Response::Refused(Refusal::NotAllowed) {
        return Err("it goes on as if nothing".into());
    }
    Ok(format!("the next thing that it asks is refused, {} ms later", start.elapsed().as_millis()))
}

/// W22. The web app is not there: nobody is given a token any more, and the ones that there were are over. In all of this there is
/// no web app at all; here it is seen what that means for whoever was in, and for whoever comes.
async fn the_web_app_is_down(p: &Place, rng: &mut Rng) -> Try {
    const LEFT: u64 = 6;
    let (mut one, mut two) = (Person::known(&p.url, rng).await?, Person::known(&p.url, rng).await?);
    let last = |who: &Person| token_that_ends(who.account(), LEFT);
    let (first, second) = (last(&one), last(&two));
    let (mut a, h) = hello(&p.url).await?;
    let (mut b, i) = hello(&p.url).await?;
    if !let_in(&mut a, Auth::new(one.engine.device_key(), &h, first.clone())).await?
        || !let_in(&mut b, Auth::new(two.engine.device_key(), &i, second)).await?
    {
        return Err("the last tokens were not good".into());
    }
    let chat = one.engine.open_dm(two.account())?;
    one.settle(&mut a).await?;
    two.settle(&mut b).await?;
    sleep(Duration::from_secs(LEFT + 3)).await;
    // Nobody comes in with what is over...
    let (mut late, h) = hello(&p.url).await?;
    if let_in(&mut late, Auth::new(one.engine.device_key(), &h, first)).await? {
        return Err("a token that is over still opens the door".into());
    }
    // ...and whoever was in goes on as if nothing.
    let start = Instant::now();
    for n in 0..20 {
        one.engine.send(chat, 1, format!("one {n}").as_bytes(), now())?;
        one.settle(&mut a).await?;
        two.engine.send(chat, 1, format!("two {n}").as_bytes(), now())?;
        two.settle(&mut b).await?;
    }
    one.settle(&mut a).await?;
    let (here, there) = (one.engine.messages(chat, None, 100)?.len(), two.engine.messages(chat, None, 100)?.len());
    if (here, there) != (40, 40) {
        return Err(format!("of 40 messages there are {here} and {there}").into());
    }
    Ok(format!(
        "nobody comes in with a token that is over, and those who were in say 40 things in {} ms",
        start.elapsed().as_millis()
    ))
}

/// W18, V-32. After all of the above: is there anybody in the log, or in the counters?
async fn the_log_says_who(p: &Place, seen: &[String]) -> Try {
    let mut s = TcpStream::connect(&p.counters).await?;
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
    let mut all = std::fs::read_to_string(&p.log)?;
    s.read_to_string(&mut all).await?;
    let all = all.to_lowercase();
    for name in seen {
        // Whole, or the beginning that a person would write to shorten it.
        if all.contains(&name[..12]) {
            return Err("somebody's name is in it".into());
        }
    }
    if all.contains("eyj") || all.contains("127.0.0.1:") {
        return Err("a token or an address is in it".into());
    }
    Ok(format!("{} lines, and {} names that are not in them", all.lines().count(), seen.len()))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let p = Place {
        url: args[0].clone(),
        counters: args[1].clone(),
        pid: args[2].parse().unwrap(),
        log: args[3].clone(),
        database: std::env::var("WIRE_DATABASE_URL").unwrap(),
    };
    let only = args.get(4).cloned().unwrap_or_default();
    let mut rng = Rng::new(now());
    let marks = Person::known(&p.url, &mut rng).await.unwrap();
    let mut failed = 0;
    macro_rules! attack {
        ($what:ident($($arg:expr),*)) => {
            if stringify!($what).contains(&only) {
                let done = timeout(Duration::from_secs(240), $what($($arg),*)).await.unwrap_or_else(|_| Err("it does not end".into()));
                match done {
                    Ok(said) => println!("held   {}: {said}", stringify!($what).replace('_', " ")),
                    Err(why) => { failed += 1; println!("BROKEN {}: {why}", stringify!($what).replace('_', " ")); }
                }
                // Those of before go away.
                sleep(Duration::from_secs(1)).await;
            }
        };
    }
    attack!(bad_papers(&p, &mut rng));
    attack!(another_page(&p));
    attack!(somebody_elses_chat(&p, &mut rng));
    attack!(a_device_taken_out_goes_on(&p, &mut rng));
    attack!(the_keys_of_a_person_run_out(&p, &mut rng));
    attack!(rubbish(&p, &mut rng));
    attack!(strangers_fill_the_memory(&p));
    attack!(one_person_fills_the_memory(&p, &mut rng));
    attack!(nobody_reads_the_answers(&p, &mut rng));
    attack!(one_person_is_a_crowd(&p, &mut rng));
    attack!(one_person_asks_without_end(&p, &mut rng));
    attack!(one_person_gives_hard_work(&p, &mut rng));
    attack!(one_person_fills_the_disk(&p, &mut rng));
    attack!(the_database_fails(&p, &mut rng));
    attack!(the_web_app_is_down(&p, &mut rng));
    let seen = [hex(&marks.account().0), hex(&marks.engine.me().device.0)];
    attack!(the_log_says_who(&p, &seen));
    std::process::exit(i32::from(failed > 0));
}
