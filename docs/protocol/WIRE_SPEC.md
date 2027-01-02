# The message protocol of Ledger Chat

Working name: Ledger Wire. Version 1, draft of 31 December 2026. **Nobody uses it yet.** Internal design: no cryptographer from outside has reviewed it, and it has no external audit.

The code is in `engine/`. Where this text and the code differ, one of them is wrong: say so and fix it.

## 1. What it is, and what it is not

A way for the devices of two or more people to write to each other so that the server that carries the messages cannot read them, and so that every message arrives, once and in order.

- The group encryption is MLS (RFC 9420), through OpenMLS 0.10.0, unchanged. No cryptographic primitive here is ours.
- Everything around it is ours: who is who, who may do what, how messages are put in order, kept, sent again and recovered.
- It is not decentralized. One operator runs the server. It hides what is said; it does not hide who talks to whom (§8).

**Suite.** `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (0x0011 in `draft-ietf-mls-pq-ciphersuites-08`): X25519 with ML-KEM-768, AES-256-GCM, SHA-384, Ed25519. No group has any other. What is recorded today stays closed unless both X25519 and ML-KEM fall. Signatures are not post-quantum: somebody with a quantum computer, at that moment, could impersonate. The draft is not an RFC yet and its numbers can change; nobody else speaks to our server, so a change costs us a new version (§10) and not our interoperability.

## 2. Bytes

One encoding for everything of ours (`wire-types/src/codec.rs`): big-endian integers; lists and byte strings with a 32-bit length first; optional values and variants with one byte that says which. Every length has a limit, checked against it and against what is left before memory is reserved. Bytes left over at the end are an error, so there is one single way to write each thing.

MLS messages are read only with the readers of OpenMLS that work on a slice. The ones that work on a stream reserve what a length announces, up to 2^30 bytes, before reading it (read in `tls_codec` 0.4.2): in a browser that ends the engine.

## 3. Who is who

**Account.** `sha256(address in lower case, with 0x, followed by "1")`. It is the identifier that people already have in Ledger Chat, so the G7 proofs and `lib/same-person` still hold.

**Device.** Its Ed25519 public key, made on the device. It is also the key that signs in its groups.

**Statement.** The account's key signs, with `personal_sign`, a text that a person can read:

```text
Ledger Chat

Let this device read and send my messages.

Account: 0x…
Device: …
Number: 1
Date: 2026-12-27 07:53 UTC (1798358000)
Previous: 0000…
Network: org.ledgerchat.wire/1
```

Taking a device out is the same with other words. Each statement carries the hash of the one before: the **chain** of the account. Rules: numbers without gaps, ten active devices at most, and a device that left does not come back with the same key. Signatures with a high `s` are refused, so nobody can make a second valid signature from a good one.

A contract wallet (ERC-1271) cannot be checked without a network, and is **not accepted** in this version.

**In a group,** the credential of each device is the statement that let it in. OpenMLS checks that the leaf holds its key; `wire-policy` checks that the account vouches for that key, on every device, every time somebody comes in.

## 4. Groups

| Kind | Name | Who can be in |
|---|---|---|
| Private | `sha256("wire/dm/v1", lower account, higher account)` | The devices of the two |
| Own devices | `sha256("wire/own/v1", account)` | The devices of one |
| Channel | `sha256("wire/channel/v1", owner, 32 random bytes)` | Whoever the rules let in |

The name of a private chat depends only on the two people, so there cannot be two. Whoever opens it second finds it there and comes into it.

**Rules.** They live inside the group's own state (extension 0xF0A1): owners, admins, people put out, a **generation** number, whether members invite, and whether only admins write. Changing them takes a commit that everybody checks. The state of a group holds this extension, the requirement to understand it, and nothing else. 250 devices at most.

| To… | who may |
|---|---|
| let in a new device of somebody who is in | anybody, and that device by itself |
| let in somebody new | the owner and the admins; members too if the rules say so |
| put somebody out | the owner and the admins; an admin only by the owner; the owner by nobody |
| change the rules | the owner and the admins; the list of admins, only the owner |
| leave | anybody, except the owner of a channel |

Putting somebody out takes out all of their devices, writes their name among those who do not come back and raises the generation, all in the same commit. Anything less is refused.

The owner of a channel does not leave it: without them nobody could let in, put out or open it again. Their notice of leaving is refused by the device, by the others and by the server. It could be sent by mistake, from a second device of theirs that was not in yet and did not know whose the channel is.

**Evidence.** Every commit carries, in its open and signed part, its name and what allows it: a ticket, the signed notice of somebody who leaves, or the statement with which an account took a device out. So the server and every member decide on the same facts.

**Coming in with nobody there.** A device makes an external commit (RFC 9420 §12.4.3.2). It is accepted only for a device of an account that is already in, or with a ticket: an invitation signed by somebody who may invite, for this group and this generation, that is not over. An invitation can be for one person or for a link; the private key of a link travels after the `#` and the server never sees it. The ticket signs the device that uses it, so copying it from somebody else's commit is no use.

**Waiting for somebody.** The owner can want somebody in who has no device here yet. Their device asks again after three seconds, after fifteen, and then less and less often; and at once when it sees them come into any group. After some three hours it lets it go and says so.

**If the server let in somebody that the rules refuse,** each device that reads that commit stops in that group and says so. It does not follow it.

### Groups that come from the old network

People arrive here from XMTP one by one, on different days, each with the history that is in their browser. Nobody hands anybody a list: each conversation of before already has a name here, and each device works it out alone.

| Before | Its name here |
|---|---|
| A private chat | The one that those two people have: `sha256("wire/dm/v1", …)`. Several with the same person become one |
| A group | `sha256("wire/channel/v1", owner, sha256("wire/carried/v1", its 16 bytes))`, where the owner is the first of its super admins who is still in it |

- The account of an XMTP inbox is the number of the address that made it (§3), which is nearly always the inbox itself.
- **Only the owner can go on with a group,** because the name is made with their account. Two of their devices make the same one. For the others the old group is there to be read until then, and they are let in when they come, if they were in it. Whoever came once is not brought back.
- **Nobody is let in until the old network has been heard whole** (`oldSettled`), or has closed. A browser where the app was closed does not know that somebody was put out of a group there, and the first device of the owner to come would bring them back. What is read later of a group corrects what was read before: who is not in it any more is not waited for.
- Members may invite in these groups, as they could there.
- The messages keep the name that they had: others answer to it by that name.
- Nothing of the old history is told to the server. It lives in the encrypted database, and the old files are not touched.

Our web server knows a channel of a community by its old name. Whoever has the history finds the group by it. Whoever joins later is told that name and who runs the community, and works out the new one; a group that somebody else makes for that purpose has another name, and is not taken for it (`lib/wire/carried.ts`).

## 5. The life of a message

1. In one transaction: the counter of the device goes up, the text is kept, and it is on the screen as waiting.
2. When it is its turn, it is sealed **once**, and the envelope is kept in the same transaction that moves the key forward. What is sent again is those same bytes, with the same 16-byte name.
3. The server gives it its number in the group and answers only after it is in the database.
4. If the answer is lost, the device asks again and gets the same number. The server goes by group, device **and** name. By the name alone, somebody in the group could silence a message on its way by being first with its name, which the server sees.
5. If somebody came or went since it was sealed, the server refuses it for good (`EpochTooOld`). The device reads the log up to that change and seals it again for whoever is there now. It is certain by then that the first one was not taken: if it had been, it would be in the log before the change.

Inside the envelope: the same name, the number of the message among those of its device in that group, the hour of the writer, the kind and the body, padded with zeros to 256 B, or to 1, 4, 16, 64, 256 or 512 KB.

**Reading.** Each entry of the log is opened, kept and counted in one transaction. A name inside that is not the one outside, a number that skips, or an envelope that does not open are kept as troubles, without text, and do not stop what comes behind. A device that reads something of its own that it does not remember has an old copy of its database: going on would use keys twice, so it comes back in as new.

**Whose an envelope is.** In MLS the place of its writer is closed with a key that the whole group has, and OpenMLS calls "own" whatever says to come from this device, without opening it. Anybody in the group could send again what another wrote, and its author would take its memory for an old copy and leave. So each entry says whether the server took it from the device that asks (`yours`), and only those count as its own. A server that lies here can make a device come in again, which it could do anyway by refusing to serve it.

**Two devices that come in at the same moment** both sign that they are the next of their account. The server takes one. The other keeps its key and what it wrote, and the person signs once more over the chain as it is now.

## 6. Order

The server gives each group one order without gaps, holding its row while it writes. It takes a commit only if it starts from the current epoch, so a group cannot split. It rebuilds the group from the public tree it hands to newcomers, applies the commit, checks the rules, and checks that the way in that the author leaves for the next one describes exactly the resulting group.

**News and answers.** An answer can be older than a piece of news that arrived while it was on its way. Every question remembers whether there was news meanwhile, and if there was it is asked again.

**A welcome that waits.** If somebody already let a device in and it has not read its welcome, its own external commit is refused (`WelcomeWaiting`): coming in later would skip what was said since.

**A device taken out of its account** stops being served at once. Whoever is connected takes it out of each group, with the statement as evidence. A commit that it made before is still good: only what the group's own log says counts, and not what a device heard by another way.

### When the server is put back from a copy

Then the devices are ahead of the server, and it does not know. They notice, each group on its own:

1. **Noticing.** With its groups the server says the number and the name of the last entry of each. A device that has read further, or has another name in that place, knows that the server went back. So does one that asks for what follows an entry which is not there. A server that is ahead of the *device* says so too (`WentBack`), and nothing is written until it is cleared up.
2. **How far.** Every device keeps the names of what it read in the last 30 days. It sends them, newest first, and the server answers which is the last that it has (`Common`). The opening of a group is its entry 0, so that two groups opened with one name are told apart.
3. **What it wrote** after that point goes again, in its order, with the same names. Who already had it keeps one.
4. **The group.** If no change of the group was lost, nothing else happens: the keys are still good. If one was, the device comes in again by itself from what the server has. If the server does not have the group at all, a person whose name is in it opens it again.
5. **Putting it right.** Whoever has an invitation to a channel, used or not, looks for it again when it is not there: after a minute, five, half an hour, and then four times a day for a month. The owner may not know of them, and the invitation is still good. Each device remembers who was in the group and its rules. The owner and the admins ask again for what is missing: they put out whoever had been put out, let in whoever had come in, and set the rules. Statements that take a device out of its account are told again by anybody who has them.
6. **The log of accounts begins again** (§12), and whoever knew of an account more than the copy does tells it again.
7. **Silence until then.** While somebody that a device saw go is inside again, it says nothing there. And what was written for the people of before is not sent to anybody new: it stays in sight as not arrived, and the person decides.

What cannot be saved: what others write, with the keys from before, between the return of the server and that of a device that had lost a change. It is minutes, and the device says so. And if nobody who had read something comes back, it is lost with the server.

Welcomes are numbered with the hour, so a number that a device confirmed is never given again. The one-use key packages of the copy are thrown away before the server starts (`infra/wire/after-restore.sql`): some were already used. For the same reason a device that was cut while it left its keys does not send the same ones again: it asks how many there are, and if they are few it makes others.

**The keys that a device leaves** for whoever lets it in: twenty that are good once and one of reserve, for 84 days. Every 28 days, or when the server has none left, the device makes them all again and the server throws away those of before. Their private halves are kept for 168 days, for whoever took one on its last day.

## 7. The connection

A WebSocket. The server says its name, 32 random bytes and the hour. A device whose clock is more than a minute away goes by the server's in everything that has a date: otherwise, a phone with the wrong year would leave keys that nobody could use. The device answers with two things: the token that the web app signs for a signed-in person (ES256, ten minutes, audience `wire`, claim `acc` with the account), and its own signature over the greeting. With one of the two there is no way in. The public keys of the tokens are written in the server's configuration: it downloads nothing, and if the web app is down messages go on.

Requests are numbered and answered in order. Between them the server can say, unasked, that a group moved, that there is a welcome, or that an account changed. It never says more than where to look.

**What one may take.** So that nobody leaves the others without service: before saying who it is, a connection can send 24 KB. After that, each person has, on each machine, forty connections; two large messages arriving and two large answers waiting at a time; 600 requests at once and then 60 a second; 256 MB a day of what stays in the database; twelve keys an hour of the same person, of the twenty that a device leaves; and 15 seconds of work of the machine at once, and then a tenth of a second for each second, because the change of a large group costs a hundred times what a message does. Whoever goes over it hears `TooMany`, and a server that cannot cope says `Busy`. The device waits a quarter of a second, then twice as long, up to thirty seconds, half of it by chance. Whoever takes nothing of what is given in thirty seconds is let go. A connection lasts twelve hours, and up to two more by chance; then the device brings a new token. `wire-attack` (in `wire-sim`) tries to go over all of it.

To whoever is not in it, a private chat **does not exist**: its name can be worked out from two addresses, and any other answer would tell who talks to whom.

## 8. What the server knows

- Which devices and accounts share a group, and since when.
- When each device writes, and which of the seven sizes.
- The network address of whoever is connected. The server does not write it down. The company whose machines it runs on does: Railway keeps a line for each connection, with its address and its hour, for thirty days (seen on 1 January 2027).
- The rules of each channel. Not its name: that travels sealed.

It does not know what is written. It cannot add a device, because it cannot sign for an account. It can refuse to serve, delay, or leave somebody out. If it leaves out one message, the reader sees that a number is missing when the next one of the same device arrives; if it leaves out everything after a point, nobody can tell it from silence.

**Together with a stolen device** the server can do more: hide the statement that takes it out, and let it go on. For a device that has the key of the log of accounts (§12) that no longer works in silence: it lets nobody in, and writes to nobody who came in, without the proof that everybody else is given the same devices. **Together with a member** that writes a wrong commit on purpose, it is not needed: a member can leave others unable to follow a change, because the encrypted part of a commit cannot be checked by anybody but its reader. Those devices come back in by themselves, and what was written in between is lost to them.

The way in that a commit leaves for the next one has a key that only members can check. A member can leave a bad one: whoever comes in then breaks the group for the others, who come back in by themselves. The author of that commit is known.

## 9. The laws

`wire-sim` runs the real engine and the real service with a network, a disk and clocks that fail, and checks these after each run:

1. Whatever the server took arrives at every device that was in the group, if it connects before it expires.
2. Nothing arrives twice.
3. Everybody sees the same order.
4. Two devices in the same epoch share its secret.
5. There is one commit for each epoch, and no gaps in the log.
6. Who leaves reads nothing after; who comes reads nothing before.
7. A message is sealed once in each epoch.
8. What is shown as sent is on the server. If the server went back, it goes back to waiting and is sent again.
9. What was written is somewhere that the person can see: sent, waiting or refused.
10. Two people have one private chat.
11. Nobody is in a group without being allowed.
12. In one world of each three the server is lost and put back from an old copy, once or several times, and all of the above still holds. Whoever was in a group is in it again, if a device of its owner remembers, or if they came in with an invitation that is still good.
13. The log of accounts comes out the same when it is read again entry by entry, and says of each account what the server says. Nobody is told of a lie in a world where nobody lies.
14. All of that holds if the program dies at any point of any write, or the disk fails there and the program goes on.

`engine/mutants.py` removes the protections one at a time and checks that some law breaks.

## 10. Versions

The network name in the statements ends with the version. A server or a device that reads something it does not know refuses it; it never passes over it. Moving a group to another suite is done with `ReInit` (RFC 9420 §11.2), which OpenMLS has since 0.10. It is rehearsed with the library (`a_group_moves_to_another_suite_and_the_old_one_stops`): the old group stops for everybody, the new one is worth nothing to who was not in it, and a failed attempt to come in spends the keys that were left for it. The engine does not start it by itself yet; that is a new version. **Not built yet:** it has to be tried before anybody moves here.

## 11. On a device

- **One engine for each account,** in a worker, whatever the windows. The first window that asks has it (Web Locks) and answers the others (BroadcastChannel). If it closes, another takes it; what was being asked is asked again, and with a name of its own a message is still one.
- **The database** is SQLite with ChaCha20-Poly1305, whole, in the private files of the page. Its 32-byte key is random and is kept wrapped by a WebCrypto key that cannot be taken out of the browser. A copy of the files says nothing. Whoever can run code in the page, or has the unlocked device, can read what the app reads.
- **If the browser threw away the key** and not the files, nobody can open them. The device starts again as a new one, and the person signs.
- **Signing out** leaves the database and its key, as the files of XMTP were left. Otherwise each sign-in would use one of the ten devices.
- **The program** is built from this repository by the image of the app, and its folder is the hash of what is inside.
- **On a computer,** Ledger Chat Agent runs the same program in Node.js. Its database is in a folder of its user, closed with a key made from the agent's own (HMAC-SHA256, `ledgerchat-agent:wire-db:v1`). One process has a folder at a time; another agent takes a folder and a device of its own.

## 12. The log of accounts

The chain of an account (§3) cannot be made up. But a server can keep its end to itself, and then somebody writes to a device that its owner took out. This makes that visible. It is in `wire-log`; the server has it if it has `WIRE_LOG_KEY`, and a device uses it if the app gives it the public key. **The app does not give it yet.**

It is not new. The log is the one of Certificate Transparency (RFC 9162) with SHA-256, and the map is a sparse Merkle tree in which a branch with one entry is that entry. The same construction, with the same bytes in the map, is in `lib/transparency` of Ledger Chat for the names of people.

**What is written.** Each statement that the server keeps is, in the same transaction, one entry of a log that can only grow. An entry has the hash of what changed, and the root of a map of all the accounts after it:

```text
value of an account   sha256("wire/log/value/v1", how many statements, hash of the last one)
entry                 sha256("wire/log/what/v1", account, number, hash of the statement) ‖ root of the map
head                  era ‖ size ‖ root of the log ‖ hour, signed with the key of the log (Ed25519, "log/head")
```

The era is the hour at which the log began. It only changes when the server is put back from a copy.

**What a device checks,** each time that it asks for the devices of an account (`Prove`): the signature; that the hour is of today; that all that it had seen is still in the log; that the entry with the map is the last one; that the map says of this account exactly the chain that was given; and that the chain holds by itself. If one fails, the answer is not used and the person can be told. A late answer is asked for again.

**What it does with it.**

1. It lets nobody into a group before that, and lets in only the devices that were proven.
2. If somebody comes into a group of theirs by another way, it writes nothing there until it has asked about them. The messages wait in sight.
3. It writes nothing where there is a device that, as far as it knows, its account has taken out, until it is out. This one also without a log.
4. What was proven of an account stays: if a later proof, good by itself, no longer has it, the server took it back.
5. If the log began again and the server has less than this device knew, the device tells it what is missing. It is signed by its account, so anybody can.

**Two people compare.** For one signed head there is one answer. To give two answers the server has to sign two logs. So behind a message of the person, once a week in each chat and four times a day at most, goes the last head that the device saw, sealed like any message. Whoever receives it asks the server to show that one is the beginning of the other. If it cannot, there are two signatures that cannot both be true, and they are kept (`two_logs`): anybody who has the public key can check them. A server that never answers is told of after a day.

**Reading it all.** A proof does not say that nobody was shown an older map for ten minutes, between two proofs. Whoever reads the whole log sees it: `wire-audit` makes it again from what each entry is about. For that the server has to hand over which account changed and when. Today only its operator has that.

**What it does not do.**

- It does not stop a lie: it makes it visible, and to whoever has something to compare with. Two people who never write to each other, and have nobody in common, do not find out. Publishing the heads in a place that we do not control would close it. Not decided.
- Whoever comes into a channel does not ask about everybody who was there. Those who were there asked about each other as they came in. If each new one asked about all, a group of n would be n² questions.
- A device that is not in its account yet has no log: it signs over the chain that it is given. If the server hid something, the statement does not fit and it is asked to sign again.
- A proof can hold the identifier of another account and the hash of the last change. Whoever already knows an address can recognise it. It says no more than `GetChain`, which anybody who is signed in can ask.
- The key lives in the server. Whoever takes both can sign another log, and the devices that had seen the true one do not follow it.
- Whoever serves the web app can change the check itself, or the key.
- If the server loses the key, or it is turned off, nobody new is let in by devices that trust it. Chats where nobody comes in go on. It fails closed on purpose.

**Cost.** With twenty thousand accounts an answer has less than 2.5 KB. Statements are written one after another in the whole server: they are few, one for each device that comes or goes.

## 13. Decided and not built

- **Typing, presence and call signals.** They must not use the message keys. A device keeps the keys of the last 64 messages it skipped: one of these, arriving live before a long backlog is read, would throw away the keys of the messages in the middle. They will use a key exported from the epoch (RFC 9420 §8.5), a random nonce and the signature of the device, and the server will pass them on without writing them down.
- **Somebody who reads the whole log of accounts** and is not us, and a place that we do not control where its heads are published (§12).
- **Proof of a reported message**, for moderation.
