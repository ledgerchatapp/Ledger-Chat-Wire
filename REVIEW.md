# For whoever reviews this

Thank you. It is some 9,000 lines of Rust, another 5,000 that try to break them, and a specification of twelve pages. You do not need the app.

## In this order

1. [`docs/protocol/WIRE_SPEC.md`](docs/protocol/WIRE_SPEC.md): sections 3 (who is who), 4 (groups), 6 (order), 8 (what the server knows) and 12 (the log of accounts). One hour.
2. `engine/crates/wire-types/src/identity.rs`: how an account vouches for a device. 240 lines.
3. `engine/crates/wire-policy/src/lib.rs`: which commits are allowed. 380 lines. **If this is wrong, everything is.**
4. `engine/crates/wire-core/src/group.rs`: how we use OpenMLS. Look at `take_commit`, `take_message`, `come_in` and `commit`.
5. `engine/crates/wire-log`: the Merkle log and map, and what a device checks. 700 lines.
6. `engine/crates/wire-sim/tests/attacks.rs` and `log.rs`: what we tried. `stops.rs`: the disk stopped at each place, one by one. What is missing there is what we did not think of.

## Five questions

1. **External commits.** A device comes into a group by itself, and is accepted if its account is already in or if it has a ticket (spec §4). Can the server, or a member, use that to bring in a device whose account did not sign it, or to put back one that was put out?
2. **The credential.** It is the statement with which the account let the device in, signed with `personal_sign`. We check it, and not OpenMLS. Is there a place where a leaf is used before `wire-policy` has seen it?
3. **"Own" messages.** OpenMLS calls own whatever claims to come from this leaf, because the sender data is closed with a group key. We rely on the server to say which are ours (spec §5). Is what a lying server gets out of it only what we say?
4. **After a copy.** When the server is put back from an old copy, devices send again and come in again (spec §6). Is any key or nonce used twice? Does somebody who was put out read something?
5. **The log of accounts.** Is what a device checks (`Watch::check`) enough to say that, for one signed head, there is one answer for each account? Is comparing heads inside chats, once a week, a reasonable way to find two histories? What would you publish, and where?

## What we already know is weak

- Signatures are not post-quantum. The suite is still a draft (`draft-ietf-mls-pq-ciphersuites`).
- A member can break a group for the others with a wrong commit. They come back by themselves and lose what was said meanwhile.
- The server sees who talks to whom, when, and which of seven sizes.
- Whoever serves the web app can change the engine and its checks.
- Contract wallets (ERC-1271) cannot come in.

## Is it the one that people download?

```sh
docker build -f infra/wire/browser.Dockerfile --output engine-for-browsers . && sha256sum engine-for-browsers/*
```

The image of the app makes it with the same recipe from this source, and its workflow "Message engine" compares both, byte by byte. The app serves it as
`/wire/<version>/wire_wasm_bg.wasm`, and only in a copy with our engine switched on.

## Breaking it

```sh
cd engine
cargo test --workspace --release
python3 mutants.py 400 900      # takes our protections away one by one: do the tests notice?
WIRE_TRACE=1 cargo run --release -p wire-sim --bin wire-sim -- 471435 1 900    # one world, step by step
```

Write to `help@ledgerchat.org` or open a private advisory. What you find is published with your name, if you wish, and with what we did about it.
