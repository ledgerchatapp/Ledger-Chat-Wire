# Ledger Wire

The message engine, the message server and the protocol of [Ledger Chat](https://github.com/ledgerchatapp/Ledger-Chat). Two or more people write to each other, and the server that carries the messages cannot read them.

> **Nobody outside has reviewed this.** No cryptographer has read it and there is no external audit. The app has it behind a switch that is off. If you can read it, start with [`REVIEW.md`](REVIEW.md).

## What it is

- **Group encryption:** MLS (RFC 9420) through OpenMLS 0.10.0, unchanged. X25519 with ML-KEM-768, AES-256-GCM, SHA-384, Ed25519. No cryptographic primitive here is ours. Signatures are not post-quantum.
- **Around it, ours:** who is who, who may do what, how messages are put in order, kept, sent again and recovered.
- **One server, one operator.** It is not decentralized. It hides what is said, and not who talks to whom.
- **No XMTP:** no crate, no server and no code of theirs. `engine/on-our-own.sh` checks it, and builds everything with the network cut.

| Folder | What is in it |
|---|---|
| `engine/crates/wire-types` | The bytes, identities and requests |
| `engine/crates/wire-policy` | The rules of a group, the same on every device and on the server |
| `engine/crates/wire-log` | The log of accounts: a server that shows different devices to different people is caught |
| `engine/crates/wire-core` | The engine of a device |
| `engine/crates/wire-server` | The server, over PostgreSQL |
| `engine/crates/wire-app`, `wire-wasm` | The same engine for an app and for a browser |
| `engine/crates/wire-sim` | The simulator and the attacks |
| `infra/wire` | The image, the backup drill and the guide of the server |
| [`docs/protocol/WIRE_SPEC.md`](docs/protocol/WIRE_SPEC.md) | The protocol |

## Try it

You need Rust. Nothing else: no account, no database, no network once the crates are downloaded.

```sh
cd engine
cargo test --workspace --release                                       # rules, attacks, the log of accounts
cargo run --release -p wire-sim --bin wire-sim -- 1 200 900            # two hundred worlds of bad luck
```

With a PostgreSQL 16 or later that you can break:

```sh
export WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable"
./attack-the-server.sh     # the real server, and somebody with bad intentions
./kill-a-server.sh         # two servers, and one of them dies while people write
```

## What does not hold yet

Of the 22 attacks in [`docs/wire/ATAQUES.md`](docs/wire/ATAQUES.md) (in Spanish):

- **Half:** the server can keep back everything after a point, and it looks like silence (W7). Times and sizes say something (W19).
- **Tried in the app, and not here:** a payment proof of somebody else (W17).
- **Not measured:** a real phone, a power cut and a full disk.

The app does not use the log of accounts yet: it has to bring its public key (`trustLog`). [`docs/DEPENDENCIAS.md`](docs/DEPENDENCIAS.md) says who we still depend on.

## Where it comes from

This repository was taken out of `engine/`, `infra/wire/` and their documents in Ledger-Chat on 31 December 2026, with their history. Paths such as `lib/wire`, `docs/plan` or `docs/wire/STATUS.md` in comments are of that repository.

Ledger-Chat uses one commit of this repository, written in its `scripts/wire/source.txt`. What is about the app stays there: [where it stands](https://github.com/ledgerchatapp/Ledger-Chat/blob/main/docs/wire/STATUS.md), [the day of the switch](https://github.com/ledgerchatapp/Ledger-Chat/blob/main/docs/wire/DIA_DEL_PASO.md), [the test copy](https://github.com/ledgerchatapp/Ledger-Chat/blob/main/docs/wire/COPIA_DE_PRUEBA.md) and the order that deploys.

Licence: MIT or Apache-2.0, at your choice. Found something? [`SECURITY.md`](SECURITY.md).
