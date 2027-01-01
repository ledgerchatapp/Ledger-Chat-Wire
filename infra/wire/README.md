# Our own message server

`engine/crates/wire-server` over PostgreSQL. It puts the messages of each group in order, checks its changes and keeps sealed envelopes. What it can see and what it cannot is in [`docs/protocol/WIRE_SPEC.md`](../../docs/protocol/WIRE_SPEC.md), section 8.

**Status, 28 December 2026: deployed by the operator (`wss://ledgerchat-wire.fly.dev/`), and the app does not use it.** The XMTP backend on fly.io (root `fly.toml`) stays as plan B until 15 January.

## What it reads

| Variable | Secret | What it is |
|---|---|---|
| `WIRE_DATABASE_URL` | yes | PostgreSQL 16 or later, by its **direct** address: through a pooler the notices between machines are lost, and the server refuses one that starts by `pgbouncer.` |
| `WIRE_DATABASE_CA` | no | `system`, for a certificate that every system knows, or the certificate of the authority that signed it. With it the connection is always encrypted, whatever the address says. Without it the server only starts if the address says `sslmode=disable` |
| `WIRE_TOKEN_KEYS` | no | The public keys of the web app: the content of `public.jwks.json`. Without one there is no server |
| `WIRE_LOG_KEY` | yes | What the log of accounts is signed with ([`WIRE_SPEC.md`](../../docs/protocol/WIRE_SPEC.md), section 12). Without it there is no log, and all goes on as before |
| `WIRE_ISSUER`, `WIRE_ORIGINS`, `WIRE_NAME` | no | Who signs the tokens, which pages may connect, and the name that devices sign with. In `fly.toml` |
| `WIRE_KEEP_DAYS` | no | Days that an envelope is kept. 90 |
| `WIRE_WORKERS` | no | Connections to the database on each machine, and one more that listens. 8 if nobody says it; 6 in `fly.toml` |

In the web app: `WIRE_JWT_PRIVATE_JWK`, secret, the content of `private.jwk.json`. Without it `/api/wire/token` answers 503.

## First time, and every new version: for the operator

Nobody does this without the operator: it costs money and it is their account. The order is in Ledger-Chat ([`scripts/wire/deploy.mjs`](https://github.com/ledgerchatapp/Ledger-Chat/blob/main/scripts/wire/deploy.mjs)), because it also makes the key that the app signs with. It puts the version of this repository that Ledger-Chat has chosen (`scripts/wire/source.txt`), and no other. From Ledger-Chat, with git, Node.js 22, `fly` and its session open (`fly auth login`):

```sh
node scripts/wire/deploy.mjs           # makes what is missing and puts the chosen version
node scripts/wire/deploy.mjs --check   # changes nothing: what there is, and whether the server answers
node scripts/wire/deploy.mjs --test-copy https://…   # the same, and a test copy of the app can connect (docs/wire/COPIA_DE_PRUEBA.md)
```

It says what it will make and what it costs, and waits for a yes. If it is cut, the same order goes on from there. It makes the app, a database, the key of the tokens (in the folder `ledgerchat-wire-keys` of your user, never in the repository) and two machines, and it checks that the server greets from outside. The last step is by hand: `WIRE_JWT_PRIVATE_JWK` on Railway, with the content of `private.jwk.json`, and delete that file.

**The database.** It starts in the Developer plan of Fly Managed Postgres (4 $ a month in December 2026), which is enough for the tests: 20 connections, 5 GB, and one copy a day that is kept for one day. **Before people come in** move it to Basic (38 $ and storage) from the dashboard: copies of ten days. Then `WIRE_WORKERS` can go back to 8.

**Its certificate.** Checked on 28 December 2026 in fly.io's own forum, not yet by us: the direct address shows a certificate for its own name, signed by an authority that every system knows. That is what `WIRE_DATABASE_CA = "system"` asks for. A new database takes about fifteen minutes to have it, and the server waits.

## Is it well?

```sh
fly logs -a ledgerchat-wire          # {"what":"ready"} once per machine. "waiting for the database" says why
fly checks list -a ledgerchat-wire
```

The counters are on port 9464, inside: `wire_connected_devices`, `wire_requests_total`, `wire_refused_total` (a wrong token or signature), `wire_busy_total` (full: more workers or another machine), `wire_too_many_total` (somebody asks for more than what one person may take, `docs/protocol/WIRE_SPEC.md` section 7: a few are normal, many are somebody trying) and `wire_database_errors_total`.

## Changing the key

1. `node scripts/wire/new-key.mjs ../wire-keys-2 ../wire-keys/public.jwks.json`: the new public file has both.
2. `WIRE_TOKEN_KEYS` in the server with that file. 3. `WIRE_JWT_PRIVATE_JWK` in the web app. 4. After a quarter of an hour, the server again with the new key alone.

If the old one was **stolen**, start by step 4. People stay out until step 3 ends, a few minutes.

## The log of accounts

In this order. The other way round, devices let nobody new in.

1. On your computer: `node scripts/wire/new-log-key.mjs ../wire-log-key`. Two files: one secret, one for the app.
2. The server: `fly secrets import -a ledgerchat-wire`, and write `WIRE_LOG_KEY=` with the content of `log.private.hex`. When it starts it says `the log of accounts is signed with …`: it has to be what is in `log.public.hex`. Delete the secret file.
3. The app brings the public key and calls `trustLog` with it each time that it opens the engine. **Not done yet in Ledger-Chat.**

People who were already here are written in the log the first time that somebody asks for them. To go back, the app stops calling `trustLog`; the server can keep the key.

**It is not a password that is changed now and then.** With another key every device forgets what it had seen.

To read it whole and see that nothing was put back and forth (it says which accounts there are: treat it as the database):

```sh
psql "$WIRE_DATABASE_URL" -XAtF ' ' -c "SELECT encode(account, 'hex'), number, encode(head, 'hex'), encode(record, 'hex') FROM log_entry ORDER BY n" \
  | cargo run --release --manifest-path engine/Cargo.toml -p wire-log --bin wire-audit
```

## Backup

Before each change of version, and the drill once a month:

```sh
FROM="…the database…" INTO="…an empty one…" WRITING=yes infra/wire/restore-drill.sh
```

Done on 27 December 2026 against PostgreSQL 16 on a computer, not on fly.io: 13,965 entries and 330 devices, copied in 1 s, put back in 1 s, the same row by row.

### Putting back a copy

Always the newest there is: up to the last instant, if the database can do it. The devices notice by themselves that the server went back and send again what is missing (`docs/protocol/WIRE_SPEC.md`, section 6). What nobody has any more is lost.

1. Stop the machines: `fly scale count 0 -a ledgerchat-wire`. Nobody writes while the database is put back.
2. Put the copy back in a new database, run `psql "$NEW" -f infra/wire/after-restore.sql`, and check it: `psql "$NEW" -c 'SELECT count(*), max(accepted_at) FROM entry'`.
3. Point `WIRE_DATABASE_URL` to it, and `fly scale count 2`.
4. In the next minutes there will be more changes of groups than usual: each device that had lost one comes in again.
5. The script of step 2 also makes the log of accounts begin again, and each device says so once. **Tell people that it was you.** A log that begins again and nobody knows why is somebody rewriting it.

## Going back

`fly releases -a ledgerchat-wire`, and `fly deploy --image` with the previous one. The tables only gain columns: a previous version works over them.
