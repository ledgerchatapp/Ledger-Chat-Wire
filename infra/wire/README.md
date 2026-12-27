# Our own message server

`engine/crates/wire-server` over PostgreSQL. It puts the messages of each group in order, checks its changes and keeps sealed envelopes. What it can see and what it cannot is in [`docs/protocol/WIRE_SPEC.md`](../../docs/protocol/WIRE_SPEC.md), section 8.

**Status, 27 December 2026: nothing of this is deployed, and the app does not use it.** The XMTP backend on fly.io (root `fly.toml`) stays as plan B until 15 January.

## What it reads

| Variable | Secret | What it is |
|---|---|---|
| `WIRE_DATABASE_URL` | yes | PostgreSQL 16 or later, by its **direct** address: through a pooler the notices between machines are lost. It ends in `sslmode=require` |
| `WIRE_DATABASE_CA` | no | The certificate of the authority that signed the one of the database. Without it the server only starts if the address says `sslmode=disable` |
| `WIRE_TOKEN_KEYS` | no | The public keys of the web app: the content of `public.jwks.json`. Without one there is no server |
| `WIRE_ISSUER`, `WIRE_ORIGINS`, `WIRE_NAME` | no | Who signs the tokens, which pages may connect, and the name that devices sign with. In `fly.toml` |
| `WIRE_KEEP_DAYS` | no | Days that an envelope is kept. 90 |
| `WIRE_WORKERS` | no | Connections to the database on each machine, and one more that listens. 8 |

In the web app: `WIRE_JWT_PRIVATE_JWK`, secret, the content of `private.jwk.json`. Without it `/api/wire/token` answers 503.

## First time: for the operator

Nobody does this without the operator: it costs money and it is their account.

```sh
# 1. The key, outside the repository. It is not printed.
node scripts/wire/new-key.mjs ../wire-keys

# 2. The app and its database, in Frankfurt. Not the ones of XMTP.
fly apps create ledgerchat-wire
fly mpg create --name ledgerchat-wire-db --region fra

# 3. What the server needs. The address is the direct one, ending in ?sslmode=require
fly secrets set -a ledgerchat-wire --stage \
  WIRE_DATABASE_URL="…" \
  WIRE_DATABASE_CA="$(cat database-authority.pem)" \
  WIRE_TOKEN_KEYS="$(cat ../wire-keys/public.jwks.json)"

# 4. Two machines.
fly deploy engine --config infra/wire/fly.toml --dockerfile infra/wire/Dockerfile
fly scale count 2 -a ledgerchat-wire
```

Then `WIRE_JWT_PRIVATE_JWK` on Railway, with the content of `../wire-keys/private.jwk.json`, and delete that file.

**Not verified:** whether Fly Managed Postgres gives the certificate of its authority. If it does not, there are two ways out, and the operator chooses: a PostgreSQL of our own on fly.io, or `sslmode=disable` inside their private network, which fly.io encrypts by itself between machines.

## Is it well?

```sh
fly logs -a ledgerchat-wire          # {"what":"ready"} once per machine
fly checks list -a ledgerchat-wire
```

The counters are on port 9464, inside: `wire_connected_devices`, `wire_requests_total`, `wire_refused_total` (a wrong token or signature), `wire_busy_total` (full: more workers or another machine) and `wire_database_errors_total`.

## Changing the key

1. `node scripts/wire/new-key.mjs ../wire-keys-2 ../wire-keys/public.jwks.json`: the new public file has both.
2. `WIRE_TOKEN_KEYS` in the server with that file. 3. `WIRE_JWT_PRIVATE_JWK` in the web app. 4. After a quarter of an hour, the server again with the new key alone.

If the old one was **stolen**, start by step 4. People stay out until step 3 ends, a few minutes.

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

## Going back

`fly releases -a ledgerchat-wire`, and `fly deploy --image` with the previous one. The tables only gain columns: a previous version works over them.
