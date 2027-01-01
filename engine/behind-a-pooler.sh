#!/usr/bin/env bash
# The server, given the address of a pooler by mistake. There it would take messages and tell nobody, without one error, so it has to see
# it by itself and not open, whatever the address is called. And with the direct one, it opens. It needs PgBouncer.
#
#   WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable" ./behind-a-pooler.sh
set -euo pipefail
cd "$(dirname "$0")"
POOLER=$(command -v pgbouncer || echo /usr/sbin/pgbouncer)
[ -x "$POOLER" ] || { echo "PgBouncer is not here: this cannot be tried"; exit 1; }
cargo build --release --locked -q -p wire-server --features server
cargo build --release --locked -q -p wire-sim --features load --bin wire-load
BIN=${CARGO_TARGET_DIR:-target}/release
WIRE_TOKEN_KEYS=$("$BIN/wire-load" keys); export WIRE_TOKEN_KEYS
export WIRE_LISTEN=127.0.0.1:18085 WIRE_INSIDE=127.0.0.1:19085 WIRE_WORKERS=2
dir=$(mktemp -d); chmod 755 "$dir"
cat > "$dir/pooler.ini" <<INI
[databases]
wire = ${WIRE_DATABASE_URL/sslmode=disable/}
[pgbouncer]
listen_addr = 127.0.0.1
listen_port = 16432
unix_socket_dir =
auth_type = any
pool_mode = transaction
max_prepared_statements = 100
server_tls_sslmode = disable
INI
chmod 644 "$dir/pooler.ini"
# It refuses to run as root.
as=(); [ "$(id -u)" -ne 0 ] || as=(setpriv --reuid=65534 --regid=65534 --clear-groups)
"${as[@]}" "$POOLER" "$dir/pooler.ini" > "$dir/log" 2>&1 & pooler=$!
trap 'kill $pooler ${server:-} 2>/dev/null || true; rm -rf "$dir"' EXIT
for _ in $(seq 50); do (: > /dev/tcp/127.0.0.1/16432) 2>/dev/null && break; sleep 0.1; done

code=0
WIRE_DATABASE_URL="host=127.0.0.1 port=16432 user=postgres dbname=wire sslmode=disable" timeout 60 "$BIN/wire-server" > "$dir/out" 2>&1 || code=$?
if [ "$code" -ne 1 ] || grep -q ready "$dir/out" || ! grep -q 'the one of a pooler' "$dir/out"; then
  echo "behind a pooler it did not stop as it should ($code):"; tail -n 5 "$dir/out" "$dir/log"; exit 1
fi
echo "behind a pooler with another name: it does not open, and says why"

"$BIN/wire-server" > "$dir/out" 2>&1 & server=$!
for _ in $(seq 100); do grep -q ready "$dir/out" && break; sleep 0.1; done
grep -q ready "$dir/out" || { tail -5 "$dir/out"; exit 1; }
echo "with the direct address: it opens"
