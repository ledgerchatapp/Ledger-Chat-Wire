#!/usr/bin/env bash
# The real server, and somebody with bad intentions (crates/wire-sim/src/attack.rs). With a second word, only the attacks with it in their name.
#
#   WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable" ./attack-the-server.sh [which]
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked -q -p wire-server --features server
cargo build --release --locked -q -p wire-sim --features load --bin wire-load --bin wire-attack
BIN=${CARGO_TARGET_DIR:-target}/release
WIRE_TOKEN_KEYS=$("$BIN/wire-load" keys); export WIRE_TOKEN_KEYS
# The log of accounts of the simulator (log_key in crates/wire-sim/src/lib.rs). It is no secret, and no server that anybody uses has it.
WIRE_LOG_KEY=$(printf '2a%.0s' {1..32}); export WIRE_LOG_KEY
log=$(mktemp)
# As in infra/wire/Dockerfile.
export MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=131072
WIRE_LISTEN=127.0.0.1:18083 WIRE_INSIDE=127.0.0.1:19083 WIRE_WORKERS=6 "$BIN/wire-server" > "$log" 2>&1 & server=$!
trap 'kill -9 $server 2>/dev/null || true' EXIT
for _ in $(seq 50); do grep -q ready "$log" && break; sleep 0.2; done
"$BIN/wire-attack" ws://127.0.0.1:18083 127.0.0.1:19083 $server "$log" "${1:-}" || { tail -5 "$log"; exit 1; }
