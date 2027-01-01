#!/usr/bin/env bash
# Two servers on one PostgreSQL, real devices on both, and in the middle one of the servers is killed without warning.
# Every message that was taken has to be on both sides, once and in the same order.
#
#   WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable" ./kill-a-server.sh [pairs] [messages] [ms]
set -euo pipefail
cd "$(dirname "$0")"
PAIRS=${1:-40}; MESSAGES=${2:-60}; EVERY=${3:-250}
cargo build --release --locked -q -p wire-server --features server
cargo build --release --locked -q -p wire-sim --features load --bin wire-load
BIN=${CARGO_TARGET_DIR:-target}/release
WIRE_TOKEN_KEYS=$("$BIN/wire-load" keys); export WIRE_TOKEN_KEYS
# The log of accounts of the simulator (log_key in crates/wire-sim/src/lib.rs). It is no secret, and no server that anybody uses has it.
WIRE_LOG_KEY=$(printf '2a%.0s' {1..32}); export WIRE_LOG_KEY
WIRE_LISTEN=127.0.0.1:18081 WIRE_INSIDE=127.0.0.1:19081 "$BIN/wire-server" > /tmp/wire-1.log & one=$!
WIRE_LISTEN=127.0.0.1:18082 WIRE_INSIDE=127.0.0.1:19082 "$BIN/wire-server" > /tmp/wire-2.log & two=$!
trap 'kill -9 $one $two 2>/dev/null || true' EXIT
for _ in $(seq 50); do grep -q ready /tmp/wire-1.log && grep -q ready /tmp/wire-2.log && break; sleep 0.2; done
"$BIN/wire-load" "$PAIRS" "$MESSAGES" "$EVERY" ws://127.0.0.1:18081 ws://127.0.0.1:18082 > /tmp/wire-load.log & load=$!
# When everybody is in their chat, writing.
for _ in $(seq 600); do grep -q 'devices in their chats' /tmp/wire-load.log && break; kill -0 $load 2>/dev/null || break; sleep 0.2; done
sleep 4
kill -9 $one && echo "one server killed while $((PAIRS * 2)) devices were writing"
wait $load || { tail -5 /tmp/wire-load.log /tmp/wire-2.log; exit 1; }
tail -1 /tmp/wire-load.log
