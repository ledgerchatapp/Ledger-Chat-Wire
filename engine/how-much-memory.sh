#!/usr/bin/env bash
# What a quiet phone costs the server, and whether that memory goes back when people leave. It fails if it costs more than it did.
#
#   WIRE_DATABASE_URL="host=127.0.0.1 user=postgres password=wire dbname=wire sslmode=disable" ./how-much-memory.sh [devices] [bytes each] [KB left]
#
# Measured on 1 January 2027 with 9,500: 4,100 bytes each, and 11 MB left, which is what is remembered of each person for a day (limits.rs).
# Before that day, 9,800 bytes each and 94 MB left.
set -euo pipefail
cd "$(dirname "$0")"
DEVICES=${1:-9500}; EACH=${2:-4800}; LEFT=${3:-16000}
ulimit -n "$((DEVICES * 2 + 1000))" 2>/dev/null || true
[ "$(ulimit -n)" = unlimited ] || [ "$(ulimit -n)" -gt "$((DEVICES + 200))" ] || { echo "this computer lets a program open $(ulimit -n) files: ask for fewer devices"; exit 1; }
cargo build --release --locked -q -p wire-server --features server
cargo build --release --locked -q -p wire-sim --features load --bin wire-load
BIN=${CARGO_TARGET_DIR:-target}/release
WIRE_TOKEN_KEYS=$("$BIN/wire-load" keys); export WIRE_TOKEN_KEYS
log=$(mktemp)
WIRE_LISTEN=127.0.0.1:18084 WIRE_INSIDE=127.0.0.1:19084 WIRE_WORKERS=6 "$BIN/wire-server" > "$log" 2>&1 & server=$!
trap 'kill -9 $server ${load:-} 2>/dev/null || true; rm -f "$log"' EXIT
for _ in $(seq 100); do grep -q ready "$log" && break; sleep 0.2; done
grep -q ready "$log" || { tail -5 "$log"; exit 1; }
# What is only of this program: not its code, which the system can read again from the disk.
own() { awk '/^RssAnon/ { print $2 }' "/proc/$server/status"; }
here() { curl -s --noproxy '*' http://127.0.0.1:19084/ | awk '/^wire_connected_devices/ { print $2 }'; }
before=$(own)
"$BIN/wire-load" hold "$DEVICES" 600 ws://127.0.0.1:18084 > /dev/null 2>&1 & load=$!
for _ in $(seq 240); do [ "$(here)" = "$DEVICES" ] && break; sleep 0.5; done
[ "$(here)" = "$DEVICES" ] || { echo "only $(here) of $DEVICES came in"; exit 1; }
sleep 5; full=$(own)
kill "$load"; wait "$load" 2>/dev/null || true
for _ in $(seq 60); do [ "$(here)" = 0 ] && break; sleep 0.5; done
sleep 8; after=$(own)
each=$(((full - before) * 1024 / DEVICES))
echo "$DEVICES quiet phones: $each bytes each, $((full / 1024)) MB in all. When they leave, $((after / 1024)) MB are left"
[ "$each" -le "$EACH" ] || { echo "each one costs more than $EACH bytes"; exit 1; }
[ "$after" -le "$LEFT" ] || { echo "more than $((LEFT / 1024)) MB are left"; exit 1; }
