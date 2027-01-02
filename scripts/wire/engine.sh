#!/usr/bin/env bash
# Builds the message engine for browsers from engine/, into the folder that is given. Run as infra/wire/browser.Dockerfile does, it gives the
# bytes that the app serves. With another clang it works just as well, and gives others.
set -euo pipefail
out="$(mkdir -p "$1" && cd "$1" && pwd)"
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root/engine"
# The folders of this computer do not go in the program.
home="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--cfg getrandom_backend=\"wasm_js\" --remap-path-prefix=$home=/cargo --remap-path-prefix=$root=/src"
cargo rustc --release --locked -p wire-wasm --target wasm32-unknown-unknown --crate-type cdylib -- \
  -C opt-level=s -C panic=abort -C strip=symbols
wasm-bindgen --target web --no-typescript --out-dir "$out" target/wasm32-unknown-unknown/release/wire_wasm.wasm
