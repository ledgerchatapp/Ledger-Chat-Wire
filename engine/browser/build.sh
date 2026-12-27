#!/usr/bin/env bash
# The engine for browsers, with its laboratory, in browser/pkg.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTFLAGS='--cfg getrandom_backend="wasm_js"'
cargo rustc --release --locked -p wire-wasm --features lab --target wasm32-unknown-unknown --crate-type cdylib -- \
  -C opt-level=s -C panic=abort -C strip=symbols
wasm-bindgen --target web --out-dir browser/pkg target/wasm32-unknown-unknown/release/wire_wasm.wasm
ls -l browser/pkg
