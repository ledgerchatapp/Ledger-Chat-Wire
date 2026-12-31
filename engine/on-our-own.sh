#!/usr/bin/env bash
# Can this be built if everybody else goes away? It looks for anything of XMTP and for crates that do not come from crates.io
# with their hash; then it keeps a copy of all the crates, cuts the network, and builds and tries the engine and the server.
#
#   ./on-our-own.sh          all of it
#   ./on-our-own.sh look     only looks, without building
#   VENDOR=/some/folder ./on-our-own.sh    leaves the copy of the crates there, to keep it
set -euo pipefail
cd "$(dirname "$0")"
bad=0
# Names in comments and in the test of a token of the old network are not dependencies.
if grep -niE '^name = ".*xmtp' Cargo.lock; then echo "a crate of XMTP" >&2; bad=1; fi
if grep -rniE '(https?|wss?|grpcs?)://[a-z0-9.-]*xmtp|xmtp\.(network|org|com)' --include='*.rs' --include='*.toml' --include='*.mjs' --include='*.js' --include='*.sh' \
  --exclude="$(basename "$0")" crates browser spike ../infra ../scripts; then echo "an address of XMTP" >&2; bad=1; fi
if grep '^source = ' Cargo.lock | grep -v '"registry+https://github.com/rust-lang/crates.io-index"'; then echo "a crate that is not from crates.io" >&2; bad=1; fi
# Each crate with a source has the hash of what it is.
[ "$(grep -c '^source = ' Cargo.lock)" = "$(grep -c '^checksum = ' Cargo.lock)" ] || { echo "a crate without its hash" >&2; bad=1; }
[ $bad = 0 ] || exit 1
echo "nothing of XMTP, and $(grep -c '^checksum = ' Cargo.lock) crates, all from crates.io with their hash"
[ "${1:-}" != look ] || exit 0

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
copy=${VENDOR:-$work/vendor}
cargo vendor --locked --versioned-dirs "$copy" > "$work/config.toml" 2> /dev/null
echo "a copy of the crates: $(du -sh "$copy" | cut -f1)"
# A new home for cargo, so that nothing that was downloaded before is of any help.
mkdir -p "$work/home" && cp "$work/config.toml" "$work/home/config.toml"
export CARGO_HOME="$work/home" CARGO_TARGET_DIR="$work/target" CARGO_NET_OFFLINE=true
toolchain=$(rustc --print sysroot)
cut=(unshare --map-root-user --net)
"${cut[@]}" true 2> /dev/null || { echo "this computer does not let us cut the network (unshare)" >&2; exit 1; }
if "${cut[@]}" bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2> /dev/null; then echo "the network is not cut" >&2; exit 1; fi
"${cut[@]}" env PATH="$toolchain/bin:$PATH" cargo build --release --frozen -p wire-server --features server
"${cut[@]}" env PATH="$toolchain/bin:$PATH" cargo test --release --frozen -q -p wire-types -p wire-policy -p wire-log -p wire-sim
echo "built and tried with the network cut"
