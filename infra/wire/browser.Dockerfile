# The message engine for browsers, as the app serves it. From the root of the repository:
#   docker build -f infra/wire/browser.Dockerfile --output engine-for-browsers .
#   sha256sum engine-for-browsers/*
# Two computers give the same bytes, and they are the ones of the image of Ledger-Chat, whose stage "wire-engine-on" does these same steps and
# is held against this one in each of its changes. Outside of this image they are others: SQLite is in C, and each clang writes it its own way.
FROM rust:1.97.1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version 0.2.131 --locked
COPY . /src
RUN clang --version | head -1 && /src/scripts/wire/engine.sh /out

FROM scratch
COPY --from=build /out /
