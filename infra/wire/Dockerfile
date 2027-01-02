# The message server (engine/crates/wire-server). From the root of the repository, as Railway does:
#   docker build -f infra/wire/Dockerfile -t wire-server .
# Or from engine/, as Ledger-Chat does (scripts/wire/deploy.mjs and selfhost/ledgerchat). Both give the same program.
# The images go by version and not yet by digest: pin both before anybody depends on this.
FROM rust:1.97.1-bookworm AS build
COPY . /src
# Always in the same place, because its path stays in the program.
RUN if [ -d /src/engine ]; then mv /src/engine /engine; else mv /src /engine; fi
WORKDIR /engine
RUN cargo build --release --locked -p wire-server --features server

# Nothing but the program and the C library: no shell, and it does not run as root. What is no longer used goes back to the machine by
# itself: the program brings its own way of asking for memory (engine/.cargo/config.toml).
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /engine/target/release/wire-server /wire-server
EXPOSE 8080
ENTRYPOINT ["/wire-server"]
