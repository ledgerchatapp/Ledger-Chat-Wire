# The message server (engine/crates/wire-server). From the root of the repository:
#   docker build -f infra/wire/Dockerfile -t wire-server engine
# The images go by version and not yet by digest: pin both before anybody depends on this.
FROM rust:1.97.1-bookworm AS build
WORKDIR /engine
COPY . .
RUN cargo build --release --locked -p wire-server --features server

# Nothing but the program and the C library: no shell, and it does not run as root.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /engine/target/release/wire-server /wire-server
# What is large goes back to the machine as soon as it is not needed. By default the C library keeps it, once for each thread: whoever
# asked for a lot and took nothing left 70 MB behind, and now 12. The same in engine/attack-the-server.sh.
ENV MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=131072
EXPOSE 8080
ENTRYPOINT ["/wire-server"]
