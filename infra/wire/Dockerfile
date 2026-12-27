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
EXPOSE 8080
ENTRYPOINT ["/wire-server"]
