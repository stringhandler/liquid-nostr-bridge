# Build
FROM rust:1.92-slim-bookworm AS builder

# cmake, clang and perl are needed by the TLS stack that the Electrum client pulls in;
# rusqlite is built from bundled sources and needs a C toolchain.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates clang cmake perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p lrp-relay

# Run
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /data lrp

COPY --from=builder /src/target/release/lrp-relay /usr/local/bin/lrp-relay

USER lrp
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

ENV LRP_DATA_DIR=/data \
    LRP_LISTEN=0.0.0.0:8080 \
    RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/lrp-relay"]
