FROM rust:1.88-bookworm AS builder

RUN rustup toolchain install nightly-2025-05-09 --profile minimal
WORKDIR /src
COPY . .
RUN cargo +nightly-2025-05-09 build --locked --release --package nexus-node

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 nexus \
    && install -d -o nexus -g nexus /data
COPY --from=builder /src/target/release/nexus-node /usr/local/bin/nexus-node

USER nexus
WORKDIR /home/nexus
EXPOSE 8080
ENTRYPOINT ["nexus-node"]
