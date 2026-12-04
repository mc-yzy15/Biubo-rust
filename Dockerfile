# NOTE: no --platform=$BUILDPLATFORM here. With buildx multi-arch builds the
# builder must run in the TARGET platform (via QEMU) so the runtime stage
# receives a matching binary; pinning the builder to the host platform shipped
# amd64 binaries inside arm64 images.
FROM rust:1-slim AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    echo "fn main() {}" > src/main.rs && \
    cargo build --release && \
    rm -rf src

COPY . .

RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl wget && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r biubo && \
    useradd -r -g biubo -d /app -s /sbin/nologin biubo

WORKDIR /app

COPY --from=builder /app/target/release/biubo-waf .
COPY page/ ./page/
COPY templates/ ./templates/

RUN chown -R biubo:biubo /app

USER biubo

EXPOSE 8080

ENV RUST_LOG=info
ENV WAF_PORT=80

LABEL org.opencontainers.image.source="https://github.com/mc-yzy15/Biubo-rust" \
    org.opencontainers.image.description="A Web Application Firewall that Thinks, Remembers, and Visualizes" \
    org.opencontainers.image.licenses="AGPL-3.0"

ENTRYPOINT ["./biubo-waf"]
