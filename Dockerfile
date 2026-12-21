# Khaquon multi-stage hardened container image (non-root, read-only rootfs compatible).
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --workspace --exclude caplane-bench

FROM debian:bookworm-slim AS runtime
RUN groupadd --system --gid 10001 khaquon \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin khaquon
COPY --from=builder /src/target/release/khaquon /usr/local/bin/khaquon
COPY --from=builder /src/target/release/caplane-proxy /usr/local/bin/caplane-proxy
COPY --from=builder /src/target/release/caplane-scan /usr/local/bin/caplane-scan
COPY --from=builder /src/target/release/caplane-verify /usr/local/bin/caplane-verify
USER 10001:10001
EXPOSE 8484
ENTRYPOINT ["/usr/local/bin/khaquon"]
CMD ["serve", "--bind", "127.0.0.1:8484"]
