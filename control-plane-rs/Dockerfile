FROM rust:1.88-alpine AS builder
RUN apk add --no-cache musl-dev gcc

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY migrations ./migrations
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && adduser -D -u 1000 soar \
    && mkdir -p /data \
    && chown soar:soar /data
COPY --from=builder /build/target/release/str8-control-plane /usr/local/bin/str8-control-plane

USER soar
WORKDIR /data
ENV STR8_CP_BIND=0.0.0.0:8085
ENV STR8_CP_DATABASE_URL=sqlite:///data/control-plane.db
EXPOSE 8085

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD sh -c 'port="${STR8_CP_BIND##*:}"; wget -qO- "http://127.0.0.1:${port:-8085}/healthz" >/dev/null || exit 1'

ENTRYPOINT ["/usr/local/bin/str8-control-plane"]
