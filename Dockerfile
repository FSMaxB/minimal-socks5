FROM rust:1.100.1-alpine3.24@sha256:8dff9d92dbf2ec89a5f1dca2cc9f1e8fff245268023e8697a1c219c5c175f31d AS builder
RUN apk add --no-cache libc-dev
WORKDIR /usr/src/minimal-socks5
COPY . .
RUN cargo install --locked --path .

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS minimal-socks5
LABEL minimal-socks5=latest
RUN apk add --no-cache shadow
RUN useradd -u 1000 -s /usr/bin/nologin minimal-socks5
COPY --from=builder --chown=minimal-socks5 /usr/local/cargo/bin/minimal-socks5 /usr/local/bin
USER minimal-socks5
CMD ["minimal-socks5"]
