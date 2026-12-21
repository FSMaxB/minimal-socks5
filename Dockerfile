FROM rust:1.100.1-alpine3.24@sha256:8dff9d92dbf2ec89a5f1dca2cc9f1e8fff245268023e8697a1c219c5c175f31d AS builder
RUN apk add --no-cache libc-dev
WORKDIR /usr/src/minimal-socks5
COPY . .
RUN cargo install --locked --path .

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS minimal-socks5
LABEL minimal-socks5=latest
RUN apk add --no-cache shadow
RUN useradd -u 1000 -s /usr/bin/nologin minimal-socks5
COPY --from=builder --chown=minimal-socks5 /usr/local/cargo/bin/minimal-socks5 /usr/local/bin
USER minimal-socks5
CMD ["minimal-socks5"]
