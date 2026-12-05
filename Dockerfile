FROM rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS builder
RUN apk add --no-cache libc-dev
WORKDIR /usr/src/minimal-socks5
COPY . .
RUN cargo install --locked --path .

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS minimal-socks5
LABEL minimal-socks5=latest
RUN apk add --no-cache shadow
RUN useradd -u 1000 -s /usr/bin/nologin minimal-socks5
COPY --from=builder --chown=minimal-socks5 /usr/local/cargo/bin/minimal-socks5 /usr/local/bin
USER minimal-socks5
CMD ["minimal-socks5"]
