# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kitsunedns && \
    cp target/release/kitsunedns /kitsunedns

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /kitsunedns /usr/local/bin/kitsunedns
COPY config /etc/kitsunedns
# The default config listens on 2053 so the image can run as non-root:
#   docker run -p 53:2053/udp -p 53:2053/tcp ghcr.io/<owner>/kitsunedns
EXPOSE 2053/udp 2053/tcp
USER nonroot
ENTRYPOINT ["/usr/local/bin/kitsunedns", "--config", "/etc/kitsunedns/kitsunedns.toml"]
