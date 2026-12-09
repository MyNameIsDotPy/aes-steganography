# syntax=docker/dockerfile:1.7
# API image: the stego-server binary on distroless (no shell, non-root).
# Build from the repository root: docker build -f server/Dockerfile .

ARG RUST_VERSION=1.99

FROM rust:${RUST_VERSION}-slim-trixie AS build
WORKDIR /src
# Manifests first, then sources: only what the server needs (.dockerignore
# keeps web/, target/ and docs out of the context).
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY server ./server
# Cache mounts keep the registry and the target directory between builds,
# so a source change only recompiles the changed crates. The binary is
# copied out because cache mounts are not part of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p stego-server \
 && cp target/release/stego-server /stego-server

FROM gcr.io/distroless/cc-debian13:nonroot AS runtime
COPY --from=build /stego-server /usr/local/bin/stego-server
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/stego-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/stego-server"]
