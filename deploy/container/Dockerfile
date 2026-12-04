# seal as a container, for a separate machine or a sidecar. See docs/operations.md.
# CI publishes it as ghcr.io/runtarahq/seal, for amd64 and arm64. To build it yourself:
#
#   docker build -f deploy/container/Dockerfile -t seal .
#   docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges \
#     --stop-timeout=45 \
#     --memory=2g --ulimit memlock=2147483648 \
#     -v /etc/seal:/etc/seal:ro -v seal-keys:/var/lib/seal/keys -p 7443:7443 seal

# Alpine's own target is musl, so the binary links statically with no cross-compiler.
# The C compiler is for `aws-lc-sys`, the one dependency that is not Rust.
# Named by digest, so that the compiler that builds seal is the one this file was
# written against: a tag can be pushed again. The digest is of the index for every
# architecture, from `docker buildx imagetools inspect rust:1.99.1-alpine`.
FROM rust:1.99.1-alpine@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383 AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY . .
# The optional parts of seal that the image has. For an image without the AWS SDK,
# `--build-arg FEATURES=`.
ARG FEATURES="aws-kms"
RUN cargo build --release --locked --package seal --features "$FEATURES" \
    && install -D -m 0755 target/release/seal /out/seal

# Nothing but the binary: no libc, no shell and no package manager. TLS roots are
# compiled in, and the runtime supplies /etc/resolv.conf.
FROM scratch
# Ties the published package to its repository.
LABEL org.opencontainers.image.source="https://github.com/runtarahq/seal" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/seal /usr/local/bin/seal
# Not root, which seal refuses to run as. The same id as distroless's `nonroot`.
USER 65532:65532
EXPOSE 7443
ENTRYPOINT ["/usr/local/bin/seal"]
CMD ["serve", "--config", "/etc/seal/seal.toml"]
