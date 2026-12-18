# seal: dependencies

Every direct dependency, what it is for, and where it is used. The goal is a small tree
where each crate that touches a secret or a security decision is one we chose
deliberately. `cargo deny` and `cargo audit` check the whole tree on every push and
nightly; `deny.toml` sets the allowed licenses and sources.

The shipped binary's tree has about 246 crates (`cargo tree -e normal`). Development
dependencies are listed separately.

## Cryptography and secrets

| Crate | For | Used in | Notes |
|---|---|---|---|
| `hpke` (`=0.15.1`) | Sealing and opening (RFC 9180 + PQ: X-Wing `ML-KEM-768` + `X25519`, HKDF-SHA256, AES-256-GCM) | `seal-format` | Pinned exactly: the format depends on its output. Pure Rust, builds for WebAssembly. Wipes its X-Wing private key seeds on drop |
| `aws-lc-rs` | Key wrapping (AES-256-GCM), HMAC and SHA-256 for SigV4 (toward providers) and Azure, JWT signatures, TLS's crypto provider | `seal-keys`, `seal-broker`, `seal` | One crypto library for everything but HPKE, including hybrid post-quantum TLS key exchange (`X25519MLKEM768`). Its keys are not wiped from outside |
| `rustls`, `tokio-rustls` | TLS toward providers, Postgres, a KMS and a bucket of keys, and mTLS from callers | `seal-keys`, `seal-broker`, `seal-client`, `seal` | `aws-lc-rs` provider with `prefer-post-quantum` (`X25519MLKEM768` preferred on TLS 1.3) |
| `webpki-roots` | The public roots providers and a KMS are verified against | `seal-broker`, `seal-keys` | Mozilla's set, compiled in; operators add more |
| `russh` | The SSH client: key exchange, the transport's encryption, checking the server's host key, the login, and channels | `seal-broker` | `aws-lc-rs` for its crypto and no compression. Brings `ssh-key`, at a release candidate (`0.7.0-rc`), for reading and writing keys. Its `rsa` feature is on only so that it can check an RSA host key's signature, which uses the public key alone: seal signs with a user's key itself, with `aws-lc-rs`, and never hands russh a private key. The `rsa` crate's signing is not constant-time (RUSTSEC-2023-0071) and is not used. Under it, `russh-util` depends on `chrono` only for wasm32, which `seal-broker` is never built for: that one advisory is ignored in `deny.toml` |
| `rustls-webpki` | The public key of an FTPS server's certificate, to compare with a rule's pins | `seal-broker` | Already in the tree under `rustls`, which verifies every certificate with it; only its parsing is used here |
| `crypto-bigint` | d mod (p − 1) and d mod (q − 1) for an RSA key in OpenSSH's format, which leaves them out and `aws-lc-rs` needs them | `seal-broker` | RustCrypto, constant-time, and already in the tree under `russh` |
| `sha2` | The digest an intake policy names a policy by | `seal-format` | RustCrypto, and already there under `hpke`. Not `aws-lc-rs`, which `seal-format` does not have: it builds for WebAssembly |
| `zeroize` | Wiping buffers that hold secrets | all but `seal-proto` | |
| `getrandom` | Randomness for sealing, in the WASM build too | `seal-format` | |

### Only with the `aws-kms` feature

Off by default in a build, and then none of these is linked. The published container
image is built with it. With it the binary's tree has about 50 more crates.

| Crate | For | Notes |
|---|---|---|
| `aws-sdk-kms` | `Encrypt` and `Decrypt` with the wrapping key in AWS KMS | Sees each private key it wraps or unwraps, in buffers it does not wipe |
| `aws-config` | Finding seal's AWS credentials: the environment, the shared files, a web identity token, the container endpoint, instance metadata. Brings `aws-sdk-sts`, and `aws-sdk-sso` and `aws-sdk-ssooidc` for profiles that sign in with SSO | Its logging is off by default, since it logs whole responses |
| `aws-credential-types` | Handing the SDK the credentials seal reads from its own file | |
| `aws-smithy-http-client` | The SDK's HTTP client, on the `hyper` and `rustls` seal already has | `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768`) |
| `webpki-root-certs` | The public roots as certificates, the form that client takes | The same Mozilla set as `webpki-roots`. The host's certificate store is not used |

## Formats and parsing

| Crate | For | Used in |
|---|---|---|
| `serde`, `serde_json` | Envelopes, policies, configuration and JSON bodies; `raw_value` in the broker keeps what seal does not change in a body as it was written. Not `arbitrary_precision`, which Cargo would turn on for every crate an application that embeds seal builds | all |
| `base64` | Envelope fields, keys, basic auth, Shared Key | `seal-format`, `seal-keys`, `seal-broker` |
| `url` | Parsing URLs, which seal refuses if parsing would rewrite them | `seal-format`, `seal-keys`, `seal-broker` |
| `icu_normalizer`, `icu_properties` | RFC 4013 SASLprep (NFKC + Bidi) for Postgres SCRAM logins (already in the tree under `url`) | `seal-broker` |
| `percent-encoding`, `form_urlencoded` | Query, form and SigV4 encoding | `seal-keys`, `seal-broker` |
| `quick-xml` | Sealing XML response fields (STS), and reading a bucket's listings | `seal-keys`, `seal-broker` |
| `toml` | Configuration | `seal` |

## Networking and the runtime

| Crate | For | Used in |
|---|---|---|
| `tokio` | The runtime | all but `seal-format` and `seal-proto` |
| `hyper`, `hyper-util`, `http`, `http-body`, `http-body-util`, `bytes` | HTTP toward providers, a KMS and a bucket of keys, and the metrics endpoint | `seal-keys`, `seal-broker`, `seal-client`, `seal` |
| `hickory-resolver` | DNS, so seal sees every address it will connect to and checks each one | `seal-broker` |
| `tonic`, `tonic-prost`, `prost`, `tower` | The gRPC service and client | `seal-proto`, `seal-client`, `seal` |
| `futures-util` | Streams of request and response bodies | `seal-client`, `seal` |
| `async-trait` | Async methods on traits used as objects (`Keys`, `Resolve`, `Connect`, `SealClient`) | `seal-keys`, `seal-broker`, `seal-client` |

## The binary

| Crate | For |
|---|---|
| `nix` | Peer credentials on Unix sockets, and hardening: `PR_SET_DUMPABLE`, `RLIMIT_CORE`, `mlockall`, refusing root |
| `tracing`, `log` | Logs, which never include a secret (checked by the canary scan). `seal-keys` uses `tracing` too, to say why a KMS refused. Both `tracing` and `log` (already under `russh`) are formatted directly to stderr in `seal::log` without `tracing-subscriber` |

## Optional

| Crate | Behind | For |
|---|---|---|
| `wasm-bindgen` | `seal-format`'s `wasm` feature | Sealing in a browser |
| `tokio-postgres` | `seal-client`'s `postgres` feature | `cancel_pg`, which takes a `tokio-postgres` cancel token |

## Build and development only

| Crate | For |
|---|---|
| `protox`, `tonic-prost-build` | Compiling the protocol without `protoc` |
| `proptest` | Property tests |
| `rcgen` | Test certificates |
| `tempfile` | Test directories |
| `trybuild` | Compile-fail tests: opening code is absent from the sealing build |
| `aws-sigv4`, `aws-credential-types` | Cross-checking seal's SigV4 against the AWS SDK's |
| `tokio-postgres` | The client in Postgres tests |
| `russh-sftp` | The SFTP client in SSH tests, over the stream `connect_ssh` returns |
| `russh`, in `seal-testkit` | The SSH server in tests |
| `futures-core` | Test bodies |
| `libfuzzer-sys` | Fuzz targets, in their own workspace |

## Left out on purpose

- **`jsonwebtoken`:** `aws-lc-rs` signs all three algorithms directly, keeping the signing
  code small and under our control.
- **`aws-sigv4` at run time, and an Azure SDK:** seal signs itself, so it controls
  exactly what is signed and refused.
- **The AWS and OVHcloud SDKs:** a KMS wrapper is two JSON requests, sent with the HTTP
  and TLS stacks seal already has.
- **`testcontainers`:** a helper runs the `docker` command instead.
- **`aes-gcm`:** `aws-lc-rs` already provides it for key wrapping.
- **`ring`:** replaced by `aws-lc-rs` so TLS negotiates hybrid post-quantum key exchange
  (`X25519MLKEM768`) without linking two C/assembly crypto libraries.
- **`clap`, `metrics`, `metrics-exporter-prometheus`, `tracing-subscriber`, `x509-parser`,
  `postgres-protocol`:** replaced with small, audited in-tree implementations (`seal::log`,
  `seal::metrics`, `seal::callers` DER reader, `seal_broker::pg::scram`, and direct CLI
  parsing), cutting ~65 crates and wiping SCRAM-SHA-256(-PLUS) intermediate keys on drop.
- **OpenSSL:** none anywhere in the tree.
