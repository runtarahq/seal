# Changelog

All notable changes to seal are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Security fixes are also announced as
GitHub Security Advisories.

## [0.6.2]

### Added

- Google Cloud KMS key wrapping (`keys.wrap.gcp_kms`), calling Cloud KMS REST v1
  `:encrypt` and `:decrypt` with no additional crate dependencies. Supports GCE / GKE
  Workload Identity metadata server authentication by default, a private service
  account JSON key file (`credentials_file`), or a private OAuth 2.0 access token file
  (`token_file`, for impersonated tokens when static service account keys are disabled).
  Binds wrapped keys to keyset and kid via `additionalAuthenticatedData` and records
  KMS metrics under `kms="gcp"`. See [`docs/operations.md`](docs/operations.md#wrapping-with-a-kms).

## [0.6.1]

### Added

- Debian (`.deb`) packaging for Ubuntu 26.04 LTS (`amd64` and `arm64`), built by
  `scripts/package-deb.sh` from `deploy/deb/` and `deploy/systemd/seal.service`,
  verified under systemd and the service test suite in CI, and published with build
  provenance attestations on tagged releases and the rolling `dev` pre-release.

### Fixed

- `deploy/systemd/seal.service` now allows `prlimit64` and `setrlimit` alongside
  `mlock` and `mlockall` under `SystemCallFilter=~@privileged @resources`, so
  `seal`'s startup `RLIMIT_CORE=0` hardening succeeds under systemd.

## [0.6.0]

### Added

- The `encrypt` injection: seal builds a plaintext from the secret and values the caller
  sends (`{}` once for the secret, `{body:<pointer>}` for a scalar from the request's JSON
  body), encrypts it with RSAES-OAEP (SHA-256, MGF1-SHA-256) to a key the policy vouches
  for, and writes the base64 ciphertext, and optionally a key id, into the body. The
  recipient is either a `certificate` the caller sends, which must chain to one of the
  policy's anchors and carry the subject attributes and key usage it names, or a `pinned`
  key whose DER `SubjectPublicKeyInfo` hashes to one of its pins. The certificate is
  verified before the secret is opened, the caller never chooses the key, and the
  plaintext is bounded so its length is not told. Audit records gain `encrypt_scheme` and
  `key_id`. See [`docs/policy.md`](docs/policy.md#encrypt). The sealed-value format is
  unchanged (`"v": 2`). One consequence: an older seal refuses a value sealed under an
  `encrypt` policy when it opens it, not when it seals it, so rolling back after sealing
  such values makes them unusable until they are resealed.
- The builders `encrypt_certificate` and `encrypt_pinned`, and `seal-testkit`'s
  `KeyKind` (`Rsa`), `TestPki::intermediate`, `TestPki::certificate` and `pki::parameters`,
  so a test can make the chained, RSA, key-usage-bearing certificates an encryption needs.

## [0.5.0]

### Added

- FTPS in the policy format: a destination with `scheme: "ftps"`, its `user`,
  `implicit_tls` for TLS from the start of the connection, and `tls`, which always
  verifies the server: against the configured roots, a CA of its own, or `pin`, the
  SHA-256 of the certificate's public key as curl's `--pinnedpubkey` writes it, for a
  self-signed certificate. The injection `ftp_password`, the limit
  `ftps_max_session_s`, and the builder `ftp_password`. See
  [`docs/policy.md`](docs/policy.md#ftps).
- FTPS sessions in `seal-broker`: `Broker::open_ftp_session` does one operation on an
  FTPS server, `FtpSession::run`: a listing (`MLSD` where the server offers it, else
  `LIST`), a download, an upload, a delete, a rename, or making or removing a
  directory. seal logs in with the sealed password only once the server's certificate
  is verified, protects every data connection (`PROT P`), resumes the control
  connection's TLS session on each, as vsftpd and ProFTPD require, and opens them to
  the address it already checked, whatever a `PASV` reply names. A path, user or
  password that holds a line end is refused before seal connects. A transfer is
  audited when it begins and when it ends, with the server's reply code in `status`;
  audit records have `to`, a rename's new path. The limit `limits.ftps_max_session`
  (8 hours by default), and the error codes `FTP_AUTH_FAILED` and `FTP_REFUSED`, whose
  detail has the server's reply code but never its text.
- `rpc Ftp` in `seal.v1` and `SealClient::ftp`, which does one FTPS operation: a listing
  or a change comes back when it is done, a download or an upload as an `FtpTransfer`,
  a stream and a `done` future, as soon as the server has taken it. An upload ends with
  an explicit `end` message; a stream that ends without one, or an `FtpStream` dropped
  without being shut down, abandons the upload, which the server then does not take as
  complete. It needs the `connect` operation. See [`docs/ftps.md`](docs/ftps.md).
- FTPS tested against vsftpd 3.0.5, ProFTPD 1.3.8 and Pure-FTPd 1.0.52 in containers,
  in all three modes, over explicit and implicit TLS and TLS 1.3 and 1.2; CI's
  container job runs them.

### Changed

- **Values in use may be refused:** every value presented for an SSH or Postgres
  session, a sealed companion such as the user included, must now name the same server
  checks as the value that logs in: for SSH the same `host_keys`, in the same order; for
  Postgres the same `tls`. Before, only the key's or password's rule was read, so a
  value sealed by anyone could weaken how the server was checked for a companion sealed
  with stricter checks. A value sealed with 0.4.0 whose companion's rule differs is
  refused with `POLICY_DENIED` ("rules disagree on SSH host keys", "rules disagree on
  TLS"); seal the companion again with the same destination as the key or password.
  FTPS sessions are held to the same rule for `tls` and `implicit_tls`.
- Trimmed the shipped dependency tree by 65 crates (`311` → `246`, `354` → `295` with
  `aws-kms`, `98` → `85` for `seal-sealer`) by replacing `clap`, `metrics`,
  `metrics-exporter-prometheus`, `postgres-protocol`, `tracing-subscriber` and
  `x509-parser` with small `#![forbid(unsafe_code)]` in-tree implementations. Postgres
  SCRAM-SHA-256(-PLUS) (with full RFC 4013 SASLprep) and MD5 intermediate secret state
  are now wiped on drop, and SCRAM iteration counts are capped at 100,000.
- Updated `serde`, `serde_json` and `p521` past security advisories.

### Fixed

- OVHcloud KMS: pass the SHA-256 of the key's associated data as the encryption context,
  matching what the OVHcloud KMS API accepts (also released in 0.3.2).

## [0.4.0]

### Added

- SSH in the policy format: a destination with `scheme: "ssh"`, its `user`, and the
  `host_keys` the server must prove it holds, pinned as in `known_hosts`; the
  injections `ssh_key` and `ssh_password`; the limit `ssh_max_session_s`; and the
  builders `ssh_key` and `ssh_password`. See [`docs/policy.md`](docs/policy.md#ssh).
- SSH sessions in `seal-broker`: `Broker::open_ssh_session` logs in to the server with
  a sealed key or password, once the server has proved it holds a pinned host key,
  opens the `sftp` subsystem, and relays the caller's bytes to it, with an idle timeout
  and `limits.ssh_max_session` (8 hours by default). seal signs with the key itself,
  with `aws-lc-rs`. A session is audited when it begins and when it ends. New error codes
  `SSH_HOST_KEY` and `SSH_AUTH_FAILED`.
- `rpc ConnectSsh` in `seal.v1` and `SealClient::connect_ssh`, which returns the SFTP
  channel as a stream for an SFTP client such as `russh-sftp`'s, once seal has checked
  the host key and logged in: a refusal is an error with its code, not a stream that
  closes. It needs the `connect` operation. See [`docs/ssh.md`](docs/ssh.md).
- SSH commands: `SealClient::ssh_exec` runs one command and returns its input and
  output, its error output, and its exit status or signal. What the user may run is
  for the server's configuration, such as `ForceCommand` or `command="…"` in
  `authorized_keys`, not for seal, and a policy does not list commands. A command is
  held to the server answering keepalives rather than to the idle timeout, and to
  `ssh_max_session`; one the application drops is sent `TERM`. In `seal.v1`,
  `SSH_CHANNEL_EXEC` and `command` in `ConnectSshHead`, and `ConnectSsh` replies with
  `ConnectSshOut`, which adds `stderr` and `exit`.
- Audit records have `command`, `exit_status` and `exit_signal`, for SSH commands, and
  are empty otherwise.

### Changed

- **Breaking (envelope format):** Sealed values now use envelope `v: 2` with hybrid
  post-quantum HPKE (`X-Wing`: `ML-KEM-768` + `X25519`, KEM ID `0x647a`, `HKDF-SHA256`,
  `AES-256-GCM`, `info` `seal/v2`, AAD prefix `seal/v2/aad`). Public keys are 1216 bytes,
  encapsulated keys (`enc`) are 1120 bytes, and private key seeds remain 32 bytes. `v: 1`
  envelopes are no longer accepted.
- Switched TLS (`rustls`, `tokio-rustls`, `aws-smithy-http-client`), SSH (`russh`), and
  general cryptographic operations from `ring` to `aws-lc-rs` with `prefer-post-quantum`,
  enabling hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`) by default across
  mTLS, providers, Postgres, S3 and KMS connections.
- `"allow_replication": false` is refused on a destination that is not Postgres, as
  `true` was. It used to be accepted and dropped. Values already sealed are not
  affected: a sealed policy has always been written in its canonical form, which leaves
  the option out.

## [0.3.1]

### Changed

- `seal-wasm.tar.gz` is an npm package, `seal-wasm`, so an application installs it by
  the URL of the release's file. `seal-wasm/web` is the module for a page to load, with
  `seal-wasm/web/seal_format_bg.wasm` beside it, and `seal-wasm` the one for a bundler.
  The files in the archive are where they were.

## [0.3.0]

### Added

- An application can take in a secret without ever holding it. It derives the policies
  of a record's secret fields first and hands whoever enters them an offer; they seal
  the secrets as one object under an intake policy, which allows nothing and names each
  field's policy by its digest; and `admit` seals each field as a stored value under the
  policy named for it, and under no other. An application compromised after a secret
  was sealed therefore cannot choose where it goes. See
  [`docs/integrating.md`](docs/integrating.md#taking-in-a-secret-without-holding-it),
  [`docs/policy.md`](docs/policy.md#intake) and
  [`docs/protocol.md`](docs/protocol.md#admit).
- `rpc Admit` in `seal.v1`, `SealClient::admit`, and an `admit` operation a caller may
  list. A caller that lists no operations may admit, as it may do everything else.
- Error codes `INTAKE_STALE`, for an envelope past its time or a policy that is no
  longer the one it names, and `INTAKE_INVALID`, for an envelope whose secret is not
  what an intake holds.
- `seal-sealer`, a program that seals a secret under an offer outside a browser, and
  has no code that could open one. See
  [`docs/operations.md`](docs/operations.md#sealing-from-a-terminal).
- A release now has, besides the image, the WebAssembly sealer as `seal-wasm.tar.gz` and
  `seal-sealer` as static binaries for Linux on amd64 and arm64, each with a signed
  statement of where it was built.
- `limits.max_intake_lifetime`, how far ahead an intake envelope's time may be: `15m`
  by default.
- An `admit` audit record has `policies`, the digest of the policy each field was to be
  sealed under. Every audit record now has the field, empty for other calls.

### Changed

- `PublicKeys` answers a caller that may use the keyset, not only an `admin` one: an
  application needs the public key to have a secret sealed to it.
- `seal reseal` fails on a line that would open an intake envelope, or give a value an
  intake as its policy.
- A 0.2.0 seal refuses an intake envelope with `OPEN_FAILED`, and the 0.2.0 WASM module
  refuses to seal under an intake policy: upgrade seal and the module an application
  serves before making offers. Values sealed before open as before.

## [0.2.0]

### Added

- A caller may list the `operations` it is allowed, any of `send`, `connect`, `verify`
  and `presign`, so that an application that only checks webhooks cannot send a request
  with a value it is handed. Absent means all four, as before. A call that is not listed
  is refused with `CALLER_DENIED` and recorded. See
  [`docs/operations.md`](docs/operations.md#callers).

## [0.1.0]

The first release.

### Sealed values

- A secret is sealed to a keyset's public key with HPKE (RFC 9180: X25519, HKDF-SHA256,
  AES-256-GCM). The associated data binds it to its keyset, key, item and field, and the
  policy travels inside the ciphertext. See [`docs/format.md`](docs/format.md).
- Sealing needs only the public key: `seal-format` without its `open` feature, and a
  WASM build for sealing in a browser.
- Published test vectors in [`vectors/`](vectors).

### Using credentials over HTTP

- Policies name the destinations and paths a value may be used for. What a request does
  there is for the credential's own permissions at the provider, which seal does not
  stand in for. The matcher
  treats every policy as untrusted, and checks every address it connects to. See
  [`docs/policy.md`](docs/policy.md).
- A rule's host may be a pattern, `*.` and a domain, for a provider whose API is on
  regional or per-tenant hosts. It matches the names under that domain on a label
  boundary. See [`docs/policy.md`](docs/policy.md#host-patterns).
- A value may go with one injected into the path where its own rule allows that prefix
  with `allow_injected_path`, as Telegram's `setWebhook` needs for the bot token and the
  webhook's secret.
- Injection into a header, basic auth, the query, the path, a form field or a JSON
  field; companion values; shared values, such as a platform-wide OAuth app's client secret.
- A response that repeats a credential seal sent, in a header or in its body, does not
  reach the caller with it.
- Response sealing: declared fields in JSON, form and XML responses come back sealed.
  A policy may name claims of a sealed JWT to return in plaintext, such as its expiry.
- A JSON body or response keeps everything seal does not change as it was written, digit
  for digit. seal does not turn on `serde_json`'s `arbitrary_precision` to do so, which
  would change how an application that embeds seal reads and writes every number.
- OAuth: authorization code with PKCE, refresh, client credentials, resource owner
  password, the JWT bearer grant, and revocation. Callbacks land on the application.
  See [`docs/oauth.md`](docs/oauth.md).
- Signing: AWS Signature Version 4, Azure Storage Shared Key, JWT assertions (RS256,
  PS256, ES256), and client certificates toward providers. See
  [`docs/signing.md`](docs/signing.md).
- A SigV4 rule may let the caller name the region and the service with each request, in
  plain fields the rule lists, for one credential used across services. A fixed region
  and service are written as before.
- A SigV4 caller may set any `X-Amz-*` header but those that say how seal signs, and a
  Shared Key caller any `x-ms-*` header but the date: ACLs, copy sources, `X-Amz-Target`
  and the rest are for the credential's own permissions to allow.
- Presigned S3 URLs and Blob shared access signatures, for a rule that sets
  `allow_presign`: off by default, within the lifetime the rule gives, and audited. This
  is the one credential seal hands back to a caller.

### Checking webhooks

- `verify`: a signing secret sealed with a `verify` policy checks a message's HMAC
  (SHA-1, SHA-256 or SHA-512) and can be sent nowhere. seal answers yes or no and never
  returns a code. See [`docs/policy.md`](docs/policy.md#verification).
- `"verify": "equals"`, for a provider that sends back a token with each webhook instead
  of signing it, such as Telegram's `secret_token`: seal says whether a presented token
  is the sealed one.

### Postgres

- Sessions through seal: seal logs in with a sealed password, using SCRAM-SHA-256-PLUS
  with channel binding over TLS, then relays the session, including `COPY` and
  replication. MD5 and cleartext only where the policy allows them, and a policy may
  require channel binding. A server that never asks for the password is not logged in
  to. Tested against Postgres 14 to 18. See [`docs/postgres.md`](docs/postgres.md).
- A Postgres rule may set `tls` to `"unverified"` (TLS with any certificate, as
  `sslmode=require`) or `"plaintext"` (no TLS, as `sslmode=disable`, and only where the
  operator sets `honour_plaintext_postgres_rules`), for a server that cannot be
  verified. The login is then SCRAM only, so the password is never sent.

### The service and the client

- Three modes behind one client interface: in-process, a Unix socket on the same host,
  and mutual TLS from another machine, where a caller is a certificate's subject or one
  of its subject alternative names. See [`docs/operations.md`](docs/operations.md).
- `seal-client` for applications, with `connect_pg` and `cancel_pg` behind its
  `postgres` feature.
- Key management: keysets, rotation, wrapped keys kept in a directory, and
  administrative calls for callers marked `admin`.
- Destroying a keyset when a tenant leaves: `seal destroy-keyset`, or the `DestroyKeyset`
  call for a caller marked `destroy_keysets` that may use the keyset. `admin` does not
  allow it. See [`docs/operations.md`](docs/operations.md#destroying-a-keyset).
- `seal reseal` moves stored values to a keyset's current key, and with
  `--rewrite-policies` gives them new policies, so that a change of destination does not
  mean entering every secret again. Only whoever runs seal can do this.
- The wrapped keys can be in a bucket of an S3-compatible object store,
  `keys.source = { s3 = { … } }`, which several instances on separate machines share.
  See [`docs/operations.md`](docs/operations.md#keys-in-a-bucket).
- `seal rewrap` replaces the wrapping key while seal runs: the new one is `keys.wrap`,
  the old one stays in `keys.unwrap_also`, and every key is wrapped again in place.
- The wrapping key can stay in a KMS. OVHcloud KMS: `keys.wrap = { ovh_kms = { … } }`,
  with an access certificate or a personal access token. AWS KMS:
  `keys.wrap = { aws_kms = { … } }`, in a seal built with the `aws-kms` feature, which
  links the AWS SDK: with a credentials file, or with what the SDK finds, such as the
  role of the EC2 instance, ECS task or EKS pod seal runs in. `seal rewrap`
  moves existing keys to either. See [`docs/operations.md`](docs/operations.md#wrapping-with-a-kms).
- Audit records for every use and for every caller refused, Prometheus metrics, and process hardening (no core dumps,
  not dumpable, memory locked as configured, never as root).
- A systemd unit, a container image and example configurations in [`deploy/`](deploy).
  The binary is static, linked against musl, and the image holds nothing else. It is
  published as `ghcr.io/runtarahq/seal` for amd64 and arm64.

### Hardening

- Fuzz targets for every parser and rewriter, run on every push, nightly, and in a
  24-hour-per-target campaign. See [`docs/reviews/fuzzing.md`](docs/reviews/fuzzing.md).
- A scan after every test for any sealed secret in logs, audit records, metrics, errors
  and response heads.
- Buffers holding secrets are sized up front and wiped. See
  [`docs/reviews/secret-handling.md`](docs/reviews/secret-handling.md).
- `cargo deny` and `cargo audit` on every push. See
  [`docs/dependencies.md`](docs/dependencies.md).
- The [threat model](docs/threat-model.md) states what seal does and does not protect
  against.

[0.6.2]: https://github.com/runtarahq/seal/releases/tag/v0.6.2
[0.6.1]: https://github.com/runtarahq/seal/releases/tag/v0.6.1
[0.6.0]: https://github.com/runtarahq/seal/releases/tag/v0.6.0
[0.4.0]: https://github.com/runtarahq/seal/releases/tag/v0.4.0
[0.3.1]: https://github.com/runtarahq/seal/releases/tag/v0.3.1
[0.3.0]: https://github.com/runtarahq/seal/releases/tag/v0.3.0
[0.2.0]: https://github.com/runtarahq/seal/releases/tag/v0.2.0
[0.1.0]: https://github.com/runtarahq/seal/releases/tag/v0.1.0
