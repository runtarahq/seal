# Review: where secrets are read

The hardening pass's review of every place seal reads a secret (`expose(`) or marks a
header sensitive (`set_sensitive`). For each: what the secret becomes, whether every
copy seal makes is wiped, and what a dependency keeps that seal cannot wipe. Tests are
left out.

## Rules checked

1. A secret is read only inside `expose`, and what it becomes is wiped
   (`Zeroizing`) or handed to a type that wipes itself.
2. A buffer that holds a secret never grows. `Zeroizing` wipes a buffer's last
   allocation, not the ones it outgrew, so such buffers are sized up front.
3. A header carrying a secret is marked sensitive, so HTTP/2 never indexes it.
4. No `Debug` output includes a secret.

## Findings, fixed in this pass

| Finding | Fix |
|---|---|
| Basic auth credentials, a query with a secret, and form and JSON bodies with injected fields were built in buffers that grew | Sized up front (`form_room`, `json_room`, `reserve_exact`); a test checks worst-case inputs never make them grow |
| A Postgres password message was framed through two intermediate vectors | Built in one buffer of the right size |
| A sealed XML field's text grew as it was read | Sized to the rest of the body first |
| SigV4's canonical headers, which hold a session token, were built in plain strings | Built and kept in wiped strings |
| Azure's signature and `Authorization` value were plain strings | Wiped |
| `ClientCertMaterial`'s private key was not wiped when dropped, since `rustls-pki-types` wipes only on request | Wiped on drop |

## Every site

| Site | Secret | What it becomes | Verdict |
|---|---|---|---|
| `seal-format/src/secret.rs`, `Secret::expose` | Any opened secret | Read in a closure; `Secret` wipes on drop | The one way in |
| `seal-format/src/seal.rs:346, 350` | A keyset's private key | `hpke`'s X-Wing key | `hpke` (`x-wing`) wipes it on drop |
| `seal-keys/src/wrap.rs:162` | A private key, being wrapped | A wiped buffer encrypted in place | Sound |
| `seal/src/cli.rs:175` (`reseal`) | An opened secret | Sealed again at once, with its policy or the one the operator gave | Sound |
| `seal-broker/src/inject.rs:157` (`Sources::part`) | A credential's other parts, a Postgres password or key | A wiped copy | Sound |
| `inject.rs:217` (`header`) | The secret, in its template | A wiped buffer of exact size, then a sensitive header | Sound; the `HeaderValue` is a dependency's copy |
| `inject.rs:230, 235` (`basic`) | The password | Wiped buffers of exact size, base64, a sensitive header | Fixed: sized up front |
| `inject.rs:244, 251` (`query`) | The secret | The query, then the path and query, reserved first | Fixed: reserved; the `Uri` is a dependency's copy |
| `inject.rs:255` (`path`) | The secret | Percent-encoded into a wiped buffer of the largest size it can need, then a path of exact size; the encoded form is kept until the response head, to drop a header that repeats it | Sound; the `Uri` is a dependency's copy |
| `inject.rs:289, 294` (`form_field`, `json_field`) | The secret | Wiped copies, then a body sized up front | Fixed: bodies sized up front |
| `inject.rs:327` (`jwt_assertion`) | A signing key | Parsed by `aws-lc-rs`; the JWT in a wiped string | `aws-lc-rs`'s key pair is a dependency's copy |
| `inject.rs:353` (`aws_sigv4`) | A secret access key | A wiped signing key for one day, region and service | Sound |
| `inject.rs:375` (`azure_shared_key`) | An account key | Decoded into a wiped buffer | Sound |
| `inject.rs:389` (`client_cert`) | A private key | `ClientCertMaterial`, then a TLS configuration | Fixed: wiped on drop; the TLS configuration's copy lasts with the identity |
| `inject.rs:475` (`insert_sensitive`) | Header values | Marked sensitive | Sound |
| `presign.rs:96, 134` (`presign`) | A secret access key or account key | A wiped signing key, as for a request; the URL it signs is returned to the caller, which is its purpose, and with temporary credentials holds the session token, which is no use without the key | Sound: nothing of the key is returned |
| `broker.rs:631` (`verify`) | A signing secret | `aws-lc-rs`'s HMAC key, for one comparison; the code is never returned | `aws-lc-rs`'s HMAC key is a dependency's copy |
| `inject/sigv4.rs:409` (`set`) | `Authorization`, `X-Amz-Security-Token` | Marked sensitive; the date and hash are not secrets | Sound |
| `inject/azure.rs:276` | `Authorization` | Marked sensitive | Sound |
| `broker/admit.rs:197` (`admit`) | An intake envelope's object, every secret of a record | Read as it was written by `intake::parse`, into one `Secret` per field; the object's own `Secret` is dropped once they are made | Sound |
| `intake.rs:83, 100` (`value`, `text`) | One field of the object | A string without escapes is copied once into a wiped buffer no longer than it was written, and with escapes undone into the same; bytes are decoded into a wiped buffer sized first. `serde_json` hands each value over as it was written, and makes no copy of it | Sound |
| `broker/admit.rs:234` (`admit`) | One field's secret | Sealed at once under the policy the envelope names, in `seal-format`'s wiped plaintext | Sound |

Postgres sessions read their password and key through `Sources::part`, above, and hold
them until the login ends. SCRAM-SHA-256(-PLUS) and MD5 derived keys and intermediate
state are wiped on drop in `pg/scram.rs`.

SSH sessions read theirs the same way, in `Broker::prepare_ssh_session`, before any
connection:

| Site | Secret | What it becomes | Verdict |
|---|---|---|---|
| `ssh/key.rs` (`UserKey::parse`) | A private key | `aws-lc-rs`'s key pair, read from OpenSSH's format by `ssh-key`, which wipes its private parts, or from PEM by `rustls-pki-types`; the seed of an Ed25519 key in a wiped array | `aws-lc-rs`'s key pair and the decoders' buffers are dependencies' copies |
| `ssh/key.rs` (`crt_exponent`) | An RSA key's d, p and q | d mod (p − 1) and d mod (q − 1), computed with `crypto-bigint` in wiped integers, then handed to `aws-lc-rs` | Sound |
| `ssh/session.rs` (`KeySigner`) | The key pair | A signature over the login, appended to russh's buffer; russh never sees the key | Sound |
| `broker.rs` (`prepare_ssh_session`) | A password | A wiped string, until the login; russh copies it into a string it does not wipe | russh's string is a dependency's copy |

## Debug output

`Secret`, `PrivateKey`, `BodyInjection`, `sigv4::Signer`, `azure::Signer`,
`ClientCertMaterial`, `ClientIdentity`, `PgSession`, `SshSession` and `UserKey` print no secrets: names, scopes
and fields only. The suite-wide canary scan checks logs, audit records,
metrics, errors and response heads for every sealed secret on every run.

## What dependencies keep

Recorded in the [threat model](../threat-model.md#copies-seal-cannot-erase):

- `http`'s `HeaderValue` and `Uri`;
- `hyper`'s write buffers;
- `aws-lc-rs`'s key pairs and HMAC keys;
- `rustls`'s client-certificate keys in a TLS configuration;
- `serde_json`'s reading of a field of a response being sealed, or of the claims a policy
  names in a JWT's payload;
- russh's copy of an SSH password, and the decoders that read an SSH key.

None can be wiped from outside. Reading any of them needs access to seal's memory,
which the threat model puts out of scope.
