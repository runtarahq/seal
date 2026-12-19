# Encrypted injection

> **Status.** What ships is the `encrypt` injection with the `certificate` and `pinned`
> recipients, RSAES-OAEP with SHA-256 and MGF1-SHA-256, and JSON pointers for the key
> material and the ciphertext. Where this document and `docs/policy.md` differ, the
> schema in `docs/policy.md` is what seal does, and the differences are these:
>
> - A template is `{}` once for the secret and `{body:<pointer>}` for a caller value, at
>   most four. There is no escape and no `{literal}` or `{{`: text that would need one
>   cannot be written, and a `{` or `}` that is not part of one of those refuses the
>   policy.
> - The ciphertext goes to a `json_field`, because the key material is read from the JSON
>   body: a form-encoded body cannot carry both.
> - Prose about the sealed-value provenance an envelope version would carry is about a
>   format change that has not been made; the sealed format is still `"v": 2`.
> - Extended key usage is optional and checked in-tree, not through webpki's TLS
>   validators, because a certificate's EKU list has nothing to do with TLS.
>
> Deferred: `rsa_oaep_sha1`, `rsa_pkcs1v15`, `sealed_box`, `jwe`, the `sealed` recipient,
> `{header:…}` values, `into: {header}`, and a flag that removes the template's source
> values from the body for a provider that refuses unknown fields. `fetch` is not deferred
> but rejected, below.
>
> Two limits are accepted and recorded in the threat model: a caller can still bound a
> secret's length by growing its own value until the plaintext no longer fits, and an
> intermediate's extended key usage is not checked.

# Brief: encrypted injection

Status: proposal, 2026-12-19. Nothing here is implemented.

Some providers do not take a credential as it is. They take it **encrypted to their own
public key**, often together with a value from an earlier response, such as a challenge
or a timestamp. The policies in [`policy.md`](policy.md) cannot express this. Today a
caller would have to hold the plaintext and encrypt it itself, and that is exactly the
copy seal exists to prevent.

This brief proposes one new injection, `encrypt`. seal builds a plaintext from the secret
and the caller's request, encrypts it to a recipient key the policy vouches for, and
writes the ciphertext into the request.

## Who needs it

| Provider | What is encrypted | Scheme | Where the recipient key comes from |
|---|---|---|---|
| An e-invoicing API (the first user) | `"{token}\|{timestampMs}"`; the timestamp comes from a challenge response | RSAES-OAEP, SHA-256 and MGF1-SHA-256 | An X.509 certificate the provider publishes for token encryption, issued by a commercial CA to an organization identifier, which the provider rotates |
| GitHub Actions secrets (from memory; check) | The secret's value | libsodium sealed box (X25519, XSalsa20-Poly1305) | A raw key per repository, from `GET …/actions/secrets/public-key` (an authenticated request) |
| WeChat Pay v3 (from memory; check) | Sensitive fields | RSA-OAEP, SHA-1 | The platform certificate |
| Visa and Mastercard field-level encryption (from memory; check) | Payload fields | JWE (`RSA-OAEP-256`, `A256GCM`) | A certificate or pinned key from the network |
| Older login APIs | A password | RSA PKCS#1 v1.5 | A key the server hands out first |

The e-invoicing API is the first user and sets the order of work. The other rows show why
this should be one general injection rather than something shaped around one provider.

## The injection

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com", "path": "/v2/auth/token" },
  "inject": { "encrypt": {
    "plaintext": "{}|{body:/timestampMs}",
    "scheme": "rsa_oaep_sha256",
    "recipient": { "certificate": {
      "from": { "json_field": "/recipientCertificate" },
      "anchors": ["-----BEGIN CERTIFICATE-----…the provider's CA…"],
      "subject": { "2.5.4.97": "VATXX-0000000000" }
    } },
    "into": { "json_field": "/encryptedToken" },
    "key_id_into": { "json_field": "/publicKeyId" }
  } },
  "seal_response": { "format": "json", "fields": [
    { "at": "/authenticationToken/token", "as": "authentication_token", "policy": "auth" }
  ] }
}],
"definitions": { "auth": { "…": "GET /v2/auth/rev2/*, POST /v2/auth/token/redeem, whose response seals the access and refresh tokens" } } }
```

### `plaintext`

A template:

- `{}` is the secret, and appears exactly once.
- `{body:<pointer>}` is a string or number in the caller's JSON body.
- `{header:<name>}` is a header of the caller's request.
- `{literal}` and `{{`/`}}` behave as they do elsewhere.

The rules for caller values:

- They are taken as written, and each has a length limit (proposed: 256 bytes).
- A missing value, or one that is not a scalar, refuses the request.
- A template may not read the pointer it writes into, nor the pointer of `key_id_into`.

Caller values are safe to include. They decide only what surrounds the secret inside the
ciphertext, and the ciphertext goes only to the destination.

### `scheme`

| Value | Construction | Notes |
|---|---|---|
| `rsa_oaep_sha256` | RSAES-OAEP, SHA-256 hash and MGF1-SHA-256, empty label | The first user. With `aws-lc-rs`'s OAEP public encrypting key. Plaintext at most k − 66 bytes (190 for 2048-bit keys) |
| `rsa_oaep_sha1` | RSAES-OAEP, SHA-1 and MGF1-SHA-1 | For providers that still ask for it |
| `rsa_pkcs1v15` | RSAES-PKCS1-v1_5 | Legacy logins. Check that `aws-lc-rs` exposes it. Encryption uses only the public key, so the `rsa` crate's timing advisory (RUSTSEC-2023-0071, private-key operations) does not apply either way |
| `sealed_box` | libsodium `crypto_box_seal` | GitHub. Needs an X25519 and XSalsa20-Poly1305 implementation; add it to [`dependencies.md`](dependencies.md) |
| `jwe` | Compact JWE, `{alg, enc}` given (`RSA-OAEP-256`/`A256GCM` first) | Card networks |

Every scheme takes fresh randomness from seal's CSPRNG for each request.

Output encoding is base64 (standard alphabet) unless the policy names `base64url` or `hex`.
`jwe` is already text.

Build `rsa_oaep_sha256` with `certificate` first. Add the others when a connector needs
them: each is a separate review.

### `into` and `key_id_into`

`into` is where the ciphertext goes:

- `json_field` (pointer): the same rules as the existing `json_field` injection. Nothing
  may already exist there, and only the objects on the way to the pointer are written again.
- `form_field` (name).
- `header` (name and format).

`key_id_into` is optional. It writes the identifier of the key seal actually used, so the
provider can tell which of its keys to decrypt with: a public key id, the base64 SHA-256
of the SubjectPublicKeyInfo, or of the whole certificate. Its encoding is one of `spki_sha256_base64`,
`cert_sha256_base64` or `provider` (an id that came with the key, in `sealed` mode).

seal writes this field itself. A caller's value already at that location refuses the request.

## The recipient

This is the part that carries the security. Suppose a compromised caller could choose the
key. The ciphertext still goes only to the pinned destination, but a provider that echoes
a field back, or stores it where the caller can read it, would then hand the caller
something it can decrypt. With a key the policy vouches for, an echo carries nothing of
use. Plaintext `json_field` does not have this property, and `encrypt` should not lose it.
So seal never encrypts to a key the policy has not vouched for.

There are three modes.

### `pinned`

```json
"recipient": { "pinned": { "spki_sha256": ["base64…", "base64…"] } }
```

The key is fixed in the policy. The caller passes it (`from`, as in `certificate`) or the
policy holds it whole. Several fingerprints allow a planned rotation, but any key outside
the list means resealing every value. This suits only a key that never changes.

### `certificate`

```json
"recipient": { "certificate": {
  "from": { "json_field": "/recipientCertificate" },
  "anchors": ["<PEM>"],
  "intermediates_from": { "json_field": "/recipientChain" },
  "subject": { "organizationIdentifier": "VATXX-0000000000" },
  "key_usage": ["keyEncipherment"]
} }
```

The caller passes the provider's certificate (base64 DER or PEM), and seal checks it:

- It chains to one of `anchors`, through intermediates the caller may pass.
- It is valid now.
- Its subject attributes equal those named.
- Its key usage allows encryption.

seal then **removes** `from` (and `intermediates_from`) from the body, so the provider
never sees them.

Points to settle:

- Revocation: none, as with `client_cert`'s `ca`. The anchor and the subject bound the
  trust, and a provider revoking its own key would also stop accepting it.
- The library for path validation. `rustls-webpki` validates end-entity certificates
  against anchors, but it is built around server and client authentication and their
  extended key usages. A provider's certificates may be S/MIME, whose purpose is not one
  of TLS's, so a small validator of our own, or an extension read in tree, is needed. This
  landed as the latter: the chain is webpki's, and `keyUsage` and `extKeyUsage` are read
  from the DER in `seal-broker`.

Rotation needs no reseal: a provider's next certificate comes from the same CA to the same
subject. seal makes no request of its own.

### `sealed`

```json
"recipient": { "sealed": { "key": { "field": "repository_key" }, "key_id": { "field": "repository_key_id" } } }
```

For providers whose key is raw (there is no certificate to check), rotates, or differs per
resource, as GitHub's does per repository. The caller fetches the key **through seal**,
with an ordinary request on a rule whose `seal_response` seals the key field (and its id).
It then presents the sealed key with the secret, as any `Part::Field` is presented.

This places the same trust as seal fetching the key itself would: the provider's pinned
host, over TLS. seal makes no request of its own and keeps no state.

**Open problem: provenance.** Anyone can seal a value, because sealing needs only the
public key. A compromised caller could seal its own public key under a `companion` policy
for this destination and present it. `companion` already meets this weakness for presigned
URLs (see `allow_presign`).

`sealed` mode therefore needs values that only seal can mint: a value sealed **from a
response** must carry an origin that the caller cannot forge. For example, the envelope
would record that seal sealed the value from a response, and on which rule, under a MAC
with a key only seal holds. The recipient rule then names that rule. This is a format
change. It must be made by addition (envelope `v: 2` and the policy schema change only by
addition), and it needs its own review.

Until then, `sealed` is not offered. The first user does not need it.

### Rejected: seal fetching the key

`"recipient": { "fetch": { "path": … } }` would have seal request the key from the pinned
host before every use, or keep it in a cache. Its trust matches `sealed`, but it makes seal
originate requests of its own, which it does nowhere else. It also needs a cache and its
invalidation, and for GitHub a second credential to authenticate the fetch.

## What the caller and the provider see

- The caller sends a request with the inputs to the plaintext and, in `certificate` mode,
  the certificate. It never sees the plaintext or the ciphertext. Response sealing then
  covers what comes back: the provider's authentication token, and the access and refresh
  tokens that follow.
- The provider receives the ciphertext and the key id.
- The audit log records the rule, the scheme, the key id used and the certificate's
  fingerprint. It records nothing of the plaintext or the ciphertext.
- The canary scan (see [`acceptance.md`](acceptance.md)) has to cover the ciphertext path:
  the secret must not appear in errors, logs or metrics, including when encryption fails
  (for example, a plaintext too long for the key).

## Threat model changes

Add these to [`threat-model.md`](threat-model.md):

- **Caller-chosen recipient key:** refused, by `pinned`, `certificate`, and (later) the
  provenance of `sealed`.
- **Caller-chosen parts of the plaintext:** allowed. They can only change what surrounds
  the secret inside a ciphertext that goes to the destination. They are bounded in length,
  so a caller cannot push the secret past the limit of a scheme with a size limit and learn
  its length from the error. Either reject such requests by template length before
  encrypting, or return one error that does not depend on the secret's length.
- **Echo by the provider:** with a vouched-for key, an echoed ciphertext is useless to the
  caller. seal's existing check that refuses a response repeating the secret does not
  catch a ciphertext, and does not need to.
- **Library mode:** as for every injection, gives nothing beyond keeping plaintext inside
  seal's code.

## Tests and vectors

- Round trips against fixed keys for each scheme, with the decrypting side only in tests.
  No ciphertext vector: OAEP is randomized, so a committed ciphertext is not one another
  implementation could reproduce. Policy accept/refuse vectors only, for what follows from
  the policy JSON alone: the template grammar and the shape of a rule.
- Certificate derivation — subject attributes, key usage, extended key usage and the
  `SubjectPublicKeyInfo` to key id mapping — gets vectors once the encoding of a key id is
  settled (gate G2).
- Recorded provider TEST certificates (public), in tests only: never in `vectors/` and
  never in published documentation. Chain and subject accepted; the
  wrong subject, an expired certificate, a self-signed certificate and a foreign anchor are
  each refused.
- Template refusals: a missing pointer, a non-scalar value, a value over the length limit,
  a caller value already at `into` or `key_id_into`, and `{}` absent or twice.
- `from` is removed before sending, and nothing else in the body changes byte for byte,
  as with `json_field`.
- Fuzz targets for the template and the certificate parsing.
- Builder: `encrypt` in `seal-format`'s policy builder, refusing combinations that
  validation refuses.

## Order of work

1. `seal-format`: add `Inject::Encrypt`, its validation and the builder, with
   `rsa_oaep_sha256` and the `certificate` and `pinned` modes only.
2. `seal-broker`: the injection itself, the certificate check, the audit fields and the
   canary coverage.
3. Docs: this section moves into [`policy.md`](policy.md) (`### encrypt`), with the
   threat-model entries.
4. Later, each as its own change: `rsa_oaep_sha1`, `rsa_pkcs1v15`, `sealed_box`, `jwe`, and
   provenance plus `sealed`.

## Consumer: runtara

runtara's declared connections (`runtara-dsl` `declared_connection.rs`) will gain a
multi-step token flow: challenge, encrypted login, poll, redeem, refresh. In that flow,
the secret's policy carries this rule, and its `seal_response` chain carries the
authentication, access and refresh tokens. That work is planned separately, in
`runtara-integrations`.
