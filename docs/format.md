# seal: sealed value format

The format is defined by this document and checked by the vectors in
[`vectors/`](../vectors). Implementations in other languages should pass the
vectors; [`vectors/verify.py`](../vectors/verify.py) is a short independent
implementation to compare against.

## Envelope

One envelope holds one secret and its policy, as JSON:

```json
{ "v": 2, "keyset": "acme", "kid": "k3", "enc": "…", "ct": "…" }
```

| Field | Meaning |
|---|---|
| `v` | The format version: `2` |
| `keyset` | The keyset the value is sealed to |
| `kid` | The key in that keyset |
| `enc` | HPKE's encapsulated key: 1120 bytes (ML-KEM-768 + X25519), base64url |
| `ct` | HPKE's ciphertext, including the tag: 16 bytes to 64 KiB, base64url |

Binary fields use base64url with no padding and no unused trailing bits. Parsers
refuse unknown or repeated fields, other versions, other base64 forms and wrong
lengths, so a value has one written form.

## Identifiers

| Identifier | Pattern |
|---|---|
| Keyset, kid, item | `[A-Za-z0-9._:-]{1,128}` |
| Field name, policy definition name | `[A-Za-z0-9._-]{1,64}` |

None may start with `.`, so `.` and `..` are refused and an identifier is always
safe as a path segment. Anything else is refused when sealing and opening.

## Encryption

HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) with post-quantum KEM
extensions, `draft-ietf-hpke-pq` / `draft-connolly-cfrg-xwing-kem`), base mode:

| Parameter | Value |
|---|---|
| KEM | `X-Wing` (`ML-KEM-768` + `X25519`, `0x647a`) |
| KDF | `HKDF-SHA256` (`0x0001`) |
| AEAD | `AES-256-GCM` (`0x0002`) |
| `info` | The ASCII string `seal/v2` |

Private keys are 32-byte X-Wing seeds; public keys are 1216 bytes (1184-byte ML-KEM-768
encapsulation key followed by 32-byte X25519 public key). Sealing is single-shot: fresh
encapsulation randomness for each value.

## Associated data

The associated data binds a value to where it is stored, so a value copied to
another record or field does not open. It is a canonical encoding, not JSON:

```
"seal/v2/aad" || u8(v) || lp(keyset) || lp(kid) || lp(item) || lp(field)
lp(x) = u16_be(len(x)) || x
```

`item` is the application's identifier for the record, and `field` is the field's
name. Neither is in the envelope: the caller supplies them each time. An
application therefore has to know a record's id before sealing.

## Plaintext

```json
{"policy":{"rules":[…]},"secret":{"b64":"…"}}
```

`secret.b64` is the secret's bytes in base64url, with no JSON escapes. A string
secret is its UTF-8 bytes. `policy` is described in [`policy.md`](policy.md).

Sealers write the policy in canonical form, with no whitespace and the fields
above in that order. Openers accept any valid JSON object with exactly these fields.
A value opens only if its policy passes validation, so a policy is checked both
when sealing and after opening.

The whole plaintext plus the 16-byte tag must fit in the 64 KiB limit on `ct`.

## Intake envelopes

An intake envelope holds the secrets of one record, sealed where they were entered, for
seal alone to turn into the values an application stores
([`integrating.md`](integrating.md#taking-in-a-secret-without-holding-it)). It is an
ordinary envelope, with three things fixed:

- **Its field is `intake`**, whatever the fields of its secrets are called. The item is
  the record's, and is what holds the envelope to its record.
- **Its policy is an [intake](policy.md#intake)**: it names each field the envelope may
  be turned into, and the SHA-256 of the canonical form of the only policy that field
  may be sealed under.
- **Its secret is one JSON object** of field name to value:

```
{"api_key":"sk-live-example","client_key":{"b64":"…"}}
```

A value is a string, which is sealed as its UTF-8 bytes, or `{"b64":"…"}` for bytes
that are not text, in base64url as in the plaintext. A name is a field name, and
appears once. seal refuses the whole envelope for anything else: a name that repeats,
however it is escaped, a number, a nested object, an array, anything after the object.
A sealer may write the object any way JSON allows; `seal_format::intake::object` writes
it with no whitespace and the names in order.

The object is base64url inside the plaintext like any secret, so about 48 KiB of text
fits in one envelope, or 36 KiB of bytes. Each value seal makes from it must also fit
beside its own policy.

## Security properties

- **Sealing needs only the public key**, and a build without the `open` feature
  has no opening code.
- **A value cannot be moved or altered.** A change to any byte of `enc` or `ct`,
  or to the keyset, kid, item or field, means it does not open.
- **Anyone with the public key can seal a new value**, with any policy. HPKE's base
  mode does not authenticate the sender. That does not expose an existing secret:
  the new value holds only what its sealer already knew. It does mean an
  application should treat a stored envelope's policy as chosen by whoever could
  write to that store, and seal's guarantee covers secrets sealed by a trusted
  sealer, such as a browser, before an attacker has access. Where the sealer is not
  to choose the policy, it seals an [intake envelope](#intake-envelopes) instead, and
  seal gives each secret the policy the application named.

## Versioning

Envelope `v: 2` is the only supported format version (hybrid post-quantum X-Wing). A
change to the format is a new version number, and the committed vectors fail if the
format changes by accident.

## Test vectors

| File | Contents |
|---|---|
| [`vectors/envelope.json`](../vectors/envelope.json) | Sealed values with fixed encapsulation randomness: inputs, associated data, plaintext, envelope, and changed bindings that must not open. One is an intake envelope, with what admitting it gives under `admitted`: each field's secret, its policy's digest, and the plaintext of the value seal makes |
| [`vectors/policy.json`](../vectors/policy.json) | Policies to accept, in canonical form, and to refuse |

Encapsulation uses 64 bytes of fixed randomness (32 bytes for ML-KEM-768 and 32 bytes for
X25519), which makes the vectors deterministic. Real sealing must use fresh random bytes
each time. In `seal-format`, fixed randomness exists only behind the `test-vectors`
feature, which only tests enable.

To regenerate the files, which should only be needed for a new vector:

```sh
cargo run --package seal-format --example generate_vectors
```

To check them independently of the Rust code:

```sh
pip install cryptography
python3 vectors/verify.py
```
