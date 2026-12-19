# seal: policies

A policy is the rules for where and how a secret may be used. It is sealed inside
the value, so neither seal nor the caller needs a registry, and a compromised
caller cannot change where an existing secret goes.

A test parses every `json` example here as a policy and checks that every option
appears, so this document cannot drift from the code.

Policies are refused, not corrected, if anything is unexpected: an unknown field or
kind, a host that is not normalised, a path that could mean something else. A policy
is limited to 16 rules (in each list), 8 definitions and 16 KiB in canonical form.

Besides `rules`, a policy may have `definitions` ([Response sealing](#response-sealing)),
`shared` ([Shared values](#shared-values)) and `verify` ([Verification](#verification)).
A policy with `intake` ([Intake](#intake)) has nothing else.

## Rules

A request that uses a secret must match one of `rules`. The first rule that matches is
used. A secret that is only checked against, never sent, has [`verify`](#verification)
instead.

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "api.example.com", "port": 443, "path_prefix": "/v2/" },
    "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } }
  }]
}
```

**A rule's own secret is never named.** The value whose policy holds a rule is that
rule's secret. An injection names only the other parts of a credential, each as
`{ "field": "…" }` or `{ "literal": "…" }`.

| Option | Meaning |
|---|---|
| `destination` | Where the secret may go |
| `methods` | The methods a [presigned URL](#aws_sigv4) may be for, which a rule that allows presigning must list. Requests seal sends are not held to it: any of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` goes, and `CONNECT` and `TRACE` never do. HTTP only |
| `inject` | How the secret is attached |
| `plain` | Plain fields the caller may supply as parts of the credential |
| `seal_response` | Response fields that are always sealed |
| `limits` | Tighter limits for this rule |
| `allow_private_destination` | See [Weakening options](#weakening-options) |
| `allow_plain_http` | See [Weakening options](#weakening-options) |
| `allow_injected_path` | See [Weakening options](#weakening-options) |

## Destinations

### HTTP

`scheme` and `port` are exact, and so is `host` unless it is a pattern. `port` defaults by
scheme.

- `host` is a DNS name or IP literal, already lowercase and IDNA-normalised, with no
  trailing dot. Write `xn--bcher-kva.example`, not `bücher.example`.
- `host` may instead be a pattern, `*.` and a domain of at least two labels, for a
  provider whose API is on many hosts. See [Host patterns](#host-patterns).
- `path_prefix` starts with `/` and matches on segment boundaries. It may not have
  `.` or `..` segments, empty segments, or an encoded dot or separator (`%2e`, `%2f`,
  `%5c`).
- `path` is the whole path, for a rule that is for one endpoint such as a token
  endpoint: `/oauth/token` and nothing below it. It is written as `path_prefix` is, and
  a destination has one or the other.

Under a `path_prefix`, seal refuses a path that a server might read as one outside it: an
encoded dot or separator, a `.` or `..` segment with parameters such as `..;`, and a `%`
that does not start an escape. It cannot know every server's reading, so where a rule is
for one endpoint, name it with `path`. A value's first rule that matches a request is the
one used, so a rule that checks or seals more, with `require_form` or `seal_response`,
should not share a host with a rule for a wider prefix that does less.

### Host patterns

Some providers serve one API from many hosts, named per region or per tenant, and tell
the application which to call. A pattern allows every name under one domain:

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "*.smba.trafficmanager.net" },
  "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } }
}] }
```

It matches a host that ends with the domain on a label boundary, with one label or
several before it: `emea.smba.trafficmanager.net` and `a.b.smba.trafficmanager.net`, but
not `smba.trafficmanager.net` itself, which needs a rule of its own, and not
`evilsmba.trafficmanager.net`. The `*` only leads, as a whole label; `*.com` and a
pattern under an IP literal are refused. TLS still verifies the certificate against the
host the request named.

A pattern sends the secret to whoever can serve a name under the domain. Use one only
for a domain whose every name is the provider's: not one where customers get names of
their own, such as a hosting or storage domain, where anyone could register a name and
ask for the credential. A Postgres or SSH destination, a `jwt_assertion` rule and a
client certificate's `server_name` take one host and no pattern.

### Postgres

```json
{
  "rules": [{
    "destination": {
      "scheme": "postgres", "host": "db.example.com", "port": 5432,
      "user": { "literal": "app_user" },
      "tls": { "ca": "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----" }
    },
    "inject": { "pg_password": {} }
  }]
}
```

| Option | Meaning |
|---|---|
| `user` | The user a session logs in as |
| `tls` | `"verify_full"` (the default) checks the configured roots and the host name, or `{ "ca": "…" }` a specific CA in PEM. `"unverified"` and `"plaintext"` are [weakening options](#weakening-options) |

### SSH

```json
{
  "rules": [{
    "destination": {
      "scheme": "ssh", "host": "sftp.example.com", "port": 22,
      "user": { "literal": "ingest" },
      "host_keys": [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAZnu5P8O1th6SmUzb/RlVOFrGsAm3XWDKS7a1rezL0XPyylxMKn3j9SOITjDWHJhVaa1SD/cGCrN/Iji0e9YDE="
      ]
    },
    "inject": { "ssh_key": {} }
  }]
}
```

| Option | Meaning |
|---|---|
| `user` | The user a session logs in as |
| `host_keys` | The host keys the server may prove it holds, from one to eight, each written as in `known_hosts` or a `.pub` file with no comment: the algorithm, one space, and the key in padded base64. A server that holds none of them is refused before any credential is sent. More than one lets a server change its key without the value being sealed again |

A host key is `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`,
`ecdsa-sha2-nistp521`, or `ssh-rsa` of 2048 to 16384 bits with an odd exponent from 3
to 2³³−1. A key is checked for its structure and refused if it is not written in its
one form, so the policy has one canonical form. `ssh-keyscan -t ed25519 sftp.example.com` prints a server's key; check
it against the server's own copy, such as `ssh-keygen -lf
/etc/ssh/ssh_host_ed25519_key.pub` on the server, before sealing it.

What a session can do once logged in, such as SFTP only, read-only, within a directory,
or which commands it may run, is for the server's configuration of the user, as a
Postgres role's privileges are for the database. [`ssh.md`](ssh.md) has how an
application uses a session or runs a command, and examples of such a configuration for
OpenSSH.

### FTPS

FTP over TLS. FTP sends the password itself, so there is no option that leaves the
server unverified, and none for plain FTP.

```json
{
  "rules": [{
    "destination": {
      "scheme": "ftps", "host": "ftp.example.com", "port": 21,
      "user": { "literal": "ingest" },
      "tls": { "pin": ["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="] }
    },
    "inject": { "ftp_password": {} }
  }]
}
```

| Option | Meaning |
|---|---|
| `user` | The user a session logs in as |
| `implicit_tls` | `true` for implicit FTPS, where TLS starts as the connection opens, usually on port 990. Left out, TLS starts with `AUTH TLS` (explicit FTPS), usually on port 21 |
| `tls` | `"verify_full"` (the default) checks the configured roots and the host name, `{ "ca": "…" }` a specific CA in PEM, and `{ "pin": […] }` the certificate's public key |

A pin is the SHA-256 of the certificate's public key (its DER `SubjectPublicKeyInfo`),
written as curl's `--pinnedpubkey` takes it: `sha256//` and the hash in padded base64.
One to eight may be listed, so that a server can change its key without the value being
sealed again. A pinned certificate's issuer, names and dates are not checked, as an SSH
host key's are not: pins are for a server with a self-signed certificate, which a `ca`
cannot verify when the certificate says it is a CA itself, as `openssl req -x509` makes
one by default. Get the pin from the server's operator, or compute it from the server
and check it against the operator's copy before sealing it:

```sh
openssl s_client -connect ftp.example.com:21 -starttls ftp </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

`curl --ssl-reqd --pinnedpubkey 'sha256//…' ftp://ftp.example.com/` then checks it.
What a session can do once logged in, such as reading only, or within a directory, is
for the server's configuration of the user. [`ftps.md`](ftps.md) has how an application
uses one.

## Injections

### `header`

`format` has exactly one `{}`. A rule cannot inject into hop-by-hop headers, `Host`,
`Content-Length`, `Transfer-Encoding` or any `Proxy-*` header.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "header": { "name": "X-Api-Key", "format": "{}" } }
}] }
```

### `basic`

The secret is the password.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "basic": { "username": { "field": "username" } } },
  "plain": ["username"]
}] }
```

### `query`

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "query": { "name": "api_key" } }
}] }
```

### `path`

For an API that takes its credential in the URL's path, such as Telegram's
`/bot<token>/sendMessage`. `prefix` goes before the caller's path, with exactly one `{}`
for the secret: whole segments, starting with `/` and not ending with one. The caller
names the URL without it, here `https://api.telegram.org/sendMessage`, and that is the
path a `path_prefix` matches and the audit record holds. A `path_prefix` therefore
bounds what follows the injected prefix, not the whole path sent: with a prefix of
`/bot{}` and a `path_prefix` of `/send`, requests go to `/bot<token>/send…`.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.telegram.org" },
  "inject": { "path": { "prefix": "/bot{}" } }
}] }
```

The secret is percent-encoded, so it cannot add a segment or end the path, and one that
would make a `.` or `..` segment is refused. A response header that repeats it as written
in the path, such as a redirect's `Location`, is dropped.

A path injection changes where the request goes after every rule matched the caller's
path, and anyone can seal a value with one. So another sealed value may be presented
with it only if that value's own rule allows exactly this prefix, with
`allow_injected_path`. Telegram's `setWebhook` takes the bot token in the path and the
webhook's `secret_token` in the body:

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.telegram.org", "path": "/setWebhook" },
  "inject": { "form_field": { "name": "secret_token" } },
  "allow_injected_path": "/bot{}",
  "require_form": { "url": ["https://app.example.com/telegram"] }
}], "verify": "equals" }
```

The rule's `path` still holds what follows the injected prefix. What fills the
prefix is whichever value is presented, which may be another bot's token, so the rule
must be safe for any of them: here `require_form` holds the webhook to one URL, since
Telegram sends the secret to whatever URL is registered.

### `form_field`

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com", "path_prefix": "/login" },
  "inject": { "form_field": { "name": "password" } }
}] }
```

### `json_field`

`pointer` is an RFC 6901 pointer, and nothing may already exist there. The body must be
a JSON object. Everything else in it is sent as the caller wrote it, digit for digit;
only the objects on the way to the pointer are written again, compactly and in key order.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "json_field": { "pointer": "/auth/token" } }
}] }
```

### `client_cert`

The secret is the private key. Needs `https`, or a Postgres destination. `ca` and
`server_name` verify the provider, and a rule that sets either is used alone, not beside
another value; [`signing.md`](signing.md#client-certificates) has how connections are
pooled.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "client_cert": {
    "cert": { "field": "cert" },
    "chain": { "field": "chain" },
    "ca": "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----",
    "server_name": "internal.example.com"
  } },
  "plain": ["cert", "chain"]
}] }
```

### `aws_sigv4`

The secret is the secret access key. `payload` lists what is allowed from `computed`,
`caller_hash` and `streaming`; [`signing.md`](signing.md) explains how seal chooses
among them, and which headers a caller may not set.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "s3.eu-west-1.amazonaws.com" },
  "inject": { "aws_sigv4": {
    "region": "eu-west-1",
    "service": "s3",
    "access_key_id": { "field": "access_key_id" },
    "session_token": { "field": "session_token" },
    "payload": ["computed", "caller_hash", "streaming"],
    "allow_unsigned_payload": true
  } },
  "plain": ["access_key_id"]
}] }
```

What a request does at its destination is not seal's to limit. A caller may set any
`X-Amz-*` header but those that say [how the request is signed](signing.md#headers-a-caller-may-set),
so ACLs, grants and copy sources pass and are signed, and the credential's own IAM policy
says which of them work.

`region` and `service` are usually fixed, so that a signature is good for one service in
one region. A credential used for whatever service each request is for, such as one an
agent uses across an account, has them named by the caller instead: each is then a plain
field the rule lists. Any region or service written as AWS writes them is signed for:
which ones the credential works with is for its own permissions.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "*.amazonaws.com" },
  "inject": { "aws_sigv4": {
    "region": { "field": "aws_region" },
    "service": { "field": "aws_service" },
    "access_key_id": { "literal": "AKIAIOSFODNN7EXAMPLE" },
    "payload": ["computed"]
  } },
  "plain": ["aws_region", "aws_service"]
}] }
```

The caller sends `aws_region` and `aws_service` as plain fields with each request,
written as AWS writes them, such as `sqs` and `eu-west-1`; a request that leaves one
out, or names one the rule does not allow, is refused before anything is sent. seal
signs for what was named and does not check it against the host: a request signed for
the wrong service is refused by AWS. Nothing in such a policy then holds the credential
to a service, so its own IAM permissions are the limit, and they should be narrow. With
a custom endpoint, keep `host` exact. A rule that allows presigning fixes its service.

Customers serve names of their own under `amazonaws.com`, which a
[host pattern](#host-patterns) is otherwise wrong for. SigV4 is the exception: the secret
access key is never sent, only a signature that is good for the one host, path and body
it was made for, so a host that is not AWS's learns nothing it can use elsewhere.

`allow_presign` also lets the caller have a presigned URL for an object the rule allows,
lasting at most `max_expiry_s`. It is a [weakening option](#weakening-options): the URL
works without seal until it expires. The rule must name its `methods`, from `GET`,
`HEAD`, `PUT` and `DELETE`, and its service must be `s3`.
[`signing.md`](signing.md#presigned-urls) has what a URL covers.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "s3.eu-west-1.amazonaws.com", "path_prefix": "/tenant-a/" },
  "methods": ["GET"],
  "inject": { "aws_sigv4": {
    "region": "eu-west-1",
    "service": "s3",
    "access_key_id": { "literal": "AKIAIOSFODNN7EXAMPLE" },
    "payload": ["computed"],
    "allow_presign": { "max_expiry_s": 900 }
  } }
}] }
```

### `azure_shared_key`

The secret is the account key. `service` is `blob`, `queue`, `file` or `table`.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "account.blob.core.windows.net" },
  "inject": { "azure_shared_key": { "account": { "literal": "account" }, "service": "blob" } }
}] }
```

With `allow_presign`, the caller may have a shared access signature for one blob, as for
`aws_sigv4`. The service must be `blob`.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "account.blob.core.windows.net", "path_prefix": "/exports/" },
  "methods": ["GET"],
  "inject": { "azure_shared_key": {
    "account": { "literal": "account" }, "service": "blob",
    "allow_presign": { "max_expiry_s": 900 }
  } }
}] }
```

### `jwt_assertion`

The secret is the key that signs a short-lived JWT. The JWT goes only into the request,
never back to the caller, and only to this exact endpoint: `path` is the token
endpoint's full path, with no trailing `/`. A `path_prefix` that is the full path is
read the same way.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "auth.example.com", "path": "/oauth/token" },
  "inject": { "jwt_assertion": {
    "alg": "RS256",
    "aud": { "value": "https://tenant.example.com/" },
    "claims": {
      "iss": "client-id",
      "sub": "client-id",
      "scope": "read",
      "extra": { "tenant": "acme" }
    },
    "header": { "typ": "JWT", "kid": "key-1", "x5t#S256": "thumbprint" },
    "form_field": "client_assertion",
    "max_lifetime_s": 300
  } }
}] }
```

| Option | Meaning |
|---|---|
| `alg` | `RS256`, `PS256` or `ES256` |
| `aud` | Required, with no default: `"token_endpoint"` for the destination's URL, or `{ "value": "…" }` for an exact string, sent byte for byte |
| `claims` | `iss` is required. `sub`, `scope` and `extra` are optional. seal sets `aud`, `iat`, `nbf`, `exp` and `jti`, so `extra` cannot use those names |
| `header` | Optional `typ` (default `JWT`), `kid` and `x5t#S256` |
| `form_field` | `client_assertion` for client authentication, `assertion` for the JWT bearer grant |
| `max_lifetime_s` | At most 300 |

Providers expect different audiences, so check each one's documentation: Google,
Microsoft Entra and Okta document the token endpoint or the URL being called, Auth0
its tenant URL with a trailing `/`, and Salesforce its login URL. A value's host need
not match the destination's.

### `encrypt`

The secret is one part of a plaintext that seal encrypts to a key the policy vouches for,
such as a provider's encryption certificate. The ciphertext goes into the request's body, and
neither the plaintext nor the ciphertext is returned to the caller, who also never picks the key.

The plaintext is a template: `{}` once, where the secret goes, and `{body:<pointer>}` for a
scalar at an [RFC 6901](https://datatracker.ietf.org/doc/html/rfc6901) pointer in the caller's
JSON body, at most four of them. Nothing else is special: a `{` or `}` that is not one of those
refuses the policy, so a literal brace cannot be written. A caller value is a string as it
decodes, or a number as it is written; anything else, or a missing one, refuses the request.

`recipient` is either `certificate` or `pinned`. A `certificate` is the caller's end-entity
certificate, at `from`, in PEM or base64 DER, with any intermediates at `intermediates_from` as
a JSON array. seal chains it to one of `anchors` (PEM, up to eight), compares the `subject`
attributes named by dotted OID, and requires every named `key_usage` bit and, if `eku` names any,
at least one of them. A `pinned` recipient sends a key instead, whose DER `SubjectPublicKeyInfo`
must hash to one of `spki_sha256`, written as [a pin is](#ftps) for FTPS. Both are checked before
the secret is opened, and the certificate or key is removed from the body.

`into` is where the ciphertext goes: a `json_field` pointer, where nothing may already be,
and every other byte of the body is kept as the caller wrote it. It is JSON only, because the
key material is read from that body. `key_id_into` also writes
a fingerprint of the key, as `spki_sha256_base64` (the SHA-256 of the DER `SubjectPublicKeyInfo`)
or `cert_sha256_base64` (of the whole DER certificate), in padded standard base64.

The rule's destination must be `https`.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com", "path": "/v2/auth/token" },
  "inject": { "encrypt": {
    "plaintext": "{}|{body:/timestampMs}",
    "scheme": "rsa_oaep_sha256",
    "recipient": { "certificate": {
      "from": { "json_field": "/_recipientCertificate" },
      "intermediates_from": { "json_field": "/_certificateChain" },
      "anchors": ["-----BEGIN CERTIFICATE-----\nMIIDNzCCAh+gAwIBAgIUYhFTvEufADJ7Nn5QrKemMBLTRw0wDQYJKoZIhvcNAQEL\nBQAwODEbMBkGA1UEAwwSc2VhbCB2ZWN0b3IgYW5jaG9yMRkwFwYDVQRhDBBWQVRY\nWC0wMDAwMDAwMDAwMB4XDTI2MTIxOTE3Mjg0MFoXDTM2MTIxNjE3Mjg0MFowODEb\nMBkGA1UEAwwSc2VhbCB2ZWN0b3IgYW5jaG9yMRkwFwYDVQRhDBBWQVRYWC0wMDAw\nMDAwMDAwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAihUJp3yIivyQ\n5n2fGSy9RiLOwyT86ymPb5hi6rSAu9CDrUVRiJL2DVgGr67/6dFpEmCm7OoJinTG\nqS51Yg1PGQyggHVnRtpuUTMJOlKEpUI4y3XbcwB0DMvHhDLUE/SPXPw5hCd2cMFV\n/TWeZTteHbT6msAtZ2gGEhUwpK3P0Vk2Q0quA/KRtVY5UOsbt/krmfajAejVZrUV\n4u9gIy7BMDNel+eYluoW7rALagpyWviNnGTrnbjlPZ7PYAwKqbONmukNFNsElE2U\n9MGkLjChlm830thtU7NJu8VggD12Ye2tCAcvgeDDAv0mLG9tbfQVVz8gNB2tRqta\nNrnGfqd+LwIDAQABozkwNzAdBgNVHQ4EFgQU5fn1gstPravp0K0doBoPY1fP7RQw\nCwYDVR0PBAQDAgUgMAkGA1UdEwQCMAAwDQYJKoZIhvcNAQELBQADggEBADUJd1O2\nRlkWD5VOd56Wh5mktoGcnmb8euUHuOPsm8bp3X1wP2pKe1/GtYkIRei3b2R22Dwi\nSUJGxf7ITkR3WNDJULr+bTiD06azNOHG3wJQ5pOIS0yu55tyjjzXaNAHIo+MqLEF\n0rFwlfIPhR90Hz26o8ZKtcs1cEzSWp7EQshbZeYfk2YMaQnomN04pii0RBZigoQK\nYK++Jwa6I6VL31W412fuFvZwWk7kGs+U/uqDS0N5Zr1w0650gQdvf30F3n742bkn\nno4BjOWTLaB/S3WeW0VFDVcDl1zHLG0oosIImf/61kRfdzBPwcZbHoYrgamov3qg\nPm7Yr1ynw6ZH9nM=\n-----END CERTIFICATE-----\n"],
      "subject": { "2.5.4.97": "VATXX-0000000000" },
      "key_usage": ["keyEncipherment"],
      "eku": ["1.3.6.1.5.5.7.3.4"]
    } },
    "into": { "json_field": "/encryptedToken" },
    "key_id_into": { "target": { "json_field": "/publicKeyId" }, "encoding": "spki_sha256_base64" }
  } }
}] }
```

For a key that never changes, pin it instead:

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com", "path": "/v2/payments" },
  "inject": { "encrypt": {
    "plaintext": "{}",
    "scheme": "rsa_oaep_sha256",
    "recipient": { "pinned": {
      "spki_sha256": ["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
      "from": { "json_field": "/_publicKey" }
    } },
    "into": { "json_field": "/encrypted" }
  } }
}] }
```

| Option | Meaning |
|---|---|
| `plaintext` | The template: `{}` once for the secret, `{body:<pointer>}` for a caller value, at most four, and no other braces |
| `scheme` | `rsa_oaep_sha256`: RSAES-OAEP with SHA-256 and MGF1-SHA-256, and an empty label |
| `recipient.certificate` | The key comes from a certificate the caller sends |
| `recipient.certificate.from` | The pointer that holds the end-entity certificate, in PEM or base64 DER |
| `recipient.certificate.intermediates_from` | Optional pointer that holds a JSON array of intermediate certificates |
| `recipient.certificate.anchors` | One to eight certificates, in PEM, one of which must sign the chain. Validation checks only that each is PEM; the certificate is parsed when a request uses it, as with the Postgres and FTPS CAs |
| `recipient.certificate.subject` | Attributes the subject must carry, each named by its dotted OID, with the exact value |
| `recipient.certificate.key_usage` | One or more of `digitalSignature`, `nonRepudiation`, `keyEncipherment`, `dataEncipherment` and `keyAgreement`, all of which must be set |
| `recipient.certificate.eku` | Optional dotted OIDs, at least one of which the end-entity certificate must carry. An intermediate's own EKU is not checked: the anchors are fixed in the policy, which bounds the chain |
| `recipient.pinned` | The key comes from the caller, and must hash to one of `spki_sha256` |
| `recipient.pinned.from` | The pointer that holds the key: its DER `SubjectPublicKeyInfo`, or a certificate to take it from, in PEM or base64 DER |
| `recipient.pinned.spki_sha256` | One to eight pins |
| `into` | Where the ciphertext goes: `{ "json_field": "/encrypted" }`, where nothing may already be. The body is JSON, because the key material is read from it |
| `key_id_into` | Optional `{ "target": …, "encoding": … }`: a fingerprint of the key, written where `target` says |
| `key_id_into.target` | `json_field`, as `into` is |
| `key_id_into.encoding` | `spki_sha256_base64`, of the key's DER `SubjectPublicKeyInfo`, or `cert_sha256_base64`, of the whole certificate |

An encryption key is public, so a certificate the policy does not check would let a caller read
the secret. Name an anchor and, where the provider's certificate is known, its subject and key
usage. What the ciphertext is worth is what the plaintext lets a provider do with the secret:
seal refuses a plaintext over 256 bytes, and a caller value over 256 bytes, whichever part
is too long.

### `pg_password`

SCRAM-SHA-256 is always allowed. The others only run over TLS.

```json
{ "rules": [{
  "destination": {
    "scheme": "postgres", "host": "db.example.com", "port": 5432,
    "user": { "field": "user" }
  },
  "inject": { "pg_password": { "allow_md5": true, "allow_cleartext_password": true } },
  "plain": ["user"]
}] }
```

`require_channel_binding` goes the other way: the login must be SCRAM-SHA-256-PLUS,
bound to the TLS connection, or it is refused. It cannot be combined with the two
options above.

```json
{ "rules": [{
  "destination": {
    "scheme": "postgres", "host": "db.example.com", "port": 5432,
    "user": { "literal": "app_user" }
  },
  "inject": { "pg_password": { "require_channel_binding": true } }
}] }
```

### `ssh_key`

The secret is an SSH private key with no passphrase: Ed25519, ECDSA on P-256 or P-384,
or RSA of 2048 to 4096 bits. It may be in OpenSSH's format, as `ssh-keygen` writes it,
or PEM, as PKCS #8 (`BEGIN PRIVATE KEY`) or, for RSA, PKCS #1 (`BEGIN RSA PRIVATE
KEY`). seal signs the login with it, and the server never sees the key; an RSA key signs
with SHA-512 or SHA-256, never SHA-1. A key that cannot be used is refused before seal
connects. Needs an SSH destination.

```json
{ "rules": [{
  "destination": {
    "scheme": "ssh", "host": "sftp.example.com", "port": 22,
    "user": { "field": "user" },
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU"]
  },
  "inject": { "ssh_key": {} },
  "plain": ["user"]
}] }
```

### `ssh_password`

The secret is the password of an SSH login. Unlike a key, the password itself reaches
the server, so the destination's host keys are what keeps it from anyone else. Prefer
`ssh_key` where the server allows it.

```json
{ "rules": [{
  "destination": {
    "scheme": "ssh", "host": "sftp.example.com", "port": 22,
    "user": { "literal": "ingest" },
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU"]
  },
  "inject": { "ssh_password": {} }
}] }
```

### `ftp_password`

The secret is the password of an FTP login. It is sent only over TLS, once the server's
certificate is verified as the destination says. Needs an FTPS destination.

```json
{ "rules": [{
  "destination": {
    "scheme": "ftps", "host": "ftp.example.com", "port": 990,
    "user": { "field": "user" },
    "implicit_tls": true,
    "tls": "verify_full"
  },
  "inject": { "ftp_password": {} },
  "plain": ["user"]
}] }
```

### `companion`

This value is not used directly. Another field's rule uses it at this destination, and
it may go nowhere else. A sealed session token could have this policy:

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "s3.eu-west-1.amazonaws.com" },
  "inject": { "companion": {} }
}] }
```

A [presigned URL](signing.md#presigned-urls) is returned to the caller with the parts of
the credential it carries, such as a session token. A sealed companion is written into
one only with `"companion": { "allow_presign": true }`: the rule that presigns is not
enough, since anyone can seal one that names this value as its part.

## Response sealing

A rule with `seal_response` always seals the named fields, and returns the response with
them replaced by sealed values. Without this in the policy, a compromised caller could use
a refresh token and read the new access token.

It protects the declared fields, at their declared locations. The same value anywhere else
in a response is not found or sealed, and seal does not stop a provider returning a
credential some other way.

`at` depends on `format`:

| `format` | `at` |
|---|---|
| `json` | An RFC 6901 pointer, such as `/access_token` |
| `form` | A key, such as `access_token` |
| `xml` | An element path from the root, such as `AssumeRoleResponse/AssumeRoleResult/Credentials/SecretAccessKey` |

In a JSON response, everything but the sealed fields comes back as the provider wrote it,
digit for digit; only the objects and arrays on the way to a field are written again,
compactly and in key order. A key that repeats in one of those keeps its last value.

An XML path names elements by their local names: a namespace prefix, in the path or in
the response, is ignored, so a provider cannot move a token out of reach by writing
`<x:Token>` for `<Token>`. Only the content of a matched element changes. A document type declaration, a field that repeats or holds markup, or an
entity other than the predefined ones refuses the response, since seal could not be sure
where the token is.

Each field has a name for the new value (`as`) and names its policy in `definitions`. A new
value gets the rules of that definition, plus the same `definitions`:

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "auth.example.com", "path": "/oauth/token" },
    "inject": { "form_field": { "name": "client_secret" } },
    "seal_response": {
      "format": "json",
      "fields": [
        { "at": "/access_token", "as": "access_token", "policy": "api" },
        { "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }
      ]
    }
  }],
  "definitions": {
    "api": { "rules": [{
      "destination": { "scheme": "https", "host": "api.example.com" },
      "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } }
    }] },
    "refresh": { "rules": [{
      "destination": { "scheme": "https", "host": "auth.example.com", "path": "/oauth/token" },
      "inject": { "form_field": { "name": "refresh_token" } },
      "seal_response": {
        "format": "json",
        "fields": [
          { "at": "/access_token", "as": "access_token", "policy": "api" },
          { "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }
        ]
      }
    }] }
  }
}
```

A field may also name claims to return in plaintext, for a token that is a JWT. Some
providers put what an application needs in the token itself: its expiry, or which tenant
it was issued for. seal returns the named claims in the reply's `claims`, by field name,
as a JSON object:

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "identity.xero.com", "path": "/connect/token" },
    "inject": { "form_field": { "name": "client_secret" } },
    "seal_response": {
      "format": "json",
      "fields": [{
        "at": "/access_token", "as": "access_token", "policy": "api",
        "expose_claims": ["authentication_event_id", "exp"]
      }]
    }
  }],
  "definitions": {
    "api": { "rules": [{
      "destination": { "scheme": "https", "host": "api.xero.com" },
      "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } }
    }] }
  }
}
```

At most 8 claims a field, each at most 1 KiB as JSON; a larger one is left out. A token
that is not a JWT, or lacks a claim, exposes nothing and the response is sealed as usual.
seal reads the claims without checking the token's signature, and never returns the
signature, so the claims are no use as a credential. Name only claims that are not
secret.

The refresh token's definition names itself, so each rotation produces a byte-identical
policy: rotations are unlimited, and the policy does not grow. Cycles are safe, because one
response seals its fields once.

An STS response, located by element path:

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "sts.amazonaws.com" },
    "inject": { "aws_sigv4": {
      "region": "us-east-1", "service": "sts",
      "access_key_id": { "field": "access_key_id" }, "payload": ["computed"]
    } },
    "plain": ["access_key_id"],
    "seal_response": {
      "format": "xml",
      "fields": [{
        "at": "AssumeRoleResponse/AssumeRoleResult/Credentials/SessionToken",
        "as": "session_token",
        "policy": "session"
      }]
    }
  }],
  "definitions": {
    "session": { "rules": [{
      "destination": { "scheme": "https", "host": "s3.amazonaws.com" },
      "inject": { "companion": {} }
    }] }
  }
}
```

And a form-encoded one, for providers that respond that way:

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "provider.example.com", "path": "/token" },
    "inject": { "form_field": { "name": "client_secret" } },
    "seal_response": {
      "format": "form",
      "fields": [{ "at": "access_token", "as": "access_token", "policy": "api" }]
    }
  }],
  "definitions": {
    "api": { "rules": [{
      "destination": { "scheme": "https", "host": "api.provider.example.com" },
      "inject": { "header": { "name": "Authorization", "format": "token {}" } }
    }] }
  }
}
```

## Shared values

A value is normally usable only with requests for the record it is bound to. A platform's
credential, such as the client secret of an OAuth app every tenant uses, is sealed once and
marked `shared`, so that it can be presented with any tenant's request. Only its sealer
decides this: a value sealed from a response is never shared, so a tenant's tokens stay
with the tenant's record.

A shared credential should also say which uses are allowed. `require_form` makes seal check
the caller's form body before sending: each listed field must appear exactly once, with one
of the listed values. Here a shared client secret may only be used for the grants that act
for a user who consented, never for `client_credentials`, which would act as the app
itself.

A required field may not be named in the URL's query either, by the caller or by a query
injection of another value presented with it. Some providers read parameters from both and
prefer the query, which would put that value in place of the one seal checked.

```json
{
  "rules": [{
    "destination": { "scheme": "https", "host": "auth.example.com", "path": "/oauth/token" },
    "inject": { "form_field": { "name": "client_secret" } },
    "require_form": { "grant_type": ["authorization_code", "refresh_token"] }
  }],
  "shared": true
}
```

The builder's `oauth_client` does this when `shared` is set, and refuses to share a JWT
bearer grant key, since that grant acts as the key's owner.

## Verification

A webhook's signing secret is never sent anywhere: the application uses it to check that
a message came from the provider. With `verify`, the application asks seal instead, with
the message and the code that came with it, and seal answers yes or no. A policy with
`verify` needs no `rules`, and then its secret can go nowhere.

```json
{ "verify": { "hmac": { "hash": "sha256" } } }
```

`hash` is `sha1`, `sha256` or `sha512`. The caller builds the message as the provider
signs it, such as Slack's `v0:<timestamp>:<body>`, and decodes the code to bytes. seal
compares the whole code in constant time and never returns one, so a caller can check
codes but cannot make them, nor find one a byte at a time. The builder's
`webhook_hmac(hash)` makes this policy.

Some providers sign nothing: they send back, with each webhook, a token the application
chose when it registered the webhook, such as Telegram's `secret_token` in
`X-Telegram-Bot-Api-Secret-Token`. `equals` checks such a token:

```json
{ "verify": "equals" }
```

The caller presents the token that came with the webhook in place of the code, and no
message: the token does not cover one, and seal refuses a call that sends one. seal
compares the whole token in constant time, and a value sealed empty matches nothing. A
caller can try tokens, at the rate its keyset allows, so the token must be long and
random: seal a generated one, not one a person chose. The builder's `webhook_token()`
makes this policy.

A platform's own webhook secret, such as one Slack app's for every tenant, can also be
`shared`:

```json
{ "verify": { "hmac": { "hash": "sha256" } }, "shared": true }
```

A policy may have both `rules` and `verify`. A value sealed from a response never has
`verify`.

## Intake

A policy is chosen by whoever seals, so a secret sealed in a browser or a script has
whatever policy that browser or script gave it. Where the application is to decide
where a secret may go and still never hold it, the secret is sealed under an intake
policy instead: one that allows nothing, and names the policy each secret is to have.
seal's `admit` then seals each secret under the policy named, and under no other
([`integrating.md`](integrating.md#taking-in-a-secret-without-holding-it)).

```json
{
  "intake": {
    "outputs": {
      "api_key": "ksDuskwoEUsOeEeE5i_NObMkhp-_ZJmlJ2CK1cmBYWQ",
      "signing_secret": "pzLeGqSSkVqCIif-KjedcMI-ewPffAqrmrL0FFoStRI"
    },
    "not_after": 1800000000
  }
}
```

- `outputs` names each field of the [intake envelope](format.md#intake-envelopes) that
  may become a stored value, and the SHA-256 of that value's policy in canonical form,
  in base64url. One to 16 fields. The digest covers the whole policy, `shared` included,
  so a value is shared only if the policy named for it is.
- `not_after` is a time in seconds since the Unix epoch, after which seal refuses to
  admit the envelope. Whoever seals the envelope writes it, so seal also refuses one
  further ahead than the operator's `limits.max_intake_lifetime`.

A policy with `intake` has no `rules`, `definitions` or `verify` and is not `shared`.
Its value serves no request: `send`, `connect`, `verify` and `presign` refuse it with
`POLICY_DENIED`. An output's policy is never itself an intake.

`Policy::for_intake(outputs, not_after)` makes this policy from the outputs' policies,
and `Offer::for_intake` the whole of what a sealer is handed. `Policy::digest` is the
digest alone.

## Limits

Each limit can only tighten the global limit of the same name, so a sealed policy can never
raise seal's memory ceiling. None may be zero.

```json
{ "rules": [{
  "destination": { "scheme": "https", "host": "api.example.com" },
  "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } },
  "limits": {
    "buffer_cap_bytes": 65536,
    "idle_timeout_s": 30,
    "connect_timeout_s": 5,
    "first_byte_timeout_s": 30,
    "buffered_total_timeout_s": 30,
    "max_stream_duration_s": 3600,
    "pg_max_session_s": 3600,
    "ssh_max_session_s": 3600,
    "ftps_max_session_s": 3600
  }
}] }
```

## Weakening options

Options that weaken a guarantee are named for it, and are off by default.

| Option | On | Effect |
|---|---|---|
| `allow_private_destination` | A rule | Allows an internal address (loopback, RFC 1918, CGNAT, unique-local), if the deployment's configuration names its range in `private_rule_cidrs`, and every value presented with this one sets it too. Never a link-local or metadata address |
| `allow_plain_http` | A rule | Allows plain HTTP. Required for scheme `http`, and invalid otherwise |
| `allow_injected_path` | A rule | Lets the value go with one that [injects into the path](#path) with exactly this prefix. The request is then sent under that prefix, filled by whichever such value is presented |
| `allow_unsigned_payload` | `aws_sigv4` | Allows `UNSIGNED-PAYLOAD` |
| `allow_presign` | `aws_sigv4`, `azure_shared_key` | Lets the caller have a presigned URL or shared access signature for one object, lasting at most `max_expiry_s`. The caller can copy it and pass it on, and it works without seal, unaudited, until it expires |
| `tls: "unverified"` | A Postgres destination | TLS with whatever certificate the server presents, as libpq's `sslmode=require`. Anyone on the path can pass as the server and read the session. SCRAM only |
| `tls: "plaintext"` | A Postgres destination | No TLS, as libpq's `sslmode=disable`. Anyone on the path can read and change the session. SCRAM only, and only where the operator sets `honour_plaintext_postgres_rules` |
| `allow_md5` | `pg_password` | Allows MD5 authentication |
| `allow_cleartext_password` | `pg_password` | Allows a cleartext password |
| `require_channel_binding` | `pg_password` | Not a weakening: refuses any login but SCRAM-SHA-256-PLUS. Cannot go with the two above |

```json
{ "rules": [{
  "destination": { "scheme": "http", "host": "10.0.0.5", "port": 8080 },
  "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } },
  "allow_private_destination": true,
  "allow_plain_http": true
}] }
```

## Options no longer used

seal seals credentials and decides where they go. What a request does once it is there
is for the credential's own permissions at the provider: IAM, an API key's scopes, a
Postgres role's privileges. These options once limited that, and seal no longer acts on
them. They are still read, so that a value sealed with one opens, and the builders no
longer write them.

| Option | On | Once |
|---|---|---|
| `allow_headers` | `aws_sigv4` | Let the caller set ACL, grant and copy headers. Every `X-Amz-*` header but the signing ones now passes |
| `allow_copy_from_any_bucket` | `aws_sigv4` | Let a copy read from outside the rule's path prefix. A copy's source is no longer checked |
| The `allowed` list of a named `region` or `service` | `aws_sigv4` | Held the caller to listed regions or services |
| `methods`, for requests | A rule | Held requests to the listed methods. It now bounds only presigned URLs |
| `databases` | A Postgres destination | Listed the databases a session might name |
| `allow_replication` | A Postgres destination | Allowed a replication session, refused otherwise |

A value sealed with one of these was sealed with a limit seal no longer keeps. If the
limit matters, set it where the credential is issued.

## The builder

`seal_format::policy::builder` produces correct policies for the common cases, with companion
rules generated. It accepts `https` endpoints only, and sets a weakening option only where a
function is named for it or takes it as an argument, so that it is visible where it is used;
plain HTTP and private addresses have to be written out. An endpoint's host may be a
[pattern](#host-patterns), as in `https://*.example.com/`.

| Function | Produces |
|---|---|
| `bearer(api_base)` | A bearer token for an API |
| `api_key_header(api_base, name)` | An API key in a header |
| `path_secret(api_base, prefix)` | A secret in the URL's path, such as a Telegram bot token |
| `basic(api_base, username)` | A password for basic auth |
| `oauth_client(config)` | Policies for an OAuth client secret or signing key, and for a password. Its tokens are limited to where they belong, and its refresh token's definition names itself |
| `aws(region, service, endpoint, access_key_id, session_token, payload)` | A secret access key |
| `aws_scoped(region, service, endpoint, access_key_id, session_token, payload)` | A secret access key whose region or service the caller may name with each request, in a plain field the rule then lists |
| `azure(account, service, endpoint)` | An account key |
| `client_cert(api_base, cert, chain)` | A client certificate's private key |
| `webhook_hmac(hash)` | A webhook signing secret, which only verifies |
| `webhook_token()` | A token a provider sends back with each webhook, which only verifies |
| `registered_webhook_token(register_url, path_prefix, token_field, url_field, webhook_url)` | Such a token that is also sent when the webhook is registered, with a secret [in the path](#path), and only for that webhook's URL: Telegram's `setWebhook` |
| `postgres(host, port, user)` | A Postgres password, with SCRAM only and the server verified |
| `postgres_with_tls(host, port, user, tls)` | A Postgres password, with SCRAM only, for a server verified against its own CA or [not verified](postgres.md#servers-that-cannot-be-verified) |
| `ssh_key(host, port, user, host_keys)` | An SSH private key, for a server holding one of `host_keys` |
| `ssh_password(host, port, user, host_keys)` | An SSH password, for a server holding one of `host_keys` |
| `ftp_password(host, port, user, implicit_tls, tls)` | An FTP password, for an FTPS server whose certificate `tls` verifies |
| `encrypt_certificate(endpoint, template, from, into, terms, key_id_into)` | An encrypted plaintext, under a certificate the caller sends, which must chain to `terms.anchors` and carry `terms.subject` and `terms.key_usage` |
| `encrypt_pinned(endpoint, template, from, into, spki_sha256, key_id_into)` | The same, under a key whose DER `SubjectPublicKeyInfo` is pinned |

A part of a composite credential comes from a `PartSource`: `Literal` fixes it in the policy,
`Plain` lists it in `plain`, and `Sealed` generates a companion policy for that field, returned
in `companions`.
