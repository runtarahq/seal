# seal: the protocol

seal's service speaks gRPC, package `seal.v1`, defined in
[`crates/seal-proto/proto/seal/v1/seal.proto`](../crates/seal-proto/proto/seal/v1/seal.proto).
Applications in Rust use [`seal-client`](../crates/seal-client), which hides all of this
behind one interface for every mode. This document is for other languages, and for
reviewing what crosses the boundary.

`seal.v1` is stable from the first release. A breaking change goes to `seal.v2`, served
alongside `seal.v1` for one release.

## Transports

| Mode | Transport | Who the caller is |
|---|---|---|
| Process on the same host | HTTP/2 over a Unix socket | The peer's uid, from the socket's credentials |
| Separate machine | HTTP/2 over TLS 1.3 with a client certificate | The certificate's subject, such as `CN=app,O=Example` |

A caller seal does not know is refused when it connects, before any request is read:
the connection is closed. A known caller is then held to the keysets the configuration
gives it.

## `Send`

`rpc Send(stream SendIn) returns (stream SendOut)` sends one HTTP request using sealed
values.

The caller sends:

1. One `SendHead`: the keyset and item, the sealed values as envelope JSON by field name,
   any plain parts of a credential, the method, an absolute URL, and the headers.
2. Any number of `body` chunks, each at most 64 KiB.
3. One `end`. A stream that stops without `end` is a body that was cut off, and the
   request fails rather than send an incomplete body.

seal replies with:

1. One `ResponseHead`: the status, headers, any values sealed from the response, as
   envelope JSON by field name, and any claims their policy exposes, as a JSON object by
   field name.
2. Any number of `body` chunks, each at most 64 KiB.
3. A `Trailer`, only if the body failed after the head was sent.

HTTP/2 flow control carries backpressure both ways: seal reads from the provider only as
fast as the caller reads from seal, and the other way round.

## Errors

A refusal or failure before the response head is a gRPC status. The `seal-error-code`
metadata holds the code, and the message holds identifiers and static text only: never a
value, a header, a body or a query string. After the head, a failure is a `Trailer` with
the same code.

| Code | Meaning | Retry? |
|---|---|---|
| `CALLER_DENIED` | The caller may not use this keyset, make this call, make an admin call, or destroy this keyset | No |
| `BAD_REQUEST` | The request is malformed | No |
| `OPEN_FAILED` | A sealed value did not open: wrong item, field or key | No |
| `KEYSET_UNKNOWN` | The keyset has no keys | No |
| `KEYS_UNAVAILABLE` | The keys could not be loaded | Yes |
| `POLICY_DENIED` | No rule allows this request, or the value may not verify: a bug or an attack. For `Admit`: the envelope is not an intake, does not name a field, or its time is further ahead than seal admits. An intake envelope presented to any other call | No |
| `DESTINATION_REFUSED` | The destination's address is refused | No |
| `CONFLICT` | Rules conflict, or the caller set something an injection sets. For a keyset call: it already exists, has as many keys as it may, or the key source cannot delete | No |
| `BODY_TOO_LARGE` | A body that has to be buffered, or a message to verify, is over the cap | No |
| `RESPONSE_TOO_LARGE` | A response that has to be sealed is over the cap; nothing of it is returned | No |
| `RESPONSE_UNPARSEABLE` | A response that has to be sealed could not be parsed, or a response repeats a credential seal sent | No |
| `UPSTREAM_CONNECT`, `UPSTREAM_TLS`, `UPSTREAM_RESET` | The provider could not be reached, or failed | Yes |
| `UPSTREAM_TIMEOUT` | No progress within a timeout | Yes |
| `PG_AUTH_FAILED` | A Postgres login failed | No |
| `SSH_HOST_KEY` | An SSH server did not prove it holds any of the rule's pinned host keys, so nothing was sent to it: the server's key changed, or something is in its place | No |
| `SSH_AUTH_FAILED` | An SSH login failed, or an RSA key's server takes only SHA-1 signatures | No |
| `FTP_AUTH_FAILED` | An FTP login failed. The message ends with the server's reply code, such as 530 | No |
| `FTP_REFUSED` | An FTP server refused an operation, such as a file that is not there or a directory that is not empty. The message ends with the server's reply code, such as 550, and never has the server's text | No |
| `LIMIT_EXCEEDED` | A rate or concurrency limit was reached | Yes |
| `INTAKE_STALE` | An intake envelope is past its `not_after`, or a policy is not the one it names for a field. Not as it is: make a new offer and have the secret sealed again | No |
| `INTAKE_INVALID` | An intake envelope's secret is not an object of fields, a field that is not optional is absent, or one does not fit in a value | No |
| `INTERNAL` | seal failed, or could not write an audit record | No |

A request with a body is never retried by seal, and must not be retried blindly by the
caller either: the provider may have acted on it.

## `Verify`

`rpc Verify(stream VerifyIn) returns (VerifyReply)` says whether a message's
authentication code was made with a sealed secret: a webhook's signature, checked without
the application holding the signing secret. The value's policy must have
[`verify`](policy.md#verification).

The caller sends one `VerifyHead` (the keyset and item, the field and its envelope JSON,
`value_item` for a shared value, and the code as bytes), then the message in `message`
chunks of at most 64 KiB, then one `end`. seal reads the message whole, up to the buffer
cap, and replies `valid`. A code that does not match is `valid = false`, not an error:
`POLICY_DENIED` means the value may not verify at all. seal never returns a code, and
only one of the hash's full length can match.

For a value whose policy has `"verify": "equals"`, `mac` is the token that came with the
webhook and there is no message: the caller sends the head, then `end`. A call that
sends a message is refused with `BAD_REQUEST`.

## `Presign`

`rpc Presign(PresignRequest) returns (PresignReply)` returns a presigned S3 URL, or a Blob
URL with a shared access signature, for one object ([`signing.md`](signing.md#presigned-urls)).
The request has the keyset, item, sealed and plain fields and `items` as in `SendHead`,
the method, the object's URL and `expires_s`. Nothing is sent anywhere.

The reply's `url` is a credential, unlike anything else seal returns: it works without
seal until it expires. `POLICY_DENIED` means the rule does not set `allow_presign`, or not
for this request or this long.

## `Admit`

`rpc Admit(AdmitRequest) returns (AdmitReply)` seals the fields of an
[intake envelope](format.md#intake-envelopes) as values to store: secrets sealed where
they were entered, which the caller never holds. Nothing is sent anywhere.

The request has the keyset and item the envelope is bound to, the envelope's JSON, and
`outputs`: for each field wanted, its name, the JSON of the policy to seal it under, and
whether it is `optional`. The reply's `sealed` is envelope JSON by field name. Each
value is sealed to the keyset's current key, and bound to the same keyset and item and
to the field of its name.

seal seals a field only under the policy whose digest the envelope names for it, so the
caller presents the policies it made the offer from, derived again; it need keep
nothing in between. A policy that differs, or an envelope past its `not_after`, is
`INTAKE_STALE`: both happen without an attack, when a form was left open or the
application was deployed between the offer and the save, and the answer to both is a new
offer. A field the envelope does not name is `POLICY_DENIED`, as is an envelope that is
not an intake, so a stored value never gets a new policy this way.

Either every field asked for is sealed, or the call fails and returns none. A field
that is absent fails it with `INTAKE_INVALID`, unless it is `optional`, in which case
the reply has no value for it. Members of the envelope's object that no output names are
dropped, and nothing says they were there. The same envelope can be admitted again
until its `not_after`, and gives the same fields under the same policies.

## Administrative calls

`GenerateKeyset` and `Rotate` need a caller with `admin = true`, and every call is
audited. They store the wrapped key in seal's key source and return it. No private key
leaves seal unwrapped.

`PublicKeys` answers a caller that may use the keyset, or administers it: an application
needs the public key to have a secret sealed, and a public key is not secret. The last
key is the current one. Every call is audited.

`DestroyKeyset` deletes every key of a keyset from the key source, and cannot be undone.
It needs a caller with `destroy_keysets = true` that may use the keyset; `admin` is
neither needed nor enough. It is audited as `destroy_keyset`. `KEYSET_UNKNOWN` means
there was nothing to delete, and `CONFLICT` that the key source cannot delete.

## `Info`

Any known caller may ask for the mode, version and buffer cap. Applications should show
the mode, since it decides what a compromised application gets.

## `Connect`

A Postgres session ([`postgres.md`](postgres.md)). The first message is a `ConnectHead`:
the keyset, item, sealed and plain fields as in `SendHead`, `items` for shared values,
and the server's host and port. Every check that needs no network runs before seal
answers: the caller's keysets, opening the values, and the policy. A refusal is a status,
with no messages.

After that, the caller's `data` messages are the Postgres session's bytes, as a client
would send them to a server, and seal's are the server side. seal logs in, then relays.
A failure during the login reaches the caller as a Postgres `ErrorResponse` in the data;
seal then ends the stream with a `Trailer` naming the code. A cancel is a session of its
own whose only bytes are a `CancelRequest`.

## `ConnectSsh`

An SSH session ([`ssh.md`](ssh.md)). The first message is a `ConnectSshHead`: the
keyset, item, sealed and plain fields, `items` for shared values, the server's host and
port as in `ConnectHead`, the `channel` to open, `SSH_CHANNEL_SFTP` or
`SSH_CHANNEL_EXEC`, and for a command, the `command`, at most 4096 bytes. It needs the
`connect` operation, and is audited as `connect`.

seal answers only once the channel is open: it has checked the caller, opened the
values and checked the policy, connected, seen the server prove a pinned host key,
logged in and been granted the subsystem or had the command taken. Any refusal or
failure up to then is a status, with no messages, such as `SSH_HOST_KEY` or
`SSH_AUTH_FAILED`: what the channel carries, such as SFTP, has no way to report seal's
errors.

After that, the caller's `data` messages are what it sends on the channel, and seal's
`ConnectSshOut` messages are what the server sends: `data`, and for a command `stderr`
for its error output. The caller ends its side, which for a command is the end of its
input, by ending its stream. A command's reply ends with `exit`, its exit status or the
name of the signal that ended it, after all its output. A failure after the channel
opened, such as the idle timeout or the session's limit, ends the stream with a
`Trailer` naming the code instead.

A caller that resets the call before a command ends, or stops taking the reply, has
gone away: seal sends the command `TERM`, closes the channel, and records the session
as `cancelled`.

## `Ftp`

One operation on an FTPS server ([`ftps.md`](ftps.md)). The first message is an
`FtpHead`: the keyset, item, sealed and plain fields, `items` for shared values, the
server's host and port as in `ConnectHead`, the `operation`, its `path`, and for a
rename only, the new path in `to`. A path is at most 1024 bytes and has no line end or
NUL; a listing's may be empty, for the directory the user logs in to, and may not start
with `-`. It needs the `connect` operation, and is audited as `ftp`, with the operation
as the method.

| `operation` | Does | Reply |
|---|---|---|
| `FTP_OPERATION_LIST` | Lists a directory, with `MLSD` where the server offers it and `LIST` otherwise | `entries`, in one or more messages, then `done` |
| `FTP_OPERATION_GET` | Downloads a file | `data`, then `done` |
| `FTP_OPERATION_PUT` | Uploads a file, replacing any that is there | `done` |
| `FTP_OPERATION_DELETE` | Deletes a file | `done` |
| `FTP_OPERATION_RENAME` | Renames `path` to `to` | `done` |
| `FTP_OPERATION_MKDIR` | Makes a directory | `done` |
| `FTP_OPERATION_RMDIR` | Removes an empty directory | `done` |

seal answers only once the server has taken the operation: it has checked the caller,
opened the values and checked the policy, connected, verified the server's certificate,
logged in, and had the server start the transfer or listing, or make the change. Any
refusal or failure up to then is a status, with no messages, such as `UPSTREAM_TLS`,
`FTP_AUTH_FAILED` or `FTP_REFUSED`.

For an upload, the caller's `data` messages are then the file, and one `end` message
ends it. seal answers with `done` once the server confirms it has all of it. A stream
that ends without `end`, or a call that is reset, has abandoned the upload: seal cuts
the data connection off without ending it, the server does not take the file as
complete, and the session is recorded as `cancelled`. A file abandoned part-way may be
left on the server, as with any FTP client: upload under a temporary name and rename it
after `done`.

For a download, `data` is the file. `done` comes after all of it, once the server
confirms it sent all of it; a reply that ends without `done` is a file that may be cut
off, and ends with a `Trailer` naming the code. A caller that resets the call or stops
taking the reply abandons the download.

An entry has its `name`, its `kind`, and where the server says, its `size` and
`modified` time in seconds since the Unix epoch. `modified` comes from `MLSD` only:
`LIST` leaves out the year or the time zone.
