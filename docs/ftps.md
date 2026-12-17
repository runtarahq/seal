# seal: FTPS

How an application uses a sealed FTP password, such as to download files from a
partner's FTPS server or to upload to it. seal is the FTP client: it verifies the
server's certificate, logs in, and does one operation the application asks for. The
application gets the file or the listing, and never the password.

FTP is not one stream: each transfer opens a connection of its own, which has to be
protected and tied to the login. So unlike SSH, where the application speaks SFTP over
the channel seal opens, here it asks seal for an operation, and seal speaks FTP.

## Using a session

`ftp` does one operation, with its own login, and returns once the server has taken it.

```rust
let server = |operation| FtpRequest {
    keyset: keyset.clone(),
    item: item.clone(),
    sealed: BTreeMap::from([(FieldName::new("password")?, sealed_password.clone().into())]),
    plain: BTreeMap::new(),
    host: "ftp.example.com".to_owned(),
    port: 21,
    operation,
};

// A listing.
let FtpReply::Listing(entries) = client
    .ftp(server(FtpOperation::List("outgoing".to_owned())))
    .await?
else {
    unreachable!()
};

// A download: read the file to its end, then ask whether the server sent all of it.
let FtpReply::Transfer(mut download) = client
    .ftp(server(FtpOperation::Get("outgoing/report.csv".to_owned())))
    .await?
else {
    unreachable!()
};
let mut report = Vec::new();
download.stream.read_to_end(&mut report).await?;
download.done.await?;

// An upload: under a temporary name, renamed once the server has all of it.
let FtpReply::Transfer(mut upload) = client
    .ftp(server(FtpOperation::Put("incoming/orders.csv.part".to_owned())))
    .await?
else {
    unreachable!()
};
upload.stream.write_all(&orders).await?;
upload.stream.shutdown().await?; // the end of the file
upload.done.await?;
client
    .ftp(server(FtpOperation::Rename {
        from: "incoming/orders.csv.part".to_owned(),
        to: "incoming/orders.csv".to_owned(),
    }))
    .await?;
```

The operations are `List`, `Get`, `Put`, `Delete`, `Rename`, `Mkdir` and `Rmdir`. A
path is the server's, relative to the directory the user logs in to unless it starts
with `/`, at most 1024 bytes, with no control characters. A listing's path may be empty,
for that directory, and may not start with `-` (ignoring leading spaces).

- A download is read to its end, and `done` then says whether the server sent all of
  it. Read the stream to its end before `done`: a download waits for the application
  to read it, as any pipe does.
- An upload is written, and shutting the stream down ends the file; `done` then says
  whether the server took all of it.
- Dropping an upload's stream without shutting it down abandons the upload, and so does
  dropping both the stream and `done` before the transfer ends. seal cuts the
  connection off without ending the file, so the server does not take it as complete,
  and records the session as `cancelled`. Like any FTP client's, an upload cut off may
  leave part of a file on the server, which is why an upload goes under a temporary
  name until `done`.
- An entry of a listing has its name, whether it is a file, a directory or a link, and
  where the server says, its size and when it changed. Servers that offer `MLSD` say
  this in a form meant to be read; for others seal reads `LIST`, whose form the server
  chooses: the Unix `ls -l` form most use, or the DOS form of IIS. `LIST` leaves out
  the year or the time zone, so an entry from it has no time.

Each path is written into seal's audit record. Keep secrets of the application's own
out of them.

## The policy

An FTPS destination names the host and port exactly, the user, whether TLS starts as
the connection opens, and how the server's certificate is verified.
[`policy.md`](policy.md#ftps) has every option.

```json
{ "rules": [{
  "destination": {
    "scheme": "ftps", "host": "ftp.example.com", "port": 21,
    "user": { "literal": "ingest" },
    "tls": { "pin": ["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="] }
  },
  "inject": { "ftp_password": {} }
}] }
```

The builder makes this: `builder::ftp_password(host, port, user, implicit_tls, tls)`.
The user can be a literal, a plain field the rule lists, or a sealed companion.

### Explicit and implicit TLS

Most servers take a plain connection on port 21 and start TLS when the client asks
with `AUTH TLS` (explicit FTPS); seal does that by default. Some take TLS from the
start, usually on port 990 (implicit FTPS): set `"implicit_tls": true`. seal never
speaks FTP without TLS, and refuses a server that will not start it.

### The server's certificate

FTP sends the password itself, so seal sends it only to a server whose certificate it
has verified, and there is no option to skip that.

- `"tls": "verify_full"`, the default, verifies the certificate against the configured
  roots and the host name, as for HTTPS.
- `{ "ca": "-----BEGIN CERTIFICATE-----…" }` verifies it against a CA of the server's
  own.
- `{ "pin": ["sha256//…"] }` pins the certificate's public key, and checks nothing else
  about it. This is for the many servers with a self-signed certificate, which a `ca`
  cannot verify when the certificate says it is a CA itself, as `openssl req -x509`
  makes one by default.

A pin is the SHA-256 of the public key, written as curl's `--pinnedpubkey` takes it.
Get it from the server's operator, or compute it and check it against the operator's
copy before sealing it:

```sh
openssl s_client -connect ftp.example.com:21 -starttls ftp </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

For implicit FTPS, leave out `-starttls ftp` and use the server's TLS port. Pin each
key the server may use while the value is in use, up to eight: to move a server to a
new key, add its pin, reseal (`seal reseal --rewrite-policies`), then change the
server.

### What the session may do

seal allows a value to log in to one server, as one user, and to do the operations
above. What that user may do, such as reading only, or within one directory, is for the
server's configuration, as a Postgres role's privileges are for the database. For
vsftpd, a user held to its home, read-only:

```text
chroot_local_user=YES
write_enable=NO
```

## The session

1. seal connects to an address it has checked, like any destination. A private address
   needs `allow_private_destination` and an operator whose `private_rule_cidrs` hold it.
2. It starts TLS, at once or with `AUTH TLS`, offering TLS 1.3 and 1.2 with rustls's
   safe defaults. Anything the server sends in plaintext after agreeing to `AUTH TLS` is
   refused: it would otherwise be read as if it came over TLS.
3. The server's certificate is verified as the policy says, or the session ends with
   `UPSTREAM_TLS` and no login is tried.
4. seal logs in as the policy's user, with the password.
5. It has every data connection protected (`PBSZ 0`, `PROT P`), or ends the session,
   and asks for binary transfers (`TYPE I`).
6. For a transfer or a listing, it opens a passive data connection (`EPSV`, or `PASV`
   for an older server) to the address of the control connection, whatever the
   server's reply names, on an unprivileged port (`>= 1024`): a server cannot point
   seal at another host or a privileged service on the same host. TLS on each data
   connection resumes the control connection's session, which servers such as vsftpd
   and ProFTPD require, so that whoever opens it is shown to be whoever logged in, and
   downloads and listings require TLS `close_notify` so a network attacker cannot
   silently truncate them. There is no active mode.
7. Then `QUIT`.

## Errors

Every failure before the server takes the operation makes `ftp` fail with a
`SealError`:

| Cause | Code |
|---|---|
| A server or port the policy does not allow | `POLICY_DENIED` |
| A path, a user or a password with a line end or NUL, an empty path, or a path over 1024 bytes | `BAD_REQUEST` |
| The server cannot be reached | `UPSTREAM_CONNECT` |
| The server will not start TLS or protect data connections, or its certificate is not the policy's | `UPSTREAM_TLS` |
| The server refused the user or the password | `FTP_AUTH_FAILED` |
| The server refused the operation, such as a file that is not there | `FTP_REFUSED` |
| The server did not answer within `connect_timeout` or the idle timeout | `UPSTREAM_TIMEOUT` |

`FTP_AUTH_FAILED` and `FTP_REFUSED` end with the server's reply code, such as `550`.
The server's text is never passed on. Once a transfer is under way, a failure is in
`done`.

## Limits

A session ends when nothing moves for the idle timeout, or at `ftps_max_session`
(default 8 hours), whichever comes first. A rule's `ftps_max_session_s` can shorten it.
Each session is one operation, so a long transfer is one session. A listing holds one
of `max_concurrent_buffered` and is capped at `buffer_cap` bytes (and 100,000 entries,
with each line at most 4096 bytes). Each active transfer or listing holds two upstream
connections (control and data) against `pools.max_upstream_connections`.

A transfer is recorded as `started` once the server has taken it, before the
application can use it, and again when it ends, with its bytes each way and the
server's final reply code in `status`. Its record has `op` `ftp`, the operation as its
`method`, its `path`, and for a rename, the new path in `to`. A caller needs the
`connect` operation, as for SSH. Each session holds one of `max_concurrent_streams`.

## Tested against

vsftpd 3.0.5, ProFTPD 1.3.8 with `mod_tls`, and Pure-FTPd 1.0.52, each in a container
built on a pinned Alpine image, in all three modes (`crates/seal/tests/ftps.rs`). vsftpd
(`require_ssl_reuse`) and ProFTPD (by default) refuse a data connection that does not
resume the control connection's TLS session; Pure-FTPd requires TLS for logins and data
(`-Y 3`).

- a listing, from `LIST` (vsftpd) and from `MLSD` (ProFTPD, Pure-FTPd);
- downloading a 5 MB file, uploading 1.5 MB under a temporary name, renaming it into
  place and reading it back, making and removing a directory, and deleting a file;
- explicit TLS, and implicit TLS on port 990 (vsftpd, ProFTPD);
- TLS 1.3, and TLS 1.2 only (ProFTPD), whose sessions resume differently;
- a self-signed certificate that says it is a CA, pinned, and refused as a `ca`; a
  certificate from a CA of the server's own, verified with the host name, and refused
  against the public roots;
- a wrong password, a pin of another key, and a file that is not there.

`crates/seal-broker/tests/ftps.rs` tests the rest against a server in the test, which
requires session reuse as vsftpd does, over TLS 1.3, TLS 1.2 or either: a server that
offers no TLS, sends more in plaintext after agreeing to `AUTH TLS`, names another
address in its `PASV` reply, will not protect data connections, or says nothing; paths,
users and passwords with line ends; an upload the caller abandons; and an FTPS value at
an HTTP or SSH endpoint. Without Docker, `crates/seal/tests/modes.rs` (`ftps_*`) runs
operations, refusals and an abandoned upload in all three modes.
