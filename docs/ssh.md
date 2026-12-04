# seal: SSH sessions

How an application uses a sealed SSH key or password, such as to download files from a
partner's SFTP server or to run a command on a host. seal is the SSH client: it checks
the server's host key, logs in, and opens the channel. The application gets the
channel's bytes and never the key or the password.

## Using a session

The application opens a session with `connect_ssh`, naming the server and the channel
and presenting the sealed values. For SFTP, it then runs an SFTP client over the
returned stream, such as `russh-sftp`'s, as it would over an SSH client's `sftp`
subsystem. There is no SSH in the stream, only SFTP. The leg to seal is already
protected (in-process, a Unix socket, or mutual TLS), and seal has already logged in.

```rust
let stream = client
    .connect_ssh(SshConnectRequest {
        keyset,
        item,
        sealed: BTreeMap::from([(FieldName::new("key")?, sealed_key.into())]),
        plain: BTreeMap::new(),
        host: "sftp.example.com".to_owned(),
        port: 22,
        channel: SshChannel::Sftp,
    })
    .await?;
let sftp = russh_sftp::client::SftpSession::new(stream).await?;
let report = sftp.read("outgoing/report.csv").await?;
sftp.write("incoming/orders.csv", &orders).await?;
sftp.close().await?;
```

`connect_ssh` returns once the channel is open. Up to then, a failure makes it fail
with its code. After that, the session lasts until the application closes its end of
the stream or the server closes the channel, and the stream then ends.

## Running a command

`ssh_exec` runs one command and returns once the server has taken it. Its `stdout` is
the command's input and output, its `stderr` the command's error output, and `exit`
says how it ended: `SshExit::Status`, or `SshExit::Signal` with the signal's name, such
as `KILL`. A status other than 0 is the command's answer, not an error.

```rust
let SshExec { mut stdout, mut stderr, exit } = client
    .ssh_exec(SshExecRequest {
        keyset,
        item,
        sealed: BTreeMap::from([(FieldName::new("key")?, sealed_key.into())]),
        plain: BTreeMap::new(),
        host: "build.example.com".to_owned(),
        port: 22,
        command: "pg_dump --format=custom app | gzip > /backups/app.gz".to_owned(),
    })
    .await?;
stdout.shutdown().await?; // no input: the command sees end of file
let (mut out, mut err) = (Vec::new(), Vec::new());
tokio::try_join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err))?;
match exit.await? {
    SshExit::Status(0) => {}
    other => tracing::warn!(?other, "the backup failed"),
}
```

- The command is one string, which the server's shell for the user runs, so quoting
  its arguments is the application's job. It is at most 4096 bytes; a longer script
  goes on its input, such as `sh -s` with the script written to `stdout`.
- The command is written into seal's audit record as it was sent. Pass the
  application's own secrets to a command on its input, never in it.
- Shutting down `stdout`'s write side ends the command's input. Read `stdout` and
  `stderr` at the same time, or drop the one not wanted: output nobody reads holds the
  command up once its buffer is full, as with any pipe. Output dropped is discarded,
  and the command goes on.
- Dropping `stdout`, `stderr` and `exit` all before the command ends stops it: seal
  sends it `TERM`, closes the channel, and records the session as `cancelled`.
- seal asks for no terminal, sets no environment variables and forwards no agent or X11:
  the command alone.

A shell, a terminal and port forwarding are not offered.

## The policy

An SSH destination names the host and port exactly, the user, and the host keys the
server may prove it holds. [`policy.md`](policy.md#ssh) has every option.

```json
{ "rules": [{
  "destination": {
    "scheme": "ssh", "host": "sftp.example.com", "port": 22,
    "user": { "literal": "ingest" },
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU"]
  },
  "inject": { "ssh_key": {} }
}] }
```

The builder makes this: `builder::ssh_key(host, port, user, host_keys)`, or
`builder::ssh_password` for a password. The user can be a literal, a plain field the
rule lists, or a sealed companion.

### Host keys

A host key is pinned when the value is sealed, as `known_hosts` pins it, and there is
no trust on first use: a server that does not prove it holds one of the pinned keys is
refused before anything about the credential is sent. Get the key from the server's
operator, or with `ssh-keyscan -t ed25519 sftp.example.com`, and check its fingerprint
against the server's own copy, such as `ssh-keygen -lf
/etc/ssh/ssh_host_ed25519_key.pub` on the server, before sealing it.

Pin each key the server may use while the value is in use, up to eight. To move a
server to a new key, add the new one to the policy, reseal (`seal reseal
--rewrite-policies`), then change the server. seal offers the server only the
algorithms of the pinned keys, so a server that also has a key of another kind proves
the pinned one.

### Keys and passwords

`ssh_key` takes Ed25519, ECDSA on P-256 or P-384, or RSA of 2048 to 4096 bits, with no
passphrase. It may be in OpenSSH's format, as `ssh-keygen` writes it, or in PEM, as
PKCS #8 or, for RSA, PKCS #1. seal signs the login itself, with `aws-lc-rs`, and the server
never sees the key. An RSA key signs with SHA-512 or SHA-256, never SHA-1. A key that
cannot be used is refused before seal connects. ECDSA keys are best given in OpenSSH's
format: some tools write PKCS #8 ECDSA keys with the curve's parameters in full, which
seal refuses.

`ssh_password` sends the password itself to the server, after the server has proved
its host key, so the pinned keys are all that keeps it from anyone else. Prefer a key
where the server allows one.

### What the session may do

seal allows a value to log in to one server, as one user, and to open SFTP or run a
command there. What that user may do, such as which commands it may run, or reading
only within a directory, is for the server's configuration, as a Postgres role's
privileges are for the database. seal does not choose commands, and a policy does not
list them.

A user that should only transfer files is held to SFTP by the server. For OpenSSH:

```text
Match User ingest
  ChrootDirectory /srv/ingest
  ForceCommand internal-sftp -R
  AllowTcpForwarding no
  X11Forwarding no
```

`-R` makes the session read-only; leave it out for a user that uploads. The chroot
directory must be owned by root and not writable by others. A command such a user asks
for is not run: the server runs SFTP in its place.

A key that should run one command only is pinned to it in `authorized_keys`, and the
server then runs that command whatever the caller asks for:

```text
command="/usr/local/bin/export-orders",no-pty,no-port-forwarding,no-agent-forwarding ssh-ed25519 AAAA…
```

## The session

1. seal connects to an address it has checked, like any destination. A private address
   needs `allow_private_destination` and an operator whose `private_rule_cidrs` hold it.
2. It offers a fixed set of algorithms. The key exchanges are the hybrid post-quantum
   `mlkem768x25519-sha256`, X25519, the NIST curves, and Diffie-Hellman groups 14 and
   16 with SHA-2. The host key algorithms are those of the pinned keys, with RSA only as
   `rsa-sha2-512` or `rsa-sha2-256`. The ciphers are AES-GCM and ChaCha20-Poly1305,
   and there is no compression. Nothing uses SHA-1. Strict key exchange is asked for,
   and a session that would use ChaCha20-Poly1305 without it is ended (the Terrapin
   attack).
3. The server proves it holds a pinned host key, or the session ends with
   `SSH_HOST_KEY` and no login is tried.
4. seal logs in as the policy's user, with the key or the password.
5. It opens a session channel and asks for the `sftp` subsystem, or sends the command.
6. From then on it relays the channel's bytes without reading them: for a command, its
   input, output and error output, and then how it exited. Every channel the server
   tries to open toward seal, such as a forwarded agent, X11 or a remote port forward,
   is refused.

## Errors

Every failure up to the open channel makes `connect_ssh` or `ssh_exec` fail with a
`SealError`, before the application has a stream:

| Cause | Code |
|---|---|
| A server or port the policy does not allow, or a channel or command the server refuses | `POLICY_DENIED` |
| A key that cannot be used, such as one with a passphrase, or a command that is empty, longer than 4096 bytes or holds a NUL | `BAD_REQUEST` |
| The server cannot be reached | `UPSTREAM_CONNECT` |
| The server proved none of the pinned host keys | `SSH_HOST_KEY` |
| The server offers none of the algorithms seal allows | `UPSTREAM_TLS` |
| The server refused the key or the password | `SSH_AUTH_FAILED` |
| The server did not open the session within `connect_timeout` | `UPSTREAM_TIMEOUT` |

Once the stream is the application's, an SFTP session that ends early, such as on the
idle timeout, ends the stream, and its code is in seal's audit record. A command's
session that ends early ends its streams, and `exit` is the `SealError`, such as
`UPSTREAM_TIMEOUT` when it reached its limit.

## Limits

An SFTP session ends when nothing moves for the idle timeout, or at `ssh_max_session`
(default 8 hours), whichever comes first. A command may run for a long time with
nothing to say, so the idle timeout does not apply to it. seal asks the server whether
it is there every 15 seconds instead, and ends the session once three keepalives in a
row go unanswered. `ssh_max_session` still applies, and a command still running then is
sent `TERM`. A rule's `ssh_max_session_s` can shorten it.

A session is recorded as `started` once its channel is open, before the application
can use it, and again when it ends, with its bytes each way. Its record has `op`
`connect` and `method` `sftp` or `exec`; a command's also has `command`, and
`exit_status` or `exit_signal`. A command that exits with a status other than 0 is
still `ok`: seal ran it. A caller needs the `connect` operation, as for Postgres. Each
session holds one of `max_concurrent_streams`.

## Tested against

OpenSSH 10.3, in a container, in all three modes, with `russh-sftp` as the application's
SFTP client (`crates/seal/tests/ssh.rs`):

- Ed25519, ECDSA P-256 and P-384, and RSA keys, and a password;
- a rule that pins only the server's RSA host key, which the server then proves;
- downloading a 5 MB file, listing a directory, and uploading;
- a user the server holds read-only in a chroot, whose upload the server refuses, and
  who gets SFTP when it asks for a command;
- commands: output, error output and an exit status, a command killed by `KILL`, one
  quiet for longer than the idle timeout, 20 MB of output, 2 MB of input read to its
  end, and one the application drops, recorded as cancelled;
- a key `authorized_keys` pins to one command, which runs that one whatever is asked;
- a host key that is not pinned, a wrong password, and a key the server does not know.

`crates/seal-broker/tests/ssh.rs` tests the rest against a server made with russh: keys
in every format, the algorithms refused, channels the server opens toward seal, a
server that never answers, the commands seal will not send, `TERM` to a command the
caller leaves or that reaches the session's limit, and no terminal, environment or
agent asked for.
