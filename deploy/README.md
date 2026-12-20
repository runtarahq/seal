# Deploying seal

| File | For |
|---|---|
| [`systemd/seal.service`](systemd/seal.service) | A process on the same host as the application, on a Unix socket |
| [`deb/`](deb) | The Debian package for Ubuntu 26.04 LTS (`amd64` and `arm64`), built by [`scripts/package-deb.sh`](../scripts/package-deb.sh) |
| [`container/Dockerfile`](container/Dockerfile) | A container, usually on a separate machine over mutual TLS |
| [`config/same-host.toml`](config/same-host.toml) | The configuration for the same host |
| [`config/separate-machine.toml`](config/separate-machine.toml) | The configuration for a separate machine |

The binary is static: build it for musl and it needs nothing from the host, whatever the
distribution.

```sh
rustup target add x86_64-unknown-linux-musl     # and a musl C compiler, such as musl-tools
cargo build --release --locked --package seal --target x86_64-unknown-linux-musl
```

Wrapping with a key in AWS KMS links the AWS SDK, and a build leaves it out unless
asked: add `--features aws-kms` to that command. The container image and the `.deb`
package both have it; build one without with `--build-arg FEATURES=` to `docker build`
or `FEATURES= scripts/package-deb.sh`.

To build the `.deb` package on Ubuntu 26.04 LTS (needs `musl-tools` and the host's musl
Rust target):

```sh
scripts/package-deb.sh
```

The package installs `/usr/bin/seal`, `/usr/lib/systemd/system/seal.service`, a
`sysusers.d` entry for the `seal` user, and the example configurations under
`/usr/share/seal/examples/`. It creates `/etc/seal`, `/var/lib/seal/keys`, and
`/var/log/seal`, leaves the service disabled until `/etc/seal/seal.toml` is in place,
and never deletes keys, configuration, or audit logs on `apt purge`.

The container image is that binary alone, `FROM scratch`: no libc, shell or package
manager. It runs as uid 65532.

[`docs/operations.md`](../docs/operations.md) explains the modes, every setting, sizing,
key management and rotation. Before starting, run `seal check-config --config <file>`: it
validates the configuration and prints how the memory ceiling adds up.
