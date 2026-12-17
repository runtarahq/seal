//! Providers in containers, run with the `docker` command: RustFS for S3, Azurite for
//! Azure Storage, Postgres, and OpenSSH. Each container is removed when its handle is
//! dropped.
//!
//! Images are pinned by digest. Tests that need them are ignored by default and run
//! in CI's container job, or with `cargo test -- --ignored` where Docker is running.

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// RustFS, an S3-compatible object store.
pub const RUSTFS_IMAGE: &str =
    "rustfs/rustfs@sha256:ed9210d6411d77ffceb70d94b964a3cb7d225983368bc25bebe01e995293dcc2";

/// Azurite, Microsoft's Azure Storage emulator.
pub const AZURITE_IMAGE: &str = "mcr.microsoft.com/azure-storage/azurite@sha256:830430c1da1a2d537e08f3e6764dd1f5ae00cf0346bcaf625b968ec3f0971fd5";

/// The access key RustFS is started with.
pub const RUSTFS_ACCESS_KEY: &str = "sealtest";

/// The secret key RustFS is started with.
pub const RUSTFS_SECRET_KEY: &str = "sealtest-secret-key";

/// Azurite's well-known development account.
pub const AZURITE_ACCOUNT: &str = "devstoreaccount1";

/// Azurite's well-known development key.
pub const AZURITE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

/// A running container.
pub struct Container {
    id: String,
    ports: Vec<(u16, u16)>,
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            // With its anonymous volumes: database and object store images declare
            // them, and they would otherwise outlive the container.
            .args(["rm", "-f", "-v", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Whether a Docker daemon answers.
#[must_use]
pub fn docker_available() -> bool {
    Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

impl Container {
    /// Starts `image`, publishing each port on a free loopback port. `None` if it
    /// cannot be started.
    #[must_use]
    pub fn start(image: &str, ports: &[u16], env: &[(&str, &str)], args: &[&str]) -> Option<Self> {
        Self::run(image, None, ports, env, args)
    }

    /// As [`Container::start`], in place of the image's entrypoint: for an image whose
    /// entrypoint is an init system that would start services of its own.
    #[must_use]
    pub fn start_entrypoint(
        image: &str,
        entrypoint: &str,
        ports: &[u16],
        env: &[(&str, &str)],
        args: &[&str],
    ) -> Option<Self> {
        Self::run(image, Some(entrypoint), ports, env, args)
    }

    fn run(
        image: &str,
        entrypoint: Option<&str>,
        ports: &[u16],
        env: &[(&str, &str)],
        args: &[&str],
    ) -> Option<Self> {
        let mut command = Command::new("docker");
        command.args(["run", "-d", "--rm"]);
        if let Some(entrypoint) = entrypoint {
            command.args(["--entrypoint", entrypoint]);
        }
        for port in ports {
            command.args(["-p", &format!("127.0.0.1::{port}")]);
        }
        for (name, value) in env {
            command.args(["-e", &format!("{name}={value}")]);
        }
        command.arg(image).args(args);
        let output = command.stderr(Stdio::null()).output().ok()?;
        if !output.status.success() {
            return None;
        }
        let id = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        let mut container = Self {
            id,
            ports: Vec::new(),
        };
        for port in ports {
            let output = Command::new("docker")
                .args(["port", &container.id, &port.to_string()])
                .output()
                .ok()?;
            let text = String::from_utf8(output.stdout).ok()?;
            let published = text
                .lines()
                .find_map(|line| line.strip_prefix("127.0.0.1:"))
                .and_then(|port| port.trim().parse().ok())?;
            container.ports.push((*port, published));
        }
        Some(container)
    }

    /// The loopback port a container port is published on.
    #[must_use]
    pub fn port(&self, inner: u16) -> Option<u16> {
        self.ports
            .iter()
            .find(|(port, _)| *port == inner)
            .map(|(_, published)| *published)
    }

    /// Waits until each published port answers `method path` with a response that
    /// contains `expected`.
    pub async fn wait_until_ready(
        &self,
        method: &str,
        path: &str,
        expected: &str,
        within: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        for (_, published) in &self.ports {
            loop {
                if answers_http(*published, method, path)
                    .await
                    .is_some_and(|response| response.contains(expected))
                {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        true
    }
}

/// The whole response to `method path`, if one comes.
async fn answers_http(port: u16, method: &str, path: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .ok()?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .ok()?
        .ok()?;
    String::from_utf8(response).ok()
}

/// RustFS, started with [`RUSTFS_ACCESS_KEY`] and [`RUSTFS_SECRET_KEY`], on port 9000.
pub async fn rustfs() -> Option<Container> {
    let container = Container::start(
        RUSTFS_IMAGE,
        &[9000],
        &[
            ("RUSTFS_ACCESS_KEY", RUSTFS_ACCESS_KEY),
            ("RUSTFS_SECRET_KEY", RUSTFS_SECRET_KEY),
        ],
        &[],
    )?;
    // RustFS answers before it can write. An anonymous write is refused for its
    // credentials only once it could be carried out.
    container
        .wait_until_ready("PUT", "/readiness", "AccessDenied", Duration::from_secs(60))
        .await
        .then_some(container)
}

/// Azurite with Blob on 10000, Queue on 10001 and Table on 10002.
pub async fn azurite() -> Option<Container> {
    let container = Container::start(
        AZURITE_IMAGE,
        &[10000, 10001, 10002],
        &[],
        &[
            "azurite",
            "--blobHost",
            "0.0.0.0",
            "--queueHost",
            "0.0.0.0",
            "--tableHost",
            "0.0.0.0",
            "--loose",
        ],
    )?;
    container
        .wait_until_ready("GET", "/", "HTTP/1.1", Duration::from_secs(60))
        .await
        .then_some(container)
}

/// Postgres images, by major version, pinned by digest.
pub const POSTGRES_IMAGES: &[(u32, &str)] = &[
    (
        14,
        "postgres@sha256:b084304744d27cbc34513a1d2916129bd6a33383fa17b79b9a9030a950f14870",
    ),
    (
        15,
        "postgres@sha256:aae6554de426ae1990f1a939ff183a0299146cf7142a6f4c379c3357af9cc2d8",
    ),
    (
        16,
        "postgres@sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139",
    ),
    (
        17,
        "postgres@sha256:3540c0362c809df084ffac0ae69fe794515f9de92692f02178bcdce0ef0302ac",
    ),
    (
        18,
        "postgres@sha256:123b17998ccaf47e53b502e8c6a1e79afd8f579c6f3eec83c563da026f957395",
    ),
];

/// How a Postgres container is set up: its TLS certificate, the CA its clients'
/// certificates come from, `pg_hba.conf`, and SQL run once at start.
pub struct PostgresSetup<'a> {
    /// The server's certificate, in PEM.
    pub server_cert_pem: &'a str,
    /// The server's private key, in PEM.
    pub server_key_pem: &'a str,
    /// The CA for client certificates, in PEM.
    pub client_ca_pem: &'a str,
    /// `pg_hba.conf`.
    pub hba: &'a str,
    /// SQL run as the superuser when the database is created.
    pub init_sql: &'a str,
}

/// Writes the files from the environment, owned by `postgres`, and starts the server
/// with TLS and the given `pg_hba.conf`.
const POSTGRES_START: &str = r#"set -e
mkdir -p /certs
printf '%s' "$SERVER_CERT" > /certs/server.crt
printf '%s' "$SERVER_KEY" > /certs/server.key
printf '%s' "$CLIENT_CA" > /certs/ca.crt
printf '%s' "$HBA" > /certs/pg_hba.conf
printf '%s' "$INIT_SQL" > /docker-entrypoint-initdb.d/seal.sql
chown -R postgres:postgres /certs
chmod 600 /certs/server.key
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/certs/server.crt \
  -c ssl_key_file=/certs/server.key -c ssl_ca_file=/certs/ca.crt -c hba_file=/certs/pg_hba.conf
"#;

/// Postgres of a major version on port 5432, with TLS. Ready once it answers an
/// `SSLRequest` over TCP, which it does only after its setup has run.
pub async fn postgres(version: u32, setup: &PostgresSetup<'_>) -> Option<Container> {
    let image = POSTGRES_IMAGES
        .iter()
        .find(|(major, _)| *major == version)
        .map(|(_, image)| *image)?;
    let container = Container::start(
        image,
        &[5432],
        &[
            ("POSTGRES_PASSWORD", "postgres-superuser-secret"),
            ("SERVER_CERT", setup.server_cert_pem),
            ("SERVER_KEY", setup.server_key_pem),
            ("CLIENT_CA", setup.client_ca_pem),
            ("HBA", setup.hba),
            ("INIT_SQL", setup.init_sql),
        ],
        &["sh", "-c", POSTGRES_START],
    )?;
    let port = container.port(5432)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    while tokio::time::Instant::now() < deadline {
        if offers_tls(port).await {
            return Some(container);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    None
}

async fn offers_tls(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    if stream
        .write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
        .await
        .is_err()
    {
        return false;
    }
    let mut answer = [0; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut answer)).await,
        Ok(Ok(_))
    ) && answer[0] == b'S'
}

/// An image with OpenSSH's `sshd`, built with PAM, and its `internal-sftp`.
pub const OPENSSH_IMAGE: &str = "lscr.io/linuxserver/openssh-server@sha256:c8431b8982e7eb3935ebf9c46607d19c6417e39c12ce884cc66945df2e9334e8";

/// The length of `files/large.bin`: several SFTP reads, and several SSH windows.
pub const OPENSSH_LARGE_FILE: usize = 5_000_000;

/// How an OpenSSH container is set up. It has two users:
///
/// - `user`, with a home holding `files/report.csv` (`OPENSSH_REPORT`) and
///   `files/large.bin` (`OPENSSH_LARGE_FILE` bytes of `seal\n` repeated), who logs in
///   with `password` or any of `authorized_keys`, and may write;
/// - `reader`, who logs in with `reader_keys`, gets SFTP only, read-only
///   (`internal-sftp -R`) and inside a chroot holding `files/report.csv`: what the
///   server's configuration does to limit a credential, which seal does not.
pub struct OpensshSetup<'a> {
    /// The Ed25519 host key, in OpenSSH's format.
    pub host_ed25519: &'a str,
    /// The RSA host key, in OpenSSH's format.
    pub host_rsa: &'a str,
    /// The user with a home.
    pub user: &'a str,
    /// That user's password.
    pub password: &'a str,
    /// That user's `authorized_keys`.
    pub authorized_keys: &'a str,
    /// The read-only user.
    pub reader: &'a str,
    /// That user's `authorized_keys`.
    pub reader_keys: &'a str,
}

/// What `files/report.csv` holds.
pub const OPENSSH_REPORT: &str = "id,total\n1,42\n";

const OPENSSH_START: &str = r#"set -e
mkdir -p /etc/seal/keys
printf '%s\n' "$HOST_ED25519" > /etc/seal/host_ed25519
printf '%s\n' "$HOST_RSA" > /etc/seal/host_rsa
chmod 600 /etc/seal/host_ed25519 /etc/seal/host_rsa
adduser -D -s /bin/sh "$SSH_USER"
echo "$SSH_USER:$SSH_PASSWORD" | chpasswd
mkdir -p "/home/$SSH_USER/files"
printf "$REPORT" > "/home/$SSH_USER/files/report.csv"
yes seal | head -c "$LARGE" > "/home/$SSH_USER/files/large.bin"
chown -R "$SSH_USER:$SSH_USER" "/home/$SSH_USER"
printf '%s\n' "$AUTHORIZED_KEYS" > "/etc/seal/keys/$SSH_USER"
adduser -D -s /bin/false "$SSH_READER"
# A random password unlocks the account for key logins; nobody knows it.
echo "$SSH_READER:$(head -c 24 /dev/urandom | base64)" | chpasswd
mkdir -p /srv/reader/files
printf "$REPORT" > /srv/reader/files/report.csv
printf '%s\n' "$READER_KEYS" > "/etc/seal/keys/$SSH_READER"
chmod 644 /etc/seal/keys/*
cat > /etc/seal/sshd_config <<CONF
Port 2222
HostKey /etc/seal/host_ed25519
HostKey /etc/seal/host_rsa
AuthorizedKeysFile /etc/seal/keys/%u
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
Subsystem sftp internal-sftp
Match User $SSH_READER
  ChrootDirectory /srv/reader
  ForceCommand internal-sftp -R
  AllowTcpForwarding no
  PasswordAuthentication no
CONF
exec /usr/sbin/sshd.pam -D -e -f /etc/seal/sshd_config
"#;

/// OpenSSH on port 2222, set up as `setup` says. Ready once it sends its version.
pub async fn openssh(setup: &OpensshSetup<'_>) -> Option<Container> {
    let large = OPENSSH_LARGE_FILE.to_string();
    // The image's entrypoint is s6's init, which would start an sshd of its own.
    let container = Container::start_entrypoint(
        OPENSSH_IMAGE,
        "sh",
        &[2222],
        &[
            ("HOST_ED25519", setup.host_ed25519),
            ("HOST_RSA", setup.host_rsa),
            ("SSH_USER", setup.user),
            ("SSH_PASSWORD", setup.password),
            ("AUTHORIZED_KEYS", setup.authorized_keys),
            ("SSH_READER", setup.reader),
            ("READER_KEYS", setup.reader_keys),
            ("REPORT", OPENSSH_REPORT),
            ("LARGE", &large),
        ],
        &["-c", OPENSSH_START],
    )?;
    let port = container.port(2222)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline {
        if sends_ssh_version(port).await {
            return Some(container);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    None
}

async fn sends_ssh_version(port: u16) -> bool {
    use tokio::io::AsyncReadExt;
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let mut version = [0; 8];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut version)).await,
        Ok(Ok(_))
    ) && &version == b"SSH-2.0-"
}

/// The base of the image the FTPS servers run in, pinned by digest. The servers come from
/// its packages, built into an image of its own the first time one is needed.
pub const FTPS_BASE_IMAGE: &str =
    "alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab";

const FTPS_DOCKERFILE: &str =
    "FROM alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache vsftpd proftpd proftpd-mod_tls pure-ftpd openssl
";

/// An FTPS server to test against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtpServer {
    /// vsftpd, with `require_ssl_reuse`, listing with `LIST` only.
    Vsftpd,
    /// ProFTPD with `mod_tls`, which requires session reuse by default, and lists with
    /// `MLSD`.
    Proftpd,
    /// Pure-FTPd, with TLS required for logins and data (`-Y 3`), listing with `MLSD`.
    /// It has no implicit TLS.
    PureFtpd,
}

impl FtpServer {
    fn name(self) -> &'static str {
        match self {
            Self::Vsftpd => "vsftpd",
            Self::Proftpd => "proftpd",
            Self::PureFtpd => "pureftpd",
        }
    }
}

/// How an FTPS container is set up. It has one user, with a home holding
/// `files/report.csv` ([`FTPS_REPORT`]) and `files/large.bin` ([`FTPS_LARGE_FILE`]
/// bytes of `seal\n` repeated), who may write, held to that home.
pub struct FtpsSetup<'a> {
    /// The server.
    pub server: FtpServer,
    /// TLS from the start, on port 990, rather than with `AUTH TLS` on port 21.
    pub implicit_tls: bool,
    /// TLS 1.2 only, where the server can be held to it (ProFTPD).
    pub tls12_only: bool,
    /// Its certificate, in PEM.
    pub cert_pem: &'a str,
    /// Its key, in PEM.
    pub key_pem: &'a str,
    /// The user.
    pub user: &'a str,
    /// That user's password.
    pub password: &'a str,
}

/// What `files/report.csv` holds.
pub const FTPS_REPORT: &str = "id,total\n1,42\n";

/// The length of `files/large.bin`.
pub const FTPS_LARGE_FILE: usize = 5_000_000;

/// How many passive ports a server has.
const PASSIVE_PORTS: u16 = 4;

const FTPS_START: &str = r#"set -e
mkdir -p /etc/seal
printf '%s\n' "$CERT" > /etc/seal/cert.pem
printf '%s\n' "$KEY" > /etc/seal/key.pem
chmod 600 /etc/seal/key.pem
adduser -D -s /bin/sh "$FTP_USER"
echo "$FTP_USER:$FTP_PASSWORD" | chpasswd
mkdir -p "/home/$FTP_USER/files"
printf "$REPORT" > "/home/$FTP_USER/files/report.csv"
yes seal | head -c "$LARGE" > "/home/$FTP_USER/files/large.bin"
chown -R "$FTP_USER:$FTP_USER" "/home/$FTP_USER"
PORT=21; [ "$IMPLICIT" = 1 ] && PORT=990
case "$SERVER" in
vsftpd)
  cat > /etc/seal/vsftpd.conf <<CONF
listen=YES
listen_port=$PORT
background=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
chroot_local_user=YES
allow_writeable_chroot=YES
seccomp_sandbox=NO
ssl_enable=YES
implicit_ssl=$([ "$IMPLICIT" = 1 ] && echo YES || echo NO)
force_local_logins_ssl=YES
force_local_data_ssl=YES
require_ssl_reuse=YES
ssl_ciphers=HIGH
rsa_cert_file=/etc/seal/cert.pem
rsa_private_key_file=/etc/seal/key.pem
pasv_enable=YES
pasv_min_port=$PASV_MIN
pasv_max_port=$PASV_MAX
pasv_address=127.0.0.1
CONF
  exec /usr/sbin/vsftpd /etc/seal/vsftpd.conf ;;
proftpd)
  PROTOCOLS="TLSv1.2 TLSv1.3"; [ "$TLS12_ONLY" = 1 ] && PROTOCOLS="TLSv1.2"
  OPTIONS=""; [ "$IMPLICIT" = 1 ] && OPTIONS="TLSOptions UseImplicitSSL"
  cat > /etc/seal/proftpd.conf <<CONF
ServerName "seal test"
ServerType standalone
DefaultServer on
Port $PORT
UseIPv6 off
User nobody
Group nogroup
DefaultRoot ~
AllowOverwrite on
RequireValidShell off
PassivePorts $PASV_MIN $PASV_MAX
MasqueradeAddress 127.0.0.1
ModulePath /usr/lib/proftpd
LoadModule mod_tls.c
TLSEngine on
TLSRequired on
TLSProtocol $PROTOCOLS
TLSRSACertificateFile /etc/seal/cert.pem
TLSRSACertificateKeyFile /etc/seal/key.pem
TLSVerifyClient off
DelayEngine off
WtmpLog off
$OPTIONS
CONF
  mkdir -p /run/proftpd
  exec proftpd -n -c /etc/seal/proftpd.conf ;;
pureftpd)
  mkdir -p /etc/ssl/private
  cat /etc/seal/key.pem /etc/seal/cert.pem > /etc/ssl/private/pure-ftpd.pem
  chmod 600 /etc/ssl/private/pure-ftpd.pem
  exec pure-ftpd -l unix -E -A -Y 3 -p "$PASV_MIN:$PASV_MAX" -P 127.0.0.1 -S ",$PORT" ;;
esac
"#;

/// The FTPS image, built once from [`FTPS_BASE_IMAGE`]: `None` if it cannot be.
fn ftps_image() -> Option<&'static str> {
    static IMAGE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    IMAGE
        .get_or_init(|| {
            use std::hash::{Hash, Hasher};
            use std::io::Write;
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            FTPS_DOCKERFILE.hash(&mut hasher);
            let tag = format!("seal-testkit-ftps:{:016x}", hasher.finish());
            let present = Command::new("docker")
                .args(["image", "inspect", &tag])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if present {
                return Some(tag);
            }
            let mut build = Command::new("docker")
                .args(["build", "-q", "-t", &tag, "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            build
                .stdin
                .take()?
                .write_all(FTPS_DOCKERFILE.as_bytes())
                .ok()?;
            build.wait().ok()?.success().then_some(tag)
        })
        .as_deref()
}

/// The first of `count` consecutive loopback ports that are free now. A server
/// announces its passive ports as it numbers them, so they are published as the same
/// numbers.
fn free_port_range(count: u16) -> Option<u16> {
    let mut seed = [0_u8; 2];
    getrandom::fill(&mut seed).ok()?;
    let offset = u16::from_le_bytes(seed) % 20_000;
    (0..200_u16)
        .map(|step| 40_000 + (offset + step * count) % 20_000)
        .find(|first| {
            (*first..first + count)
                .all(|port| std::net::TcpListener::bind(("127.0.0.1", port)).is_ok())
        })
}

/// An FTPS server set up as `setup` says: its control port is published on a free
/// loopback port, [`Container::port`] of 21, or 990 for implicit TLS. Ready once it
/// greets.
pub async fn ftps(setup: &FtpsSetup<'_>) -> Option<Container> {
    let image = ftps_image()?;
    let inner = if setup.implicit_tls { 990 } else { 21 };
    // Another test may take a range between choosing it and publishing it: try again.
    for _ in 0..5 {
        let first = free_port_range(PASSIVE_PORTS)?;
        let last = first + PASSIVE_PORTS - 1;
        let (min, max) = (first.to_string(), last.to_string());
        let large = FTPS_LARGE_FILE.to_string();
        let mut command = Command::new("docker");
        command.args([
            "run",
            "-d",
            "--rm",
            "--init",
            "-p",
            &format!("127.0.0.1::{inner}"),
        ]);
        for port in first..=last {
            command.args(["-p", &format!("127.0.0.1:{port}:{port}")]);
        }
        for (name, value) in [
            ("SERVER", setup.server.name()),
            ("IMPLICIT", if setup.implicit_tls { "1" } else { "0" }),
            ("TLS12_ONLY", if setup.tls12_only { "1" } else { "0" }),
            ("PASV_MIN", &min),
            ("PASV_MAX", &max),
            ("CERT", setup.cert_pem),
            ("KEY", setup.key_pem),
            ("FTP_USER", setup.user),
            ("FTP_PASSWORD", setup.password),
            ("REPORT", FTPS_REPORT),
            ("LARGE", &large),
        ] {
            command.args(["-e", &format!("{name}={value}")]);
        }
        command.args([image, "sh", "-c", FTPS_START]);
        let Ok(output) = command.stderr(Stdio::null()).output() else {
            return None;
        };
        if !output.status.success() {
            continue;
        }
        let id = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        let mut container = Container {
            id,
            ports: Vec::new(),
        };
        let published = Command::new("docker")
            .args(["port", &container.id, &inner.to_string()])
            .output()
            .ok()?;
        let published = String::from_utf8(published.stdout)
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("127.0.0.1:"))
            .and_then(|port| port.trim().parse().ok())?;
        container.ports.push((inner, published));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while tokio::time::Instant::now() < deadline {
            if greets(published, setup.implicit_tls).await {
                return Some(container);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        return None;
    }
    None
}

/// Whether a server on this port sends FTP's greeting: in plaintext, or over TLS for
/// implicit FTPS, whatever its certificate.
async fn greets(port: u16, implicit_tls: bool) -> bool {
    use tokio::io::AsyncReadExt;
    let Ok(stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let mut greeting = [0; 4];
    let read = async {
        if implicit_tls {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer))
            .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("localhost").ok()?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, stream)
                .await
                .ok()?;
            tls.read_exact(&mut greeting).await.ok()
        } else {
            let mut stream = stream;
            stream.read_exact(&mut greeting).await.ok()
        }
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(2), read).await,
        Ok(Some(_))
    ) && greeting.starts_with(b"220")
}

/// Takes any certificate: only to see that an implicit FTPS server is up.
#[derive(Debug)]
struct AnyServer;

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
