#!/usr/bin/env bash
# Builds the Debian package for seal (targeting Ubuntu 26.04 LTS, amd64 and arm64):
# a static musl binary at /usr/bin/seal, the hardened systemd unit at
# /usr/lib/systemd/system/seal.service, a sysusers.d entry for the `seal` user,
# example configurations, and the Apache-2.0 license.
#
#   scripts/package-deb.sh [OUTPUT]     # seal_<version>_<arch>.deb by default
#
# Environment variables:
#   ARCH      Debian architecture (amd64 or arm64; default: dpkg --print-architecture)
#   FEATURES  Cargo features for `seal` (default: aws-kms; set empty to omit)
#   SEAL_BIN  Prebuilt static `seal` binary to package instead of running cargo
#
# Needs dpkg-deb, file, and (unless SEAL_BIN is set) cargo with the musl Rust target
# and musl-tools.
set -euo pipefail

caller_pwd="$PWD"
if [ -n "${SEAL_BIN:-}" ] && [[ "$SEAL_BIN" != /* ]]; then
  SEAL_BIN="$caller_pwd/$SEAL_BIN"
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

arch="${ARCH:-$(dpkg --print-architecture)}"
case "$arch" in
  amd64)
    target="x86_64-unknown-linux-musl"
    elf_arch="x86-64"
    ;;
  arm64)
    target="aarch64-unknown-linux-musl"
    elf_arch="ARM aarch64"
    ;;
  *)
    echo "unsupported architecture '$arch' (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

version="$(awk '
  /^\[workspace\.package\]/ { in_section = 1; next }
  /^\[/ { in_section = 0 }
  in_section && /^version[[:space:]]*=/ {
    sub(/^[^"]*"/, "")
    sub(/".*$/, "")
    print
    exit
  }
' Cargo.toml)"
if [ -z "$version" ]; then
  echo "could not read workspace.package.version from Cargo.toml" >&2
  exit 1
fi

# Debian sorts '~' before the base version (matching SemVer pre-releases),
# whereas '-' starts a Debian revision that sorts after it.
deb_version="${version/-/\~}"
if [ -n "${1:-}" ]; then
  if [[ "$1" = /* ]]; then
    out="$1"
  else
    out="$caller_pwd/$1"
  fi
else
  out="$caller_pwd/seal_${deb_version}_${arch}.deb"
fi

if [ -n "${SEAL_BIN:-}" ]; then
  bin="$SEAL_BIN"
else
  features="${FEATURES-aws-kms}"
  build_args=(build --release --locked --package seal --target "$target")
  if [ -n "$features" ]; then
    build_args+=(--features "$features")
  fi
  cargo "${build_args[@]}"
  bin="target/$target/release/seal"
fi

if [ ! -f "$bin" ]; then
  echo "binary not found: $bin" >&2
  exit 1
fi

file_desc="$(file -L "$bin")"
echo "$file_desc" >&2
if ! printf '%s\n' "$file_desc" | grep -q -E "ELF 64-bit.*${elf_arch}.*(static-pie linked|statically linked)"; then
  echo "expected a statically linked ${elf_arch} binary, got: $file_desc" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
pkg="$work/pkg"

install -D -m 0755 "$bin" "$pkg/usr/bin/seal"
install -D -m 0644 deploy/deb/sysusers.conf "$pkg/usr/lib/sysusers.d/seal.conf"
install -D -m 0644 deploy/config/same-host.toml "$pkg/usr/share/seal/examples/same-host.toml"
install -D -m 0644 deploy/config/separate-machine.toml "$pkg/usr/share/seal/examples/separate-machine.toml"

# Derive the packaged unit directly from deploy/systemd/seal.service so all
# hardening directives stay in one place.
install -d -m 0755 "$pkg/usr/lib/systemd/system"
sed 's|/usr/local/bin/seal|/usr/bin/seal|g' deploy/systemd/seal.service \
  > "$pkg/usr/lib/systemd/system/seal.service"
chmod 0644 "$pkg/usr/lib/systemd/system/seal.service"
grep -q -F "ExecStartPre=/usr/bin/seal check-config --config /etc/seal/seal.toml" \
  "$pkg/usr/lib/systemd/system/seal.service"
grep -q -F "ExecStart=/usr/bin/seal serve --config /etc/seal/seal.toml" \
  "$pkg/usr/lib/systemd/system/seal.service"
! grep -q -F "/usr/local/bin/seal" "$pkg/usr/lib/systemd/system/seal.service"

install -d -m 0755 "$pkg/usr/share/doc/seal"
{
  cat <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: seal
Upstream-Contact: Runtara <security@runtara.com>
Source: https://github.com/runtarahq/seal

Files: *
Copyright: Runtara contributors
License: Apache-2.0

License: Apache-2.0
EOF
  sed 's/^/ /; s/^ $/ ./' LICENSE
} > "$pkg/usr/share/doc/seal/copyright"
chmod 0644 "$pkg/usr/share/doc/seal/copyright"

install -d -m 0755 "$pkg/DEBIAN"
installed_size="$(du -sk "$pkg/usr" | awk '{print $1}')"
sed \
  -e "s|@VERSION@|${deb_version}|g" \
  -e "s|@ARCH@|${arch}|g" \
  -e "s|@INSTALLED_SIZE@|${installed_size}|g" \
  deploy/deb/control.in > "$pkg/DEBIAN/control"
chmod 0644 "$pkg/DEBIAN/control"

for script in postinst prerm postrm; do
  install -m 0755 "deploy/deb/$script" "$pkg/DEBIAN/$script"
done

(
  cd "$pkg"
  find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum
) > "$pkg/DEBIAN/md5sums"
chmod 0644 "$pkg/DEBIAN/md5sums"

dpkg-deb --root-owner-group -Zxz --build "$pkg" "$work/seal.deb"

dpkg-deb --info "$work/seal.deb"
dpkg-deb --contents "$work/seal.deb"
test "$(dpkg-deb --field "$work/seal.deb" Package)" = "seal"
test "$(dpkg-deb --field "$work/seal.deb" Version)" = "$deb_version"
test "$(dpkg-deb --field "$work/seal.deb" Architecture)" = "$arch"

out_dir="$(dirname "$out")"
if [ "$out_dir" != "." ]; then
  mkdir -p "$out_dir"
fi
cp "$work/seal.deb" "$out"
echo "packed $out"
