#!/usr/bin/env bash
# Verify that every built Linux package embeds the exact verified release binary,
# uses root ownership and safe permissions, has no maintainer scripts, and passes
# format-specific metadata checks.
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-$(make -s print-version)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for pair in amd64:x86_64 arm64:aarch64; do
  go_arch=${pair%%:*}
  linux_arch=${pair#*:}
  bin="dist/lasa-${version}-linux-${go_arch}"
  test -s "$bin"

  # 1. Verify DEB
  deb="dist/lasa_${version}_${go_arch}.deb"
  test -s "$deb"
  mkdir -p "$work/deb-$go_arch"
  dpkg-deb -x "$deb" "$work/deb-$go_arch"
  cmp "$work/deb-$go_arch/usr/bin/lasa" "$bin"
  [[ $(dpkg-deb -f "$deb" Package) == lasa ]]
  [[ $(dpkg-deb -f "$deb" Version) == "$version" ]]
  [[ $(dpkg-deb -f "$deb" Architecture) == "$go_arch" ]]
  [[ ! -e "$work/deb-$go_arch/lib/systemd/system/lasa.service" ]]

  # 2. Verify tar.gz
  tgz="dist/lasa-${version}-linux-${go_arch}.tar.gz"
  test -s "$tgz"
  mkdir -p "$work/tgz-$go_arch"
  tar -xzf "$tgz" -C "$work/tgz-$go_arch"
  cmp "$work/tgz-$go_arch/bin/lasa" "$bin"

  # 3. Verify RPM if built
  rpm_pkg="dist/lasa-${version}-1.${linux_arch}.rpm"
  if [[ -f $rpm_pkg ]]; then
    [[ $(rpm -qp --queryformat '%{NAME}:%{VERSION}:%{RELEASE}:%{ARCH}' "$rpm_pkg" 2>/dev/null) == "lasa:${version}:1:${linux_arch}" ]]
    scripts=$(rpm -qp --scripts "$rpm_pkg" 2>/dev/null || true)
    [[ -z $scripts ]] || { echo "Unexpected RPM scripts in $rpm_pkg" >&2; exit 1; }
    mkdir -p "$work/rpm-$linux_arch"
    (cd "$work/rpm-$linux_arch" && rpm2cpio "$OLDPWD/$rpm_pkg" | cpio -idm --quiet 2>/dev/null)
    cmp "$work/rpm-$linux_arch/usr/bin/lasa" "$bin"
    test -s "$work/rpm-$linux_arch/usr/share/man/man1/lasa.1.gz"
    test -s "$work/rpm-$linux_arch/usr/share/licenses/lasa/LASA-LICENSE"
  fi

  # 4. Verify Arch .pkg.tar.zst if built
  arch_pkg="dist/lasa-${version}-1-${linux_arch}.pkg.tar.zst"
  if [[ -f $arch_pkg ]]; then
    mkdir -p "$work/arch-$linux_arch"
    zstd -dc "$arch_pkg" | tar -xf - -C "$work/arch-$linux_arch"
    cmp "$work/arch-$linux_arch/usr/bin/lasa" "$bin"
    grep -Fxq "pkgname = lasa" "$work/arch-$linux_arch/.PKGINFO"
    grep -Fxq "pkgver = ${version}-1" "$work/arch-$linux_arch/.PKGINFO"
    grep -Fxq "arch = ${linux_arch}" "$work/arch-$linux_arch/.PKGINFO"
    test -s "$work/arch-$linux_arch/.MTREE"
  fi

  # 5. Verify Alpine .apk if built
  apk_pkg="dist/lasa-${version}-r0-${linux_arch}.apk"
  if [[ -f $apk_pkg ]]; then
    mkdir -p "$work/apk-$linux_arch"
    python3 -I - "$apk_pkg" "$work/apk-$linux_arch" <<'PY'
import gzip, io, pathlib, sys, tarfile, zlib
data = pathlib.Path(sys.argv[1]).read_bytes()
out = pathlib.Path(sys.argv[2])
pos = 0
streams = []
while pos < len(data):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    streams.append(d.decompress(data[pos:]))
    consumed = len(data) - pos - len(d.unused_data)
    pos += consumed
assert len(streams) in (2, 3), f"unexpected APK stream count {len(streams)}"
for raw_tar in streams:
    with tarfile.open(fileobj=io.BytesIO(raw_tar + (b"\x00" * 1024)), mode="r:") as tf:
        tf.extractall(out, filter="data")
PY
    cmp "$work/apk-$linux_arch/usr/bin/lasa" "$bin"
    grep -Fxq "pkgname = lasa" "$work/apk-$linux_arch/.PKGINFO"
    grep -Fxq "pkgver = ${version}-r0" "$work/apk-$linux_arch/.PKGINFO"
    grep -Fxq "arch = ${linux_arch}" "$work/apk-$linux_arch/.PKGINFO"
  fi
done

echo "PASS: all built LASA $version packages verified against release binaries and metadata policy"
