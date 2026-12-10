#!/usr/bin/env bash
# Build reproducible Alpine Linux x86_64 and aarch64 APK v2 packages from
# verified LASA release binaries. When ALPINE_SIGNING_KEY and
# ALPINE_SIGNING_KEY_NAME are set, each package receives a native RSA-SHA256
# APK signature stream (.SIGN.RSA256.<keyname>).
# Usage: scripts/package-alpine.sh VERSION [GENERATED_DIR]
set -euo pipefail
umask 022
trap 'printf "Alpine packaging failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
cd "$(dirname "$0")/.."

version=${1:?Usage: package-alpine.sh VERSION [GENERATED_DIR]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable MAJOR.MINOR.PATCH version' >&2; exit 1; }
for tool in tar gzip git openssl sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing Alpine packaging dependency: $tool" >&2; exit 1; }
done

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || exit 1

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

generated=${2:-}
if [[ -z $generated ]]; then
  case "$(uname -m)" in
    x86_64) host_arch=amd64 ;;
    aarch64|arm64) host_arch=arm64 ;;
    *) echo "Unsupported packaging host $(uname -m)" >&2; exit 1 ;;
  esac
  generator="dist/lasa-$version-linux-$host_arch"
  test -x "$generator"
  generated="$stage/generated"
  mkdir -p "$generated"
  "$generator" __man | gzip -n -9 > "$generated/lasa.1.gz"
  "$generator" completion bash > "$generated/lasa.bash"
  "$generator" completion zsh > "$generated/_lasa"
  "$generator" completion fish > "$generated/lasa.fish"
fi

customer_docs() {
  local destination=$1 page
  for page in docs/customer/*.md; do
    sed -e 's@](\.\./\.\./README\.md)@](https://lasa.secureobs.com/current/)@g' \
      -e 's@](\.\./\.\./deploy/systemd/@](examples/@g' \
      -e 's@](\.\./\.\./schemas/@](https://lasa.secureobs.com/current/assets/schemas/@g' \
      "$page" > "$destination/$(basename "$page")"
    chmod 0644 "$destination/$(basename "$page")"
  done
}

test -d dist/licenses || { echo 'Missing dist/licenses; run make notices first' >&2; exit 1; }

# APK v2 streams omit the trailing 1024-byte EOF zero blocks on control/signature
# tar streams before gzipping, matching abuild-tar --cut.
cut_tar_eof() {
  python3 -I - "$1" "$2" <<'PY'
from pathlib import Path
import sys
data = Path(sys.argv[1]).read_bytes()
while len(data) >= 1024 and data[-1024:] == b"\x00" * 1024:
    data = data[:-1024]
Path(sys.argv[2]).write_bytes(data)
PY
}

for pair in amd64:x86_64 arm64:aarch64; do
  go_arch=${pair%%:*}
  apk_arch=${pair#*:}
  binary="dist/lasa-$version-linux-$go_arch"
  test -s "$binary"

  data_root="$stage/data-$apk_arch"
  mkdir -p \
    "$data_root/usr/bin" \
    "$data_root/usr/share/man/man1" \
    "$data_root/usr/share/bash-completion/completions" \
    "$data_root/usr/share/zsh/site-functions" \
    "$data_root/usr/share/fish/vendor_completions.d" \
    "$data_root/usr/share/doc/lasa/examples" \
    "$data_root/usr/share/licenses/lasa"

  install -m 0755 "$binary" "$data_root/usr/bin/lasa"
  install -m 0644 "$generated/lasa.1.gz" "$data_root/usr/share/man/man1/lasa.1.gz"
  install -m 0644 "$generated/lasa.bash" "$data_root/usr/share/bash-completion/completions/lasa"
  install -m 0644 "$generated/_lasa" "$data_root/usr/share/zsh/site-functions/_lasa"
  install -m 0644 "$generated/lasa.fish" "$data_root/usr/share/fish/vendor_completions.d/lasa.fish"
  cp -a dist/licenses/. "$data_root/usr/share/licenses/lasa/"
  customer_docs "$data_root/usr/share/doc/lasa"
  sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa.service > "$data_root/usr/share/doc/lasa/examples/lasa.service"
  sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa-deep.service > "$data_root/usr/share/doc/lasa/examples/lasa-deep.service"
  chmod 0644 "$data_root/usr/share/doc/lasa/examples/"*
  chmod -R u=rwX,go=rX "$data_root"
  find "$data_root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

  installed_size=$(du -sb "$data_root/usr" | awk '{print $1}')
  data_tar_gz="$stage/data-$apk_arch.tar.gz"
  # Build a reproducible PAX tar.gz with APK-TOOLS.checksum.SHA1 extended headers
  # on every regular file (matching abuild-tar --hash, required by apk-tools 2.14+/3).
  python3 -I - "$data_root" "$data_tar_gz" "$SOURCE_DATE_EPOCH" <<'PY'
import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import tarfile

root = Path(sys.argv[1])
out_path = Path(sys.argv[2])
epoch = int(sys.argv[3])

tar_buf = io.BytesIO()
with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
    paths = sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix())
    for p in paths:
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        ti = tarfile.TarInfo(rel)
        ti.uid = 0
        ti.gid = 0
        ti.uname = "root"
        ti.gname = "root"
        ti.mtime = epoch
        ti.mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            ti.type = tarfile.DIRTYPE
            ti.size = 0
            tf.addfile(ti)
        elif stat.S_ISREG(st.st_mode):
            data = p.read_bytes()
            ti.type = tarfile.REGTYPE
            ti.size = len(data)
            ti.pax_headers = {"APK-TOOLS.checksum.SHA1": hashlib.sha1(data).hexdigest()}
            tf.addfile(ti, io.BytesIO(data))
        elif stat.S_ISLNK(st.st_mode):
            target = os.readlink(p)
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            ti.size = 0
            ti.pax_headers = {"APK-TOOLS.checksum.SHA1": hashlib.sha1(target.encode("utf-8")).hexdigest()}
            tf.addfile(ti)

with out_path.open("wb") as raw_out:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=9, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
PY
  datahash=$(sha256sum "$data_tar_gz" | awk '{print $1}')

  ctrl_root="$stage/ctrl-$apk_arch"
  mkdir -p "$ctrl_root"
  cat > "$ctrl_root/.PKGINFO" <<EOF
pkgname = lasa
pkgver = ${version}-r0
pkgdesc = Scoped read-only Linux attack surface analyzer
url = https://github.com/jasonachkar/lasa
builddate = ${SOURCE_DATE_EPOCH}
packager = Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
size = ${installed_size}
arch = ${apk_arch}
origin = lasa
license = MIT
datahash = ${datahash}
EOF
  touch -h -d "@$SOURCE_DATE_EPOCH" "$ctrl_root/.PKGINFO"

  ctrl_tar="$stage/ctrl-$apk_arch.tar"
  ctrl_tar_cut="$stage/ctrl-$apk_arch.cut.tar"
  ctrl_tar_gz="$stage/ctrl-$apk_arch.tar.gz"
  tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    --format=ustar -C "$ctrl_root" -cf "$ctrl_tar" .PKGINFO
  cut_tar_eof "$ctrl_tar" "$ctrl_tar_cut"
  gzip -n -9 -c "$ctrl_tar_cut" > "$ctrl_tar_gz"

  out_apk="dist/lasa-${version}-r0-${apk_arch}.apk"
  if [[ -n ${ALPINE_SIGNING_KEY_FILE:-} ]]; then
    key_name=${ALPINE_SIGNING_KEY_NAME:-lasa@secureobs.com.rsa.pub}
    sig_root="$stage/sig-$apk_arch"
    mkdir -p "$sig_root"
    openssl dgst -sha256 -sign "$ALPINE_SIGNING_KEY_FILE" -out "$sig_root/.SIGN.RSA256.${key_name}" "$ctrl_tar_gz"
    touch -h -d "@$SOURCE_DATE_EPOCH" "$sig_root/.SIGN.RSA256.${key_name}"
    sig_tar="$stage/sig-$apk_arch.tar"
    sig_tar_cut="$stage/sig-$apk_arch.cut.tar"
    sig_tar_gz="$stage/sig-$apk_arch.tar.gz"
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
      --format=ustar -C "$sig_root" -cf "$sig_tar" ".SIGN.RSA256.${key_name}"
    cut_tar_eof "$sig_tar" "$sig_tar_cut"
    gzip -n -9 -c "$sig_tar_cut" > "$sig_tar_gz"
    cat "$sig_tar_gz" "$ctrl_tar_gz" "$data_tar_gz" > "$out_apk"
  else
    cat "$ctrl_tar_gz" "$data_tar_gz" > "$out_apk"
  fi
done
