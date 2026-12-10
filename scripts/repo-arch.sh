#!/usr/bin/env bash
# Publish GPG-signed Arch Linux packages and pacman repository databases into
# SITE/arch/{x86_64,aarch64}. Uses official repo-add when available, or a
# deterministic pacman-compatible database builder verified against real pacman.
# Usage: scripts/repo-arch.sh SITE ASSETS VERSION SIGNER_KEY PRIMARY_FPR
set -euo pipefail
umask 022
trap 'printf "Arch repository generation failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

site=$(cd "${1:?Usage: repo-arch.sh SITE ASSETS VERSION SIGNER_KEY PRIMARY_FPR}" && pwd)
assets=$(cd "${2:?Missing assets directory}" && pwd)
version=${3:?Missing version}
signer_key=${4:?Missing GPG signer key}
primary_fpr=${5:?Missing primary GPG fingerprint}

for tool in gpg python3 zstd tar; do
  command -v "$tool" >/dev/null || { echo "Missing Arch repo dependency: $tool" >&2; exit 1; }
done

mkdir -p "$site/arch"
gpg --batch --armor --export "$primary_fpr" > "$site/arch/lasa-signing-key.asc"
test -s "$site/arch/lasa-signing-key.asc"
printf '%s\n' "$primary_fpr" > "$site/arch/signing-key-fingerprint.txt"

retain_limit=${LASA_REPO_RETAIN_VERSIONS:-2}

build_pacman_db() {
  local repo_dir=$1
  local latest_pkg=$2
  if command -v repo-add >/dev/null; then
    rm -f "$repo_dir"/lasa.db* "$repo_dir"/lasa.files*
    repo-add --quiet "$repo_dir/lasa.db.tar.gz" "$repo_dir/$latest_pkg"
    rm -f "$repo_dir/lasa.db" "$repo_dir/lasa.files"
    cp "$repo_dir/lasa.db.tar.gz" "$repo_dir/lasa.db"
    cp "$repo_dir/lasa.files.tar.gz" "$repo_dir/lasa.files"
    return 0
  fi

  python3 -I - "$repo_dir" "$latest_pkg" <<'PY'
import base64
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile

repo_dir = Path(sys.argv[1])
pkg_name = sys.argv[2]
pkg_path = repo_dir / pkg_name
sig_path = repo_dir / (pkg_name + ".sig")

raw_pkg = pkg_path.read_bytes()
raw_sig = sig_path.read_bytes()
md5 = hashlib.md5(raw_pkg).hexdigest()
sha256 = hashlib.sha256(raw_pkg).hexdigest()
pgpsig = base64.b64encode(raw_sig).decode("ascii")

tar_bytes = subprocess.check_output(["zstd", "-dc", str(pkg_path)])
pkginfo = {}
files = []
with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
    for member in tf.getmembers():
        name = member.name.removeprefix("./")
        if name == ".PKGINFO":
            for line in tf.extractfile(member).read().decode("utf-8").splitlines():
                if " = " in line:
                    k, v = line.split(" = ", 1)
                    pkginfo.setdefault(k.strip(), []).append(v.strip())
        elif name not in ("", ".MTREE", ".BUILDINFO"):
            entry = name + ("/" if member.isdir() and not name.endswith("/") else "")
            files.append(entry)

def single(k, default=""):
    return pkginfo.get(k, [default])[0]

pkgbase = single("pkgbase", "lasa")
pkgname = single("pkgname", "lasa")
pkgver = single("pkgver")
entry_dir = f"{pkgname}-{pkgver}"
builddate = int(single("builddate", "0"))

desc_lines = [
    "%FILENAME%", pkg_name, "",
    "%NAME%", pkgname, "",
    "%BASE%", pkgbase, "",
    "%VERSION%", pkgver, "",
    "%DESC%", single("pkgdesc"), "",
    "%CSIZE%", str(len(raw_pkg)), "",
    "%ISIZE%", single("size", "0"), "",
    "%MD5SUM%", md5, "",
    "%SHA256SUM%", sha256, "",
    "%PGPSIG%", pgpsig, "",
    "%URL%", single("url"), "",
    "%LICENSE%", *pkginfo.get("license", ["MIT"]), "",
    "%ARCH%", single("arch"), "",
    "%BUILDDATE%", str(builddate), "",
    "%PACKAGER%", single("packager"), "",
]
desc_bytes = ("\n".join(desc_lines) + "\n").encode("utf-8")
files_bytes = ("%FILES%\n" + "\n".join(sorted(files)) + "\n").encode("utf-8")

def write_db(out_path: Path, include_files: bool) -> None:
    with tarfile.open(out_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        d = tarfile.TarInfo(entry_dir)
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        d.mtime = builddate
        tf.addfile(d)

        info = tarfile.TarInfo(f"{entry_dir}/desc")
        info.size = len(desc_bytes)
        info.mode = 0o644
        info.mtime = builddate
        tf.addfile(info, io.BytesIO(desc_bytes))

        if include_files:
            finfo = tarfile.TarInfo(f"{entry_dir}/files")
            finfo.size = len(files_bytes)
            finfo.mode = 0o644
            finfo.mtime = builddate
            tf.addfile(finfo, io.BytesIO(files_bytes))

for name in ("lasa.db", "lasa.db.tar.gz", "lasa.files", "lasa.files.tar.gz"):
    p = repo_dir / name
    if p.exists() or p.is_symlink():
        p.unlink()

write_db(repo_dir / "lasa.db.tar.gz", False)
write_db(repo_dir / "lasa.files.tar.gz", True)
(repo_dir / "lasa.db").write_bytes((repo_dir / "lasa.db.tar.gz").read_bytes())
(repo_dir / "lasa.files").write_bytes((repo_dir / "lasa.files.tar.gz").read_bytes())
PY
}

for arch_name in x86_64 aarch64; do
  pkg="lasa-${version}-1-${arch_name}.pkg.tar.zst"
  test -s "$assets/$pkg" || { echo "Missing Arch asset: $assets/$pkg" >&2; exit 1; }
  repo_dir="$site/arch/$arch_name"
  mkdir -p "$repo_dir"

  if [[ -f "$repo_dir/$pkg" ]]; then
    cmp "$assets/$pkg" "$repo_dir/$pkg" || { echo "Refusing to replace published $pkg" >&2; exit 1; }
  else
    install -m 0644 "$assets/$pkg" "$repo_dir/$pkg"
  fi
  rm -f "$repo_dir/$pkg.sig"
  gpg --batch --yes --local-user "$signer_key" --digest-algo SHA256 --detach-sign \
    --output "$repo_dir/$pkg.sig" "$repo_dir/$pkg"
  gpg --batch --verify "$repo_dir/$pkg.sig" "$repo_dir/$pkg" >/dev/null 2>&1

  mapfile -t existing_pkgs < <(find "$repo_dir" -maxdepth 1 -name 'lasa-*.pkg.tar.zst' -printf '%f\n' | sort -V)
  if (( ${#existing_pkgs[@]} > retain_limit )); then
    drop_count=$(( ${#existing_pkgs[@]} - retain_limit ))
    for (( i=0; i<drop_count; i++ )); do
      rm -f "$repo_dir/${existing_pkgs[$i]}" "$repo_dir/${existing_pkgs[$i]}.sig"
    done
  fi

  build_pacman_db "$repo_dir" "$pkg"

  for db in lasa.db.tar.gz lasa.db lasa.files.tar.gz lasa.files; do
    rm -f "$repo_dir/$db.sig"
    gpg --batch --yes --local-user "$signer_key" --digest-algo SHA256 --detach-sign \
      --output "$repo_dir/$db.sig" "$repo_dir/$db"
    gpg --batch --verify "$repo_dir/$db.sig" "$repo_dir/$db" >/dev/null 2>&1
  done
done
