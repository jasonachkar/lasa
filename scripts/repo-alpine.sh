#!/usr/bin/env bash
# Publish RSA-SHA256 signed Alpine APK packages and signed APKINDEX.tar.gz into
# SITE/alpine/{x86_64,aarch64}.
# Usage: scripts/repo-alpine.sh SITE ASSETS VERSION PRIVATE_KEY_FILE PUBLIC_KEY_FILE KEY_NAME
set -euo pipefail
umask 022
trap 'printf "Alpine repository generation failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

site=$(cd "${1:?Usage: repo-alpine.sh SITE ASSETS VERSION PRIVATE_KEY_FILE PUBLIC_KEY_FILE KEY_NAME}" && pwd)
assets=$(cd "${2:?Missing assets directory}" && pwd)
version=${3:?Missing version}
priv_key=${4:?Missing Alpine RSA private key file}
pub_key=${5:?Missing Alpine RSA public key file}
key_name=${6:-lasa@secureobs.com.rsa.pub}

for tool in openssl tar gzip python3 sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing Alpine repo dependency: $tool" >&2; exit 1; }
done
test -s "$priv_key" && test -s "$pub_key"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$site/alpine"
install -m 0644 "$pub_key" "$site/alpine/$key_name"
sha256sum "$site/alpine/$key_name" | awk '{print $1}' > "$site/alpine/signing-key-sha256.txt"

epoch=${SOURCE_DATE_EPOCH:-$(date -u +%s)}
retain_limit=${LASA_REPO_RETAIN_VERSIONS:-2}

# Sign an unsigned APK (control.tar.gz + data.tar.gz) or verify an existing signature,
# and generate an RSA-SHA256 signed APKINDEX.tar.gz.
python3 -I - "$site/alpine" "$assets" "$version" "$priv_key" "$pub_key" "$key_name" "$epoch" "$retain_limit" <<'PY'
import base64
import gzip
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

alpine_dir = Path(sys.argv[1])
assets_dir = Path(sys.argv[2])
version = sys.argv[3]
priv_key = Path(sys.argv[4])
pub_key = Path(sys.argv[5])
key_name = sys.argv[6]
epoch = int(sys.argv[7])
retain_limit = int(sys.argv[8])

def split_gzip_streams(data: bytes):
    """Split concatenated gzip streams into raw compressed byte chunks."""
    import zlib
    chunks = []
    pos = 0
    while pos < len(data):
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        d.decompress(data[pos:])
        consumed = len(data) - pos - len(d.unused_data)
        if consumed <= 0:
            raise ValueError("invalid gzip stream in APK")
        chunks.append(data[pos:pos + consumed])
        pos += consumed
    return chunks

def make_cut_targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name in sorted(files):
            raw = files[name]
            ti = tarfile.TarInfo(name)
            ti.size = len(raw)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = epoch
            tf.addfile(ti, io.BytesIO(raw))
    raw_tar = buf.getvalue()
    while len(raw_tar) >= 1024 and raw_tar[-1024:] == b"\x00" * 1024:
        raw_tar = raw_tar[:-1024]
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as gz:
        gz.write(raw_tar)
    return out.getvalue()

def sign_stream(ctrl_gz: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        in_f = td_p / "in.gz"
        sig_f = td_p / "sig.bin"
        in_f.write_bytes(ctrl_gz)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv_key), "-out", str(sig_f), str(in_f)],
            check=True,
        )
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_key), "-signature", str(sig_f), str(in_f)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        sig_bytes = sig_f.read_bytes()
    return make_cut_targz({f".SIGN.RSA256.{key_name}": sig_bytes})

def parse_apk_meta(apk_path: Path):
    streams = split_gzip_streams(apk_path.read_bytes())
    if len(streams) == 3:
        ctrl_gz = streams[1]
    elif len(streams) == 2:
        ctrl_gz = streams[0]
    else:
        raise ValueError(f"unexpected APK stream count {len(streams)} in {apk_path}")
    # APK v2 index checksum C:Q1<base64(sha1(control_tar_gz))>
    c_hash = "Q1" + base64.b64encode(hashlib.sha1(ctrl_gz).digest()).decode("ascii")
    meta = {}
    raw_ctrl_tar = gzip.decompress(ctrl_gz) + (b"\x00" * 1024)
    with tarfile.open(fileobj=io.BytesIO(raw_ctrl_tar), mode="r:") as tf:
        for m in tf.getmembers():
            if m.name.removeprefix("./") == ".PKGINFO":
                for line in tf.extractfile(m).read().decode("utf-8").splitlines():
                    if " = " in line:
                        k, v = line.split(" = ", 1)
                        meta[k.strip()] = v.strip()
    return c_hash, meta, streams

for arch in ("x86_64", "aarch64"):
    src_apk = assets_dir / f"lasa-{version}-r0-{arch}.apk"
    if not src_apk.is_file():
        sys.exit(f"Missing Alpine APK asset: {src_apk}")
    repo_dir = alpine_dir / arch
    repo_dir.mkdir(parents=True, exist_ok=True)
    dest_apk = repo_dir / f"lasa-{version}-r0.apk"

    _, _, streams = parse_apk_meta(src_apk)
    if len(streams) == 2:
        sig_gz = sign_stream(streams[0])
        signed_bytes = sig_gz + streams[0] + streams[1]
    else:
        # Re-sign control stream with the active release key for consistency.
        sig_gz = sign_stream(streams[1])
        signed_bytes = sig_gz + streams[1] + streams[2]

    dest_apk.write_bytes(signed_bytes)
    dest_apk.chmod(0o644)

    # Retain newest N versions.
    apks = sorted(repo_dir.glob("lasa-*.apk"), key=lambda p: [int(x) if x.isdigit() else x for x in p.stem.replace("-", ".").split(".")])
    if len(apks) > retain_limit:
        for old in apks[:-retain_limit]:
            old.unlink()
        apks = apks[-retain_limit:]

    # Build APKINDEX entries.
    entries = []
    for apk_file in apks:
        c_hash, meta, _ = parse_apk_meta(apk_file)
        stanza = [
            f"C:{c_hash}",
            f"P:{meta['pkgname']}",
            f"V:{meta['pkgver']}",
            f"A:{meta['arch']}",
            f"S:{apk_file.stat().st_size}",
            f"I:{meta['size']}",
            f"T:{meta['pkgdesc']}",
            f"U:{meta['url']}",
            f"L:{meta['license']}",
            f"o:{meta.get('origin', meta['pkgname'])}",
            f"m:{meta['packager']}",
            f"t:{meta['builddate']}",
            "",
        ]
        entries.append("\n".join(stanza))
    index_text = ("\n".join(entries) + "\n").encode("utf-8")
    desc_text = f"LASA Linux packages ({arch})\n".encode("utf-8")

    # APKINDEX.tar.gz is a signed APK v2 stream: sig_gz + index_tar_gz.
    index_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=index_tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for fname, content in (("DESCRIPTION", desc_text), ("APKINDEX", index_text)):
            ti = tarfile.TarInfo(fname)
            ti.size = len(content)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = epoch
            tf.addfile(ti, io.BytesIO(content))
    index_gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=index_gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(index_tar_buf.getvalue())
    index_gz = index_gz_buf.getvalue()
    sig_gz = sign_stream(index_gz)
    (repo_dir / "APKINDEX.tar.gz").write_bytes(sig_gz + index_gz)
    (repo_dir / "APKINDEX.tar.gz").chmod(0o644)
PY
