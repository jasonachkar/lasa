#!/usr/bin/env python3
"""Generate an authenticated LASA release manifest (lasa.release/v1) from verified assets."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def changelog_summary(changelog: Path, version: str) -> str:
    if not changelog.is_file():
        return ""
    pattern = re.compile(rf"^## {re.escape(version)} — (.+) \(\d{{4}}-\d{{2}}-\d{{2}}\)$")
    for line in changelog.read_text(encoding="utf-8").splitlines():
        m = pattern.match(line.strip())
        if m:
            return m.group(1).strip()
    return ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True, help="Directory of verified release assets")
    parser.add_argument("--version", required=True, help="Stable release version (MAJOR.MINOR.PATCH)")
    parser.add_argument("--repository", required=True, help="GitHub OWNER/REPO")
    parser.add_argument("--site-url", required=True, help="Distribution site base URL (https://...)")
    parser.add_argument("--source-revision", default="", help="40-hex Git commit SHA")
    parser.add_argument("--changelog", type=Path, default=Path("CHANGELOG.md"))
    parser.add_argument("--validity-days", type=int, default=0, help="Optional manifest validity window in days")
    parser.add_argument("--output", type=Path, required=True, help="Destination JSON file")
    args = parser.parse_args()

    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", args.version):
        sys.exit(f"Invalid stable version: {args.version}")

    revision = args.source_revision.strip()
    if not revision:
        git_bin = shutil.which("git")
        if not git_bin:
            sys.exit("git executable not found on PATH")
        revision = subprocess.check_output([git_bin, "rev-parse", "HEAD"], text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        sys.exit(f"Invalid source revision: {revision}")

    assets_dir = args.assets
    tag = f"v{args.version}"
    gh_base = f"https://github.com/{args.repository}/releases/download/{tag}"

    binary_hashes = {}
    for arch in ("amd64", "arm64"):
        bin_path = assets_dir / f"lasa-{args.version}-linux-{arch}"
        if bin_path.is_file():
            binary_hashes[arch] = sha256_file(bin_path)

    artifacts = []
    specs = [
        ("amd64", "tar.gz", f"lasa-{args.version}-linux-amd64.tar.gz", True),
        ("arm64", "tar.gz", f"lasa-{args.version}-linux-arm64.tar.gz", True),
        ("amd64", "binary", f"lasa-{args.version}-linux-amd64", True),
        ("arm64", "binary", f"lasa-{args.version}-linux-arm64", True),
        ("amd64", "deb", f"lasa_{args.version}_amd64.deb", True),
        ("arm64", "deb", f"lasa_{args.version}_arm64.deb", True),
        ("amd64", "rpm", f"lasa-{args.version}-1.x86_64.rpm", False),
        ("arm64", "rpm", f"lasa-{args.version}-1.aarch64.rpm", False),
        ("amd64", "pkg.tar.zst", f"lasa-{args.version}-1-x86_64.pkg.tar.zst", False),
        ("arm64", "pkg.tar.zst", f"lasa-{args.version}-1-aarch64.pkg.tar.zst", False),
        ("amd64", "apk", f"lasa-{args.version}-r0-x86_64.apk", False),
        ("arm64", "apk", f"lasa-{args.version}-r0-aarch64.apk", False),
    ]
    for arch, fmt, filename, required in specs:
        p = assets_dir / filename
        if not p.is_file():
            if required:
                sys.exit(f"Missing required release asset for manifest: {filename}")
            continue
        entry = {
            "os": "linux",
            "arch": arch,
            "format": fmt,
            "url": f"{gh_base}/{filename}",
            "size": p.stat().st_size,
            "sha256": sha256_file(p),
        }
        if fmt == "tar.gz" and arch in binary_hashes:
            entry["binary_sha256"] = binary_hashes[arch]
        artifacts.append(entry)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    manifest = {
        "schema": "lasa.release/v1",
        "version": args.version,
        "channel": "stable",
        "published_at": now.isoformat().replace("+00:00", "Z"),
        "source_revision": revision,
        "release_notes_url": f"https://github.com/{args.repository}/releases/tag/{tag}",
        "attestation_repo": args.repository,
        "artifacts": artifacts,
    }
    summary = changelog_summary(args.changelog, args.version)
    if summary:
        manifest["release_summary"] = summary
    if args.validity_days > 0:
        exp = now + timedelta(days=args.validity_days)
        manifest["expires_at"] = exp.isoformat().replace("+00:00", "Z")
    checksums = assets_dir / "SHA256SUMS"
    if checksums.is_file():
        manifest["checksums_url"] = f"{gh_base}/SHA256SUMS"
        manifest["checksums_sha256"] = sha256_file(checksums)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
