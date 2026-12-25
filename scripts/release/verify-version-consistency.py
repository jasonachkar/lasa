#!/usr/bin/env python3
"""Verify single-source-of-truth version consistency across all LASA release artifacts
and optional staged distribution metadata.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import sys

SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def fail(msg: str) -> None:
    print(f"VERSION CONSISTENCY ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def check_assets(assets: Path, version: str) -> None:
    # 1. SHA256SUMS references the exact version for every artifact.
    sums_path = assets / "SHA256SUMS"
    if not sums_path.is_file():
        fail("missing SHA256SUMS")
    sums_text = sums_path.read_text(encoding="utf-8")
    for arch, linux_arch in (("amd64", "x86_64"), ("arm64", "aarch64")):
        for expected in (
            f"lasa-{version}-linux-{arch}",
            f"lasa-{version}-linux-{arch}.tar.gz",
            f"lasa_{version}_{arch}.deb",
            f"lasa-{version}-1.{linux_arch}.rpm",
            f"lasa-{version}-1-{linux_arch}.pkg.tar.zst",
            f"lasa-{version}-r0-{linux_arch}.apk",
            f"lasa-{arch}.cdx.json",
        ):
            if expected not in sums_text:
                fail(f"SHA256SUMS missing {expected}")
            if not (assets / expected).is_file():
                fail(f"asset missing: {expected}")

    # 2. SBOM metadata version matches vVERSION.
    for arch in ("amd64", "arm64"):
        sbom = json.loads((assets / f"lasa-{arch}.cdx.json").read_text(encoding="utf-8"))
        got = sbom.get("metadata", {}).get("component", {}).get("version")
        if got != f"v{version}":
            fail(f"lasa-{arch}.cdx.json version is {got!r}, want v{version!r}")

    # 3. DEB Version field (when dpkg-deb is present).
    dpkg_deb = shutil.which("dpkg-deb")
    if dpkg_deb:
        for arch in ("amd64", "arm64"):
            deb = assets / f"lasa_{version}_{arch}.deb"
            got = subprocess.check_output([dpkg_deb, "-f", str(deb), "Version"], text=True).strip()  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
            if got != version:
                fail(f"{deb.name} Version={got!r}, want {version!r}")

    # 4. RPM Version field (when rpm is present).
    rpm_bin = shutil.which("rpm")
    if rpm_bin:
        for linux_arch in ("x86_64", "aarch64"):
            rpm_file = assets / f"lasa-{version}-1.{linux_arch}.rpm"
            got = subprocess.check_output([rpm_bin, "-qp", "--qf", "%{VERSION}", str(rpm_file)], text=True).strip()  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
            if got != version:
                fail(f"{rpm_file.name} VERSION={got!r}, want {version!r}")


def check_site(site: Path, version: str) -> None:
    formula = site / "Formula" / "lasa.rb"
    if not formula.is_file():
        fail("staged site missing Formula/lasa.rb")
    if f'  version "{version}"' not in formula.read_text(encoding="utf-8"):
        fail(f"Formula/lasa.rb does not declare version {version}")

    manifest_path = site / "releases" / "stable.json"
    if not manifest_path.is_file():
        fail("staged site missing releases/stable.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("version") != version:
        fail(f"releases/stable.json version={manifest.get('version')!r}, want {version!r}")
    notes_url = str(manifest.get("release_notes_url") or "")
    if notes_url and not notes_url.endswith(f"/v{version}"):
        fail(f"releases/stable.json release_notes_url={notes_url!r} does not reference v{version}")

    versions_path = site / "versions.json"
    if not versions_path.is_file():
        fail("staged site missing versions.json")
    versions = json.loads(versions_path.read_text(encoding="utf-8"))
    if not any(
        entry.get("version") == version and {"latest", "current"} <= set(entry.get("aliases") or [])
        for entry in versions
    ):
        fail(f"versions.json does not assign latest+current aliases to {version}")

    build_info_path = site / version / "build-info.json"
    if build_info_path.is_file():
        bi = json.loads(build_info_path.read_text(encoding="utf-8"))
        if bi.get("version") != version:
            fail(f"{version}/build-info.json version={bi.get('version')!r}, want {version!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="Expected MAJOR.MINOR.PATCH version")
    parser.add_argument("--assets", help="Release assets directory")
    parser.add_argument("--site", help="Staged distribution repository directory")
    args = parser.parse_args()

    if not SEMVER_RE.fullmatch(args.version):
        fail(f"invalid version {args.version!r}")
    if args.assets:
        check_assets(Path(args.assets), args.version)
    if args.site:
        check_site(Path(args.site), args.version)
    print(f"PASS: version {args.version} is consistent across all inspected artifacts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
