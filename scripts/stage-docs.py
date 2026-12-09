#!/usr/bin/env python3
"""Update the versioned documentation paths in a clean distribution checkout."""
from html import escape
import json
from pathlib import Path
import re
import shutil
import sys
from urllib.parse import quote


def redirect(target):
    href = escape(target, quote=True)
    location = json.dumps(target)
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">\n'
        '<title>LASA documentation</title>\n'
        f'<noscript><meta http-equiv="refresh" content="0; url={href}"></noscript>\n'
        f'<script>location.replace({location} + location.search + location.hash)</script>\n'
        f'</head><body><p>Continue to <a href="{href}">LASA documentation</a>.</p></body></html>\n'
    )


def html_paths(directory):
    return {path.relative_to(directory) for path in directory.rglob("*.html")}


def route_url(path):
    return "/" + quote(path.as_posix().removesuffix("index.html"))


site, build = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
version = sys.argv[3]
if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
    raise SystemExit(f"Invalid documentation version: {version}")

info = json.loads((build / "build-info.json").read_text(encoding="utf-8"))
if info.get("version") != version or not (build / "index.html").is_file():
    raise SystemExit(f"Expected a documentation build for {version}")
if any(path.is_symlink() for path in build.rglob("*")):
    raise SystemExit("Documentation build contains a symbolic link")

index = site / "versions.json"
versions = json.loads(index.read_text(encoding="utf-8")) if index.exists() else []
existing = next((entry for entry in versions if entry["version"] == version), {})
legacy = next((entry for entry in versions if entry["version"] == "current"), {})
aliases = ["latest", "current"]
if "preview" in legacy.get("aliases", []):
    aliases.append("preview")
targets = [site / name for name in (version, *aliases, "versions.json", "index.html", ".nojekyll")]
for target in targets:
    if target.is_symlink() or any(path.is_symlink() for path in target.rglob("*")):
        raise SystemExit(f"Refusing to write through a symbolic link: {target}")

html = html_paths(build)
for name in (version, *aliases):
    missing = html_paths(site / name) - html
    if missing:
        raise SystemExit(f"Missing published documentation routes in {name}: {', '.join(map(str, sorted(missing)))}")

for entry in versions:
    entry["aliases"] = [alias for alias in entry.get("aliases", []) if alias not in aliases]
versions = [entry for entry in versions if entry["version"] not in {version, "current"}]
versions.insert(0, {
    **existing,
    "version": version,
    "title": existing.get("title", version),
    "aliases": aliases + [alias for alias in existing.get("aliases", []) if alias not in aliases],
})
for entry in versions:
    routes = html if entry["version"] == version else html_paths(site / entry["version"])
    entry["routes"] = sorted(map(route_url, routes))

# Keep earlier releases byte-for-byte. On a refresh retain assets referenced
# by cached HTML from this version as well as the public download URLs.
shutil.copytree(build, site / version, dirs_exist_ok=True)
for alias in aliases:
    if (build / "assets").is_dir():
        # Installed packages link to the schemas through /current/assets/.
        shutil.copytree(build / "assets", site / alias / "assets", dirs_exist_ok=True)
    for route in sorted(html):
        target = site / alias / route
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(redirect(f"/{version}{route_url(route)}"), encoding="utf-8")
index.write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")
(site / "index.html").write_text(redirect("/latest/"), encoding="utf-8")
(site / ".nojekyll").touch()

print("\n".join([version, *aliases, "versions.json", "index.html", ".nojekyll"]))
