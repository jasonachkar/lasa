#!/usr/bin/env python3
"""Discover every Go fuzz target and run a balanced shard of them.

Discovery asks `go list` which test files build for the current GOOS/GOARCH, so
a new target is scheduled without editing any list, and build-tagged targets run
only where they compile.

    fuzz.py list  [--shard I --shards N] [--packages REGEX]
    fuzz.py run   [--shard I --shards N] [--packages REGEX] [--fuzztime 30s]
    fuzz.py verify   # every target in the tree is reachable on some platform
"""
import argparse
import os
import re
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = re.compile(r"^func (Fuzz\w*)\(\w+ \*testing\.F\)", re.M)
# Resolved once. A missing toolchain fails on first use, never silently.
GO = shutil.which("go") or "go-not-found"
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "arm64"))


def discover(goos=None, goarch=None, root=ROOT):
    env = dict(os.environ)
    if goos:
        env.update(GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    listing = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
        [GO, "list", "-f",
         '{{.ImportPath}}|{{.Dir}}|{{join .TestGoFiles ","}},{{join .XTestGoFiles ","}}', "./..."],
        cwd=root, env=env, check=True, capture_output=True, text=True).stdout
    found = []
    for line in listing.splitlines():
        package, directory, files = line.split("|")
        for name in filter(None, files.split(",")):
            source = (Path(directory) / name).read_text(encoding="utf-8")
            found += [(package, target) for target in TARGET.findall(source)]
    return sorted(set(found))


def declared(root=ROOT):
    """Every (directory, target) written in the tree, ignoring build tags."""
    found = set()
    for path in root.rglob("*_test.go"):
        if {"testdata", "vendor", "node_modules"} & set(path.relative_to(root).parts):
            continue
        for target in TARGET.findall(path.read_text(encoding="utf-8")):
            found.add((path.parent.relative_to(root).as_posix(), target))
    return found


def shard(targets, index, total):
    if total < 1 or not 1 <= index <= total:
        raise ValueError(f"shard {index} of {total} is out of range")
    return targets[index - 1::total]


def verify():
    module = subprocess.run([GO, "list", "-m"], cwd=ROOT, check=True,  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
                            capture_output=True, text=True).stdout.strip()
    reachable = set()
    for goos, goarch in PLATFORMS:
        reachable |= {(p.removeprefix(module).lstrip("/") or ".", t) for p, t in discover(goos, goarch)}
    missing = sorted(declared() - reachable)
    for directory, target in missing:
        print(f"unreachable fuzz target: {directory} {target}", file=sys.stderr)
    print(f"{len(reachable)} fuzz targets reachable")
    return 1 if missing or not reachable else 0


def summarize(rows):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as out:
        out.write(f"### Fuzzing: {len(rows)} targets, {sum(not ok for *_, ok in rows)} failed\n\n")
        out.write("| Package | Target | Result |\n|---|---|---|\n")
        for package, target, ok in rows:
            out.write(f"| {package} | {target} | {'pass' if ok else '**FAIL**'} |\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "run", "verify"))
    parser.add_argument("--shard", type=int, default=int(os.environ.get("SHARD") or 1))
    parser.add_argument("--shards", type=int, default=int(os.environ.get("SHARDS") or 1))
    parser.add_argument("--packages", default=os.environ.get("FUZZ_PACKAGES") or "")
    parser.add_argument("--fuzztime", default=os.environ.get("FUZZTIME") or "15s")
    parser.add_argument("--parallel", type=int, default=2)
    args = parser.parse_args(argv)
    if args.command == "verify":
        return verify()

    targets = [t for t in discover() if re.search(args.packages, t[0])]
    selected = shard(targets, args.shard, args.shards)
    if not selected:
        # An empty selection would report success without fuzzing anything.
        print("no fuzz targets selected", file=sys.stderr)
        return 1
    if args.command == "list":
        for package, target in selected:
            print(package, target)
        return 0

    rows = []
    for package, target in selected:
        print(f"::group::{package} {target}", flush=True)
        code = subprocess.run(  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
            [GO, "test", package, "-run", "^$", "-fuzz", f"^{target}$",
             f"-fuzztime={args.fuzztime}", f"-parallel={args.parallel}"], cwd=ROOT).returncode
        print("::endgroup::", flush=True)
        if code:
            print(f"::error::fuzz failure in {package} {target}", flush=True)
        rows.append((package, target, code == 0))
    summarize(rows)
    failed = [f"{p} {t}" for p, t, ok in rows if not ok]
    print(f"{len(rows) - len(failed)}/{len(rows)} fuzz targets passed")
    for name in failed:
        print(f"FAILED {name}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
