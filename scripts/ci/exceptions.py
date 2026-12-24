#!/usr/bin/env python3
"""Require every scanner suppression to be registered, owned and unexpired.

Inline markers are counted per file, tool and rule and compared with
.github/security-exceptions.json. A new, unregistered, stale or expired
suppression fails. Whole-file ignore lists are not allowed at all.
"""
import argparse
import collections
import datetime
import io
import json
import re
import shutil
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ".github/security-exceptions.json"
MAX_DAYS = 366
IGNORE_FILES = {".trivyignore", ".trivyignore.yaml", ".gitleaks.toml",
                "osv-scanner.toml", ".semgrepignore", ".hadolint.yaml", ".shellcheckrc", ".gosec.json"}
MARKERS = (
    ("gosec", re.compile(r"(?://|/\*)\s*#nosec\b[ \t]*((?:G\d+[ \t,]*)*)")),
    ("staticcheck", re.compile(r"//lint:(?:file-)?ignore[ \t]+([A-Z]+\d+(?:,[A-Z]+\d+)*)?")),
    ("golangci", re.compile(r"//nolint(?::([\w,-]+))?")),
    ("zizmor", re.compile(r"#\s*zizmor:\s*ignore(?:\[([\w,-]+)\])?")),
    ("hadolint", re.compile(r"#\s*hadolint\s+(?:global\s+)?ignore=([A-Z0-9,]+)?")),
    ("shellcheck", re.compile(r"#\s*shellcheck\s+disable=(SC\d+(?:,SC\d+)*)?")),
    ("gitleaks", re.compile(r"gitleaks:allow()")),
    ("trivy", re.compile(r"trivy:ignore:?([\w-]*)")),
)
# Bandit's marker is only meaningful in a Python comment.
BANDIT = ("bandit", re.compile(r"#\s*nosec\b:?[ \t]*((?:B\d+[ \t,]*)*)"))
# Gitleaks history false positives: one commit:path:rule:line fingerprint each.
FINGERPRINT = re.compile(r"[0-9a-f]{40}:[^:]+:([\w-]+):\d+")
SCANNED = (".go", ".sh", ".yml", ".yaml", ".py", ".ps1", "Dockerfile")


def tracked(root):
    out = subprocess.run([shutil.which("git") or sys.exit("git not found on PATH"), "ls-files", "-co", "--exclude-standard", "-z"], cwd=root,  # nosec B603 # argv list, no shell; arguments are fixed, local paths or workflow-provided revisions
                         check=True, capture_output=True).stdout.decode()
    # An unmerged path is listed once per index stage.
    return sorted({name for name in out.split("\0") if name})


def candidate_lines(name, text):
    """Yield (number, line, markers). Python is read by comment token, so marker
    text inside a string is not mistaken for a suppression."""
    if not name.endswith(".py"):
        for number, line in enumerate(text.splitlines(), 1):
            yield number, line, MARKERS
        return
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:
            # In Python this marker belongs to bandit, not gosec.
            yield token.start[0], token.string, [m for m in MARKERS if m[0] != "gosec"] + [BANDIT]


def inventory(files, root):
    found, problems = collections.Counter(), []
    for name in files:
        path = root / name
        if path.name in IGNORE_FILES:
            problems.append(f"{name}: scanner ignore files are not permitted")
        if name == ".gitleaksignore" and path.is_file():
            for line in filter(None, map(str.strip, path.read_text(encoding="utf-8").splitlines())):
                match = FINGERPRINT.fullmatch(line)
                if match:
                    found[(name, "gitleaks", match.group(1))] += 1
                elif not line.startswith("#"):
                    problems.append(f"{name}: only exact commit fingerprints are permitted")
            continue
        if not name.endswith(SCANNED):
            continue
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line, markers in candidate_lines(name, text):
            for tool, pattern in markers:
                for match in pattern.finditer(line):
                    rules = re.findall(r"[\w-]+", match.group(1) or "")
                    if not rules:
                        problems.append(f"{name}:{number}: {tool} suppression does not name a rule")
                    for rule in rules:
                        found[(name, tool, rule)] += 1
    return found, problems


def check(found, entries, today):
    problems, registered = [], {}
    for entry in entries:
        missing = [k for k in ("path", "tool", "rule", "count", "reason", "owner", "expires") if not entry.get(k)]
        if missing:
            problems.append(f"registry entry {entry.get('path', '?')}: missing {', '.join(missing)}")
            continue
        key = (entry["path"], entry["tool"], entry["rule"])
        if key in registered:
            problems.append(f"{key}: registered twice")
        registered[key] = entry
        try:
            expires = datetime.date.fromisoformat(entry["expires"])
        except ValueError:
            problems.append(f"{key}: expires is not an ISO date")
            continue
        if expires < today:
            problems.append(f"{key}: exception expired on {expires}")
        elif (expires - today).days > MAX_DAYS:
            problems.append(f"{key}: expiry is more than {MAX_DAYS} days away")
    for key, count in sorted(found.items()):
        allowed = registered.get(key, {}).get("count", 0)
        if count > allowed:
            problems.append(f"{key}: {count} suppression(s), {allowed} registered")
    for key, entry in sorted(registered.items()):
        if found.get(key, 0) < entry["count"]:
            problems.append(f"{key}: registry allows {entry['count']}, only {found.get(key, 0)} remain; lower it")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warn-days", type=int, default=0,
                        help="also fail if anything expires within this many days")
    args = parser.parse_args(argv)
    entries = json.loads((ROOT / REGISTRY).read_text(encoding="utf-8"))["exceptions"]
    found, problems = inventory(tracked(ROOT), ROOT)
    today = datetime.date.today() + datetime.timedelta(days=args.warn_days)
    if args.warn_days:
        problems = [p for p in check(found, entries, today) if "expired" in p]
    else:
        problems += check(found, entries, today)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{sum(found.values())} registered-or-checked suppressions, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
