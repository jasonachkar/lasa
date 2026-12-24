#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-.build/lasa-candidate}"
OUT="${2:-docs/customer/control-catalog.md}"

if [ ! -x "$BIN" ]; then
  echo "error: LASA binary not found or not executable at $BIN" >&2
  exit 1
fi

"$BIN" controls list --format json | python3 -c '
import json, sys
from collections import defaultdict

data = json.load(sys.stdin)
controls = data["controls"]
by_domain = defaultdict(list)
for c in controls:
    by_domain[c["domain"]].append(c)

lines = [
    "# Security Control Catalog",
    "",
    f"LASA evaluates **{len(controls)} original, evidence-backed security controls** across Linux, Windows, and macOS (**{len(by_domain)} security domains**).",
    "This catalog is generated directly from `lasa controls list --format json` so documented controls always match the scanner binary.",
    "",
    "Each control evaluates to an explicit outcome (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`, `ERROR`, or `NOT_ASSESSED`).",
    "Missing or inaccessible evidence never produces `PASS`.",
    "",
    "## Summary by domain",
    "",
    "| Domain | Controls |",
    "| --- | ---: |",
]
for dom in sorted(by_domain):
    lines.append(f"| `{dom}` | {len(by_domain[dom])} |")
lines.append("")

for dom in sorted(by_domain):
    lines.append(f"## Domain: `{dom}`")
    lines.append("")
    lines.append("| ID | Severity | Mandatory baselines | Title | Expected secure state |")
    lines.append("| --- | --- | --- | --- | --- |")
    for c in by_domain[dom]:
        bs = ", ".join(f"`{b}`" for b in c.get("mandatory_in", [])) or "optional"
        title = c["title"].replace("|", "\\|")
        exp = c["expected"].replace("|", "\\|")
        cid = c["id"]
        sev = c["severity"]
        lines.append(f"| `{cid}` | `{sev}` | {bs} | {title} | `{exp}` |")
    lines.append("")

with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
print(f"Wrote {len(controls)} controls across {len(by_domain)} domains to {sys.argv[1]}")
' "$OUT"
