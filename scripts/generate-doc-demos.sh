#!/usr/bin/env bash
# Generate deterministic, synthetic customer documentation terminal visuals from
# the actual LASA binary. Never exposes real machine IDs or host data.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${LASA_BIN:-$ROOT/bin/lasa}"
OUT="$ROOT/.build/doc-demos"
rm -rf "$OUT"
mkdir -p "$OUT/fixtures"

if [ ! -x "$BIN" ]; then
  echo "Building LASA binary at $BIN..." >&2
  mkdir -p "$(dirname "$BIN")"
  (cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/lasa)
fi

SEED_ROOT="/tmp/lasa-doc-demo-seed/etc/sudoers.d"
rm -rf /tmp/lasa-doc-demo-seed
mkdir -p "$SEED_ROOT"
printf 'fixture\n' > "$SEED_ROOT/backup"
chmod 0666 "$SEED_ROOT/backup"

"$BIN" scan --profile container --roots "$SEED_ROOT" --format json --output "$OUT/seed.json"
python3 "$ROOT/test/ui/fixtures.py" "$OUT/seed.json" "$OUT/fixtures"

# Create a synthetic deep-scan fixture derived from branched.json (no real machine IDs)
python3 - "$OUT/fixtures/branched.json" "$OUT/fixtures/deep.json" <<'PYEOF'
import json, sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
data["profile"] = "deep"
data["complete"] = True
data["diagnostics"] = []
data["host"]["scope"] = "Elevated deep-profile scan (euid 0): expanded process, descriptor and privileged metadata budgets within visible namespaces. Host boundary and upstream reachability are not assumed."
for c in data["coverage"]:
    c["complete"] = True
    c["inconclusive"] = 0
    c["skipped"] = 0
    if c["collector"] == "filesystem":
        c["attempted"] = 1842
        c["successful"] = 1838
        c["unsupported"] = 4
    elif c["collector"] == "process":
        c["attempted"] = 214
        c["successful"] = 214
Path(sys.argv[2]).write_text(json.dumps(data, ensure_ascii=False) + "\n")
PYEOF

# Record clean monochrome Unicode output at exact doc widths via PTY so it matches
# what users see on interactive terminals while rendering cleanly in fenced code blocks.
rec() {
  local name="$1" cols="$2"
  shift 2
  env TERM=xterm-256color NO_COLOR=1 COLORTERM= \
    python3 "$ROOT/test/ui/record-terminal.py" --columns "$cols" --rows 48 --output "$OUT/${name}.txt" -- "$@"
  python3 - "$OUT/${name}.txt" <<'PYEOF'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
txt = re.sub(r"\x1b\[[0-9;?:]*[A-Za-z]", "", txt)
p.write_text(txt.rstrip() + "\n", encoding="utf-8")
PYEOF
}

rec standard 96 "$BIN" report --input "$OUT/fixtures/branched.json" --limit 4
rec deep 96 "$BIN" report --input "$OUT/fixtures/deep.json" --limit 4
rec explain 96 "$BIN" explain LASA-001 --report "$OUT/fixtures/branched.json"
rec diff 96 "$BIN" diff "$OUT/fixtures/1.json" "$OUT/fixtures/branched.json" --format terminal
rec doctor 96 "$BIN" doctor || true

# Hero excerpt for docs-site/src/assets/scan-demo.txt (concise 52-col real output!)
rec hero-raw 52 "$BIN" report --input "$OUT/fixtures/branched.json" --limit 2
{
  echo '$ lasa scan'
  head -n 35 "$OUT/hero-raw.txt"
} > "$ROOT/docs-site/src/assets/scan-demo.txt"

echo "Generated real binary documentation demos in $OUT and updated docs-site/src/assets/scan-demo.txt"
