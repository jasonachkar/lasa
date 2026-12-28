#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export ASTRO_TELEMETRY_DISABLED=1

PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_docs_markup.py

temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
git init -q --bare "$temp/remote"
git init -q -b pages "$temp/site"
git -C "$temp/site" config user.name Test
git -C "$temp/site" config user.email test@example.invalid
mkdir -p "$temp/site/apt/dists/stable" "$temp/site/apt/pool" "$temp/site/Formula" \
  "$temp/site/current" "$temp/site/0.0.9"
printf 'keep-package\n' > "$temp/site/apt/pool/package.deb"
printf 'keep-signed-index\n' > "$temp/site/apt/dists/stable/InRelease"
printf 'keep-public-key\n' > "$temp/site/apt/lasa-signing-key.asc"
printf 'keep-installer\n' > "$temp/site/install-apt.sh"
printf 'keep-formula\n' > "$temp/site/Formula/lasa.rb"
printf 'lasa.secureobs.com\n' > "$temp/site/CNAME"
cp docs-site/src/assets/logo.svg "$temp/site/0.0.9/logo.svg"
printf '<!doctype html><html lang="en"><head><title>LASA 0.0.9</title><link rel="icon" href="./logo.svg"></head><body><h1>Historical documentation</h1></body></html>\n' > "$temp/site/0.0.9/index.html"
printf 'old current documentation\n' > "$temp/site/current/index.html"
printf '[{"version":"current","title":"Current","aliases":["latest","preview"]},{"version":"0.0.9","title":"0.0.9","aliases":[]}]\n' > "$temp/site/versions.json"
touch "$temp/site/.nojekyll"
git -C "$temp/site" add .
git -C "$temp/site" commit -qm seed
git -C "$temp/site" remote add origin "$temp/remote"
git -C "$temp/site" push -qu origin pages
seed=$(git -C "$temp/site" rev-parse HEAD)

bash "$root/scripts/publish-docs.sh" "$temp/site" 0.1.0
test "$(git -C "$temp/remote" rev-parse pages)" = "$seed"
test -s "$temp/site/0.1.0/pagefind/pagefind.js"
test -s "$temp/site/0.1.0/assets/schemas/report-v1.schema.json"
test -s "$temp/site/0.1.0/assets/systemd/lasa.service"
first=$(git -C "$temp/site" rev-parse HEAD)
bash "$root/scripts/publish-docs.sh" "$temp/site" 0.1.0 "$root/docs-site/dist"
test "$(git -C "$temp/site" rev-parse HEAD)" = "$first"

git -C "$temp/site" push -q origin pages
git clone -q --branch pages "$temp/remote" "$temp/second"
git -C "$temp/second" config user.name Test
git -C "$temp/second" config user.email test@example.invalid
bash "$root/scripts/publish-docs.sh" "$temp/second" 0.2.0
git -C "$temp/second" diff --exit-code "$first" HEAD -- apt Formula install-apt.sh CNAME .nojekyll 0.0.9 0.1.0 preview
for alias in latest current; do
  grep -Fq '/0.2.0/' "$temp/second/$alias/index.html"
  grep -Fq '/0.2.0/installation/' "$temp/second/$alias/installation/index.html"
  cmp "$temp/second/0.2.0/assets/schemas/report-v1.schema.json" "$temp/second/$alias/assets/schemas/report-v1.schema.json"
done
grep -Fq '/0.1.0/' "$temp/second/preview/index.html"
grep -Fq '/latest/' "$temp/second/index.html"
if find "$temp/second/0.2.0" -iname '*maintainer*' | grep -q .; then
  echo 'Maintainer content leaked into the site' >&2
  exit 1
fi
python3 - "$temp/second/versions.json" <<'PY'
import json
import sys
from pathlib import Path

versions = {entry["version"]: entry for entry in json.loads(Path(sys.argv[1]).read_text())}
assert {version: entry["aliases"] for version, entry in versions.items()} == {
    "0.2.0": ["latest", "current"], "0.1.0": ["preview"], "0.0.9": [],
}, versions
assert "/installation/" in versions["0.2.0"]["routes"]
assert versions["0.0.9"]["routes"] == ["/"]
PY
if bash "$root/scripts/publish-docs.sh" "$temp/second" 0.1.0 > "$temp/error" 2>&1; then exit 1; fi
grep -q 'Refusing to roll back documentation' "$temp/error"

if [[ -n ${LASA_DOCS_TEST_SITE:-} ]]; then
  mkdir -p "$LASA_DOCS_TEST_SITE"
  git -C "$temp/second" archive HEAD | tar -xf - -C "$LASA_DOCS_TEST_SITE"
fi
echo 'PASS: customer-only build, local search, version refresh, aliases and history preserve the complete package tree'
