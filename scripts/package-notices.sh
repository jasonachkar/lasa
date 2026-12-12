#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist/licenses
install -m 0644 LICENSE dist/licenses/LASA-LICENSE
install -m 0644 THIRD_PARTY_NOTICES.md dist/licenses/THIRD_PARTY_NOTICES.md
install -m 0644 bpf/libbpf-NOTICES.txt dist/licenses/libbpf-build-headers-NOTICES.txt
install -m 0644 "$(go env GOROOT)/LICENSE" dist/licenses/Go-LICENSE
while IFS= read -r module; do
  [ -n "$module" ] || continue
  [ "$module" = "github.com/jasonachkar/lasa" ] && continue
  directory=$(go list -m -f '{{.Dir}}' "$module")
  label=$(printf '%s' "$module" | tr '/.' '--')
  if [ -f "$directory/LICENSE" ]; then
    install -m 0644 "$directory/LICENSE" "dist/licenses/$label-LICENSE"
  elif [ -f "$directory/LICENSE.txt" ]; then
    install -m 0644 "$directory/LICENSE.txt" "dist/licenses/$label-LICENSE"
  elif [ -f "$directory/LICENSE.md" ]; then
    install -m 0644 "$directory/LICENSE.md" "dist/licenses/$label-LICENSE"
  else
    echo "missing license file for module $module in $directory" >&2
    exit 1
  fi
  if [ -f "$directory/NOTICE" ]; then
    install -m 0644 "$directory/NOTICE" "dist/licenses/$label-NOTICE"
  fi
done < tools/dependencies.allow
