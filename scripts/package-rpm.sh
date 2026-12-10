#!/usr/bin/env bash
# Build reproducible Linux x86_64 and aarch64 RPM packages from verified binaries.
# Usage: scripts/package-rpm.sh VERSION [GENERATED_DIR]
set -euo pipefail
umask 022
trap 'printf "RPM packaging failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
cd "$(dirname "$0")/.."

version=${1:?Usage: package-rpm.sh VERSION [GENERATED_DIR]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable MAJOR.MINOR.PATCH version' >&2; exit 1; }
for tool in rpmbuild rpm gzip git; do
  command -v "$tool" >/dev/null || { echo "Missing RPM packaging dependency: $tool" >&2; exit 1; }
done

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || exit 1

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

generated=${2:-}
if [[ -z $generated ]]; then
  case "$(uname -m)" in
    x86_64) host_arch=amd64 ;;
    aarch64|arm64) host_arch=arm64 ;;
    *) echo "Unsupported packaging host $(uname -m)" >&2; exit 1 ;;
  esac
  generator="dist/lasa-$version-linux-$host_arch"
  test -x "$generator"
  generated="$stage/generated"
  mkdir -p "$generated"
  "$generator" __man | gzip -n -9 > "$generated/lasa.1.gz"
  "$generator" completion bash > "$generated/lasa.bash"
  "$generator" completion zsh > "$generated/_lasa"
  "$generator" completion fish > "$generated/lasa.fish"
fi

customer_docs() {
  local destination=$1 page
  for page in docs/customer/*.md; do
    sed -e 's@](\.\./\.\./README\.md)@](https://lasa.secureobs.com/current/)@g' \
      -e 's@](\.\./\.\./deploy/systemd/@](examples/@g' \
      -e 's@](\.\./\.\./schemas/@](https://lasa.secureobs.com/current/assets/schemas/@g' \
      "$page" > "$destination/$(basename "$page")"
    chmod 0644 "$destination/$(basename "$page")"
  done
}

test -d dist/licenses || { echo 'Missing dist/licenses; run make notices first' >&2; exit 1; }

for pair in amd64:x86_64 arm64:aarch64; do
  go_arch=${pair%%:*}
  rpm_arch=${pair#*:}
  binary="dist/lasa-$version-linux-$go_arch"
  test -s "$binary"

  root="$stage/root-$rpm_arch"
  mkdir -p \
    "$root/usr/bin" \
    "$root/usr/share/man/man1" \
    "$root/usr/share/bash-completion/completions" \
    "$root/usr/share/zsh/site-functions" \
    "$root/usr/share/fish/vendor_completions.d" \
    "$root/usr/share/doc/lasa/examples" \
    "$root/usr/share/licenses/lasa"

  install -m 0755 "$binary" "$root/usr/bin/lasa"
  install -m 0644 "$generated/lasa.1.gz" "$root/usr/share/man/man1/lasa.1.gz"
  install -m 0644 "$generated/lasa.bash" "$root/usr/share/bash-completion/completions/lasa"
  install -m 0644 "$generated/_lasa" "$root/usr/share/zsh/site-functions/_lasa"
  install -m 0644 "$generated/lasa.fish" "$root/usr/share/fish/vendor_completions.d/lasa.fish"
  cp -a dist/licenses/. "$root/usr/share/licenses/lasa/"
  customer_docs "$root/usr/share/doc/lasa"
  sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa.service > "$root/usr/share/doc/lasa/examples/lasa.service"
  sed 's@/usr/local/bin/lasa@/usr/bin/lasa@g' deploy/systemd/lasa-deep.service > "$root/usr/share/doc/lasa/examples/lasa-deep.service"
  chmod 0644 "$root/usr/share/doc/lasa/examples/"*
  chmod -R u=rwX,go=rX "$root"
  find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

  topdir="$stage/rpmbuild-$rpm_arch"
  mkdir -p "$topdir"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
  rpmbuild --quiet -bb \
    --target "$rpm_arch-linux" \
    --define "_topdir $topdir" \
    --define "_lasa_version $version" \
    --define "_lasa_stage $root" \
    --define "_buildhost reproducible" \
    --define "_source_payload w9.gzdio" \
    --define "_binary_payload w9.gzdio" \
    --define "_binary_filedigest_algorithm 8" \
    packaging/rpm/lasa.spec

  built="$topdir/RPMS/$rpm_arch/lasa-${version}-1.${rpm_arch}.rpm"
  test -s "$built"
  install -m 0644 "$built" "dist/lasa-${version}-1.${rpm_arch}.rpm"

  # Validate metadata and zero scripts.
  [[ $(rpm -qp --queryformat '%{NAME}:%{VERSION}:%{RELEASE}:%{ARCH}' "dist/lasa-${version}-1.${rpm_arch}.rpm" 2>/dev/null) == "lasa:${version}:1:${rpm_arch}" ]]
  scripts=$(rpm -qp --scripts "dist/lasa-${version}-1.${rpm_arch}.rpm" 2>/dev/null || true)
  [[ -z $scripts ]] || { echo "Unexpected RPM scripts in lasa-${version}-1.${rpm_arch}.rpm" >&2; exit 1; }
done

if command -v rpmlint >/dev/null; then
  rpmlint "dist/lasa-${version}-1.x86_64.rpm" "dist/lasa-${version}-1.aarch64.rpm" || true
fi
