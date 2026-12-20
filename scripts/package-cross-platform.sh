#!/usr/bin/env bash
# Build the macOS (Apple Silicon) tarball and Windows (amd64) zip from the
# verified cross-compiled binaries. Deliberately separate from
# package-release.sh: that script owns the signed Linux APT/RPM/Arch/Alpine
# pipeline real users already depend on, and this one must never be able to
# touch it.
#
# Usage: scripts/package-cross-platform.sh VERSION [GENERATED_DIR]
#
# Intel macOS is out of scope: it is out of Apple's own support window (see
# docs/maintainer/macos-completion-ledger.md) and GitHub's hosted macos-latest
# runner that natively verifies this code is Apple Silicon only anyway.
set -euo pipefail
umask 022
trap 'printf "Cross-platform packaging failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
cd "$(dirname "$0")/.."

version=${1:?Usage: package-cross-platform.sh VERSION [GENERATED_DIR]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable MAJOR.MINOR.PATCH version' >&2; exit 1; }
for tool in tar zip gzip git; do
  command -v "$tool" >/dev/null || { echo "Missing packaging dependency: $tool" >&2; exit 1; }
done
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || exit 1

darwin_bin="dist/lasa-$version-darwin-arm64"
windows_bin="dist/lasa-$version-windows-amd64.exe"
test -x "$darwin_bin"
test -s "$windows_bin"
test -d dist/licenses || { echo 'Missing dist/licenses; run make notices first' >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# Man page and completions are CLI-help text, not OS-specific; generated once
# from a binary that runs on this host (mirrors package-release.sh/package-rpm.sh).
generated=${2:-}
if [[ -z $generated ]]; then
  case "$(uname -s)" in
    Darwin) host_bin="$darwin_bin" ;;
    Linux)
      case "$(uname -m)" in
        x86_64) host_bin="dist/lasa-$version-linux-amd64" ;;
        aarch64|arm64) host_bin="dist/lasa-$version-linux-arm64" ;;
        *) echo "Unsupported packaging host $(uname -m)" >&2; exit 1 ;;
      esac
      ;;
    *) echo "Unsupported packaging host $(uname -s)" >&2; exit 1 ;;
  esac
  test -x "$host_bin"
  generated="$stage/generated"
  mkdir -p "$generated"
  "$host_bin" __man | gzip -n -9 > "$generated/lasa.1.gz"
  "$host_bin" completion bash > "$generated/lasa.bash"
  "$host_bin" completion zsh > "$generated/_lasa"
  "$host_bin" completion fish > "$generated/lasa.fish"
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

# macOS: same archive layout as the Linux Homebrew tarball (bin + doc + man +
# shell completions), so the Homebrew formula's single `install do` block can
# serve both OS blocks unmodified.
darwin_root="$stage/darwin"
mkdir -p "$darwin_root/bin" "$darwin_root/share/doc/lasa" "$darwin_root/share/man/man1" "$darwin_root/share/completions"
install -m 0755 "$darwin_bin" "$darwin_root/bin/lasa"
cp -R dist/licenses "$darwin_root/share/doc/lasa/"
customer_docs "$darwin_root/share/doc/lasa"
install -m 0644 "$generated/lasa.1.gz" "$darwin_root/share/man/man1/lasa.1.gz"
install -m 0644 "$generated/lasa.bash" "$generated/_lasa" "$generated/lasa.fish" "$darwin_root/share/completions/"
chmod -R u=rwX,go=rX "$darwin_root"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$darwin_root" -cf - . | gzip -n > "dist/lasa-$version-darwin-arm64.tar.gz"

# Windows: a flat zip (the ecosystem's convention, not tar.gz) with lasa.exe,
# licenses, and customer docs. No man page or bash/zsh/fish completions --
# those are POSIX-shell concepts with no native Windows equivalent shipped
# here yet (no PowerShell completion script exists; recorded as an open gap
# in docs/maintainer/windows-completion-ledger.md, not silently assumed).
windows_root="$stage/windows"
mkdir -p "$windows_root/doc/lasa"
install -m 0755 "$windows_bin" "$windows_root/lasa.exe"
cp -R dist/licenses "$windows_root/doc/lasa/"
customer_docs "$windows_root/doc/lasa"
chmod -R u=rwX,go=rX "$windows_root"
(
  cd "$windows_root"
  find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  zip -X -q -r "$OLDPWD/dist/lasa-$version-windows-amd64.zip" .
)

cd dist && sha256sum -- "lasa-$version-darwin-arm64.tar.gz" "lasa-$version-windows-amd64.zip" >> CROSS_PLATFORM_SHA256SUMS
