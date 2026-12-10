#!/usr/bin/env bash
# Build reproducible Arch Linux x86_64 and aarch64 pacman packages (.pkg.tar.zst)
# from verified LASA release binaries.
# Usage: scripts/package-arch.sh VERSION [GENERATED_DIR]
set -euo pipefail
umask 022
trap 'printf "Arch packaging failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
cd "$(dirname "$0")/.."

version=${1:?Usage: package-arch.sh VERSION [GENERATED_DIR]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable MAJOR.MINOR.PATCH version' >&2; exit 1; }
for tool in bsdtar zstd gzip git; do
  command -v "$tool" >/dev/null || { echo "Missing Arch packaging dependency: $tool" >&2; exit 1; }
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
  arch_name=${pair#*:}
  binary="dist/lasa-$version-linux-$go_arch"
  test -s "$binary"

  root="$stage/pkg-$arch_name"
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

  installed_size=$(du -sb "$root/usr" | awk '{print $1}')
  cat > "$root/.PKGINFO" <<EOF
pkgname = lasa
pkgbase = lasa
pkgver = ${version}-1
pkgdesc = Scoped read-only Linux attack surface analyzer
url = https://github.com/jasonachkar/lasa
builddate = ${SOURCE_DATE_EPOCH}
packager = Jason Achkar Diab <83395276+jasonachkar@users.noreply.github.com>
size = ${installed_size}
arch = ${arch_name}
license = MIT
EOF

  find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

  # Generate pacman .MTREE manifest deterministically, matching makepkg.
  (
    cd "$root"
    mapfile -t files < <(find . -mindepth 1 ! -name '.MTREE' | LC_ALL=C sort)
    LANG=C bsdtar -cf - --format=mtree \
      --options='!all,use-set,type,uid,gid,mode,time,size,md5,sha256,link' \
      --uid 0 --gid 0 --uname root --gname root \
      "${files[@]}" | gzip -n -9 > .MTREE
    touch -h -d "@$SOURCE_DATE_EPOCH" .MTREE

    mapfile -t pkg_entries < <(printf '%s\n' .PKGINFO .MTREE && find usr -mindepth 0 | LC_ALL=C sort)
    LANG=C bsdtar --no-recursion -cf - \
      --uid 0 --gid 0 --uname root --gname root \
      "${pkg_entries[@]}" | zstd -f -q -19 -o "$OLDPWD/dist/lasa-${version}-1-${arch_name}.pkg.tar.zst"
  )
done
