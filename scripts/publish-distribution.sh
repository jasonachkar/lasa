#!/usr/bin/env bash
# Run on Linux with access to the owner's APT signing key.
# Updates a checked-out distribution repository; committing/pushing is separate.
set -euo pipefail
umask 022
trap 'printf "Distribution generation failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
site=$(cd "${1:?Usage: publish-distribution.sh SITE DIST VERSION OWNER/REPO APT_URL}" && pwd)
assets=$(cd "${2:?Missing assets directory}" && pwd)
version=${3:?Missing version}
repository=${4:?Missing source repository}
apt_url=${5:?Missing APT URL}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
[[ $repository =~ ^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$ ]] || exit 1
[[ $apt_url =~ ^https://[a-z0-9-]+\.github\.io/[A-Za-z0-9_.-]+/apt$ || $apt_url == https://lasa.secureobs.com/apt ]] || { echo 'Expected the LASA custom domain or a GitHub Pages HTTPS APT URL' >&2; exit 1; }
[[ ${APT_SIGNING_FINGERPRINT:-} =~ ^[A-F0-9]{40}$ ]] || { echo 'APT_SIGNING_FINGERPRINT must identify exactly one signing key' >&2; exit 1; }
# APT_SIGNING_KEYS optionally names the exact key(s) that sign, for example
# "SUBKEY_FPR!" in CI, which holds only the signing subkey. Default: the
# primary key (GnuPG then picks its newest usable signing key).
read -r -a signing_keys <<< "${APT_SIGNING_KEYS:-$APT_SIGNING_FINGERPRINT}"
signer_args=()
for key in "${signing_keys[@]}"; do
  [[ $key =~ ^[A-F0-9]{40}!?$ ]] || { echo "Invalid APT_SIGNING_KEYS entry: $key" >&2; exit 1; }
  signer_args+=(--local-user "$key")
done
(( ${#signer_args[@]} > 0 )) || { echo 'No APT signing key selected' >&2; exit 1; }
validity_days=${APT_VALIDITY_DAYS:-}
if [[ -n $validity_days && ! $validity_days =~ ^([1-9]|[1-8][0-9]|90)$ ]]; then
  echo 'APT_VALIDITY_DAYS must be 1 through 90, or unset.' >&2
  exit 1
fi
for tool in dpkg-scanpackages apt-ftparchive gpg sha256sum gzip; do command -v "$tool" >/dev/null || { echo "Missing publishing dependency: $tool" >&2; exit 1; }; done
# Read configuration before APT's system snippets, including unrelated hooks.
# Index as the current unprivileged user, who can read the private staging tree.
index_config_dir=$(mktemp -d)
trap 'rm -rf "$index_config_dir"' EXIT
mkdir "$index_config_dir/parts"
: > "$index_config_dir/main"
index_config="$index_config_dir/config"
printf 'Dir::Etc::parts "%s/parts";\nDir::Etc::main "%s/main";\nAPT::Sandbox::User "%s";\n' "$index_config_dir" "$index_config_dir" "$(id -un)" > "$index_config"
if [ -f "$site/Formula/lasa.rb" ]; then
  previous=$(sed -n 's/^  version "\([0-9][0-9.]*\)"$/\1/p' "$site/Formula/lasa.rb")
  [[ $previous =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Cannot safely identify the existing formula version' >&2; exit 1; }
  if dpkg --compare-versions "$version" lt "$previous"; then
    echo "Refusing to roll back the distribution from $previous to $version" >&2
    exit 1
  fi
fi
mkdir -p "$site/apt/pool/main/l/lasa" "$site/Formula"
touch "$site/.nojekyll"
for arch in amd64 arm64; do
  package="lasa_${version}_${arch}.deb"
  # A version is immutable. Never replace bytes already offered to APT users.
  if [ -f "$site/apt/pool/main/l/lasa/$package" ]; then
    cmp "$assets/$package" "$site/apt/pool/main/l/lasa/$package" || { echo "Refusing to replace published $package; increment the version" >&2; exit 1; }
  else
    install -m 0644 "$assets/$package" "$site/apt/pool/main/l/lasa/$package"
  fi
done
(
  cd "$site/apt"
  for arch in amd64 arm64; do
    directory="dists/stable/main/binary-$arch"
    mkdir -p "$directory"
    dpkg-scanpackages --arch "$arch" --multiversion pool /dev/null > "$directory/Packages"
    gzip -n -9 -c "$directory/Packages" > "$directory/Packages.gz"
  done
  # By-hash avoids mismatched indexes while Pages caches are being refreshed.
  for directory in dists/stable/main/binary-*; do
    mkdir -p "$directory/by-hash/SHA256" "$directory/by-hash/SHA512"
    for index in Packages Packages.gz; do
      install -m 0644 "$directory/$index" "$directory/by-hash/SHA256/$(sha256sum "$directory/$index" | awk '{print $1}')"
      install -m 0644 "$directory/$index" "$directory/by-hash/SHA512/$(sha512sum "$directory/$index" | awk '{print $1}')"
    done
  done
  rm -f dists/stable/Release dists/stable/InRelease dists/stable/Release.gpg
  APT_CONFIG="$index_config" apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=LASA \
    -o APT::FTPArchive::Release::Label=LASA \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o 'APT::FTPArchive::Release::Architectures=amd64 arm64' \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
    release dists/stable > Release.new
  if [[ -n $validity_days ]]; then
    expiry=$(LC_ALL=C date -u -R --date="+$validity_days days")
    # Release is one deb822 stanza. Insert the field before the checksum lists.
    sed -i "/^Date: /a Valid-Until: $expiry" Release.new
    grep -Fxq "Valid-Until: $expiry" Release.new
  fi
  mv Release.new dists/stable/Release
  for arch in amd64 arm64; do
    for index in Packages Packages.gz; do
      path="main/binary-$arch/$index"
      digest=$(sha256sum "dists/stable/$path" | awk '{print $1}')
      awk -v digest="$digest" -v path="$path" '$1==digest && $3==path{found=1} END{exit !found}' dists/stable/Release || { echo "Release metadata does not authenticate $path" >&2; exit 1; }
    done
  done
  grep -qx 'Acquire-By-Hash: yes' dists/stable/Release
  gpg --batch --yes "${signer_args[@]}" --digest-algo SHA256 --clearsign --output dists/stable/InRelease dists/stable/Release
  gpg --batch --yes "${signer_args[@]}" --digest-algo SHA256 --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
  gpg --batch --armor --export "$APT_SIGNING_FINGERPRINT" > lasa-signing-key.asc
  test -s lasa-signing-key.asc
  printf '%s\n' "$APT_SIGNING_FINGERPRINT" > signing-key-fingerprint.txt
)
amd64=$(sha256sum "$assets/lasa-$version-linux-amd64.tar.gz" | awk '{print $1}')
arm64=$(sha256sum "$assets/lasa-$version-linux-arm64.tar.gz" | awk '{print $1}')
darwin_arm64=$(sha256sum "$assets/lasa-$version-darwin-arm64.tar.gz" | awk '{print $1}')
cat > "$site/Formula/lasa.rb" <<EOF
class Lasa < Formula
  desc "Scoped read-only local attack surface analyzer"
  homepage "https://github.com/$repository"
  version "$version"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/$repository/releases/download/v$version/lasa-$version-linux-amd64.tar.gz"
      sha256 "$amd64"
    end
    on_arm do
      url "https://github.com/$repository/releases/download/v$version/lasa-$version-linux-arm64.tar.gz"
      sha256 "$arm64"
    end
  end

  on_macos do
    on_arm do
      url "https://github.com/$repository/releases/download/v$version/lasa-$version-darwin-arm64.tar.gz"
      sha256 "$darwin_arm64"
    end
    on_intel do
      odie "LASA does not ship an Intel macOS build (out of Apple's own support window); see docs/maintainer/macos-completion-ledger.md."
    end
  end

  def install
    bin.install "bin/lasa"
    man1.install "share/man/man1/lasa.1.gz"
    bash_completion.install "share/completions/lasa.bash" => "lasa"
    zsh_completion.install "share/completions/_lasa"
    fish_completion.install "share/completions/lasa.fish"
    doc.install Dir["share/doc/lasa/*"]
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/lasa version").strip
    system bin/"lasa", "rules", "list"
  end
end
EOF
# Optional cross-distribution repositories (RPM, Arch, Alpine) when their
# verified release packages and required tools/keys are present.
script_dir=$(cd "$(dirname "$0")" && pwd)
primary_signer=${signing_keys[0]}
site_base_url=${apt_url%/apt}

if [[ -s "$assets/lasa-${version}-1.x86_64.rpm" && -s "$assets/lasa-${version}-1.aarch64.rpm" ]] &&
    command -v rpm >/dev/null && command -v rpmsign >/dev/null && command -v createrepo_c >/dev/null; then
  bash "$script_dir/repo-rpm.sh" "$site" "$assets" "$version" "$primary_signer" "$APT_SIGNING_FINGERPRINT"
fi

if [[ -s "$assets/lasa-${version}-1-x86_64.pkg.tar.zst" && -s "$assets/lasa-${version}-1-aarch64.pkg.tar.zst" ]] &&
    command -v zstd >/dev/null && command -v python3 >/dev/null; then
  bash "$script_dir/repo-arch.sh" "$site" "$assets" "$version" "$primary_signer" "$APT_SIGNING_FINGERPRINT"
fi

alpine_key_name=${ALPINE_SIGNING_KEY_NAME:-lasa@secureobs.com.rsa.pub}
alpine_key_sha256=""
if [[ -s "$assets/lasa-${version}-r0-x86_64.apk" && -s "$assets/lasa-${version}-r0-aarch64.apk" ]] &&
    [[ -n ${ALPINE_SIGNING_KEY_FILE:-} && -n ${ALPINE_SIGNING_PUB_FILE:-} ]]; then
  bash "$script_dir/repo-alpine.sh" "$site" "$assets" "$version" "$ALPINE_SIGNING_KEY_FILE" "$ALPINE_SIGNING_PUB_FILE" "$alpine_key_name"
  alpine_key_sha256=$(cat "$site/alpine/signing-key-sha256.txt")
elif [[ -s "$site/alpine/signing-key-sha256.txt" ]]; then
  alpine_key_sha256=$(cat "$site/alpine/signing-key-sha256.txt")
fi

# Authenticated release manifest for `lasa update` and standalone verification.
if command -v python3 >/dev/null && [[ -s "$assets/lasa-${version}-linux-amd64" && -s "$assets/lasa-${version}-linux-arm64" ]]; then
  mkdir -p "$site/releases"
  manifest_args=(
    --assets "$assets"
    --version "$version"
    --repository "$repository"
    --site-url "$site_base_url"
    --output "$site/releases/stable.json"
  )
  if [[ -n ${LASA_SOURCE_REVISION:-} ]]; then
    manifest_args+=(--source-revision "$LASA_SOURCE_REVISION")
  fi
  if [[ -n $validity_days ]]; then
    manifest_args+=(--validity-days "$validity_days")
  fi
  python3 -I "$script_dir/generate-release-manifest.py" "${manifest_args[@]}"
  rm -f "$site/releases/stable.json.asc"
  gpg --batch --yes "${signer_args[@]}" --digest-algo SHA256 --armor --detach-sign \
    --output "$site/releases/stable.json.asc" "$site/releases/stable.json"
  gpg --batch --verify "$site/releases/stable.json.asc" "$site/releases/stable.json" >/dev/null 2>&1
fi

# The legacy APT installer stays intact for existing users and documentation.
{
  printf '#!/usr/bin/env bash\nAPT_URL=%q\nAPT_FINGERPRINT=%q\n' "$apt_url" "$APT_SIGNING_FINGERPRINT"
  cat "$script_dir/install-apt-body.sh"
} > "$site/install-apt.sh"
chmod 0755 "$site/install-apt.sh"

# The universal Linux/macOS installer pins both the GPG primary fingerprint
# and the Alpine RSA public key digest (when published).
{
  printf '#!/usr/bin/env bash\nSITE_URL=%q\nLASA_GPG_FINGERPRINT=%q\nLASA_ALPINE_KEY_SHA256=%q\nLASA_ALPINE_KEY_NAME=%q\nLASA_REPO=%q\n' \
    "$site_base_url" "$APT_SIGNING_FINGERPRINT" "$alpine_key_sha256" "$alpine_key_name" "$repository"
  cat "$script_dir/install-body.sh"
} > "$site/install.sh"
chmod 0755 "$site/install.sh"

# Native Windows installer. No param() block (see install-body.ps1's own
# comment): irm <url> | iex cannot bind -Switch arguments, so $SiteUrl /
# $LasaRepo are set the same way install.sh's prefix sets SITE_URL / LASA_REPO.
{
  # shellcheck disable=SC2016 # the single-quoted python one-liner's own sys.argv[1] is intentional, not an unexpanded shell variable
  printf '$SiteUrl = %s\n$LasaRepo = %s\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$site_base_url")" \
    "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$repository")"
  cat "$script_dir/install-body.ps1"
} > "$site/install.ps1"
chmod 0755 "$site/install.ps1"

cat > "$site/README.md" <<EOF
# LASA packages

Generated Linux AMD64/ARM64, macOS (Apple Silicon), and Windows (amd64) packages from [$repository](https://github.com/$repository).
Universal installer: $site_base_url/install.sh (Linux and macOS); install.ps1 (Windows).
APT repository: $apt_url (suite stable, component main).
RPM repository: $site_base_url/rpm/ (x86_64, aarch64).
Arch repository: $site_base_url/arch/ (x86_64, aarch64).
Alpine repository: $site_base_url/alpine/ (x86_64, aarch64).
Homebrew tap: $repository (Linux and macOS/Apple Silicon; \`brew install jasonachkar/lasa/lasa\`).
Signing key fingerprint: $APT_SIGNING_FINGERPRINT.
Run install.sh on supported Linux distributions or macOS, or use this repository as a Homebrew tap.
LASA requires Linux openat2 support on Linux hosts. macOS native scanning covers Apple Silicon
only (Intel is out of Apple's own support window). Windows native scanning exists but with
narrower collector coverage than Linux and macOS as of this writing -- see
docs/maintainer/windows-completion-ledger.md in the source repository for exactly what is and
is not collected.
Installing the package does not start a service or perform a scan.
EOF
