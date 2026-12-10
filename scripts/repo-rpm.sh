#!/usr/bin/env bash
# Publish signed RPM packages and GPG-signed repodata into SITE/rpm/{x86_64,aarch64}.
# Usage: scripts/repo-rpm.sh SITE ASSETS VERSION SIGNER_KEY PRIMARY_FPR
set -euo pipefail
umask 022
trap 'printf "RPM repository generation failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

site=$(cd "${1:?Usage: repo-rpm.sh SITE ASSETS VERSION SIGNER_KEY PRIMARY_FPR}" && pwd)
assets=$(cd "${2:?Missing assets directory}" && pwd)
version=${3:?Missing version}
signer_key=${4:?Missing GPG signer key}
primary_fpr=${5:?Missing primary GPG fingerprint}

for tool in rpm rpmsign createrepo_c gpg; do
  command -v "$tool" >/dev/null || { echo "Missing RPM repo dependency: $tool" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$site/rpm"
gpg --batch --armor --export "$primary_fpr" > "$site/rpm/lasa-signing-key.asc"
test -s "$site/rpm/lasa-signing-key.asc"
printf '%s\n' "$primary_fpr" > "$site/rpm/signing-key-fingerprint.txt"

# Configure non-interactive rpmsign using the active GNUPGHOME and exact signer subkey.
rpm_macros="$work/rpmmacros"
cat > "$rpm_macros" <<EOF
%_signature gpg
%_gpg_path ${GNUPGHOME:-$HOME/.gnupg}
%_gpg_name ${signer_key}
%_gpg_digest_algo sha256
%__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase "" --digest-algo sha256 -u "%{_gpg_name}" -sbo %{__signature_filename} %{__plaintext_filename}
EOF

# Import public key into a temporary rpm db to verify every signed RPM.
rpm_db="$work/rpmdb"
mkdir -p "$rpm_db"
rpm --dbpath "$rpm_db" --import "$site/rpm/lasa-signing-key.asc"

retain_limit=${LASA_REPO_RETAIN_VERSIONS:-2}

for rpm_arch in x86_64 aarch64; do
  pkg="lasa-${version}-1.${rpm_arch}.rpm"
  test -s "$assets/$pkg" || { echo "Missing RPM asset: $assets/$pkg" >&2; exit 1; }
  repo_dir="$site/rpm/$rpm_arch"
  mkdir -p "$repo_dir"

  # Sign a staging copy so the immutable release asset in $assets is never mutated.
  staged="$work/$pkg"
  install -m 0644 "$assets/$pkg" "$staged"
  HOME="$work" cp "$rpm_macros" "$work/.rpmmacros"
  HOME="$work" rpmsign --addsign "$staged" >/dev/null
  rpm --dbpath "$rpm_db" --checksig "$staged" | grep -qi 'digests signatures OK' \
    || { echo "RPM signature verification failed for $pkg" >&2; exit 1; }

  # Preserve immutability if this exact version is already published.
  if [[ -f "$repo_dir/$pkg" ]]; then
    rpm --dbpath "$rpm_db" --checksig "$repo_dir/$pkg" | grep -qi 'digests signatures OK' \
      || install -m 0644 "$staged" "$repo_dir/$pkg"
  else
    install -m 0644 "$staged" "$repo_dir/$pkg"
  fi

  # Retain the newest N versions in the static repo pool so in-flight clients never 404
  # while keeping GitHub Pages repository size bounded.
  mapfile -t existing_rpms < <(find "$repo_dir" -maxdepth 1 -name 'lasa-*.rpm' -printf '%f\n' | sort -V)
  if (( ${#existing_rpms[@]} > retain_limit )); then
    drop_count=$(( ${#existing_rpms[@]} - retain_limit ))
    for (( i=0; i<drop_count; i++ )); do
      rm -f "$repo_dir/${existing_rpms[$i]}"
    done
  fi

  createrepo_c --quiet --checksum sha256 --simple-md-filenames "$repo_dir"
  rm -f "$repo_dir/repodata/repomd.xml.asc"
  gpg --batch --yes --local-user "$signer_key" --digest-algo SHA256 --armor --detach-sign \
    --output "$repo_dir/repodata/repomd.xml.asc" "$repo_dir/repodata/repomd.xml"
  gpg --batch --verify "$repo_dir/repodata/repomd.xml.asc" "$repo_dir/repodata/repomd.xml" >/dev/null 2>&1
done
