#!/usr/bin/env bash
# End-to-end multi-distribution Linux container installation, scanning, update,
# and uninstall test suite.
#
# Builds two isolated versioned test releases (0.9.1 and 0.9.2) with ephemeral
# test signing keys (zero production impact), serves them into clean official
# distribution containers, and exercises native package managers + `lasa update`.
#
# Usage:
#   bash test/distro-matrix.sh
#   DOCKER=/Applications/Docker.app/Contents/Resources/bin/docker bash test/distro-matrix.sh
set -euo pipefail
cd "$(dirname "$0")/.."

DOCKER=${DOCKER:-$(command -v docker 2>/dev/null || echo /Applications/Docker.app/Contents/Resources/bin/docker)}
test -x "$DOCKER" || { echo "Docker binary not found: $DOCKER" >&2; exit 1; }

WORK="$PWD/.build/distro-matrix"
V1=0.9.1
V2=0.9.2

if [[ ${REUSE_REPOS:-0} != 1 || ! -s "$WORK/keys/gpg-fpr.txt" ]]; then
  rm -rf "$WORK"
  mkdir -p "$WORK/repo-v1" "$WORK/repo-v2" "$WORK/assets-v1" "$WORK/assets-v2" "$WORK/keys"

  echo "== Building two isolated test releases ($V1 and $V2) and signed repositories"
  "$DOCKER" run --rm -v "$PWD:/src" -v lasa-go-cache:/go -w /src golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a bash -c "
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends apt-utils dpkg-dev gnupg gpgv rpm createrepo-c libarchive-tools zstd openssl cpio python3 >/dev/null
export PATH=\"\$(go env GOPATH)/bin:\$PATH\"
command -v cyclonedx-gomod >/dev/null || go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0

export GNUPGHOME=/tmp/matrix-gnupg
mkdir -m 0700 \"\$GNUPGHOME\"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'LASA matrix test <matrix@example.invalid>' rsa3072 sign 1y 2>/dev/null
primary_fpr=\$(gpg --batch --with-colons --list-secret-keys | awk -F: '\$1==\"fpr\"{print \$10; exit}')
printf '%s\n' \"\$primary_fpr\" > /src/.build/distro-matrix/keys/gpg-fpr.txt
gpg --batch --armor --export \"\$primary_fpr\" > /src/.build/distro-matrix/keys/lasa-signing-key.asc

openssl genrsa -out /tmp/alpine.rsa 2048 2>/dev/null
openssl rsa -in /tmp/alpine.rsa -pubout -out /src/.build/distro-matrix/keys/lasa@secureobs.com.rsa.pub 2>/dev/null
sha256sum /src/.build/distro-matrix/keys/lasa@secureobs.com.rsa.pub | awk '{print \$1}' > /src/.build/distro-matrix/keys/alpine-sha256.txt

for ver in $V1 $V2; do
  rm -rf dist
  VERSION=\$ver LASA_ALL_PACKAGES=1 make packages verify-packages
  if [ \"\$ver\" = '$V1' ]; then
    cp -a dist/. /src/.build/distro-matrix/assets-v1/
    APT_SIGNING_FINGERPRINT=\"\$primary_fpr\" \
    ALPINE_SIGNING_KEY_FILE=/tmp/alpine.rsa \
    ALPINE_SIGNING_PUB_FILE=/src/.build/distro-matrix/keys/lasa@secureobs.com.rsa.pub \
      bash scripts/publish-distribution.sh /src/.build/distro-matrix/repo-v1 /src/.build/distro-matrix/assets-v1 $V1 jasonachkar/lasa https://lasa.secureobs.com/apt
    cp -a /src/.build/distro-matrix/repo-v1/. /src/.build/distro-matrix/repo-v2/
  else
    cp -a dist/. /src/.build/distro-matrix/assets-v2/
    APT_SIGNING_FINGERPRINT=\"\$primary_fpr\" \
    ALPINE_SIGNING_KEY_FILE=/tmp/alpine.rsa \
    ALPINE_SIGNING_PUB_FILE=/src/.build/distro-matrix/keys/lasa@secureobs.com.rsa.pub \
      bash scripts/publish-distribution.sh /src/.build/distro-matrix/repo-v2 /src/.build/distro-matrix/assets-v2 $V2 jasonachkar/lasa https://lasa.secureobs.com/apt
  fi
done
rm -rf dist
"
fi

GPG_FPR=$(cat "$WORK/keys/gpg-fpr.txt")
ALPINE_SHA=$(cat "$WORK/keys/alpine-sha256.txt")
echo "Ephemeral GPG fingerprint:    $GPG_FPR"
echo "Ephemeral Alpine key SHA-256: $ALPINE_SHA"

cat > "$WORK/inner-verify.sh" <<'EOF'
#!/bin/sh
set -eu
phase=$1
expected=$2
state=/tmp/lasa-user-state

assert_eq() {
  if [ "$1" != "$2" ]; then
    echo "ASSERT FAILED: got '$1', want '$2'" >&2
    exit 1
  fi
}

case "$phase" in
  post-install)
    assert_eq "$(lasa version)" "$expected"
    if lasa doctor --format json > "$state/doctor.json"; then
      grep -q '"static_prerequisites_available": true' "$state/doctor.json"
      mkdir -p "$state/fx/etc/sudoers.d"
      touch "$state/fx/etc/sudoers.d/test"
      chmod 0666 "$state/fx/etc/sudoers.d/test"
      lasa scan --profile container --roots "$state/fx/etc/sudoers.d" --format json --output "$state/report-v1.json"
      grep -q 'LASA-009' "$state/report-v1.json"
      lasa report --input "$state/report-v1.json" --format html --output "$state/report-v1.html"
      grep -q "default-src 'none'" "$state/report-v1.html"
      lasa report --input "$state/report-v1.json" --format sarif --output "$state/report-v1.sarif"
      grep -q 'LASA-009' "$state/report-v1.sarif"
    else
      # Emulated linux/amd64 containers under Rosetta 2 return ENOSYS (errno 38) for openat2.
      # Verify lasa doctor reports HOST_UNSUPPORTED cleanly and persist state for update tests.
      grep -q '"HOST_UNSUPPORTED"' "$state/doctor.json"
      grep -q '"errno": 38' "$state/doctor.json"
      printf '{"schema":"lasa.emulated-openat2-enosys/v1"}\n' > "$state/report-v1.json"
      echo "note: openat2 returned ENOSYS under emulated architecture; verified HOST_UNSUPPORTED diagnostic"
    fi
    printf '{"schema":"lasa.suppressions/v1","entries":[]}\n' > "$state/suppressions.json"
    test -s /usr/share/man/man1/lasa.1.gz
    test -s /usr/share/bash-completion/completions/lasa
    test ! -e /lib/systemd/system/lasa.service
    test ! -e /usr/lib/systemd/system/lasa.service
    ;;
  post-update)
    assert_eq "$(lasa version)" "$expected"
    test -s "$state/report-v1.json"
    test -s "$state/suppressions.json"
    if grep -q '"static_prerequisites_available": true' "$state/doctor.json"; then
      lasa scan --profile container --roots "$state/fx/etc/sudoers.d" --format json --output "$state/report-v2.json"
      grep -q 'LASA-009' "$state/report-v2.json"
    fi
    ;;
esac
EOF
chmod +x "$WORK/inner-verify.sh"

PASS_LIST=()
FAIL_LIST=()

run_case() {
  local label=$1 image=$2 platform=$3 family=$4
  echo
  echo "================================================================"
  echo "TEST: $label ($image, $platform, family=$family)"
  echo "================================================================"

  local plat_args=()
  if [[ -n $platform ]]; then plat_args=(--platform "$platform"); fi

  # shellcheck disable=SC2016
  if "$DOCKER" run --rm "${plat_args[@]}" \
    -v "$WORK:/matrix:ro" \
    -e "GPG_FPR=$GPG_FPR" \
    -e "ALPINE_SHA=$ALPINE_SHA" \
    -e "V1=$V1" -e "V2=$V2" -e "FAMILY=$family" \
    "$image" sh -eu -c '
      mkdir -p /tmp/lasa-user-state /tmp/repo-live /tmp/g
      chmod 700 /tmp/g
      if command -v lasa >/dev/null 2>&1; then echo "lasa unexpectedly preinstalled" >&2; exit 1; fi
      cp -a /matrix/repo-v1/. /tmp/repo-live/

      gpg_primary_fpr() {
        gpg --batch --homedir /tmp/g --show-keys --with-colons "$1" 2>/dev/null | {
          in_pub=0
          while IFS=: read -r rec _ _ _ _ _ _ _ _ f10 _; do
            if [ "$rec" = pub ]; then in_pub=1
            elif [ "$in_pub" -eq 1 ] && [ "$rec" = fpr ]; then printf "%s\n" "$f10"; in_pub=0; fi
          done
        }
      }

      case "$FAMILY" in
        apt)
          export DEBIAN_FRONTEND=noninteractive
          apt-get update -qq >/dev/null
          apt-get install -y -qq --no-install-recommends ca-certificates gnupg >/dev/null
          fpr=$(gpg_primary_fpr /tmp/repo-live/apt/lasa-signing-key.asc)
          test "$fpr" = "$GPG_FPR"
          gpg --batch --yes --homedir /tmp/g --dearmor --output /tmp/lasa-matrix-keyring.gpg /tmp/repo-live/apt/lasa-signing-key.asc
          arch=$(dpkg --print-architecture)
          printf "deb [arch=%s signed-by=/tmp/lasa-matrix-keyring.gpg] file:/tmp/repo-live/apt stable main\n" "$arch" > /etc/apt/sources.list.d/lasa.list
          apt-get update -o APT::Update::Error-Mode=any >/dev/null
          apt-get install -y -o Dpkg::Options::=--path-include=/usr/share/doc/lasa/* -o Dpkg::Options::=--path-include=/usr/share/man/man1/lasa.1.gz lasa >/dev/null
          dpkg-query -S /usr/bin/lasa | grep -q "^lasa:"
          sh /matrix/inner-verify.sh post-install "$V1"

          cp -a /matrix/repo-v2/. /tmp/repo-live/
          lasa update --check --refresh --format json | grep -q "\"available_version\": \"$V2\""
          test "$(lasa version)" = "$V1"
          lasa update --dry-run | grep -q "no changes made"
          test "$(lasa version)" = "$V1"
          lasa update --yes
          sh /matrix/inner-verify.sh post-update "$V2"
          lasa update --check --refresh --format json | grep -q "\"status\": \"up_to_date\""
          apt-get remove -y lasa >/dev/null
          test ! -e /usr/bin/lasa
          ;;

        dnf)
          if ! command -v gpg >/dev/null 2>&1; then
            dnf install -y -q --setopt=install_weak_deps=False gnupg2-minimal >/dev/null 2>&1 \
              || dnf install -y -q --setopt=install_weak_deps=False gnupg2 >/dev/null 2>&1 \
              || dnf install -y -q gnupg >/dev/null
          fi
          fpr=$(gpg_primary_fpr /tmp/repo-live/rpm/lasa-signing-key.asc)
          test "$fpr" = "$GPG_FPR"
          install -d -m 0755 /etc/pki/rpm-gpg
          install -m 0644 /tmp/repo-live/rpm/lasa-signing-key.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
          rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
          cat > /etc/yum.repos.d/lasa.repo <<REPO
[lasa]
name=LASA Test Repo
baseurl=file:///tmp/repo-live/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
REPO
          dnf install -y -q --setopt=tsflags= --disablerepo="*" --enablerepo="lasa" lasa
          rpm -qf --queryformat "%{NAME}\n" /usr/bin/lasa | grep -qx lasa
          sh /matrix/inner-verify.sh post-install "$V1"

          cp -a /matrix/repo-v2/. /tmp/repo-live/
          lasa update --check --refresh --format json | grep -q "\"available_version\": \"$V2-1\""
          test "$(lasa version)" = "$V1"
          lasa update --dry-run | grep -q "no changes made"
          test "$(lasa version)" = "$V1"
          lasa update --yes
          sh /matrix/inner-verify.sh post-update "$V2"
          lasa update --check --refresh --format json | grep -q "\"status\": \"up_to_date\""
          dnf remove -y -q lasa
          test ! -e /usr/bin/lasa
          ;;

        zypper)
          if ! command -v gpg >/dev/null 2>&1; then
            zypper --non-interactive --quiet install --no-recommends gpg2 >/dev/null 2>&1 || true
          fi
          if command -v gpg >/dev/null 2>&1; then
            fpr=$(gpg_primary_fpr /tmp/repo-live/rpm/lasa-signing-key.asc)
            test "$fpr" = "$GPG_FPR"
          fi
          install -d -m 0755 /etc/pki/rpm-gpg
          install -m 0644 /tmp/repo-live/rpm/lasa-signing-key.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
          rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
          cat > /etc/zypp/repos.d/lasa.repo <<REPO
[lasa]
name=LASA Test Repo
baseurl=file:///tmp/repo-live/rpm/\$basearch
enabled=1
autorefresh=1
gpgcheck=1
repo_gpgcheck=1
pkg_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
REPO
          sed -i "/^rpm.install.excludedocs/d" /etc/zypp/zypp.conf 2>/dev/null || true
          rm -f /usr/etc/zypp/zypp.conf.d/excludedocs.conf 2>/dev/null || true
          zypper --non-interactive --gpg-auto-import-keys refresh lasa
          zypper --non-interactive install --repo lasa lasa
          rpm -qf --queryformat "%{NAME}\n" /usr/bin/lasa | grep -qx lasa
          sh /matrix/inner-verify.sh post-install "$V1"

          cp -a /matrix/repo-v2/. /tmp/repo-live/
          lasa update --check --refresh --format json | grep -q "\"available_version\": \"$V2-1\""
          test "$(lasa version)" = "$V1"
          lasa update --dry-run | grep -q "no changes made"
          lasa update --yes
          sh /matrix/inner-verify.sh post-update "$V2"
          lasa update --check --refresh --format json | grep -q "\"status\": \"up_to_date\""
          zypper --non-interactive remove lasa
          test ! -e /usr/bin/lasa
          ;;

        pacman)
          fpr=$(gpg_primary_fpr /tmp/repo-live/arch/lasa-signing-key.asc)
          test "$fpr" = "$GPG_FPR"
          pacman-key --init >/dev/null 2>&1
          pacman-key --add /tmp/repo-live/arch/lasa-signing-key.asc
          pacman-key --lsign-key "$GPG_FPR"
          cat > /etc/pacman.conf <<PAC
[options]
Architecture = auto
SigLevel = Required DatabaseRequired
[lasa]
SigLevel = Required DatabaseRequired
Server = file:///tmp/repo-live/arch/\$arch
PAC
          pacman -Sy --noconfirm lasa
          pacman -Qoq /usr/bin/lasa | grep -qx lasa
          sh /matrix/inner-verify.sh post-install "$V1"

          cp -a /matrix/repo-v2/. /tmp/repo-live/
          pacman -Sy >/dev/null
          lasa update --check --format json | grep -q "\"available_version\": \"$V2-1\""
          test "$(lasa version)" = "$V1"
          lasa update --dry-run | grep -q "no changes made"
          lasa update --yes
          sh /matrix/inner-verify.sh post-update "$V2"
          lasa update --check --format json | grep -q "\"status\": \"up_to_date\""
          pacman -R --noconfirm lasa
          test ! -e /usr/bin/lasa
          ;;

        apk)
          read -r got_sha _ <<EOF
$(sha256sum /tmp/repo-live/alpine/lasa@secureobs.com.rsa.pub)
EOF
          test "$got_sha" = "$ALPINE_SHA"
          install -d -m 0755 /etc/apk/keys
          install -m 0644 /tmp/repo-live/alpine/lasa@secureobs.com.rsa.pub /etc/apk/keys/lasa@secureobs.com.rsa.pub
          printf "%s\n" "/tmp/repo-live/alpine" > /etc/apk/repositories
          apk update
          apk add lasa
          apk info --who-owns /usr/bin/lasa | grep -q "is owned by lasa-$V1-r0"
          sh /matrix/inner-verify.sh post-install "$V1"

          cp -a /matrix/repo-v2/. /tmp/repo-live/
          lasa update --check --refresh --format json | grep -q "\"available_version\": \"$V2-r0\""
          test "$(lasa version)" = "$V1"
          lasa update --dry-run | grep -q "no changes made"
          lasa update --yes
          sh /matrix/inner-verify.sh post-update "$V2"
          lasa update --check --refresh --format json | grep -q "\"status\": \"up_to_date\""
          apk del lasa
          test ! -e /usr/bin/lasa
          ;;
      esac
    '; then
    echo "PASS: $label"
    PASS_LIST+=("$label")
  else
    echo "FAIL: $label" >&2
    FAIL_LIST+=("$label")
  fi
}

run_case "Debian 13 (arm64)"           "debian:13-slim"                 "linux/arm64" "apt"
run_case "Debian 13 (amd64)"           "debian:13-slim"                 "linux/amd64" "apt"
run_case "Debian 12 (arm64)"           "debian:12-slim"                 "linux/arm64" "apt"
run_case "Ubuntu 24.04 LTS (arm64)"    "ubuntu:24.04"                   "linux/arm64" "apt"
run_case "Ubuntu 24.04 LTS (amd64)"    "ubuntu:24.04"                   "linux/amd64" "apt"
run_case "Ubuntu 22.04 LTS (arm64)"    "ubuntu:22.04"                   "linux/arm64" "apt"
run_case "Kali Linux (arm64)"          "kalilinux/kali-rolling"         "linux/arm64" "apt"
run_case "Fedora 42 (arm64)"           "fedora:42"                      "linux/arm64" "dnf"
run_case "Fedora 42 (amd64)"           "fedora:42"                      "linux/amd64" "dnf"
run_case "Rocky Linux 9 (arm64)"       "rockylinux:9"                   "linux/arm64" "dnf"
run_case "AlmaLinux 9 (arm64)"         "almalinux:9"                    "linux/arm64" "dnf"
run_case "CentOS Stream 9 (arm64)"     "quay.io/centos/centos:stream9"  "linux/arm64" "dnf"
run_case "Amazon Linux 2023 (arm64)"   "amazonlinux:2023"               "linux/arm64" "dnf"
run_case "openSUSE Leap 15.6 (arm64)"  "opensuse/leap:15.6"             "linux/arm64" "zypper"
run_case "openSUSE Tumbleweed (arm64)" "opensuse/tumbleweed"            "linux/arm64" "zypper"
run_case "Arch Linux (amd64)"          "archlinux:latest"               "linux/amd64" "pacman"
run_case "Alpine 3.21 (arm64)"         "alpine:3.21"                    "linux/arm64" "apk"
run_case "Alpine 3.21 (amd64)"         "alpine:3.21"                    "linux/amd64" "apk"

echo
echo "================================================================"
echo "MATRIX SUMMARY: ${#PASS_LIST[@]} passed, ${#FAIL_LIST[@]} failed"
for p in "${PASS_LIST[@]}"; do echo "  PASS  $p"; done
for f in "${FAIL_LIST[@]}"; do echo "  FAIL  $f"; done
echo "================================================================"
[[ ${#FAIL_LIST[@]} -eq 0 ]]
