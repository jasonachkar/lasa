# shellcheck shell=bash
# Universal Linux installer body for LASA.
# Prefixed at publish time with:
#   SITE_URL, LASA_GPG_FINGERPRINT, LASA_ALPINE_KEY_SHA256, LASA_ALPINE_KEY_NAME, LASA_REPO
set -euo pipefail
umask 022

SITE_URL=${SITE_URL:-https://lasa.secureobs.com}
SITE_URL=${SITE_URL%/}
LASA_GPG_FINGERPRINT=${LASA_GPG_FINGERPRINT:-}
LASA_ALPINE_KEY_SHA256=${LASA_ALPINE_KEY_SHA256:-}
LASA_ALPINE_KEY_NAME=${LASA_ALPINE_KEY_NAME:-lasa@secureobs.com.rsa.pub}
LASA_REPO=${LASA_REPO:-jasonachkar/lasa}

MODE_CHECK=false
MODE_DRY_RUN=false
ASSUME_YES=false
REQ_METHOD=auto
REQ_VERSION=""
INSTALL_DIR=""
SYSTEM_STANDALONE=false

usage() {
  cat <<'EOF'
LASA Universal Linux Installer

Usage:
  bash install-lasa.sh [options]

Options:
  --help, -h               Show this help message
  --check                  Detect distribution, architecture, and method without installing
  --dry-run                Show planned repository and installation actions without changes
  --yes, -y                Proceed without interactive confirmation
  --version <X.Y.Z>        Install a specific stable release version
  --method <METHOD>        auto (default), apt, dnf, yum, zypper, pacman, apk, homebrew, standalone
  --install-dir <DIR>      Destination directory for standalone installs (default: ~/.local/bin)
  --system                 Install standalone binary system-wide into /usr/local/bin

Security:
  - Verifies pinned repository signing key fingerprints before trusting any repository.
  - Never disables GPG, APK, or TLS verification.
  - Never overwrites a binary owned by another package manager.
  - Installing LASA never starts a scan or enables a systemd service.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --check) MODE_CHECK=true ;;
    --dry-run) MODE_DRY_RUN=true ;;
    -y|--yes) ASSUME_YES=true ;;
    --version)
      [[ $# -ge 2 ]] || { echo 'ERROR: --version requires a stable MAJOR.MINOR.PATCH value' >&2; exit 2; }
      REQ_VERSION=$2; shift ;;
    --method)
      [[ $# -ge 2 ]] || { echo 'ERROR: --method requires a value' >&2; exit 2; }
      REQ_METHOD=$2; shift ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo 'ERROR: --install-dir requires a directory path' >&2; exit 2; }
      INSTALL_DIR=$2; shift ;;
    --system) SYSTEM_STANDALONE=true ;;
    *) echo "ERROR: Unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

if [[ -n $REQ_VERSION && ! $REQ_VERSION =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "ERROR: Invalid --version '$REQ_VERSION' (expected MAJOR.MINOR.PATCH)" >&2
  exit 2
fi
case "$REQ_METHOD" in
  auto|apt|dnf|yum|zypper|pacman|apk|homebrew|standalone) ;;
  *) echo "ERROR: Unsupported --method '$REQ_METHOD'" >&2; exit 2 ;;
esac

# Terminal styling: readable on light and dark backgrounds; honors NO_COLOR and TERM=dumb.
USE_COLOR=false
if [[ -t 1 && -z ${NO_COLOR:-} && ${TERM:-} != dumb ]]; then
  USE_COLOR=true
fi
c_bold()  { if $USE_COLOR; then printf '\033[1m%s\033[0m' "$*"; else printf '%s' "$*"; fi; }
c_ok()    { if $USE_COLOR; then printf '\033[1;32m%s\033[0m' "$*"; else printf '%s' "$*"; fi; }
c_warn()  { if $USE_COLOR; then printf '\033[1;33m%s\033[0m' "$*"; else printf '%s' "$*"; fi; }
c_err()   { if $USE_COLOR; then printf '\033[1;31m%s\033[0m' "$*"; else printf '%s' "$*"; fi; }

step() { printf '%s\n' "$*"; }
die()  { printf '%s %s\n' "$(c_err 'Error:')" "$*" >&2; exit 1; }

trap 'printf "\n%s LASA installation failed at line %s (%s).\n" "$(c_err "Error:")" "$LINENO" "$BASH_COMMAND" >&2' ERR

# 1. Verify OS and architecture. Linux and macOS (Apple Silicon only -- Intel
# is out of Apple's own support window; see
# docs/maintainer/macos-completion-ledger.md) are supported natively. Native
# Windows is not reachable from a bash script; see install.ps1.
os_name=$(uname -s)
case "$os_name" in
  Linux|Darwin) ;;
  *) die "LASA scans Linux and macOS systems (detected $os_name). On native Windows, use install.ps1; on Windows, you can also run inside a supported WSL2 Linux distribution." ;;
esac
LASA_OS=linux
if [[ $os_name == Darwin ]]; then LASA_OS=darwin; fi

raw_arch=$(uname -m)
case "$raw_arch" in
  x86_64|amd64)
    [[ $os_name != Darwin ]] || die "LASA does not ship an Intel macOS build (out of Apple's own support window; see docs/maintainer/macos-completion-ledger.md)."
    GO_ARCH=amd64 ;;
  aarch64|arm64) GO_ARCH=arm64 ;;
  *) die "Unsupported architecture: $raw_arch (supported: linux/amd64, linux/arm64, darwin/arm64)" ;;
esac

# 2. Parse /etc/os-release (never rely only on uname). Darwin has no
# os-release; its distro-style display fields are set directly from uname/sw_vers.
DISTRO_ID=unknown
DISTRO_ID_LIKE=""
DISTRO_VERSION_ID=""
DISTRO_PRETTY="Linux"
if [[ $LASA_OS == darwin ]]; then
  DISTRO_ID=macos
  DISTRO_PRETTY="macOS"
  if command -v sw_vers >/dev/null; then
    DISTRO_VERSION_ID=$(sw_vers -productVersion 2>/dev/null || true)
    [[ -n $DISTRO_VERSION_ID ]] && DISTRO_PRETTY="macOS $DISTRO_VERSION_ID"
  fi
elif [[ -r /etc/os-release ]]; then
  while IFS='=' read -r k v; do
    v=${v#\"}; v=${v%\"}
    v=${v#\'}; v=${v%\'}
    case "$k" in
      ID) DISTRO_ID=${v,,} ;;
      ID_LIKE) DISTRO_ID_LIKE=${v,,} ;;
      VERSION_ID) DISTRO_VERSION_ID=$v ;;
      PRETTY_NAME) DISTRO_PRETTY=$v ;;
    esac
  done < /etc/os-release
fi

# 3. Validate minimum Linux kernel compatibility (openat2 introduced in 5.6;
# backported in RHEL 9 5.14). Meaningless on Darwin's XNU kernel versioning,
# which uses an unrelated numbering scheme -- skipped there entirely rather
# than compared against Linux's own thresholds.
KERNEL_REL=$(uname -r)
kernel_major=${KERNEL_REL%%.*}
kernel_rest=${KERNEL_REL#*.}
kernel_minor=${kernel_rest%%[^0-9]*}
KERNEL_NOTE=""
if [[ $LASA_OS == linux && $kernel_major =~ ^[0-9]+$ && $kernel_minor =~ ^[0-9]+$ ]]; then
  if (( kernel_major < 5 || (kernel_major == 5 && kernel_minor < 6) )); then
    # RHEL 9 / Rocky 9 / Alma 9 ship 5.14 (> 5.6); EL8 ships 4.18 (lacks openat2).
    KERNEL_NOTE="Kernel $KERNEL_REL is older than Linux 5.6; LASA requires openat2 and will refuse to scan unless your kernel backports it."
  fi
fi

# 4. Detect existing LASA installation and repository configuration.
EXISTING_BIN=$(command -v lasa 2>/dev/null || true)
EXISTING_VER=""
if [[ -n $EXISTING_BIN && -x $EXISTING_BIN ]]; then
  EXISTING_VER=$("$EXISTING_BIN" version 2>/dev/null || echo "unknown")
fi

# 5. Select native package manager based on /etc/os-release and available tools.
DETECTED_METHOD=""
UNSUPPORTED_REASON=""
detect_native_method() {
  if [[ $LASA_OS == darwin ]]; then
    if command -v brew >/dev/null; then
      DETECTED_METHOD=homebrew
    else
      DETECTED_METHOD=standalone
    fi
    return
  fi
  case "$DISTRO_ID" in
    debian|ubuntu|linuxmint|kali|pop|raspbian)
      command -v apt-get >/dev/null && DETECTED_METHOD=apt || UNSUPPORTED_REASON="apt-get is not available on this Debian-family system"
      ;;
    fedora)
      command -v dnf >/dev/null && DETECTED_METHOD=dnf || UNSUPPORTED_REASON="dnf is not available on Fedora"
      ;;
    rhel|rocky|almalinux|centos|ol)
      local major_ver=${DISTRO_VERSION_ID%%.*}
      if [[ $major_ver =~ ^[0-9]+$ && $major_ver -lt 9 ]]; then
        UNSUPPORTED_REASON="Enterprise Linux $DISTRO_VERSION_ID (kernel $KERNEL_REL) lacks required Linux openat2 support; EL 9+ is required"
      elif command -v dnf >/dev/null; then
        DETECTED_METHOD=dnf
      elif command -v yum >/dev/null; then
        DETECTED_METHOD=yum
      else
        UNSUPPORTED_REASON="neither dnf nor yum is available"
      fi
      ;;
    amzn)
      if [[ $DISTRO_VERSION_ID == 2023* ]]; then
        command -v dnf >/dev/null && DETECTED_METHOD=dnf || UNSUPPORTED_REASON="dnf is not available on Amazon Linux 2023"
      else
        UNSUPPORTED_REASON="Amazon Linux $DISTRO_VERSION_ID is unsupported; Amazon Linux 2023 is required"
      fi
      ;;
    opensuse*|sles|suse)
      command -v zypper >/dev/null && DETECTED_METHOD=zypper || UNSUPPORTED_REASON="zypper is not available on openSUSE"
      ;;
    arch|manjaro|endeavouros|cachyos)
      command -v pacman >/dev/null && DETECTED_METHOD=pacman || UNSUPPORTED_REASON="pacman is not available on Arch-family Linux"
      ;;
    alpine)
      if command -v apk >/dev/null; then
        if [[ -n $LASA_ALPINE_KEY_SHA256 ]]; then
          DETECTED_METHOD=apk
        else
          UNSUPPORTED_REASON="Alpine APK repository signing key is not yet published in this build; use --method standalone"
        fi
      else
        UNSUPPORTED_REASON="apk is not available on Alpine Linux"
      fi
      ;;
    *)
      if [[ " $DISTRO_ID_LIKE " == *" debian "* || " $DISTRO_ID_LIKE " == *" ubuntu "* ]] && command -v apt-get >/dev/null; then
        DETECTED_METHOD=apt
      elif [[ " $DISTRO_ID_LIKE " == *" suse "* ]] && command -v zypper >/dev/null; then
        DETECTED_METHOD=zypper
      elif [[ " $DISTRO_ID_LIKE " == *" rhel "* || " $DISTRO_ID_LIKE " == *" fedora "* ]] && command -v dnf >/dev/null; then
        DETECTED_METHOD=dnf
      elif [[ " $DISTRO_ID_LIKE " == *" arch "* ]] && command -v pacman >/dev/null; then
        DETECTED_METHOD=pacman
      else
        UNSUPPORTED_REASON="No validated native package repository for '$DISTRO_PRETTY' ($DISTRO_ID)"
      fi
      ;;
  esac
}
detect_native_method

METHOD=$REQ_METHOD
if [[ $METHOD == auto ]]; then
  if [[ -n $DETECTED_METHOD ]]; then
    METHOD=$DETECTED_METHOD
  else
    METHOD=""
  fi
fi

# Display concise summary header.
printf '\n%s\n\n' "$(c_bold 'LASA Installer')"
printf 'Distribution: %s\n' "$DISTRO_PRETTY"
printf 'Architecture: %s/%s\n' "$LASA_OS" "$GO_ARCH"
printf 'Kernel:       %s\n' "$KERNEL_REL"
if [[ -n $METHOD ]]; then
  # tr, not ${METHOD^^}: stock macOS /bin/bash is 3.2 (no case-conversion
  # expansion) when Homebrew's bash isn't on PATH -- exactly the no-Homebrew-
  # yet state the standalone method exists to serve. Caught by actually
  # running this under /bin/bash locally, not assumed.
  printf 'Method:       %s\n' "$(printf '%s' "$METHOD" | tr '[:lower:]' '[:upper:]')"
else
  printf 'Method:       %s\n' "$(c_warn 'No validated native package manager')"
fi
if [[ -n $EXISTING_BIN ]]; then
  printf 'Installed:    %s (%s)\n' "${EXISTING_VER:-unknown}" "$EXISTING_BIN"
fi
if [[ -n $KERNEL_NOTE ]]; then
  printf '%s %s\n' "$(c_warn 'Warning:')" "$KERNEL_NOTE"
fi
printf '\n'

if [[ -z $METHOD ]]; then
  printf '%s\n' "$UNSUPPORTED_REASON"
  printf '\nTo install the verified standalone binary archive instead (without silently switching methods), run:\n'
  printf '  bash %s --method standalone\n\n' "${0##*/}"
  exit 1
fi

# Privilege helper for native package managers and --system standalone installs.
SUDO_CMD=()
require_privs() {
  if [[ $(id -u) -ne 0 ]]; then
    command -v sudo >/dev/null || die "This installation method requires root or sudo."
    SUDO_CMD=(sudo)
  fi
}

if $MODE_CHECK; then
  printf 'Check completed. Native method %s is available for %s (%s/%s).\n' "$METHOD" "$DISTRO_PRETTY" "$LASA_OS" "$GO_ARCH"
  exit 0
fi

if $MODE_DRY_RUN; then
  printf 'Dry-run mode (no files, keys, or repositories will be modified):\n'
  case "$METHOD" in
    apt)
      printf '  1. Download and verify GPG key %s/apt/lasa-signing-key.asc (fingerprint %s)\n' "$SITE_URL" "$LASA_GPG_FINGERPRINT"
      printf '  2. Install keyring to /usr/share/keyrings/lasa-archive-keyring.gpg\n'
      printf '  3. Write signed-by APT source /etc/apt/sources.list.d/lasa.list\n'
      printf '  4. Run apt-get update && apt-get install -y lasa\n'
      ;;
    dnf|yum)
      printf '  1. Download and verify GPG key %s/rpm/lasa-signing-key.asc (fingerprint %s)\n' "$SITE_URL" "$LASA_GPG_FINGERPRINT"
      printf '  2. Import RPM GPG key and write /etc/yum.repos.d/lasa.repo (gpgcheck=1, repo_gpgcheck=1)\n'
      printf '  3. Run %s install -y lasa\n' "$METHOD"
      ;;
    zypper)
      printf '  1. Download and verify GPG key %s/rpm/lasa-signing-key.asc (fingerprint %s)\n' "$SITE_URL" "$LASA_GPG_FINGERPRINT"
      printf '  2. Import RPM GPG key and write /etc/zypp/repos.d/lasa.repo (gpgcheck=1, repo_gpgcheck=1, pkg_gpgcheck=1)\n'
      printf '  3. Run zypper --non-interactive refresh lasa && zypper --non-interactive install lasa\n'
      ;;
    pacman)
      printf '  1. Download and verify GPG key %s/arch/lasa-signing-key.asc (fingerprint %s)\n' "$SITE_URL" "$LASA_GPG_FINGERPRINT"
      printf '  2. Add and locally sign key in pacman keyring\n'
      printf '  3. Add [lasa] repository with SigLevel = Required DatabaseRequired\n'
      printf '  4. Run pacman -Sy --needed lasa\n'
      ;;
    apk)
      printf '  1. Download and verify Alpine public key %s/alpine/%s (sha256 %s)\n' "$SITE_URL" "$LASA_ALPINE_KEY_NAME" "$LASA_ALPINE_KEY_SHA256"
      printf '  2. Install key to /etc/apk/keys/%s and add %s/alpine to /etc/apk/repositories\n' "$LASA_ALPINE_KEY_NAME" "$SITE_URL"
      printf '  3. Run apk update && apk add lasa\n'
      ;;
    homebrew)
      printf '  1. Run brew install %s\n' "jasonachkar/lasa/lasa"
      ;;
    standalone)
      local_dest=${INSTALL_DIR:-$HOME/.local/bin}
      if $SYSTEM_STANDALONE || [[ $(id -u) -eq 0 && -z $INSTALL_DIR ]]; then local_dest=/usr/local/bin; fi
      printf '  1. Download and verify signed manifest %s/releases/stable.json (.asc)\n' "$SITE_URL"
      printf '  2. Verify archive SHA-256 digest and extract bin/lasa\n'
      printf '  3. Install atomically to %s/lasa (refusing if owned by a package manager)\n' "$local_dest"
      ;;
  esac
  exit 0
fi

# Interactive confirmation unless --yes or non-tty with --yes.
if ! $ASSUME_YES && [[ -t 0 ]]; then
  printf 'Proceed with %s installation? [Y/n] ' "$METHOD"
  read -r answer || answer=n
  case "$answer" in
    ""|y|Y|yes|YES) ;;
    *) echo 'Installation cancelled.'; exit 0 ;;
  esac
fi

TEMP_DIR=$(mktemp -d)
chmod 0700 "$TEMP_DIR"
cleanup() {
  if [[ -d $TEMP_DIR/gnupg ]]; then
    gpgconf --homedir "$TEMP_DIR/gnupg" --kill all >/dev/null 2>&1 || true
  fi
  rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

fetch_https() {
  local url=$1 dest=$2
  if command -v curl >/dev/null; then
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location "$url" -o "$dest"
  elif command -v wget >/dev/null; then
    wget --https-only --secure-protocol=TLSv1_2 -q -O "$dest" "$url"
  else
    die "Neither curl nor wget is available to download $url over HTTPS."
  fi
}

# macOS ships shasum (Perl-based), not GNU coreutils' sha256sum.
sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

verify_gpg_key_file() {
  local key_file=$1
  [[ -n $LASA_GPG_FINGERPRINT ]] || die "Installer is missing pinned GPG fingerprint."
  command -v gpg >/dev/null || die "gpg is required to verify the repository signing key fingerprint."
  mkdir -p "$TEMP_DIR/gnupg"
  chmod 0700 "$TEMP_DIR/gnupg"
  local fprs="" in_pub=0 rec _ f10
  while IFS=: read -r rec _ _ _ _ _ _ _ _ f10 _; do
    if [[ $rec == pub ]]; then
      in_pub=1
    elif [[ $in_pub -eq 1 && $rec == fpr ]]; then
      if [[ -n $fprs ]]; then fprs="$fprs"$'\n'"$f10"; else fprs="$f10"; fi
      in_pub=0
    fi
  done < <(gpg --batch --homedir "$TEMP_DIR/gnupg" --show-keys --with-colons "$key_file")
  [[ $fprs == "$LASA_GPG_FINGERPRINT" ]] || die "Repository signing key fingerprint mismatch (expected $LASA_GPG_FINGERPRINT, got ${fprs:-none}); nothing was trusted."
}

install_apt() {
  require_privs
  if ! command -v curl >/dev/null || ! command -v gpg >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    step "Installing APT HTTPS and GPG prerequisites..."
    "${SUDO_CMD[@]}" apt-get update -o APT::Update::Error-Mode=any >/dev/null
    "${SUDO_CMD[@]}" apt-get install -y ca-certificates curl gnupg >/dev/null
  fi
  step "Checking repository..."
  fetch_https "$SITE_URL/apt/lasa-signing-key.asc" "$TEMP_DIR/key.asc"
  step "Verifying signing key..."
  verify_gpg_key_file "$TEMP_DIR/key.asc"
  gpg --batch --yes --homedir "$TEMP_DIR/gnupg" --dearmor --output "$TEMP_DIR/lasa.gpg" "$TEMP_DIR/key.asc"
  "${SUDO_CMD[@]}" install -d -m 0755 /usr/share/keyrings
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/lasa.gpg" /usr/share/keyrings/lasa-archive-keyring.gpg
  printf 'deb [arch=%s signed-by=/usr/share/keyrings/lasa-archive-keyring.gpg] %s/apt stable main\n' "$GO_ARCH" "$SITE_URL" > "$TEMP_DIR/lasa.list"
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/lasa.list" /etc/apt/sources.list.d/lasa.list
  step "Installing LASA..."
  "${SUDO_CMD[@]}" apt-get update -o APT::Update::Error-Mode=any >/dev/null
  local pkg=lasa
  if [[ -n $REQ_VERSION ]]; then pkg="lasa=$REQ_VERSION"; fi
  "${SUDO_CMD[@]}" apt-get install -y "$pkg"
}

install_rpm_dnf_yum() {
  local pm=$1
  require_privs
  if ! command -v gpg >/dev/null; then
    step "Installing GPG prerequisite..."
    "${SUDO_CMD[@]}" "$pm" install -y --setopt=install_weak_deps=False gnupg2-minimal >/dev/null 2>&1 \
      || "${SUDO_CMD[@]}" "$pm" install -y --setopt=install_weak_deps=False gnupg2 >/dev/null 2>&1 \
      || "${SUDO_CMD[@]}" "$pm" install -y gnupg >/dev/null
  fi
  step "Checking repository..."
  fetch_https "$SITE_URL/rpm/lasa-signing-key.asc" "$TEMP_DIR/key.asc"
  step "Verifying signing key..."
  verify_gpg_key_file "$TEMP_DIR/key.asc"
  "${SUDO_CMD[@]}" install -d -m 0755 /etc/pki/rpm-gpg
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/key.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
  "${SUDO_CMD[@]}" rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
  cat > "$TEMP_DIR/lasa.repo" <<EOF
[lasa]
name=LASA Linux Security Packages
baseurl=${SITE_URL}/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
EOF
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/lasa.repo" /etc/yum.repos.d/lasa.repo
  step "Installing LASA..."
  local pkg=lasa
  if [[ -n $REQ_VERSION ]]; then pkg="lasa-${REQ_VERSION}-1"; fi
  "${SUDO_CMD[@]}" "$pm" install -y --refresh "$pkg"
}

install_zypper() {
  require_privs
  if ! command -v gpg >/dev/null; then
    step "Installing GPG prerequisite..."
    "${SUDO_CMD[@]}" zypper --non-interactive install gpg2 >/dev/null
  fi
  step "Checking repository..."
  fetch_https "$SITE_URL/rpm/lasa-signing-key.asc" "$TEMP_DIR/key.asc"
  step "Verifying signing key..."
  verify_gpg_key_file "$TEMP_DIR/key.asc"
  "${SUDO_CMD[@]}" install -d -m 0755 /etc/pki/rpm-gpg
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/key.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
  "${SUDO_CMD[@]}" rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
  cat > "$TEMP_DIR/lasa.repo" <<EOF
[lasa]
name=LASA Linux Security Packages
baseurl=${SITE_URL}/rpm/\$basearch
enabled=1
autorefresh=1
gpgcheck=1
repo_gpgcheck=1
pkg_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lasa
EOF
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/lasa.repo" /etc/zypp/repos.d/lasa.repo
  step "Installing LASA..."
  "${SUDO_CMD[@]}" zypper --non-interactive refresh lasa
  local pkg=lasa
  if [[ -n $REQ_VERSION ]]; then pkg="lasa=${REQ_VERSION}-1"; fi
  "${SUDO_CMD[@]}" zypper --non-interactive install --repo lasa "$pkg"
}

install_pacman() {
  require_privs
  step "Checking repository..."
  fetch_https "$SITE_URL/arch/lasa-signing-key.asc" "$TEMP_DIR/key.asc"
  step "Verifying signing key..."
  verify_gpg_key_file "$TEMP_DIR/key.asc"
  "${SUDO_CMD[@]}" pacman-key --add "$TEMP_DIR/key.asc"
  "${SUDO_CMD[@]}" pacman-key --lsign-key "$LASA_GPG_FINGERPRINT"
  if ! grep -q '^\[lasa\]$' /etc/pacman.conf; then
    # shellcheck disable=SC2016
    printf '\n[lasa]\nSigLevel = Required DatabaseRequired\nServer = %s/arch/$arch\n' "$SITE_URL" | "${SUDO_CMD[@]}" tee -a /etc/pacman.conf >/dev/null
  fi
  step "Installing LASA..."
  # Sync only the [lasa] repository when installing, or let pacman install from [lasa].
  "${SUDO_CMD[@]}" pacman -Sy --needed --noconfirm lasa/lasa
}

install_apk() {
  require_privs
  [[ -n $LASA_ALPINE_KEY_SHA256 ]] || die "Alpine repository signing key SHA-256 is not configured."
  step "Checking repository..."
  fetch_https "$SITE_URL/alpine/$LASA_ALPINE_KEY_NAME" "$TEMP_DIR/alpine.rsa.pub"
  step "Verifying signing key..."
  local got_sum
  got_sum=$(sha256sum "$TEMP_DIR/alpine.rsa.pub" | awk '{print $1}')
  [[ $got_sum == "$LASA_ALPINE_KEY_SHA256" ]] || die "Alpine signing key SHA-256 mismatch (expected $LASA_ALPINE_KEY_SHA256, got $got_sum); nothing was trusted."
  "${SUDO_CMD[@]}" install -d -m 0755 /etc/apk/keys
  "${SUDO_CMD[@]}" install -m 0644 "$TEMP_DIR/alpine.rsa.pub" "/etc/apk/keys/$LASA_ALPINE_KEY_NAME"
  local repo_line="${SITE_URL}/alpine"
  if ! grep -Fxq "$repo_line" /etc/apk/repositories; then
    printf '%s\n' "$repo_line" | "${SUDO_CMD[@]}" tee -a /etc/apk/repositories >/dev/null
  fi
  step "Installing LASA..."
  "${SUDO_CMD[@]}" apk update
  local pkg=lasa
  if [[ -n $REQ_VERSION ]]; then pkg="lasa=${REQ_VERSION}-r0"; fi
  "${SUDO_CMD[@]}" apk add "$pkg"
}

install_homebrew() {
  [[ $(id -u) -ne 0 ]] || die "Homebrew must not be run as root. Re-run as your regular user."
  command -v brew >/dev/null || die "brew is not installed on PATH."
  step "Installing LASA via Homebrew..."
  brew install jasonachkar/lasa/lasa
}

install_standalone() {
  local dest_dir=$INSTALL_DIR
  if [[ -z $dest_dir ]]; then
    if $SYSTEM_STANDALONE || [[ $(id -u) -eq 0 ]]; then
      dest_dir=/usr/local/bin
    else
      dest_dir="${HOME}/.local/bin"
    fi
  fi
  local dest_bin="${dest_dir%/}/lasa"

  # Refuse to overwrite a binary owned by a native package manager.
  if [[ -e $dest_bin ]]; then
    if command -v dpkg-query >/dev/null && dpkg-query -S "$dest_bin" >/dev/null 2>&1; then
      die "$dest_bin is owned by APT/dpkg; update with APT instead of standalone."
    fi
    if command -v rpm >/dev/null && rpm -qf "$dest_bin" >/dev/null 2>&1; then
      die "$dest_bin is owned by RPM; update with DNF/Zypper instead of standalone."
    fi
    if command -v pacman >/dev/null && pacman -Qo "$dest_bin" >/dev/null 2>&1; then
      die "$dest_bin is owned by pacman; update with pacman instead of standalone."
    fi
    if command -v apk >/dev/null && apk info --who-owns "$dest_bin" >/dev/null 2>&1; then
      die "$dest_bin is owned by APK; update with apk instead of standalone."
    fi
  fi

  command -v gpg >/dev/null || die "gpg is required to authenticate the standalone release manifest signature."
  step "Fetching signed release manifest..."
  fetch_https "$SITE_URL/apt/lasa-signing-key.asc" "$TEMP_DIR/key.asc"
  step "Verifying signing key..."
  verify_gpg_key_file "$TEMP_DIR/key.asc"
  gpg --batch --quiet --homedir "$TEMP_DIR/gnupg" --import "$TEMP_DIR/key.asc"
  fetch_https "$SITE_URL/releases/stable.json" "$TEMP_DIR/stable.json"
  fetch_https "$SITE_URL/releases/stable.json.asc" "$TEMP_DIR/stable.json.asc"
  gpg --batch --homedir "$TEMP_DIR/gnupg" --status-fd 1 --verify "$TEMP_DIR/stable.json.asc" "$TEMP_DIR/stable.json" 2>/dev/null \
    | grep -q "VALIDSIG .* ${LASA_GPG_FINGERPRINT}\$" \
    || die "Release manifest signature verification failed; refusing to download binary."

  local art_info art_ver art_url art_sha
  art_info=$(python3 -I - "$TEMP_DIR/stable.json" "$LASA_OS" "$GO_ARCH" "$REQ_VERSION" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
os_name, arch, req = sys.argv[2], sys.argv[3], sys.argv[4]
if m.get("schema") != "lasa.release/v1" or m.get("channel") != "stable":
    sys.exit("Invalid release manifest")
if req and m.get("version") != req:
    sys.exit(f"Requested version {req} does not match stable release {m.get('version')}")
for a in m.get("artifacts", []):
    if a.get("os") == os_name and a.get("arch") == arch and a.get("format") == "tar.gz":
        print(m["version"], a["url"], a["sha256"])
        sys.exit(0)
sys.exit(f"No tar.gz artifact found for {os_name}/{arch}")
PY
  )
  read -r art_ver art_url art_sha <<< "$art_info"

  step "Downloading LASA ${art_ver} (${LASA_OS}/${GO_ARCH})..."
  fetch_https "$art_url" "$TEMP_DIR/lasa.tar.gz"
  local got_sha
  got_sha=$(sha256_of "$TEMP_DIR/lasa.tar.gz")
  [[ $got_sha == "$art_sha" ]] || die "Archive SHA-256 mismatch (expected $art_sha, got $got_sha)."

  mkdir -p "$TEMP_DIR/extract"
  tar -xzf "$TEMP_DIR/lasa.tar.gz" -C "$TEMP_DIR/extract" ./bin/lasa 2>/dev/null \
    || tar -xzf "$TEMP_DIR/lasa.tar.gz" -C "$TEMP_DIR/extract" bin/lasa
  test -x "$TEMP_DIR/extract/bin/lasa"
  [[ $("$TEMP_DIR/extract/bin/lasa" version) == "$art_ver" ]] || die "Extracted binary version mismatch."

  step "Installing LASA to $dest_bin..."
  local use_sudo=()
  if [[ ! -w $(dirname "$dest_dir") && ! -w $dest_dir ]] && [[ $(id -u) -ne 0 ]]; then
    require_privs
    use_sudo=("${SUDO_CMD[@]}")
  fi
  "${use_sudo[@]}" install -d -m 0755 "$dest_dir"
  "${use_sudo[@]}" install -m 0755 "$TEMP_DIR/extract/bin/lasa" "$dest_bin"

  # Write standalone installation metadata hint for `lasa update`.
  local receipt_dir
  if [[ $dest_dir == /usr/local/bin ]]; then
    receipt_dir=/usr/local/share/lasa
  else
    receipt_dir="${HOME}/.local/share/lasa"
  fi
  "${use_sudo[@]}" install -d -m 0755 "$receipt_dir"
  printf '{"schema":"lasa.install/v1","method":"standalone","binary_path":"%s","version":"%s","arch":"%s"}\n' \
    "$dest_bin" "$art_ver" "$GO_ARCH" > "$TEMP_DIR/install.json"
  "${use_sudo[@]}" install -m 0644 "$TEMP_DIR/install.json" "$receipt_dir/install.json"
  INSTALLED_BIN=$dest_bin
}

INSTALLED_BIN=""
case "$METHOD" in
  apt)        install_apt ;;
  dnf)        install_rpm_dnf_yum dnf ;;
  yum)        install_rpm_dnf_yum yum ;;
  zypper)     install_zypper ;;
  pacman)     install_pacman ;;
  apk)        install_apk ;;
  homebrew)   install_homebrew ;;
  standalone) install_standalone ;;
esac

step "Verifying installation..."
VERIFY_BIN=${INSTALLED_BIN:-$(command -v lasa 2>/dev/null || true)}
[[ -n $VERIFY_BIN && -x $VERIFY_BIN ]] || die "LASA binary was not found on PATH after installation."
VERIFIED_VER=$("$VERIFY_BIN" version)
[[ -n $VERIFIED_VER ]] || die "Could not verify installed LASA version."

printf '\n%s\n' "$(c_ok "LASA ${VERIFIED_VER} installed successfully (${VERIFY_BIN}).")"
if [[ $METHOD == standalone && ":$PATH:" != *":$(dirname "$VERIFY_BIN"):"* ]]; then
  # shellcheck disable=SC2016
  printf '\nAdd %s to your PATH:\n  export PATH="%s:$PATH"\n' "$(dirname "$VERIFY_BIN")" "$(dirname "$VERIFY_BIN")"
fi
printf '\nGet started:\n  lasa doctor\n  lasa scan\n\nUpdate:\n  lasa update\n'
