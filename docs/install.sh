#!/bin/sh
set -eu

VERSION="3.5.0"
PREFIX="${HOME:-}/.local"
BASE_URL="https://github.com/ss-coder22/ssanj-code/releases/download"
DRY_RUN=0

usage() {
  cat <<'EOF'
SSANJ Code Installer (macOS & Linux)

Hosted at: https://ss-coder22.github.io/ssanj-code/install.sh

Usage:
  install.sh [--version <ver>] [--prefix <dir>] [--base-url <url>] [--dry-run]

Options:
  --version <ver>    Release version to install (default: 3.5.0)
  --prefix <dir>     Installation prefix (default: $HOME/.local)
  --base-url <url>   Release base URL (default: https://github.com/ss-coder22/ssanj-code/releases/download)
  --dry-run          Print planned actions without downloading or installing
  -h, --help         Show this help message
EOF
}

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || fail "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      [ -n "$VERSION" ] || fail "--version requires a non-empty value"
      shift
      ;;
    --prefix)
      [ "$#" -ge 2 ] || fail "--prefix requires a value"
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      [ -n "$PREFIX" ] || fail "--prefix requires a non-empty value"
      shift
      ;;
    --base-url)
      [ "$#" -ge 2 ] || fail "--base-url requires a value"
      BASE_URL="$2"
      shift 2
      ;;
    --base-url=*)
      BASE_URL="${1#--base-url=}"
      [ -n "$BASE_URL" ] || fail "--base-url requires a non-empty value"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "Unknown option: $1 (run with --help for usage)"
      ;;
  esac
done

[ -n "$PREFIX" ] || fail "--prefix must not be empty (HOME is unset?)"
BASE_URL="${BASE_URL%/}"

RAW_OS="$(uname -s)"
case "$RAW_OS" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  *)      fail "Unsupported operating system: ${RAW_OS}. SSANJ Code installer supports macOS (Darwin) and Linux." ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="x64" ;;
  *)             fail "Unsupported architecture: ${RAW_ARCH}. Supported architectures: arm64, x86_64." ;;
esac

TARGET="${OS}-${ARCH}"
ARCHIVE_NAME="ssanj-code-v${VERSION}-${TARGET}.tar.gz"
ARCHIVE_URL="${BASE_URL}/v${VERSION}/${ARCHIVE_NAME}"
CHECKSUM_URL="${ARCHIVE_URL}.sha256"
BIN_DIR="${PREFIX}/bin"
LIB_DIR="${PREFIX}/share/ssanj"

if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum -a 256"
else
  SHA_TOOL=""
fi

if command -v curl >/dev/null 2>&1; then
  FETCH_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
  FETCH_TOOL="wget"
else
  FETCH_TOOL=""
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'SSANJ Code installer (dry-run)\n'
  printf '  Platform:      %s (%s / %s)\n' "$TARGET" "$RAW_OS" "$RAW_ARCH"
  printf '  Version:       %s\n' "$VERSION"
  printf '  Archive URL:   %s\n' "$ARCHIVE_URL"
  printf '  Checksum URL:  %s\n' "$CHECKSUM_URL"
  printf '  SHA-256 tool:  %s\n' "${SHA_TOOL:-missing (sha256sum or shasum required)}"
  printf '  Fetch tool:    %s\n' "${FETCH_TOOL:-missing (curl or wget required)}"
  printf '  Install dir:   %s\n' "$BIN_DIR"
  printf '\nPlanned steps:\n'
  printf '  1. Download %s and %s\n' "$ARCHIVE_NAME" "${ARCHIVE_NAME}.sha256"
  printf '  2. Verify 64-hex SHA-256 checksum via %s\n' "${SHA_TOOL:-sha256sum/shasum}"
  printf '  3. Extract and install ssanj into %s/ssanj (chmod 755)\n' "$BIN_DIR"
  printf '\nNext steps after installation:\n'
  printf '  ssanj --version\n'
  printf '  ssanj init --from-opencode\n'
  exit 0
fi

[ -n "$SHA_TOOL" ] || fail "Missing SHA-256 verification tool. Install sha256sum or shasum."
[ -n "$FETCH_TOOL" ] || fail "Missing download tool. Install curl or wget."

download_file() {
  url="$1"
  dest="$2"
  if [ "$FETCH_TOOL" = "curl" ]; then
    curl -fsSL "$url" -o "$dest"
  else
    wget -qO "$dest" "$url"
  fi
}

compute_sha256() {
  file="$1"
  if [ "$SHA_TOOL" = "sha256sum" ]; then
    sha256sum "$file" | awk '{print $1}'
  else
    shasum -a 256 "$file" | awk '{print $1}'
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
CHECKSUM_PATH="${TMP_DIR}/${ARCHIVE_NAME}.sha256"
EXTRACT_DIR="${TMP_DIR}/extract"

printf 'Downloading SSANJ Code %s (%s)...\n' "$VERSION" "$TARGET"
download_file "$ARCHIVE_URL" "$ARCHIVE_PATH"
download_file "$CHECKSUM_URL" "$CHECKSUM_PATH"

EXPECTED_SHA="$(awk 'NR==1 {print $1}' "$CHECKSUM_PATH")"
case "$EXPECTED_SHA" in
  *[!0-9a-fA-F]*|'') fail "Invalid checksum file format from ${CHECKSUM_URL}" ;;
esac
if [ "${#EXPECTED_SHA}" -ne 64 ]; then
  fail "Unexpected checksum length (${#EXPECTED_SHA}) from ${CHECKSUM_URL}"
fi

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
EXPECTED_LOWER="$(printf '%s' "$EXPECTED_SHA" | tr 'A-F' 'a-f')"
ACTUAL_LOWER="$(printf '%s' "$ACTUAL_SHA" | tr 'A-F' 'a-f')"

if [ "$ACTUAL_LOWER" != "$EXPECTED_LOWER" ]; then
  fail "SHA-256 verification failed for ${ARCHIVE_NAME} (expected ${EXPECTED_LOWER}, got ${ACTUAL_LOWER})"
fi
printf 'Verified SHA-256 checksum (%s).\n' "$ACTUAL_LOWER"

mkdir -p "$EXTRACT_DIR" "$BIN_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

PAYLOAD_ROOT=""
if [ -d "${EXTRACT_DIR}/ssanj-code-v${VERSION}-${TARGET}" ]; then
  PAYLOAD_ROOT="${EXTRACT_DIR}/ssanj-code-v${VERSION}-${TARGET}"
else
  PAYLOAD_ROOT="$EXTRACT_DIR"
fi

if [ -d "${PAYLOAD_ROOT}/packages" ] || [ -d "${PAYLOAD_ROOT}/cli" ]; then
  rm -rf "$LIB_DIR"
  mkdir -p "$LIB_DIR"
  cp -R "${PAYLOAD_ROOT}/." "$LIB_DIR/"
  if [ -f "${LIB_DIR}/bin/ssanj" ]; then
    chmod 755 "${LIB_DIR}/bin/ssanj"
    ln -sf "${LIB_DIR}/bin/ssanj" "${BIN_DIR}/ssanj"
  else
    fail "Archive ${ARCHIVE_NAME} does not contain an executable bin/ssanj launcher"
  fi
  if [ -f "${LIB_DIR}/bin/ssanj-verify" ]; then
    chmod 755 "${LIB_DIR}/bin/ssanj-verify"
    ln -sf "${LIB_DIR}/bin/ssanj-verify" "${BIN_DIR}/ssanj-verify"
  fi
elif [ -f "${PAYLOAD_ROOT}/ssanj" ]; then
  cp "${PAYLOAD_ROOT}/ssanj" "${BIN_DIR}/ssanj"
  chmod 755 "${BIN_DIR}/ssanj"
  if [ -f "${PAYLOAD_ROOT}/ssanj-verify" ]; then
    cp "${PAYLOAD_ROOT}/ssanj-verify" "${BIN_DIR}/ssanj-verify"
    chmod 755 "${BIN_DIR}/ssanj-verify"
  fi
elif [ -f "${PAYLOAD_ROOT}/bin/ssanj" ]; then
  cp "${PAYLOAD_ROOT}/bin/ssanj" "${BIN_DIR}/ssanj"
  chmod 755 "${BIN_DIR}/ssanj"
  if [ -f "${PAYLOAD_ROOT}/bin/ssanj-verify" ]; then
    cp "${PAYLOAD_ROOT}/bin/ssanj-verify" "${BIN_DIR}/ssanj-verify"
    chmod 755 "${BIN_DIR}/ssanj-verify"
  fi
else
  fail "Archive ${ARCHIVE_NAME} does not contain an executable ssanj binary"
fi

printf 'Installed SSANJ Code %s to %s/ssanj\n' "$VERSION" "$BIN_DIR"
case ":${PATH:-}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    printf '\nAdd %s to your PATH:\n' "$BIN_DIR"
    printf '  export PATH="%s:$PATH"\n' "$BIN_DIR"
    ;;
esac

printf '\nNext steps:\n'
printf '  ssanj --version\n'
printf '  ssanj init --from-opencode\n'
