#!/bin/sh
# Official KnuBase CLI installer
# Usage:
#   curl -fsSL https://github.com/slashguard/knubase-go/releases/latest/download/install.sh | sh
# Optional environment variables:
#   KNUBASE_VERSION     Release tag to install (default: latest)
#   KNUBASE_INSTALL_DIR Target directory (default: /usr/local/bin or $HOME/.local/bin)
set -eu

REPO="slashguard/knubase-go"
VERSION="${KNUBASE_VERSION:-latest}"

if [ "$VERSION" != "latest" ]; then
  case "$VERSION" in
    */*|*..*|*\?*|*#*|*[[:space:]]*)
      echo "error: invalid KNUBASE_VERSION: ${VERSION} (expected 'latest' or semver vX.Y.Z)" >&2
      exit 1
      ;;
  esac
  if ! printf '%s\n' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'; then
    echo "error: invalid KNUBASE_VERSION: ${VERSION} (expected 'latest' or semver vX.Y.Z)" >&2
    exit 1
  fi
fi

uname_s="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$uname_s" in
  darwin) OS="darwin" ;;
  linux)  OS="linux" ;;
  *)
    echo "error: unsupported OS: $uname_s (supported: darwin, linux)" >&2
    exit 1
    ;;
esac

uname_m="$(uname -m)"
case "$uname_m" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)
    echo "error: unsupported architecture: $uname_m (supported: arm64, amd64)" >&2
    exit 1
    ;;
esac

ASSET="knubase_${OS}_${ARCH}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == "*"f { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: ${ASSET} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
else
  echo "error: sha256sum or shasum is required to verify checksum" >&2
  exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  echo "error: SHA-256 checksum mismatch for ${ASSET}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"

INSTALL_DIR="${KNUBASE_INSTALL_DIR:-}"
if [ -z "$INSTALL_DIR" ]; then
  if [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/knubase" "${INSTALL_DIR}/knubase"

echo "Installed knubase to ${INSTALL_DIR}/knubase"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
