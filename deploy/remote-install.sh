#!/bin/sh
# One-line installer for relayd:
#   curl -fsSL https://github.com/samperez10/relayctl/releases/latest/download/install.sh | sh
#
# Optional arguments:
#   ... | sh -s -- --nodes /tmp/inventory.json
#   ... | sh -s -- --upgrade
#   ... | sh -s -- --allow-from <APP_EGRESS_IP> --apply-firewall
set -eu

REPO="samperez10/relayctl"
VERSION="__RELAYD_VERSION__"

say() { printf '== %s\n' "$*"; }
die() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    die "run as root (or install sudo)"
  fi
else
  SUDO=""
fi

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
command -v bash >/dev/null 2>&1 || die "bash is required"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  *) die "unsupported architecture: $ARCH (prebuilt release bundle is linux-amd64)" ;;
esac

if [ "$VERSION" = "__RELAYD_VERSION__" ] || [ -z "$VERSION" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "downloading relayd (${VERSION})"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP}/SHA256SUMS" \
  || die "could not download SHA256SUMS from ${BASE_URL}"

BUNDLE="$(awk '/relayd-v.*-linux-amd64\.tar\.gz$/ {print $2; exit}' "${TMP}/SHA256SUMS")"
[ -n "$BUNDLE" ] || die "could not find release bundle name in SHA256SUMS"

curl -fsSL "${BASE_URL}/${BUNDLE}" -o "${TMP}/${BUNDLE}" \
  || die "could not download ${BUNDLE}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP" && grep " ${BUNDLE}\$" SHA256SUMS | sha256sum -c - >/dev/null) \
    || die "SHA-256 verification failed for ${BUNDLE}"
fi

tar xzf "${TMP}/${BUNDLE}" -C "$TMP"

HAS_MODE=0
for arg in "$@"; do
  case "$arg" in
    --nodes|--no-bootstrap|--upgrade|--check|-h|--help) HAS_MODE=1 ;;
  esac
done

if [ "$HAS_MODE" -eq 0 ]; then
  if [ -f "./inventory.json" ]; then
    set -- --nodes "./inventory.json" "$@"
  elif [ -f "/tmp/inventory.json" ]; then
    set -- --nodes "/tmp/inventory.json" "$@"
  else
    set -- --no-bootstrap "$@"
  fi
fi

$SUDO bash "${TMP}/relayd/install.sh" "$@"
