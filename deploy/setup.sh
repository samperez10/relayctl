#!/usr/bin/env bash
# Install relayd on a Debian/Ubuntu host.
#
#   bash deploy/setup.sh --ss keycash/ss_embedded.json \
#        --source 1s-vpn_creeb_vless_vmess.json \
#        --reality 13 --allow-from 35.94.50.168 --public-host 159.223.150.182
#
# Idempotent: the proxy password is generated once and kept, node imports are
# deduplicated by fingerprint, and a re-run only starts the service again.
#
# The old keycash-forwarder, if present, is stopped before relayd binds the same
# ports. `--keep-legacy` skips that stop; `--no-bootstrap` installs and starts
# without importing anything.
#
# Swap: a host reporting 900 MB of RAM or less, with no swap, gets a 1 GB
# swapfile, so the engine's config parse at boot cannot be OOM-killed.
# `--no-swap` skips it. The line is 900 MB rather than 1024 because a nominal
# 1 GB droplet reports ~965 MB and a 512 MB one ~507 MB.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/relayd
CONF=/etc/relayd
UNIT=/etc/systemd/system/relayd.service
SINGBOX=/usr/local/bin/sing-box
PYTHON="${PYTHON:-/usr/bin/python3}"
REALITY=13
SS_FILE=""
SOURCE_FILE=""
ALLOW_FROM=""
PUBLIC_HOST=""
BINARY_SRC=""
APPLY_FIREWALL=0
KEEP_LEGACY=0
NO_BOOTSTRAP=0
WANT_SWAP=1

die() { echo "error: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --ss) SS_FILE="${2:-}"; shift 2 ;;
    --source) SOURCE_FILE="${2:-}"; shift 2 ;;
    --reality) REALITY="${2:-13}"; shift 2 ;;
    --allow-from) ALLOW_FROM="${2:-}"; shift 2 ;;
    --public-host) PUBLIC_HOST="${2:-}"; shift 2 ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --apply-firewall) APPLY_FIREWALL=1; shift ;;
    --keep-legacy) KEEP_LEGACY=1; shift ;;
    --no-bootstrap) NO_BOOTSTRAP=1; shift ;;
    --no-swap) WANT_SWAP=0; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown argument $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root"

echo "== packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 curl ca-certificates >/dev/null

if [ "$WANT_SWAP" = 1 ]; then
  echo "== swap (added only below 1 GB of RAM and only when none exists)"
  MEMINFO="${MEMINFO:-/proc/meminfo}"
  FSTAB="${FSTAB:-/etc/fstab}"
  SYSCTL_FILE="${SYSCTL_FILE:-/etc/sysctl.d/99-relayd-swap.conf}"
  SWAPFILE="${SWAPFILE:-/swapfile}"
  RAM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' "$MEMINFO")"
  SWAP_MB="$(awk '/SwapTotal/ {printf "%d", $2/1024}' "$MEMINFO")"
  if [ "$RAM_MB" -le 900 ] && [ "$SWAP_MB" -eq 0 ]; then
    # Create it first: fallocate can report success without a file on some
    # filesystems, and a missing swapfile must not abort the install.
    : > "$SWAPFILE"
    fallocate -l 1G "$SWAPFILE" 2>/dev/null \
      || dd if=/dev/zero of="$SWAPFILE" bs=1M count=1024 status=none
    chmod 600 "$SWAPFILE"
    mkswap -q "$SWAPFILE" >/dev/null
    swapon "$SWAPFILE"
    grep -q '^/swapfile ' "$FSTAB" || echo '/swapfile none swap sw 0 0' >> "$FSTAB"
    echo 'vm.swappiness=10' > "$SYSCTL_FILE"
    sysctl -q --system 2>/dev/null || true
    echo "   added 1G swap (RAM ${RAM_MB}MB, swap was ${SWAP_MB}MB)"
  else
    echo "   skipped (RAM ${RAM_MB}MB, swap ${SWAP_MB}MB)"
  fi
  swapon --show || true
fi

echo "== engine"
if [ -n "$BINARY_SRC" ]; then
  install -m 0755 "$BINARY_SRC" "$SINGBOX"
elif [ ! -x "$SINGBOX" ]; then
  case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "no prebuilt sing-box for $(uname -m); pass --binary" ;;
  esac
  TAG="$(curl -fsSI https://github.com/SagerNet/sing-box/releases/latest | sed -n 's#.*/tag/\(v[0-9.]*\).*#\1#p' | tr -d '\r')"
  [ -n "$TAG" ] || die "could not resolve the latest sing-box release"
  TMP="$(mktemp -d)"
  curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/${TAG}/sing-box-${TAG#v}-linux-${ARCH}.tar.gz" \
    -o "$TMP/sb.tgz"
  tar xzf "$TMP/sb.tgz" -C "$TMP"
  install -m 0755 "$TMP"/sing-box-*/sing-box "$SINGBOX"
  rm -rf "$TMP"
fi
"$SINGBOX" version | head -1

echo "== code"
install -d -m 0755 "$PREFIX"
cp -a "$ROOT/src" "$PREFIX/"
cp -a "$ROOT/scripts" "$PREFIX/"
install -d -m 0700 "$CONF"

echo "== relayctl command"
cat > /usr/local/bin/relayctl <<WRAPPER
#!/bin/sh
RELAYD_SOCKET=/run/relayd.sock PYTHONPATH=$PREFIX/src exec $PYTHON -m relayctl "\$@"
WRAPPER
chmod 0755 /usr/local/bin/relayctl

echo "== credentials"
ENV_FILE="$CONF/relayd.env"
PASSWORD="${RELAYD_PASSWORD:-}"
SAVED_PASSWORD=""
if [ -f "$ENV_FILE" ]; then
  SAVED_PASSWORD="$(sed -n 's/^RELAYD_PASSWORD=//p' "$ENV_FILE" | head -1)"
fi
if [ -n "$PASSWORD" ]; then
  echo "   using the password from the environment"
elif [ -n "$SAVED_PASSWORD" ]; then
  PASSWORD="$SAVED_PASSWORD"
  echo "   keeping the existing proxy password"
else
  PASSWORD="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(24))')"
  echo "   generated a new proxy password"
fi
umask 077
cat > "$ENV_FILE" <<ENVEOF
RELAYD_USER=${RELAYD_USER:-keycash}
RELAYD_PASSWORD=$PASSWORD
RELAYD_BINARY=$SINGBOX
ENVEOF
chmod 0600 "$ENV_FILE"

echo "== unit"
install -m 0644 "$ROOT/deploy/relayd.service" "$UNIT"
systemctl daemon-reload
systemctl enable relayd >/dev/null

if [ "$KEEP_LEGACY" = 1 ]; then
  echo "   leaving keycash-forwarder alone; relayd will not be able to bind 4001-4012"
else
  if systemctl is-active --quiet keycash-forwarder 2>/dev/null; then
    echo "   stopping keycash-forwarder (rollback: systemctl start keycash-forwarder)"
    systemctl stop keycash-forwarder
  fi
  if systemctl is-enabled --quiet keycash-forwarder 2>/dev/null; then
    systemctl disable keycash-forwarder >/dev/null 2>&1 || true
  fi
fi

echo "== start"
systemctl restart relayd
for _ in $(seq 1 40); do
  [ -S /run/relayd.sock ] && break
  sleep 0.25
done
[ -S /run/relayd.sock ] || { journalctl -u relayd -n 30 --no-pager; die "relayd did not open its socket"; }

ctl() { PYTHONPATH="$PREFIX/src" "$PYTHON" -m relayctl --socket /run/relayd.sock "$@"; }
ctl status

if [ "$NO_BOOTSTRAP" = 0 ] && { [ -n "$SS_FILE" ] || [ -n "$SOURCE_FILE" ]; }; then
  echo "== bootstrap (import, probe, assign)"
  ARGS=()
  [ -n "$SS_FILE" ] && ARGS+=(--ss "$SS_FILE")
  [ -n "$SOURCE_FILE" ] && ARGS+=(--source "$SOURCE_FILE")
  ARGS+=(--reality "$REALITY")
  [ -n "$ALLOW_FROM" ] && ARGS+=(--allow-from $ALLOW_FROM)
  [ -n "$PUBLIC_HOST" ] && ARGS+=(--public-host "$PUBLIC_HOST")
  ctl bootstrap "${ARGS[@]}"
fi

echo "== ports"
ctl ports

echo "== firewall"
ctl firewall

if [ "$APPLY_FIREWALL" = 1 ] && command -v ufw >/dev/null; then
  for ip in $ALLOW_FROM; do
    ufw allow from "$ip" to any port 4001:4100 proto tcp
  done
  echo "   applied ufw range rules for: $ALLOW_FROM"
  echo "   add the same 4001-4100 TCP range to the cloud firewall"
fi

echo
echo "== proxy lines for the app (Settings -> Proxies)"
ctl export
echo
echo "verify with:"
echo "  PYTHONPATH=$PREFIX/src $PYTHON scripts/verify.py --socket /run/relayd.sock \\"
echo "    --user ${RELAYD_USER:-keycash} --password \"\$(sed -n 's/^RELAYD_PASSWORD=//p' $ENV_FILE)\""
