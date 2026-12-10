#!/usr/bin/env bash
# Install or upgrade relayd from this folder. One command, no arguments needed.
#
#   tar xzf relayd-v0.3.0-linux-amd64.tar.gz
#   bash relayd/install.sh
#
# What it does: creates an unprivileged `relayd` user, installs python3 + pinned
# sing-box, adds swap on small hosts, tunes TCP (BBR + fq), deploys atomically
# into /opt/relayd/releases/<ver> with /opt/relayd/current symlink, installs
# relayd-tui + relayd-front, starts the daemon, imports seeds/inventory.json,
# assigns public ports, and verifies every port through the public path.
#
# Flags exist only for exceptions:
#   --check                report what would happen, change nothing
#   --upgrade              atomic code/binary upgrade only (auto-rollback on fail)
#   --allow-from IP        source allowed by the printed firewall rule
#   --public-host IP       address in the exported proxy lines (auto-detected)
#   --reality N            Reality slots to assign (default 13)
#   --password SECRET      one shared secret for every port (weaker)
#   --nodes FILE           inventory (default seeds/inventory.json)
#   --binary FILE          use this sing-box binary instead of downloading
#   --singbox-version VER  pinned sing-box release (default 1.14.8)
#   --no-swap              never add swap
#   --keep-legacy          leave keycash-forwarder running (ports will clash)
#   --no-bootstrap         install and start only
#   --apply-firewall       run the ufw rules instead of printing them
#   --print-lines          print plaintext host:port:user:pass lines at the end
#   --keep-seed            keep /etc/relayd/seeds/inventory.json after bootstrap
#   --yes, -y              never prompt; take the env file or generate
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/opt/relayd
CONF=/etc/relayd
UNIT=/etc/systemd/system/relayd.service
SOCKET=/run/relayd/relayd.sock
ENV_FILE="$CONF/relayd.env"
SEEDS_DIR="$CONF/seeds"
SINGBOX=/usr/local/bin/sing-box
SINGBOX_VERSION="${SINGBOX_VERSION:-1.14.8}"
SINGBOX_SHA256="${SINGBOX_SHA256:-}"
SERVICE_USER=relayd
PYTHON="${PYTHON:-$(command -v python3 || echo /usr/bin/python3)}"
BASE_PORT=4001

CHECK=0
UPGRADE=0
ALLOW_FROM="${ALLOW_FROM:-}"
PUBLIC_HOST="${PUBLIC_HOST:-}"
REALITY=13
PASSWORD="${RELAYD_PASSWORD:-}"
NODES="$ROOT/seeds/inventory.json"
BINARY_SRC=""
WANT_SWAP=1
KEEP_LEGACY=0
NO_BOOTSTRAP=0
APPLY_FIREWALL=0
PRINT_LINES=0
KEEP_SEED=0
YES=0

BOLD=""; DIM=""; OFF=""
if [ -t 1 ]; then BOLD="$(printf '\033[1m')"; DIM="$(printf '\033[2m')"; OFF="$(printf '\033[0m')"; fi

say()  { printf '%s== %s%s\n' "$BOLD" "$*" "$OFF"; }
note() { printf '   %s\n' "$*"; }
warn() { printf '   ! %s\n' "$*" >&2; }
die()  { printf '\nerror: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK=1; shift ;;
    --upgrade) UPGRADE=1; NO_BOOTSTRAP=1; YES=1; shift ;;
    --allow-from) ALLOW_FROM="${2:-}"; shift 2 ;;
    --public-host) PUBLIC_HOST="${2:-}"; shift 2 ;;
    --reality) REALITY="${2:-13}"; shift 2 ;;
    --password) PASSWORD="${2:-}"; shift 2 ;;
    --nodes) NODES="${2:-}"; shift 2 ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --singbox-version) SINGBOX_VERSION="${2:-1.14.8}"; shift 2 ;;
    --no-swap) WANT_SWAP=0; shift ;;
    --keep-legacy) KEEP_LEGACY=1; shift ;;
    --no-bootstrap) NO_BOOTSTRAP=1; shift ;;
    --apply-firewall) APPLY_FIREWALL=1; shift ;;
    --print-lines) PRINT_LINES=1; shift ;;
    --keep-seed) KEEP_SEED=1; shift ;;
    --yes|-y) YES=1; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

have() { command -v "$1" >/dev/null 2>&1; }

detect_public_ip() {
  local url result
  for url in "https://ifconfig.me" "https://api.ipify.org" "https://icanhazip.com"; do
    result="$(curl -4 -fsS --max-time 8 "$url" 2>/dev/null | tr -d '[:space:]')"
    case "$result" in
      *[!0-9.]*|"") continue ;;
    esac
    [ -n "$result" ] && { printf '%s' "$result"; return 0; }
  done
  return 1
}

port_report() {
  "$PYTHON" - "$@" <<'PY'
import socket, sys
first, count = int(sys.argv[1]), int(sys.argv[2])
busy = []
for port in range(first, first + count):
    probe = socket.socket()
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("0.0.0.0", port))
    except OSError:
        busy.append(port)
    finally:
        probe.close()
print(" ".join(str(port) for port in busy))
PY
}

inventory_report() {
  "$PYTHON" - "$1" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit(f"missing:{path}")
try:
    document = json.loads(path.read_text(encoding="utf-8"))
except json.JSONDecodeError as exc:
    raise SystemExit(f"invalid JSON: {exc}")
if not isinstance(document, dict):
    raise SystemExit("not an object with sections")
sections = ("shadowsocks", "vless_reality", "vless_xhttp", "vmess", "vless", "hysteria2")
found = [(name, len(document[name])) for name in sections
         if isinstance(document.get(name), list) and document[name]]
if not found:
    raise SystemExit("no shadowsocks, vless_reality, vless_xhttp or vmess section")
print(" ".join(f"{name}:{count}" for name, count in found))
PY
}

credential_ok() {
  # The exported line is host:port:user:pass, so ':' and whitespace are fatal.
  case "$1" in
    ""|*:*|*[[:space:]]*) return 1 ;;
  esac
  return 0
}

ask_label() {
  if [ -n "$2" ]; then
    printf '   %s [%s]: ' "$1" "$2"
  else
    printf '   %s: ' "$1"
  fi
  REPLY=""
  IFS= read -r REPLY || true
  [ -n "$REPLY" ] || REPLY="$2"
}

ask_secret() {
  printf '   %s: ' "$1"
  REPLY=""
  IFS= read -rs REPLY || true
  printf '\n'
}

read_password() {
  if [ -f "$ENV_FILE" ]; then
    sed -n 's/^RELAYD_PASSWORD=//p' "$ENV_FILE" | sed -n '1p'
  fi
}

find_binary() {
  local name="$1" candidate
  for candidate in "$ROOT/bin/$name" "$ROOT/tui/bin/$name" "$ROOT/front/bin/$name"; do
    if [ -f "$candidate" ]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  return 1
}

verify_checksum() {
  local file="$1" name expected actual
  name="$(basename "$file")"
  expected=""
  if [ -f "$ROOT/SHA256SUMS" ]; then
    expected="$(awk -v n="$name" '$2 == n || $2 ~ "/" n "$" {print $1; exit}' "$ROOT/SHA256SUMS")"
  elif [ "$name" = "relayd-tui" ] && [ -f "$ROOT/deploy/tui.sha256" ]; then
    expected="$(cut -d' ' -f1 "$ROOT/deploy/tui.sha256" | head -1)"
  fi
  if [ -n "$expected" ]; then
    actual="$(sha256sum "$file" | cut -d' ' -f1)"
    [ "$expected" = "$actual" ] || die "$file does not match its SHA-256 checksum; re-download it"
  fi
}

install_rust_binaries() {
  local src
  if src="$(find_binary relayd-tui)"; then
    verify_checksum "$src"
    install -m 0755 "$src" /usr/local/bin/relayd-tui
    if /usr/local/bin/relayd-tui --version >/dev/null 2>&1; then
      note "installed /usr/local/bin/relayd-tui ($(/usr/local/bin/relayd-tui --version))"
    else
      rm -f /usr/local/bin/relayd-tui
      note "relayd-tui does not run here; \`relayctl --plain\` is the menu"
    fi
  else
    note "no relayd-tui binary in this upload; \`relayctl --plain\` is the menu"
  fi

  if src="$(find_binary relayd-front)"; then
    verify_checksum "$src"
    install -m 0755 "$src" /usr/local/bin/relayd-front
    if /usr/local/bin/relayd-front --version >/dev/null 2>&1; then
      note "installed /usr/local/bin/relayd-front ($(/usr/local/bin/relayd-front --version))"
    else
      rm -f /usr/local/bin/relayd-front
      note "relayd-front does not run here; falling back to Python front"
    fi
  else
    note "no relayd-front binary in this upload; using Python front"
  fi
}

deploy_release() {
  local ver stamp release_dir
  ver="$(cat "$ROOT/deploy/tui.version" 2>/dev/null || echo '0.2.0')"
  stamp="$(date -u +%Y%m%d%H%M%S)"
  release_dir="$PREFIX/releases/${ver}-${stamp}"
  install -d -m 0755 "$PREFIX/releases" "$release_dir"
  cp -a "$ROOT/src" "$release_dir/"
  cp -a "$ROOT/scripts" "$release_dir/"
  ln -sfn "$release_dir" "$PREFIX/current"

  cat > /usr/local/bin/relayctl <<WRAPPER
#!/bin/sh
RELAYD_SOCKET=$SOCKET PYTHONPATH=$PREFIX/current/src exec $PYTHON -m relayctl "\$@"
WRAPPER
  chmod 0755 /usr/local/bin/relayctl

  # Keep the 3 most recent releases for instant rollback.
  ls -1dt "$PREFIX/releases"/* 2>/dev/null | tail -n +4 | xargs -r rm -rf || true
  note "deployed release $release_dir -> $PREFIX/current"
}

ensure_service_user() {
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    note "created unprivileged user $SERVICE_USER"
  fi
  install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$CONF"
  install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" /run/relayd
  chown -R "$SERVICE_USER:$SERVICE_USER" "$CONF"
}

wait_for_daemon() {
  for _ in $(seq 1 40); do
    [ -S "$SOCKET" ] && break
    sleep 0.25
  done
  [ -S "$SOCKET" ] || return 1
  relayctl status >/dev/null 2>&1
}

# --------------------------------------------------------------------------- #
# Step 0 - preflight
# --------------------------------------------------------------------------- #

say "relayd installer$([ "$UPGRADE" = 1 ] && echo ' (upgrade mode)')"
BLOCKERS=0

if [ "$(id -u)" = 0 ]; then
  note "root: yes (daemon runs unprivileged as $SERVICE_USER)"
else
  note "root: no"
  [ "$CHECK" = 0 ] && die "run as root (sudo -i, then rerun)"
  BLOCKERS=$((BLOCKERS + 1))
fi

PY_OK=0
if have python3; then
  PY_OK=1
  note "python3: $(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
elif [ "$CHECK" = 0 ]; then
  note "python3: will be installed"
else
  note "python3: missing (the installer adds it)"
fi

if [ "$NO_BOOTSTRAP" = 0 ]; then
  if [ ! -f "$NODES" ]; then
    die "inventory not found: $NODES
   Put the merged file there, or pass --nodes FILE.
   Build it on the machine that has the raw lists:
     python3 scripts/merge_seeds.py --ss ss_embedded.json --panel panel.json --out seeds/inventory.json"
  fi
  if [ "$PY_OK" = 1 ]; then
    if ! SUMMARY="$(inventory_report "$NODES" 2>&1)"; then
      die "$NODES is unusable: $SUMMARY"
    fi
    note "inventory: $NODES"
    note "           $SUMMARY"
  else
    SUMMARY="(not parsed: python3 missing)"
  fi
fi

if [ "$UPGRADE" = 0 ]; then
  if [ -z "$PUBLIC_HOST" ]; then
    if PUBLIC_HOST="$(detect_public_ip)"; then
      note "public ip: $PUBLIC_HOST (detected)"
    else
      PUBLIC_HOST=""
      warn "could not detect the public IP; pass --public-host"
      [ "$CHECK" = 0 ] && die "no public host: pass --public-host <ip>"
      BLOCKERS=$((BLOCKERS + 1))
    fi
  else
    note "public ip: $PUBLIC_HOST (given)"
  fi
fi

EXISTING_USER=""
if [ -f "$ENV_FILE" ]; then
  EXISTING_USER="$(sed -n 's/^RELAYD_USER=//p' "$ENV_FILE" | head -1)"
fi
note "username: ${RELAYD_USER:-${EXISTING_USER:-relayd}} (${EXISTING_USER:+existing}${EXISTING_USER:-new} account)"
note "secrets:  one random secret per port"
if [ "$YES" = 0 ] && [ -t 0 ]; then
  note "             will prompt for username"
else
  note "             no prompts (not a tty or --yes)"
fi

if [ -n "$ALLOW_FROM" ]; then
  note "allow from: $ALLOW_FROM"
elif [ "$UPGRADE" = 0 ]; then
  warn "no --allow-from; the firewall rule will use a placeholder"
fi

RAM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
SWAP_MB="$(awk '/SwapTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
if [ "$SWAP_MB" -gt 0 ]; then
  note "memory: ${RAM_MB} MB RAM, ${SWAP_MB} MB swap"
elif [ "$RAM_MB" -le 900 ] && [ "$WANT_SWAP" = 1 ]; then
  note "memory: ${RAM_MB} MB RAM, no swap -> will add 1 GB"
else
  note "memory: ${RAM_MB} MB RAM, no swap"
fi

WANT_PORTS=$((11 + REALITY + 1))
last_port=$((BASE_PORT + WANT_PORTS - 1))
[ "$last_port" -le 65535 ] || die "port range ${BASE_PORT}-${last_port} is out of bounds"
if [ "$PY_OK" = 1 ] && [ "$UPGRADE" = 0 ]; then
  BUSY="$(port_report "$BASE_PORT" "$WANT_PORTS")"
  if [ -z "$BUSY" ]; then
    note "ports: ${BASE_PORT}-${last_port} free"
  else
    note "ports: ${BASE_PORT}-${last_port}, busy: $BUSY"
  fi
fi

LEGACY=0
if have systemctl && systemctl is-active --quiet keycash-forwarder 2>/dev/null; then
  LEGACY=1
fi
if [ "$LEGACY" = 1 ] && [ "$KEEP_LEGACY" = 1 ]; then
  warn "keycash-forwarder is running and --keep-legacy is set: 4001-4012 will not bind"
elif [ "$LEGACY" = 1 ]; then
  note "legacy: keycash-forwarder is running -> will be stopped and disabled"
else
  note "legacy: no keycash-forwarder running"
fi

if find_binary relayd-tui >/dev/null 2>&1; then
  note "interface: relayd-tui in this upload"
else
  note "interface: no TUI binary (relayctl --plain)"
fi
if find_binary relayd-front >/dev/null 2>&1; then
  note "front:     relayd-front (Rust tokio data plane) in this upload"
else
  note "front:     Python asyncio data plane (fallback)"
fi

if [ -n "$BINARY_SRC" ]; then
  note "engine: $BINARY_SRC (given)"
elif [ -x "$SINGBOX" ]; then
  note "engine: $SINGBOX (already installed)"
else
  note "engine: will download pinned sing-box v$SINGBOX_VERSION"
fi

if [ "$CHECK" = 1 ]; then
  echo
  if [ "$BLOCKERS" -gt 0 ]; then
    die "$BLOCKERS problem(s) above; nothing was changed"
  fi
  say "check passed: nothing was changed"
  note "run without --check to install"
  exit 0
fi

# --------------------------------------------------------------------------- #
# Atomic upgrade fast path
# --------------------------------------------------------------------------- #

if [ "$UPGRADE" = 1 ]; then
  say "upgrade"
  PREV_RELEASE="$(readlink -f "$PREFIX/current" 2>/dev/null || true)"
  ensure_service_user
  install_rust_binaries
  deploy_release
  install -m 0644 "$ROOT/deploy/relayd.service" "$UNIT"
  systemctl daemon-reload
  systemctl restart relayd
  if wait_for_daemon; then
    relayctl status | sed 's/^/   /'
    say "upgrade complete"
    exit 0
  fi
  warn "new release failed health check; rolling back"
  if [ -n "$PREV_RELEASE" ] && [ -d "$PREV_RELEASE" ]; then
    ln -sfn "$PREV_RELEASE" "$PREFIX/current"
    systemctl restart relayd || true
    note "rolled back to $PREV_RELEASE"
  fi
  journalctl -u relayd -n 20 --no-pager || true
  die "upgrade failed and rolled back"
fi

# --------------------------------------------------------------------------- #
# Step 1 - packages
# --------------------------------------------------------------------------- #

say "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 curl ca-certificates >/dev/null
PYTHON="$(command -v python3 || echo /usr/bin/python3)"
[ -x "$PYTHON" ] || die "python3 is still missing after install"
note "python3 $("$PYTHON" --version 2>&1 | awk '{print $2}')"

# --------------------------------------------------------------------------- #
# Step 2 - swap & droplet TCP tuning
# --------------------------------------------------------------------------- #

if [ "$WANT_SWAP" = 1 ]; then
  say "swap"
  RAM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
  SWAP_MB="$(awk '/SwapTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
  if [ "$SWAP_MB" -gt 0 ]; then
    note "already present (${SWAP_MB} MB); nothing to do"
  elif [ "$RAM_MB" -le 900 ]; then
    : > /swapfile
    fallocate -l 1G /swapfile 2>/dev/null \
      || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
    chmod 600 /swapfile
    mkswap -q /swapfile >/dev/null
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo 'vm.swappiness=10' > /etc/sysctl.d/99-relayd-swap.conf
    note "added 1 GB (RAM ${RAM_MB} MB)"
  else
    note "not needed (${RAM_MB} MB RAM)"
  fi
else
  say "swap"
  note "skipped (--no-swap)"
fi

say "network tuning"
cat > /etc/sysctl.d/99-relayd-net.conf <<'SYSCTL'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_tw_reuse=1
net.core.somaxconn=4096
SYSCTL
sysctl -q --system 2>/dev/null || true
note "applied BBR + fq + TCP backlog tuning"

# --------------------------------------------------------------------------- #
# Step 3 - engine (pinned sing-box) & Rust binaries
# --------------------------------------------------------------------------- #

say "engine"
if [ -n "$BINARY_SRC" ]; then
  install -m 0755 "$BINARY_SRC" "$SINGBOX"
elif [ ! -x "$SINGBOX" ]; then
  case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "no prebuilt sing-box for $(uname -m); download it and pass --binary" ;;
  esac
  TAG="v${SINGBOX_VERSION#v}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  TARBALL="sing-box-${TAG#v}-linux-${ARCH}.tar.gz"
  curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/${TAG}/${TARBALL}" \
    -o "$TMP/$TARBALL" || die "could not download sing-box $TAG"
  if [ -n "$SINGBOX_SHA256" ]; then
    actual="$(sha256sum "$TMP/$TARBALL" | cut -d' ' -f1)"
    [ "$actual" = "$SINGBOX_SHA256" ] || die "sing-box tarball SHA-256 mismatch"
  fi
  tar xzf "$TMP/$TARBALL" -C "$TMP"
  "$TMP"/sing-box-*/sing-box version >/dev/null || die "downloaded sing-box failed smoke check"
  install -m 0755 "$TMP"/sing-box-*/sing-box "$SINGBOX"
  rm -rf "$TMP"
  trap - EXIT
fi
note "$("$SINGBOX" version | sed -n '1p')"

say "interface & front"
install_rust_binaries

# --------------------------------------------------------------------------- #
# Step 4 - code, unprivileged user & command
# --------------------------------------------------------------------------- #

say "code"
ensure_service_user
deploy_release
note "installed /usr/local/bin/relayctl"

# --------------------------------------------------------------------------- #
# Step 5 - credentials
# --------------------------------------------------------------------------- #

say "credentials"
SAVED_PASSWORD="$(read_password || true)"
DEFAULT_USER="${RELAYD_USER:-${EXISTING_USER:-relayd}}"
USER_NAME="$DEFAULT_USER"

INTERACTIVE=0
if [ "$YES" = 0 ] && [ -t 0 ]; then INTERACTIVE=1; fi

if [ "$INTERACTIVE" = 1 ]; then
  while true; do
    ask_label "proxy username" "$DEFAULT_USER"
    if credential_ok "$REPLY"; then
      USER_NAME="$REPLY"
      break
    fi
    warn "no spaces and no ':' in the username"
  done
fi

if [ -n "${PASSWORD:-}" ] && ! credential_ok "$PASSWORD"; then
  die "--password contains a space or ':', which would corrupt every exported line"
fi

umask 077
{
  printf 'RELAYD_USER=%s\n' "$USER_NAME"
  printf 'RELAYD_BINARY=%s\n' "$SINGBOX"
  if [ -x /usr/local/bin/relayd-front ]; then
    printf 'RELAYD_FRONT_BINARY=/usr/local/bin/relayd-front\n'
  fi
  if [ -n "${PASSWORD:-}" ]; then
    printf 'RELAYD_PASSWORD=%s\n' "$PASSWORD"
  elif [ -n "$SAVED_PASSWORD" ] && [ ! -f "$CONF/credentials.json" ]; then
    printf 'RELAYD_LEGACY_PASSWORD=%s\n' "$SAVED_PASSWORD"
    printf 'RELAYD_AUTH_GRACE=%s\n' "${AUTH_GRACE:-900}"
  fi
} > "$ENV_FILE"
chown "$SERVICE_USER:$SERVICE_USER" "$ENV_FILE"
chmod 0600 "$ENV_FILE"
if [ -n "${PASSWORD:-}" ]; then
  note "wrote $ENV_FILE (user $USER_NAME, one shared secret as requested)"
elif [ -n "$SAVED_PASSWORD" ] && [ ! -f "$CONF/credentials.json" ]; then
  note "wrote $ENV_FILE (user $USER_NAME; the old shared secret is accepted for ${AUTH_GRACE:-900}s)"
else
  note "wrote $ENV_FILE (user $USER_NAME; a random secret per port)"
fi

# --------------------------------------------------------------------------- #
# Step 6 - unit and legacy ports
# --------------------------------------------------------------------------- #

say "service"
install -m 0644 "$ROOT/deploy/relayd.service" "$UNIT"
systemctl daemon-reload
systemctl enable relayd >/dev/null

if [ "$LEGACY" = 1 ] && [ "$KEEP_LEGACY" = 0 ]; then
  systemctl stop keycash-forwarder
  systemctl disable keycash-forwarder >/dev/null 2>&1 || true
  note "stopped keycash-forwarder (rollback: systemctl start keycash-forwarder)"
fi

BUSY="$(port_report "$BASE_PORT" "$WANT_PORTS")"
if [ -n "$BUSY" ]; then
  warn "still busy before start: $BUSY (those ports will fail to bind)"
fi

systemctl restart relayd
if ! wait_for_daemon; then
  journalctl -u relayd -n 15 --no-pager || true
  die "relayd did not open $SOCKET (see the journal above)"
fi
relayctl status | sed 's/^/   /'

# --------------------------------------------------------------------------- #
# Step 7 - inventory and assignment
# --------------------------------------------------------------------------- #

if [ "$NO_BOOTSTRAP" = 1 ]; then
  say "bootstrap"
  note "skipped (--no-bootstrap)"
else
  install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$SEEDS_DIR"
  install -m 0600 -o "$SERVICE_USER" -g "$SERVICE_USER" "$NODES" "$SEEDS_DIR/inventory.json"
  note "seed staged to $SEEDS_DIR/inventory.json"
  say "bootstrap"
  ARGS=(--nodes "$SEEDS_DIR/inventory.json" --reality "$REALITY")
  if [ -n "$ALLOW_FROM" ]; then
    ARGS+=(--allow-from "$ALLOW_FROM")
  fi
  ARGS+=(--public-host "$PUBLIC_HOST")
  relayctl bootstrap "${ARGS[@]}" || die "bootstrap failed; see the message above"
  if [ "$KEEP_SEED" = 0 ]; then
    rm -f "$SEEDS_DIR/inventory.json"
    note "removed staged seed file (already imported into $CONF/nodes.json)"
  fi
fi

# --------------------------------------------------------------------------- #
# Step 8 - verify
# --------------------------------------------------------------------------- #

GATE=0
if [ "$NO_BOOTSTRAP" = 0 ]; then
  say "verify (every public port, full path)"
  if relayctl test --chain; then
    note "all ports passed"
  else
    GATE=1
    warn "some ports failed the full path; run \`relayctl ports\` for details"
  fi
fi

# --------------------------------------------------------------------------- #
# Step 9 - report
# --------------------------------------------------------------------------- #

say "proxy lines"
if [ "$PRINT_LINES" = 1 ]; then
  relayctl export
else
  COUNT="$(relayctl export 2>/dev/null | wc -l | tr -d '[:space:]' || echo 0)"
  note "$COUNT proxy lines ready (run \`relayctl export\` or \`relayctl export --file /root/proxies.txt\` to retrieve)"
fi

echo
say "firewall"
relayctl firewall | sed 's/^/   /'
if [ "$APPLY_FIREWALL" = 1 ] && have ufw; then
  for ip in $ALLOW_FROM; do
    ufw allow from "$ip" to any port 4001:4100 proto tcp >/dev/null
  done
  note "applied ufw rule for: $ALLOW_FROM"
  note "add the same 4001-4100 TCP range in the cloud firewall"
elif [ -z "$ALLOW_FROM" ]; then
  note "pass --allow-from <app-egress-ip> to print a usable rule"
fi

echo
say "done"
note 'secrets:  one per port; `relayctl export` prints them, `relayctl cred list` shows age'
note "rotate:   relayctl cred rotate <port>   (old secret stays valid 15 min)"
note "backup:   relayctl backup --file /root/relayd-backup.tar.gz"
note "upgrade:  bash install.sh --upgrade"
note "ports:    relayctl ports"
note "health:   relayctl test --chain        verify: python3 $PREFIX/current/scripts/verify.py --socket $SOCKET"
note "menu:     relayctl"
if [ "$GATE" = 1 ]; then
  echo
  die "installed, but the verification gate failed; fix the ports listed above"
fi
