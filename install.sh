#!/usr/bin/env bash
# Install relayd from this folder. One command, no arguments needed.
#
#   tar czf relayd.tgz relayd && scp relayd.tgz root@host:/root/
#   ssh root@host 'cd /root && tar xzf relayd.tgz && bash relayd/install.sh'
#
# What it does: reads seeds/inventory.json, installs python3 + sing-box, adds
# swap on small hosts, installs the unit, frees 4001-4100 from the old
# forwarder, starts the daemon, imports the inventory, assigns a public port per
# upstream, then verifies every port through the public path.
#
# Flags exist only for exceptions:
#   --check              report what would happen, change nothing
#   --allow-from IP      source allowed by the printed firewall rule
#   --public-host IP     address in the exported proxy lines (auto-detected)
#   --reality N          Reality slots to assign (default 13)
#   --password SECRET    one shared secret for every port (weaker)
#   --nodes FILE         inventory (default seeds/inventory.json)
#   --binary FILE        use this sing-box binary instead of downloading
#   --no-swap            never add swap
#   --keep-legacy        leave keycash-forwarder running (ports will clash)
#   --no-bootstrap       install and start only
#   --apply-firewall     run the ufw rules instead of printing them
#   --yes, -y            never prompt; take the env file or generate
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/opt/relayd
CONF=/etc/relayd
UNIT=/etc/systemd/system/relayd.service
SOCKET=/run/relayd.sock
ENV_FILE="$CONF/relayd.env"
SEEDS_DIR="$CONF/seeds"
SINGBOX=/usr/local/bin/sing-box
PYTHON="${PYTHON:-$(command -v python3 || echo /usr/bin/python3)}"
BASE_PORT=4001

CHECK=0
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
    --allow-from) ALLOW_FROM="${2:-}"; shift 2 ;;
    --public-host) PUBLIC_HOST="${2:-}"; shift 2 ;;
    --reality) REALITY="${2:-13}"; shift 2 ;;
    --password) PASSWORD="${2:-}"; shift 2 ;;
    --nodes) NODES="${2:-}"; shift 2 ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --no-swap) WANT_SWAP=0; shift ;;
    --keep-legacy) KEEP_LEGACY=1; shift ;;
    --no-bootstrap) NO_BOOTSTRAP=1; shift ;;
    --apply-firewall) APPLY_FIREWALL=1; shift ;;
    --yes|-y) YES=1; shift ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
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
  # ask_label PROMPT DEFAULT -> REPLY (empty input keeps the default)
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
  # ask_secret PROMPT -> REPLY, nothing echoed
  printf '   %s: ' "$1"
  REPLY=""
  IFS= read -rs REPLY || true
  printf '\n'
}

read_password() {
  [ -f "$ENV_FILE" ] && sed -n 's/^RELAYD_PASSWORD=//p' "$ENV_FILE" | head -1
}

# --------------------------------------------------------------------------- #
# Step 0 - preflight
# --------------------------------------------------------------------------- #

say "relayd installer"
BLOCKERS=0

if [ "$(id -u)" = 0 ]; then
  note "root: yes"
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

EXISTING_USER=""
if [ -f "$ENV_FILE" ]; then
  EXISTING_USER="$(sed -n 's/^RELAYD_USER=//p' "$ENV_FILE" | head -1)"
fi
note "username: ${RELAYD_USER:-${EXISTING_USER:-relayd}} (${EXISTING_USER:+existing}${EXISTING_USER:-new} account)"
note "secrets:  one random secret per port"
if [ "$YES" = 0 ] && [ -t 0 ]; then
  note "             will prompt for username and password"
else
  note "             no prompts (not a tty or --yes)"
fi

if [ -n "$ALLOW_FROM" ]; then
  note "allow from: $ALLOW_FROM"
else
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
if [ "$PY_OK" = 1 ]; then
  BUSY="$(port_report "$BASE_PORT" "$WANT_PORTS")"
  if [ -z "$BUSY" ]; then
    note "ports: ${BASE_PORT}-${last_port} free"
  else
    note "ports: ${BASE_PORT}-${last_port}, busy: $BUSY"
  fi
else
  note "ports: ${BASE_PORT}-${last_port} not checked yet (python3 missing)"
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

if [ -f "$ROOT/tui/bin/relayd-tui" ]; then
  note "interface: relayd-tui in this upload"
else
  note "interface: no TUI binary (relayctl --plain)"
fi

if [ -n "$BINARY_SRC" ]; then
  note "engine: $BINARY_SRC (given)"
elif [ -x "$SINGBOX" ]; then
  note "engine: $SINGBOX (already installed)"
else
  note "engine: will download sing-box from GitHub"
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
# Step 2 - swap, only where it is needed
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
    sysctl -q --system 2>/dev/null || true
    note "added 1 GB (RAM ${RAM_MB} MB)"
  else
    note "not needed (${RAM_MB} MB RAM)"
  fi
else
  say "swap"
  note "skipped (--no-swap)"
fi

# --------------------------------------------------------------------------- #
# Step 3 - engine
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
  TAG="$(curl -fsSI https://github.com/SagerNet/sing-box/releases/latest \
    | sed -n 's#.*/tag/\(v[0-9.]*\).*#\1#p' | tr -d '\r')"
  [ -n "$TAG" ] || die "could not resolve the latest sing-box release; pass --binary"
  TMP="$(mktemp -d)"
  curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/${TAG}/sing-box-${TAG#v}-linux-${ARCH}.tar.gz" \
    -o "$TMP/sb.tgz" || die "could not download sing-box $TAG"
  tar xzf "$TMP/sb.tgz" -C "$TMP"
  install -m 0755 "$TMP"/sing-box-*/sing-box "$SINGBOX"
  rm -rf "$TMP"
fi
note "$("$SINGBOX" version | head -1)"

say "interface"
TUI_SRC="$ROOT/tui/bin/relayd-tui"
if [ -f "$TUI_SRC" ]; then
  expected=""
  [ -f "$ROOT/deploy/tui.sha256" ] && expected="$(cut -d' ' -f1 "$ROOT/deploy/tui.sha256" | head -1)"
  if [ -n "$expected" ]; then
    actual="$(sha256sum "$TUI_SRC" | cut -d' ' -f1)"
    [ "$expected" = "$actual" ] || die "tui/bin/relayd-tui does not match deploy/tui.sha256; re-download it"
  fi
  install -m 0755 "$TUI_SRC" /usr/local/bin/relayd-tui
  if /usr/local/bin/relayd-tui --version >/dev/null 2>&1; then
    note "installed /usr/local/bin/relayd-tui ($(/usr/local/bin/relayd-tui --version))"
  else
    rm -f /usr/local/bin/relayd-tui
    note "the TUI binary does not run here; \`relayctl --plain\` is the menu"
  fi
else
  note "no TUI binary in this upload; \`relayctl --plain\` is the menu"
fi

# --------------------------------------------------------------------------- #
# Step 4 - code and command
# --------------------------------------------------------------------------- #

say "code"
install -d -m 0755 "$PREFIX"
rm -rf "$PREFIX/src" "$PREFIX/scripts"
cp -a "$ROOT/src" "$PREFIX/"
cp -a "$ROOT/scripts" "$PREFIX/"
install -d -m 0700 "$CONF"

cat > /usr/local/bin/relayctl <<WRAPPER
#!/bin/sh
RELAYD_SOCKET=$SOCKET PYTHONPATH=$PREFIX/src exec $PYTHON -m relayctl "\$@"
WRAPPER
chmod 0755 /usr/local/bin/relayctl
note "installed /usr/local/bin/relayctl"

# --------------------------------------------------------------------------- #
# Step 5 - credentials
# --------------------------------------------------------------------------- #

say "credentials"
SAVED_PASSWORD="$(read_password)"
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
  if [ -n "${PASSWORD:-}" ]; then
    # An explicit shared secret: weaker, but someone asked for it.
    printf 'RELAYD_PASSWORD=%s\n' "$PASSWORD"
  elif [ -n "$SAVED_PASSWORD" ] && [ ! -f "$CONF/credentials.json" ]; then
    # Upgrading a box that used one shared password: keep it valid only for the
    # grace window so the running client survives while its lines are replaced.
    printf 'RELAYD_LEGACY_PASSWORD=%s\n' "$SAVED_PASSWORD"
    printf 'RELAYD_AUTH_GRACE=%s\n' "${AUTH_GRACE:-900}"
  fi
} > "$ENV_FILE"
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
for _ in $(seq 1 40); do
  [ -S "$SOCKET" ] && break
  sleep 0.25
done
if [ ! -S "$SOCKET" ]; then
  journalctl -u relayd -n 15 --no-pager || true
  die "relayd did not open $SOCKET (see the journal above)"
fi
relayctl status | sed 's/^/   /'

# --------------------------------------------------------------------------- #
# Step 7 - inventory and assignment
# --------------------------------------------------------------------------- #

install -d -m 0700 "$SEEDS_DIR"
install -m 0600 "$NODES" "$SEEDS_DIR/inventory.json"
note "seed copied to $SEEDS_DIR/inventory.json"

if [ "$NO_BOOTSTRAP" = 1 ]; then
  say "bootstrap"
  note "skipped (--no-bootstrap)"
else
  say "bootstrap"
  ARGS=(--nodes "$SEEDS_DIR/inventory.json" --reality "$REALITY")
  [ -n "$ALLOW_FROM" ] && ARGS+=(--allow-from "$ALLOW_FROM")
  ARGS+=(--public-host "$PUBLIC_HOST")
  relayctl bootstrap "${ARGS[@]}" || die "bootstrap failed; see the message above"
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
    warn "some ports failed the full path; the lines below are only partly usable"
  fi
fi

# --------------------------------------------------------------------------- #
# Step 9 - report
# --------------------------------------------------------------------------- #

say "proxy lines for the app"
relayctl export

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
note "secrets:  one per port; `relayctl export` prints them, `relayctl cred list` shows age"
note "rotate:   relayctl cred rotate <port>   (old secret stays valid 15 min)"
note "ports:    relayctl ports"
note "health:   relayctl test --chain        verify: python3 $PREFIX/scripts/verify.py --socket $SOCKET"
note "change:   relayctl slot swap <port> <node>   relayctl slot add <port> <node>"
note "menu:     relayctl"
if [ "$GATE" = 1 ]; then
  echo
  die "installed, but the verification gate failed; fix the ports listed above"
fi
