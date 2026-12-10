# relayd

**by xnote12**

Multi-port HTTP CONNECT relay in front of one sing-box engine. Public port in,
one upstream out, and the mapping changes without touching the client that uses
it.

Any HTTP CONNECT client works: the only contract is `host:port:user:pass`, one
row per port, which is what proxy pools already speak. Each public port carries
its own random secret, so a leaked row is worth exactly one port.

## What it does

```
app ──HTTP CONNECT 4013──▶ front (auth) ──▶ 127.0.0.1:4101 socks
                                             └─▶ selector ──▶ active upstream
                                                          ├── standby (hot swap)
                                                          └── standby
```

- Public ports `4001-4100`, one global Basic credential, one route per port.
- Engine ports `4101-4200` on loopback: created once at boot, never regenerated
  when a port is added.
- Each engine port routes to its own selector, so moving a port to another
  upstream is one `PUT /proxies/<selector>` — no restart, no dropped listener.
- A new upstream is the only thing that costs a restart: ~100 ms to rebind all
  100 inbounds, hidden behind a 5 s drain and one dial retry.
- Health is measured the way the app experiences it: a 204 through the slot's own
  engine port every 60 s, and the full public path (credential included) every
  10 minutes. Two consecutive failures quarantine the upstream and promote the
  best same-tier standby.
- Proxies of different tiers never replace each other automatically: an SS exit
  and a Reality exit differ in ASN, which an account can notice. `--force` is
  required to cross tiers by hand.

## Measured, not assumed

On Termux against the real 109-node inventory (12 Shadowsocks + 97 Reality):

| Check | Result |
| --- | --- |
| Full public path, all 25 ports | 25/25 HTTP 204 through the whole chain |
| Per-port isolation | own secret 200, another port's secret 407, no secret 407 |
| Rotation | new secret live immediately, old one valid for the grace window |
| Hot swap while traffic flows | 27-32 ms, 32 requests sampled, 0 failures, same engine pid |
| Engine memory, 109 outbounds + 100 selectors + 100 inbounds | 59.5 MB |
| Cold boot of 100 listeners | ~100 ms |
| Unit tests | 213 Python, 35 Rust |

Two behaviours that shaped the design were verified against sing-box 1.14.8:

- `PUT /configs?force=true` answers 204 and changes nothing. There is no config
  reload, hence the fixed inbound block.
- `/proxies/<tag>/delay` returns `{"message":"An error occurred in the delay
  test"}` on Reality outbounds while a real request through the same outbound
  succeeds — so probes go through each slot's own path instead.

## Requirements

- Python 3.11+ (tested on 3.14), standard library only.
- sing-box 1.14+; `install.sh` downloads it.
- Root for the installer. The daemon itself only needs ports above 1024.

XHTTP is refused at parse time with a clear message: sing-box has no XHTTP
transport, so those links would poison the config. They are counted and skipped
on import, and can be enabled later behind a second (xray) engine.

## Quick start (any host, for testing)

```sh
python3 scripts/merge_seeds.py --ss ss_embedded.json --panel panel.json \
  --out seeds/inventory.json
```

It writes sections — `shadowsocks`, `vless_reality`, `vless_xhttp`, `vmess` — and
drops duplicates by connection fingerprint. Inputs may be a panel export, a
registry, a list of links, or a base64 subscription.

Then run it in the foreground:

```sh
PYTHONPATH=src python3 -m relayd run \
  --root /tmp/relayd --socket /tmp/relayd/relayd.sock \
  --binary /usr/local/bin/sing-box --password secret

# second shell
export PYTHONPATH=src
python3 -m relayctl --socket /tmp/relayd/relayd.sock bootstrap \
  --nodes seeds/inventory.json \
  --reality 13 --allow-from 203.0.113.9 --public-host 203.0.113.9

python3 -m relayctl --socket /tmp/relayd/relayd.sock ports
python3 -m relayctl --socket /tmp/relayd/relayd.sock test --chain
python3 scripts/verify.py --socket /tmp/relayd/relayd.sock --password secret
```

## Production

The TUI is a static binary built by CI. On the repository host, put it in the
upload — the repo is private, so this download is authenticated and the droplet
never needs a token:

```sh
gh release download v0.2.0 -R samperez10/relayctl \
  -p 'relayd-tui-x86_64-unknown-linux-musl' -O tui/bin/relayd-tui
gh release download v0.2.0 -R samperez10/relayctl -p 'tui.sha256' -O deploy/tui.sha256
```

Then upload once:

```sh
tar czf relayd.tgz relayd
scp relayd.tgz root@<host>:/root/
ssh root@<host> 'cd /root && tar xzf relayd.tgz && bash relayd/install.sh'
```

No flags in the common case. `install.sh` finds `seeds/inventory.json`, detects
the public IP, adds swap only below 900 MB of RAM, installs the engine and the
unit, stops `keycash-forwarder` if it holds the ports, imports the inventory,
assigns 12 Shadowsocks and 13 Reality ports, verifies all 25 through the public
path, and prints the lines for the app. It asks for the proxy username (default
`relayd`); every port gets its own random secret. `--yes` skips the question,
which is what happens anyway when there is no terminal.

If `tui/bin/relayd-tui` is absent or fails to run, the install still succeeds and
`relayctl --plain` is the menu.

`bash relayd/install.sh --check` prints exactly what it would do and changes
nothing. `--allow-from`, `--reality N`, `--no-swap`, `--keep-legacy`,
`--password`, `--no-bootstrap` and `--apply-firewall` are documented in the
script header.

## Commands

| Command | Purpose |
| --- | --- |
| `relayctl` | the full-screen menu (execs `relayd-tui`) |
| `relayd-tui` | the menu on its own: `--ascii`, `--no-color`, `--snapshot` |
| `relayctl status` | daemon, engine, listeners, recent swaps |
| `relayctl ports` | port, upstream, exit IP, latency, chain state, health |
| `relayctl nodes [--tier T]` | inventory with score, state, quarantine |
| `relayctl node add <uri>` | register, probe, leave unassigned |
| `relayctl node import <file>` | panel export, ss list, link file, subscription |
| `relayctl node probe [id...]` | measure through the engine |
| `relayctl node rm/enable/disable <id>` | lifecycle |
| `relayctl slot add <port> <node>` | new public port, hot when the node is loaded |
| `relayctl slot swap <port> <node> [--force]` | move a port, hot |
| `relayctl slot rm <port>` | free a port |
| `relayctl test [--chain]` | probe every port; `--chain` uses the public path |
| `relayctl export [--file F] [--port P]` | `host:port:user:pass` lines, all or one |
| `relayctl cred list` | per-port secret age; never prints a secret |
| `relayctl cred rotate <port>\|--all [--grace S]` | new secret, hot, old one valid S seconds |
| `relayctl cred set <port> --password S` | pin an explicit secret on one port |
| `relayctl live` | tunnels open right now, mapped to their port |
| `relayctl --plain` | line menu, for scrollback or a missing binary |
| `relayctl firewall [--per-port]` | range rule for ufw + cloud firewall |
| `relayctl settings get\|set k=v` | tunables, with `restart_required` reported |
| `scripts/set_version.py X.Y.Z` | write one version to daemon, TUI and `deploy/tui.version` |
| `relayctl bootstrap --nodes F` | import the inventory, probe, assign |
| `scripts/merge_seeds.py` | one inventory from panel and ss lists |
| `scripts/verify.py` | acceptance: full path, hot swap, memory |

## Files

| Path | Mode | Written by |
| --- | --- | --- |
| `/etc/relayd/nodes.json` | 0600 | registry only, deduped by fingerprint |
| `/etc/relayd/credentials.json` | 0600 | daemon; one random secret per port |
| `/etc/relayd/state.json` | 0600 | daemon only, atomic replace under flock |
| `/etc/relayd/stats.json` | 0600 | daemon, flushed per probe round |
| `/etc/relayd/engine.json` | 0600 | daemon, rendered config |
| `/etc/relayd/engine.log` | 0600 | sing-box stdout/stderr |
| `/etc/relayd/seeds/inventory.json` | 0600 | `install.sh`, copied from the upload |
| `/etc/relayd/relayd.env` | 0600 | `install.sh`, from the prompt; preserved on re-run |
| `/run/relayd.sock` | 0600 | daemon, JSON lines for the CLI and the TUI |
| `/usr/local/bin/relayd-tui` | 0755 | `install.sh`, from the upload |

`nodes.json` is the inventory (URIs, credentials by reference); `state.json` is
the assignment table and settings; the split keeps a probe round from rewriting
every URI. None of them belong in git.

## Layout

```
src/relayd/
  nodes.py        URI parsing, fingerprints, registry, imports
  state.py        settings, slots, stats, atomic stores
  credentials.py  per-port secrets, rotation, grace, legacy adoption
  slots.py        assignment policy, scoring, promotion
  net.py          SOCKS5 dialler, minimal HTTP client
  front.py        CONNECT listener, auth, pump, per-port bind isolation
  engines/        Engine protocol and the sing-box implementation
  prober.py       liveness, exit IP, full-chain check
  service.py      ownership of inventory, engine, front, monitor
  control.py      unix-socket protocol, client and server
  __main__.py     daemon entrypoint
src/relayctl/     CLI, line menu and the pure render helpers behind both
tui/              the Rust menu: theme, screens, golden frames
install.sh        the installer: preflight, packages, engine, unit, gate
scripts/merge_seeds.py  one inventory from panel and ss lists
scripts/set_version.py  one version across daemon, TUI and deploy
scripts/verify.py acceptance check
seeds/            inventory.json lives here (gitignored), ships in the upload
deploy/           unit, cutover, examples
tests/            213 Python tests; tui/ adds 35 + golden frames
```

## Design notes

- **Standard library only.** The droplet gets `python3` from apt and nothing else; the
  relay must not need a venv, a wheel, or libcrypto bindings.
- **The front knows no protocols.** It authenticates, dials the slot's SOCKS
  port and copies bytes. Shadowsocks, VLESS, VMess and Hysteria2 are all just
  engine outbounds, which is why the Python Shadowsocks layer in the app is not
  needed on the server.
- **Single writer per file.** `SlotTable` is the only thing that changes
  assignments; `StateStore` the only thing that writes `state.json`.
- **Credentials are per port.** One shared password means a single leaked line
  exposes the whole pool, and the port range is trivially enumerable. Each port
  gets its own 32-character secret, so a leak costs one port. Rotation is hot
  (a dictionary swap, no rebind) and the previous secret stays valid for a grace
  window so a running client survives while its row is replaced. A public bind
  without a secret is refused outright — there is no code path that serves an
  open relay.
- **Version handshake.** Every control reply carries the daemon's version, and
  the client refuses to act on a mismatch, naming both versions and the command
  that fixes it. A stale daemon used to answer `unknown operation 'cred.list'`,
  which read like a bug in the CLI. The header shows the daemon's version, not
  the client's, so an old process cannot look current.
- **Two front-ends, one protocol.** `relayctl` is the scriptable surface and the
  fallback; `relayd-tui` (Rust, ratatui) is what a person sees. The menu screen
  state is painted from pure functions and pinned by golden frames at 70, 100 and
  120 columns, so a layout change is reviewable as plain text instead of
  "looks fine on my terminal".
- **Bounded resources.** Global and per-port tunnel caps, 64 KiB reads, 256 KiB
  write buffers, idle timeout, and two tasks per tunnel cancelled in `finally`.
- **Failure isolation.** One bad upstream affects one port; one occupied port
  affects one listener; one failed probe never stops the daemon.
- **Persistence.** systemd starts relayd at boot and restarts it after any exit
  (`Restart=always`, `RestartSec=3`, `StartLimitIntervalSec=0`, so a cleared
  cause always recovers). Inside the daemon a watchdog checks the engine every
  10 s and re-applies the config if sing-box died, backing off to 60 s while
  restarts keep failing.

  Verified by SIGKILLing the engine under live traffic: port 4013 answered 200
  again after 3.8 s, the engine pid changed, all 25 listeners were still bound,
  and the daemon pid did not change.
