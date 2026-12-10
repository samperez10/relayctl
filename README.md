# relayd

Multi-port HTTP CONNECT relay in front of one sing-box engine. Public port in,
one upstream out, and the mapping changes without touching the app that uses it.

Built for a Keycash pool that needs 25 stable `host:port:user:pass` proxies, but
nothing in it mentions Keycash except two defaults (the health-check URL and the
two page markers). Any HTTP CONNECT client works.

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
| Full public path, all 25 ports | 25/25 HTTP 200 with the expected page, no challenge |
| Hot swap while traffic flows | 27-32 ms, 32 requests sampled, 0 failures, same engine pid |
| Engine memory, 109 outbounds + 100 selectors + 100 inbounds | 59.5 MB |
| Cold boot of 100 listeners | ~100 ms |
| Unit tests | 142 |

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

```sh
tar czf relayd.tgz relayd
scp relayd.tgz root@<host>:/root/
ssh root@<host> 'cd /root && tar xzf relayd.tgz && bash relayd/install.sh'
```

No flags in the common case. `install.sh` finds `seeds/inventory.json`, detects
the public IP, generates the proxy password once and keeps it on re-run, adds
swap only below 900 MB of RAM, installs the unit, stops `keycash-forwarder` if
it holds the ports, imports the inventory, assigns 12 Shadowsocks and 13 Reality
ports, verifies all 25 through the public path, and prints the lines for the app.

It asks for the proxy username (default `relayd`) and password before writing
`/etc/relayd/relayd.env`: Enter keeps the stored password, or generates one.
`--yes` skips both questions, which is what happens anyway when there is no
terminal.

`bash relayd/install.sh --check` prints exactly what it would do and changes
nothing. `--allow-from`, `--reality N`, `--no-swap`, `--keep-legacy`,
`--password`, `--no-bootstrap` and `--apply-firewall` are documented in the
script header.

## Commands

| Command | Purpose |
| --- | --- |
| `relayctl` | numbered menu over everything below |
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
| `relayctl export [--file F]` | `host:port:user:pass` lines |
| `relayctl firewall [--per-port]` | range rule for ufw + cloud firewall |
| `relayctl settings get\|set k=v` | tunables, with `restart_required` reported |
| `relayctl bootstrap --nodes F` | import the inventory, probe, assign |
| `scripts/merge_seeds.py` | one inventory from panel and ss lists |
| `scripts/verify.py` | acceptance: full path, hot swap, memory |

## Files

| Path | Mode | Written by |
| --- | --- | --- |
| `/etc/relayd/nodes.json` | 0600 | registry only, deduped by fingerprint |
| `/etc/relayd/state.json` | 0600 | daemon only, atomic replace under flock |
| `/etc/relayd/stats.json` | 0600 | daemon, flushed per probe round |
| `/etc/relayd/engine.json` | 0600 | daemon, rendered config |
| `/etc/relayd/engine.log` | 0600 | sing-box stdout/stderr |
| `/etc/relayd/seeds/inventory.json` | 0600 | `install.sh`, copied from the upload |
| `/etc/relayd/relayd.env` | 0600 | `install.sh`, from the prompt; preserved on re-run |
| `/run/relayd.sock` | 0600 | daemon, JSON lines for the CLI |

`nodes.json` is the inventory (URIs, credentials by reference); `state.json` is
the assignment table and settings; the split keeps a probe round from rewriting
every URI. None of them belong in git.

## Layout

```
src/relayd/
  nodes.py        URI parsing, fingerprints, registry, imports
  state.py        settings, slots, stats, atomic stores
  slots.py        assignment policy, scoring, promotion
  net.py          SOCKS5 dialler, minimal HTTP client
  front.py        CONNECT listener, auth, pump, per-port bind isolation
  engines/        Engine protocol and the sing-box implementation
  prober.py       liveness, exit IP, full-chain check
  service.py      ownership of inventory, engine, front, monitor
  control.py      unix-socket protocol, client and server
  __main__.py     daemon entrypoint
src/relayctl/     CLI and menu
install.sh        the installer: preflight, packages, engine, unit, gate
scripts/merge_seeds.py  one inventory from panel and ss lists
scripts/verify.py acceptance check
seeds/            inventory.json lives here (gitignored), ships in the upload
deploy/           unit, cutover, examples
tests/            142 unit tests + fakes (no network required)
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
