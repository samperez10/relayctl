# Cutover runbook

The goal: the app keeps the same host, the same 25 port numbers and the same
credential, and never notices that the process behind them changed.

Nothing here has been run on your droplet. Every command below was executed on
Termux against the real inventories, which is why the expected output is
included — compare, do not trust.

## 0. Before you start

- The app's egress IP is allowed to reach 4001-4100 already (it reaches 4001-4012
  today, so only the new range matters).
- `35.94.50.168` is the app egress. Confirm it still is.
- You have the two inventory files on the box: the Shadowsocks list and the panel
  export.

## 1. Install, without touching the old forwarder

```sh
bash deploy/setup.sh --keep-legacy --no-bootstrap
```

This installs python3, sing-box, `/opt/relayd`, `/etc/relayd/relayd.env` (mode
0600, generated password, preserved on re-run) and the unit, then starts relayd
with an empty inventory. With zero slots it binds nothing, so it cannot collide
with the old forwarder on 4001-4012.

Two details of that step:

- On a host reporting 900 MB of RAM or less with no swap, it adds a 1 GB
  swapfile and sets `vm.swappiness=10` before the engine starts. `--no-swap`
  skips it. A nominal 512 MB droplet reports ~507 MB, so it fires there and not
  on a 1 GB one (~965 MB).
- `RELAYD_PASSWORD=... bash deploy/setup.sh ...` pins the credential instead of
  generating one, and a re-run keeps whatever `/etc/relayd/relayd.env` holds.

Expected: `engine stopped (0 outbounds)`, `0 listeners`, and `relayd did not
open its socket` must **not** appear.

## 2. Import the inventories and let the probes pick the 13

The old forwarder is still serving 4001-4012, so stop it first — relayd will
bind those ports during bootstrap.

```sh
systemctl stop keycash-forwarder

export PYTHONPATH=/opt/relayd/src
python3 -m relayctl --socket /run/relayd.sock bootstrap \
  --ss    /root/ss_embedded.json \
  --source /root/1s-vpn_creeb_vless_vmess.json \
  --reality 13 \
  --allow-from 35.94.50.168 \
  --public-host <droplet-public-ip>
```

What it does, in order: parse and dedupe both files (XHTTP links are skipped
with a counted reason, not silently dropped), render and `sing-box check` the
config, start the engine, probe all 109 nodes through their own selector,
disable the ones that fail, then assign the 12 Shadowsocks exits to 4001-4012
and the 13 best premium Reality exits to 4013-4025.

Expected tail: `"ports": 25`, `"ss_available": 12`, `"reality_available": 97`.
Measured on Termux: 43 seconds.

If a port fails to bind, that port is logged and skipped; the rest keep serving.
`relayctl ports` shows `bound` per row.

## 3. Verify before the app sees it

```sh
python3 -m relayctl --socket /run/relayd.sock ports
python3 -m relayctl --socket /run/relayd.sock test --chain
python3 /opt/relayd/scripts/verify.py --socket /run/relayd.sock \
  --user keycash --password "$(sed -n 's/^RELAYD_PASSWORD=//p' /etc/relayd/relayd.env)"
```

`test --chain` goes public port -> credential -> engine -> upstream and requires
HTTP 200 with the expected page markers and no Cloudflare challenge. Every one
of the 25 must be `ok` before you touch the app. Measured on Termux: 25/25,
0.7-3.5 s each.

`verify.py` additionally hammers one port while swapping its upstream, and prints
engine memory. Measured: swap in 27-32 ms, 32 concurrent-sampled requests,
0 failures, same engine pid.

## 4. Point the app at the pool

```sh
python3 -m relayctl --socket /run/relayd.sock export
```

Compare the first twelve lines with the `proxies.txt` the app uses today. They
must be byte-identical (same host, same ports, same user, same password) if you
kept the old password; if the generated one differs, paste the new list in.

Then add the thirteen new lines. Use Settings -> Proxies -> Check.

## 5. Firewall

```sh
python3 -m relayctl --socket /run/relayd.sock firewall
```

Apply the printed `ufw` range rule and the same `4001-4100 TCP` range in the
cloud firewall, source `35.94.50.168`. A range rule is what makes `slot add`
purely local later — with per-port rules every new port needs an infra change.

## Rollback

```sh
systemctl stop relayd
systemctl start keycash-forwarder
```

The old unit and `/etc/keycash/forwarder.env` are left installed and disabled on
purpose. State files (`/etc/relayd/*.json`) are untouched, so a later
`systemctl start relayd` resumes the same 25 assignments.

## Day 2

```sh
relayctl ports                       # what is where
relayctl node add vless://...        # new upstream: registered, probed, unassigned
relayctl slot add 4026 <node>        # new public port, hot, no restart
relayctl slot swap 4013 <node>       # move a port, hot, ~30 ms
relayctl slot rm 4026                # free a port
relayctl nodes --tier premium        # ranked inventory with scores
```

`relayctl` with no arguments opens the numbered menu over the same operations.

## What restarts on its own

| Failure | Recovery |
| --- | --- |
| daemon exits or crashes | systemd restarts it after 3 s, forever |
| box reboots | `systemctl enable relayd` starts it before login |
| sing-box dies | in-daemon watchdog notices within 10 s, re-applies the config |
| one public port is occupied at start | that port logs an error, the other 24 serve; `ports` shows `bound:false` |
| an upstream stops answering | probes quarantine it and promote the best same-tier standby |
| a new upstream is added | one config apply, ~100 ms engine restart, front drained and retried |

The watchdog is what takes a broken relay from "every port answers 502 until
someone notices" to "back within ten seconds". Measured by killing the engine
under traffic: 3.8 s to a 200 on the same port, new engine pid, 25 listeners
still bound, same daemon pid.

## What still needs a restart

Only a brand-new upstream does: sing-box has no config reload (`PUT /configs`
returns 204 and changes nothing — verified), so a new outbound means one config
write plus an engine restart. That costs ~100 ms to rebind all 100 inbounds and
is hidden by a 5 s front drain; requests already tunnelled are unaffected, and
the front retries a dial once.

Swapping between upstreams that are already in the config never restarts
anything.
