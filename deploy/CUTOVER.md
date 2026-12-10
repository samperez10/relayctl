# Deploy runbook

One upload, one command. The app keeps the same host, the same port numbers and
the password the installer generates, and never learns that the process behind
them changed.

Nothing here has been run on your droplet yet. Everything that could be tested
off-droplet was: the merge, the import, the full public path over 25 ports, a
hot swap, engine restart supervision, and `install.sh --check`.

## 1. Build the inventory (on the machine that has the lists)

```sh
python3 scripts/merge_seeds.py --ss ss_embedded.json --panel panel.json \
  --out seeds/inventory.json
```

Expect a line per section, then a total. Duplicates are dropped by connection
fingerprint, so merging twice changes nothing.

## 2. Upload the folder, with the menu binary in it

The UI ships as a static binary. The repository is private, so this download is
authenticated and happens **on the repository host**, never on the droplet:

```sh
mkdir -p tui/bin
gh release download "$(cat deploy/tui.version | sed 's/^/v/')" -R samperez10/relayctl \
  -p 'relayd-tui-x86_64-unknown-linux-musl' -O tui/bin/relayd-tui
gh release download "$(cat deploy/tui.version | sed 's/^/v/')" -R samperez10/relayctl \
  -p 'tui.sha256' -O deploy/tui.sha256
```

Then upload once:

```sh
tar czf relayd.tgz relayd
scp relayd.tgz root@<host>:/root/
ssh root@<host> 'cd /root && tar xzf relayd.tgz'
```

The archive carries `seeds/inventory.json` and `tui/bin/relayd-tui`, both
gitignored on purpose: the seed holds live Shadowsocks passwords and Reality
keys. Delete the tarball once the install passes.

No binary yet? Skip this step: `install.sh` still succeeds and `relayctl
--plain` is the menu until you add it.

## 3. Check, then install

```sh
cd /root/relayd
bash install.sh --check --allow-from 35.94.50.168
```

`--check` changes nothing and prints what it found: root, python3, the section
counts in the inventory, the detected public IP, RAM and swap, whether
4001-4025 are free, and whether `keycash-forwarder` is holding them. Fix
anything it flags before continuing.

```sh
bash install.sh --allow-from 35.94.50.168
```

It asks two questions first — username (default `relayd`) and password (Enter
keeps the existing one, or generates). Over `ssh host 'bash ...'` there is no
terminal, so use `ssh -t` if you want to be asked, or pass `--yes` to skip.

What it does, in order:

1. apt: `python3`, `curl`, `ca-certificates`
2. swap, only below 900 MB of RAM and only when none exists
3. sing-box into `/usr/local/bin` (skipped when already there)
4. code into `/opt/relayd`, `/usr/local/bin/relayctl`
5. prompts for the proxy username (default `relayd`) and writes
   `/etc/relayd/relayd.env` 0600. There is no shared password: every port gets
   its own random secret the first time the daemon binds it. `--yes` skips the
   prompt. Upgrading a box that used one shared password keeps that password
   valid for `auth_grace` (900 s) while the rows are replaced.
6. unit installed, `keycash-forwarder` stopped and disabled if it holds the ports
7. daemon started, socket waited for, journal printed if it dies
8. `tui/bin/relayd-tui` verified against `deploy/tui.sha256` and installed, or a
   note that `relayctl --plain` is the menu
9. inventory copied to `/etc/relayd/seeds/inventory.json` and imported
10. 12 Shadowsocks nodes assigned 4001-4012, 13 Reality nodes 4013-4025
11. every port verified through the public path, then the lines are printed

It exits non-zero at the end if the verification gate failed, after printing the
failing ports and the lines that do work.

## 4. Firewall

The installer prints the rule. Apply it in the DigitalOcean cloud firewall (and
`ufw` if it is active):

```
TCP 4001-4100 from 35.94.50.168
```

A range rule is what makes `relayctl slot add` a purely local operation later.
`bash install.sh --apply-firewall --allow-from ...` runs the `ufw` half.

## 5. Point the app at the pool

```sh
relayctl export
```

Paste all 25 lines into Settings -> Proxies, then run Check. Every line carries a
different secret, so nothing from an older install matches. If you cannot paste
immediately, the previous shared secret (or the rotated one) stays valid for the
grace window, then stops.

Check the age of any secret, and rotate one without touching the others:

```sh
relayctl cred list
relayctl cred rotate 4013          # old secret valid 15 more minutes
relayctl export --port 4013        # the new row to paste
```

## Rollback

```sh
systemctl stop relayd
systemctl start keycash-forwarder     # only if you kept it installed
```

`install.sh` stops the forwarder but leaves the unit file in place unless it
never existed. State files in `/etc/relayd` are untouched, so a later
`systemctl start relayd` resumes the same assignments.

## Day 2

```sh
relayctl ports                       # what is where
relayctl node add vless://...        # new upstream: registered, probed, unassigned
relayctl node import links.json      # bulk, any mix of sections
relayctl slot add 4026 <node>        # new public port, hot, no restart
relayctl slot swap 4013 <node>       # move a port, hot, ~30 ms
relayctl slot rm 4026                # free a port
relayctl nodes --tier premium        # ranked inventory with scores
relayctl cred rotate 4013            # new secret for one port, hot
relayctl live                        # tunnels open right now
relayctl                              # full-screen menu (relayd-tui)
relayctl --plain                      # line menu, same operations
```

To change the inventory, rebuild `seeds/inventory.json`, re-upload, and run
`bash install.sh` again: the import is deduplicated, existing assignments are
kept, and only new nodes are probed.

## The menu

`relayctl` on a terminal hands the screen to `relayd-tui`:

```
 relayd 0.2.0 by xnote12 · 25 ports · 112 nodes · engine up · 3 tunnels

 relayd › ports                          every public port, its upstream and its health
  PORT  NODE                    EXIT             LAT     TIER       STATE     PATH   SESS
  ──────────────────────────────────────────────────────────────────────────────────────
▸ 4001  ss-amsterdam-ii         108.181.59.57    268ms   ss         ● up      pass   1
  4013  vl-139-99-202-40        139.99.202.40    196ms   premium    ● up      pass   2

  ss-amsterdam-ii · ss
  exit 108.181.59.57 · path pass 968ms · engine port 4101 · 1 live
  backups  vl-85-122-114-42  vl-149-33-13-11  vl-37-27-219-241
```

Keys: `1-9`/`tab` screens, `j k ↑ ↓` move, `g G` ends, `/` filter, `ctrl-p`
palette, `a m d p` add/move/remove/pin a port, `c` full path, `r R` rotate one or
all secrets, `y` show a row in full, `ctrl-r` refresh, `q` quit. `--ascii` for
terminals without box drawing, `--no-color` for bad SSH clients.

If the binary is missing, `relayctl` falls back to the line menu; scripts should
always use the verbs.

## What restarts on its own

| Failure | Recovery |
| --- | --- |
| daemon exits or crashes | systemd restarts it after 3 s, forever |
| box reboots | `systemctl enable relayd` starts it before login |
| sing-box dies | in-daemon watchdog notices within 10 s, re-applies the config |
| one public port is occupied at start | that port logs an error, the rest serve; `ports` shows `bound:false` |
| an upstream stops answering | probes quarantine it and promote the best same-tier standby |
| a secret is rotated | new one live at once, old one valid for the grace window |
| someone guesses at a port | 407 is logged, and a source over budget stops being answered |
| a new upstream is added | one config apply, ~100 ms engine restart, front drained and retried |
| the daemon is older than this CLI | every call is refused with both versions and the restart command |
| the configuration is wrong | exit 78, which stops systemd instead of retrying for ever |

The watchdog is what takes a broken relay from "every port answers 502 until
someone notices" to "back within ten seconds". Measured by killing the engine
under traffic: 3.8 s to a 200 on the same port, new engine pid, 25 listeners
still bound, same daemon pid.

## What still needs a restart

Only a brand-new upstream does: sing-box has no config reload (`PUT /configs`
returns 204 and changes nothing — verified), so a new outbound means one config
write plus an engine restart. That costs ~100 ms to rebind all 100 inbounds and
is hidden by a 5 s front drain. Swapping between upstreams already in the config
never restarts anything.
