# A/D toolkit: setup and usage

Everything for the GCC Dubai 2026 attack-defence CTF (ForcAD, 20 teams, 60 s rounds, flags valid 5 rounds).
Read `RUNBOOK.md` for the hour-by-hour plan; this file is how to install and drive the tools.

| Tool | Runs on | Purpose |
|---|---|---|
| `../exploitfarm` | captain's laptop (server), every laptop (`xfarm`) | runs exploits against all teams, submits flags to ForcAD |
| `webapp.sh` (`xa/`) | a laptop on the LAN | **team web app**: login, traffic analyzer, attack-chain replay, shared tracker |
| `vbox/vbox.py` | vulnbox | snapshot / diff / patch / restore per service, auto-rollback |
| `capture/capture.sh` | vulnbox | passive rolling packet capture |
| `capture/pull.sh` | laptop | copy captures/logs from the vulnbox |
| `watch/forcad_watch.py` | laptop | alerts: service down, flags lost, new round |

**Rules in one paragraph** (`specs/*.pdf`): attack only from personal laptops on the competition network (never
from the vulnbox or a VPS); capture passively; do not touch iptables/nftables/logging; no WAF/inbound proxy; no
DoS; no flag/exploit sharing with other teams; **no AI tools, agents or MCP, and nothing signed-in to external
services, from admission to the end**. Self-hosting on your own LAN (this toolkit) is allowed (§7.5).

---

## 1. Setup (once, before the game)

**Needs:** Docker + Python 3.9+ on laptops; `python3`, `patch`, `tcpdump`, `docker` on the vulnbox. The web
app, `vbox` and the capture/watch scripts use only the Python standard library.

### 1.1 Attack farm (captain's laptop)

```bash
cd exploitfarm
python3 run.py start --password 'pick-a-password'          # http://<laptop>:5050
pipx install ./client                                       # on EVERY laptop: gives the `xfarm` command
                                                            # first run asks for the farm address + password
python3 scripts/forcad_auto_setup.py \
    --url http://<BOARD> --token <TEAM_TOKEN> --me "<our team name, id or ip>" \
    --start-time <ISO time of scoring round 1, if announced> --include-npc -y
export FORCAD_URL=http://<BOARD>                            # on every laptop that runs exploits
```
The script imports teams and services, installs the ForcAD submitter (batches of 100, rate-limit aware, honours
`Retry-After`), and sets regex `[A-Z0-9]{31}=` and a flag expiry just under 5 rounds. `--include-npc` is for the
NPC phase; afterwards run `python3 scripts/forcad_auto_setup.py drop-npc`. `--dry-run` previews.
If it cannot find team addresses, pass `--host-template '10.60.{id}.1'`.
**Rehearse offline:** `python3 tests/mock_forcad.py --port 8000 --round-seconds 20` is a fake board
(team tokens `token-1`..`token-20`, flags, scoring, 429s) built from the spec.

### 1.2 Vulnbox tools

```bash
toolkit/deploy.sh user@vulnbox                 # copies vbox.py + capture.sh to ~/tools
# on the vulnbox:
python3 ~/tools/vbox.py discover /srv          # registers every docker-compose service dir
python3 ~/tools/vbox.py add notes /srv/notes --restart "docker compose up -d --build" \
        --health "curl -fsS http://127.0.0.1:8080/ >/dev/null" --data /srv/notes/data    # tune per service
python3 ~/tools/vbox.py snapshot -m original   # BACKUP EVERYTHING BEFORE TOUCHING ANYTHING
sudo ~/tools/capture.sh -p "8080 31337"        # rolling pcap of the service ports, new file every 30 s
```
`--health` commands should mimic what the checker does as a normal user (log in, create, read): a patch that
breaks them is rolled back automatically. `--data` dirs (databases, uploads) are never overwritten by restore.

### 1.3 Team web app (analyzer + tracker + login)

Run it on one laptop; teammates open it in their browser.

```bash
cd ~/ctf-work                                   # database and logins are created in the current directory
toolkit/webapp.sh users add alice --role admin  # prompts for a password (min 8 chars)
toolkit/webapp.sh users add bob                 # one per teammate (role: member)
toolkit/capture/pull.sh user@vulnbox:/home/user/xa-captures ./caps &     # keeps ./caps in sync every 10 s

openssl req -x509 -newkey rsa:2048 -nodes -keyout xa.key -out xa.crt -days 2 -subj /CN=xa   # optional HTTPS
toolkit/webapp.sh serve --host 0.0.0.0 --web-port 8088 --tls-cert xa.crt --tls-key xa.key \
    --watch ./caps --port 8080 --port 31337 \
    --checker <CHECKER_IP> --replay-deny <BOARD_IP> --replay-deny <CHECKER_IP> \
    --link farm=http://<laptop>:5050 --link board=http://<BOARD>
```
Teammates browse to `https://<laptop>:8088` (accept the self-signed certificate once) and sign in.

| Flag | Meaning |
|---|---|
| `--host 0.0.0.0` | listen on the LAN. **Refused unless at least one user exists.** Default `127.0.0.1` needs no login |
| `--watch DIR` | ingest every finished `*.pcap` in DIR continuously |
| `--port N` (repeat) | service ports (helps orient connections that started before the capture did) |
| `--checker IP/CIDR` | the checker's address (from the briefing): its traffic is tagged and hidden, and not counted as a leak |
| `--replay-deny / --replay-allow CIDR` | never / only replay to these. **Deny the board, checker and organiser hosts (rule 8.6)** |
| `--no-replay` | disable replay completely |
| `--tls-cert / --tls-key` | HTTPS (without it passwords cross the LAN in clear text) |

Roles: **admin** (everything, user management, settings, audit log) and **member** (everything else). Logins lock
for 60 s after 5 failed attempts (doubling). Scripts can use HTTP Basic: `curl -u alice:pw https://host:8088/api/stats -k`.

---

## 2. During the game

### Attack (every round, automatic)
1. Write an exploit in a folder: `xfarm init`, or copy `exploitfarm/scripts/templates/forcad_flagids`. It receives
   the victim in `$XFARM_HOST`, gets flag ids via `from forcad import flag_ids`, and **just prints the flag**.
2. `xfarm start --test <ip>` runs it once against one team; `xfarm start` attacks all teams every tick.
3. The farm web UI (`http://<laptop>:5050`) shows accepted / rejected flags and where attacks fail.

### Defend
1. `vbox.py diff notes > fix.patch` after editing the service, then `vbox.py patch notes fix.patch`
   (snapshot, dry run, restart, health check, **automatic rollback**). `vbox.py restore notes [~1|label]` goes back.
2. In the web app open **Chains → only chains with leaked flags**: each is someone stealing your flags.
   Open it, **Generate script** (python-requests or raw socket), run it against your own service to confirm,
   patch, run it again to confirm it now fails. The same script is a ready exploit for teams that have not patched.
3. `python3 watch/forcad_watch.py --me "<team>" --bell` alerts on DOWN/MUMBLE/CORRUPT and on lost flags.

### Plain TCP / netcat services
They show up as kind **raw**. The summary shows both sides, e.g. `S: == Vault == │ C: 1⏎ │ S: user:`, so servers that
speak first are readable. In a stream drawer: **Conversation** has text / escaped-bytes / hex views;
**Replay / edit** gives an editable session script:
```
< 2) get secret\n>        wait until the server has sent this prompt (empty "<" = wait until quiet)
> 1\n                     send bytes (\n \r \t \0 \\ \xNN escapes, so binary works)
< user:
> mallory\n
```
Edit what is sent, enter the target host and **run session**: you get the transcript, warnings for prompts that
never appeared, and any flags. **Generate script → raw socket** produces a standalone exploit with the same waits.

### Team tracker
**Tracker** tab: one row per vulnerability / patch / exploit with service, owner, status
(todo / in-progress / done / blocked) and notes, shared live. Use it so two people do not patch the same bug.
**Team** tab: links, password change, and (admin) users and the **audit log** (logins, failed logins, replays,
blocked replays, settings changes).

---

### 2.1 Several exploit versions per service, and the notifications panel

Push as many exploits as you like for one service (`xfarm start` from each folder). Then open **Versions** in the farm UI (`/versions`):

- Pick a service. Every team gets exactly one radio: one of the versions, or **Nobody**. One version per target is enforced by the data model, not by convention.
- "Make default" / "Use for all teams" set the rule for everyone; a per-team choice overrides it; the reset icon returns a team to the default. Bulk-apply works on ticked teams.
- With no rule at all, every version attacks every team (the old behaviour).
- Changes apply to running clients on the next tick, with no restart. This holds for standalone `xfarm start` and shared groups.
- Coloured dots show the state of each version against each team: working / broken / offline / unknown. Click a dot to read that pair's attack logs.

Logs are kept in full: failed attacks end with `[xfarm] exploit exited with code N` or `[xfarm] attack killed: timeout`, and very long output keeps its head and its tail (the traceback). On the **Attacks** page you can search the output text and filter by version.

The **bell** in the header opens the notifications panel: *All / Important / Unread*, a search box, and filters by type, team and exploit. Events: exploit stopped working for a team (3 failed attacks in a row), recovered, first flags from a team, target offline / back online, assigned exploit not attacking, assignment changed. "Important" means warning + critical. Offline targets never blame the exploit.

Tuning (backend env): `HEALTH_FAIL_THRESHOLD=3`, `HEALTH_UNREACHABLE_THRESHOLD=3`, `HEALTH_IDLE_TICKS=3`.

### 2.2 Surviving a restart

Everything resumes where it stopped; nothing needs re-entering.

| Piece | What is kept | Where |
|---|---|---|
| Farm (assignments, health, notifications, attacks, flags) | Postgres | the compose volume. `docker compose down` keeps it; **`down -v` erases it** |
| Web app logins | sessions, as hashes only | `xa-sessions.json` (mode 600) |
| Web app data, accounts | tracker, audit log, captures; users | `xa.db`, `xa-users.json` |
| Board watcher | last scoreboard, so changes made while it was down are still reported | `forcad-watch-state.json` |
| vbox | snapshots and config | `~/.vbox` |

Run the commands from the same directory each time (or pass `--db`, `--users-file`, `--sessions-file`, `--state`).

### 2.3 Game-day scripts

- **Before the start:** `./precomp_cleanup.sh` (dry run), then `./precomp_cleanup.sh --yes`. It erases rehearsal data (farm database, web-app captures and sessions, old client config), stops the mock board, and warns about running AI tools and uncommitted code. It keeps web-app logins unless you add `--wipe-users`.
- **When the servers are up:** `cp live.env.example live.env`, fill in the board URL, team token and passwords, then `./live_setup.sh` (`--npc` during the NPC phase, `--dry-run` to preview). It starts the farm, imports teams and services, installs the submitter, starts the web app (never replaying at the board) and the board watcher, and prints the remaining steps for teammates and the vulnbox.

## 3. Reference

```
webapp.sh [--db xa.db] [--users-file xa-users.json] COMMAND
   users add|list|del|passwd NAME [--role admin|member]      manage logins
   serve  [flags above]                                      run the web app
   ingest FILE_OR_DIR [--port N] [--force]                   parse pcaps without the UI
   logs FILE --service NAME                                  ingest nginx/docker logs (shown next to streams)
   gen --stream ID | --chain ID --fmt requests|raw|curl      print a replay script
vbox.py  add | discover | snapshot [NAME] [-m MSG] [--with-data] | list | diff NAME [SNAP] | patch NAME FILE [-p N]
         [--no-rollback] [--no-restart] | restore NAME [SNAP|~1|label] [--with-data] | restart | health | status
capture.sh -p "PORTS" [-i IFACE] [-d DIR] [-s SECONDS] [-k KEEP_HOURS] [--print]
```
Searching: the Streams tab filters by text, **payload bytes**, source, port, kind, leaked flags; columns sort; the
Signatures tab groups requests by shape (`GET /note/{n}?id`); Sources shows who hits you most.

## 4. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Flags stay `wait` in the farm | The receiver's wording is not in `RESPONSES` in `scripts/submitters/forcad_submitter.py`: read the status text on the flag, add the phrase |
| `setup` cannot find team addresses | `--host-template '10.60.{id}.1'` |
| Many 429 from the board | Lower `rate`/`burst` in the submitter's arguments (farm UI → Submitters) |
| Web app shows no streams | pcap not growing / wrong interface (use the external one) / pcapng file (use `tcpdump -w`) / services use TLS (not decryptable). Check `./caps` has `*.pcap` |
| Every stream is "checker" or no leaks shown | Set `--checker <ip>` correctly; leaks are flags in responses to non-checker sources |
| Teammate cannot reach the app | `--host 0.0.0.0`, same VLAN, allow the port in the laptop firewall |
| `error: listening beyond loopback requires users` | `webapp.sh users add alice --role admin` first |
| "too many attempts" at login | wait the stated seconds; an admin can `users passwd NAME` |
| Replay says "deny list" / "allow list" | working as intended; adjust `--replay-deny/--replay-allow` only if the target is a game service |
| vbox patch "does not apply cleanly" | nothing was changed; regenerate the patch from the current tree (`vbox.py diff`) |
| vbox rolled back after a patch | the health check failed: run the check by hand, fix the patch, retry |
| Duplicate / proxy-hop traffic in captures | captured on `any`/docker0; capture on the external interface |

## 5. Tests

```bash
pip install pytest requests fastapi uvicorn httpx
python -m pytest toolkit/vbox/tests toolkit/xa/tests toolkit/watch/tests        # 86 tests, also pass on Python 3.9
(cd exploitfarm && sh tests/test.sh)                                             # farm: 440 tests in Docker
python3 toolkit/xa/tests/make_demo.py /tmp/demo && toolkit/webapp.sh --db /tmp/demo/d.db ingest /tmp/demo/demo.pcap
python3 toolkit/xa/tests/vault_service.py --port 31337                            # a netcat-style service to practise on
```
Not verified against the real thing: ForcAD's exact reply texts and JSON layouts (the spec does not give them),
and `capture.sh` with a real `tcpdump` on a vulnbox: dry-run both in the NPC phase.
