# Runbook - GCC Dubai 2026 A/D (ForcAD, 20 teams, 60 s rounds, flags live 5 rounds)

Scoring recap: price = 79 FP at parity (2500 v 2500); falls to ~5 when you hit a drained team, rises to
~130 against a team richer than you. A 10-round outage costs ~3 % of a service's score, about one flag.
=> **patch first, attack the richest teams, spread across services, be fast in the first rounds.**

## T-1 h (before admission)
- [ ] Farm server running on the captain's laptop, password set, reachable by every teammate laptop.
- [ ] `xfarm` installed on every laptop; `scripts/forcad_auto_setup.py` dry run (`--dry-run`) against the mock board works.
- [ ] Ask the organisers (in writing, §10.6) whether tooling prepared before admission is acceptable.

## Phase 1 - familiarisation (30 min, UI only, no SSH)
- [ ] One service per person. Use it as a normal user; write down every feature, parameter and user flow.
- [ ] These flows become your health checks (`vbox.py add ... --health "curl ..."`) and the checker's view of "OK".
- [ ] Captain: `forcad_auto_setup.py ... --include-npc`, confirm the first NPC flag is accepted and what the real
      answer text looks like (`forcad_submitter.py` RESPONSES table - adjust the wording if a flag stays `wait`).

## Phase 2 - preparation (30 min, SSH, NPC only)
1. `deploy.sh user@vulnbox`, then on the box: `vbox.py discover`, `vbox.py add` health/data options, **`vbox.py snapshot -m original`**.
2. `capture.sh -p "<ports>"` immediately. Everything the checker and the NPC do is now recorded.
3. Read the source of your service: authentication, file handling, deserialisation, SQL, templates, shell calls.
4. Patch the bugs you find: `vbox.py diff svc > fix.patch` after editing, test it, then `vbox.py patch svc fix.patch`
   (snapshot, dry run, restart, health check, automatic rollback).
   **A patch must keep every normal user flow working** - the checker fails you with MUMBLE otherwise.
5. Write the exploit for the same bug *after* it is patched on your side (opponents replay what they see in traffic).
6. Run exploits against the NPC through the farm; when it works end to end: `forcad_auto_setup.py drop-npc`.

## Scoring phase (300 rounds)
- Round 1: farm running, every finished exploit enabled. Start `watch/forcad_watch.py --me ... --bell`.
- Every ~10 rounds: open `xa` -> Chains (only leaks): each leaked-flag chain is somebody attacking you.
  "Generate script" -> run the script against your own box to confirm -> patch -> `vbox.py patch` -> re-run to confirm it fails.
  Then run the same script against other teams: it is a ready-made exploit if they have not patched.
- Keep a patch log (service, bug, time). Never leave an unreviewed `restore`/`patch` half done: check `vbox.py status`.
- Before every restart that is not a patch: is it worth ~1-3 rounds of downtime?
- If a service shows DOWN/MUMBLE/CORRUPT on the board: `vbox.py health`, then `vbox.py restore svc ~1` (previous snapshot).
  Data directories are never restored unless `--with-data` (the checker's old flags live there).

## Do not
- attack from the vulnbox, a VPS, or through a VPN other than the organisers' (§3.6-3.7, §8.3)
- run iptables/nft/netplan changes, install an inbound proxy or WAF, block by request signature (§6.2, §8.9, §8.11)
- touch rsyslog/auditd, the organisers' accounts, or screen streaming (§8.10-8.13)
- share flags/exploits/hints with other teams, use any AI tool or sign in to anything external (§7.4, §8.1-8.4)
- DoS anything, including the flag receiver (§8.5, §8.6); respect 429/Retry-After.
