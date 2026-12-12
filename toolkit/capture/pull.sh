#!/usr/bin/env bash
# Laptop side: keep a local copy of the vulnbox captures (and logs) for the analyzer.
# SSH to your own vulnbox is allowed (rules 3.1/7.5); the analyzer then runs locally.
#
#   ./pull.sh user@vulnbox:/home/user/xa-captures ./caps          # loop every 10s
#   ./pull.sh user@vulnbox:/var/log/nginx ./logs --once            # one pass
# then:  python -m xa serve --watch ./caps --port 8080 --checker <checker-ip>
set -euo pipefail
SRC="${1:?remote dir, e.g. user@vulnbox:/home/user/xa-captures}"; DST="${2:?local dir}"; shift 2
ONCE=0; EVERY=10
for a in "$@"; do [ "$a" = "--once" ] && ONCE=1; done
mkdir -p "$DST"
while true; do
  rsync -az --partial -e "ssh -o ConnectTimeout=5 -o BatchMode=yes" "${SRC%/}/" "$DST/" || echo "pull failed, retrying" >&2
  [ "$ONCE" = 1 ] && exit 0
  sleep "$EVERY"
done
