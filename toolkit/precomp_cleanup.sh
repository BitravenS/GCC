#!/usr/bin/env bash
# Run on your laptop shortly BEFORE the competition: removes rehearsal state so the game starts clean.
#
#   ./precomp_cleanup.sh            dry run: shows what would be removed, changes nothing
#   ./precomp_cleanup.sh --yes      do it
#   --wipe-users                    also delete web-app logins (default: keep them)
#
# Touches only: the "exploitfarm" and "tests" compose projects, the local mock board, and files in
# this toolkit dir / the xfarm config dir. Other containers and projects are never touched.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; FARM="$HERE/../exploitfarm"
YES=0; WIPE_USERS=0
for a in "$@"; do case "$a" in --yes) YES=1;; --wipe-users) WIPE_USERS=1;; -h|--help) sed -n '2,9p' "$0"; exit 0;;
  *) echo "unknown option $a" >&2; exit 2;; esac; done

run() { if [ "$YES" = 1 ]; then echo "  + $*"; "$@" || echo "    (failed, continuing)"; else echo "  would: $*"; fi; }
section() { echo; echo "== $1"; }
[ "$YES" = 1 ] || echo "DRY RUN - nothing is changed. Re-run with --yes to apply."

section "1. Rules check: nothing banned may be running (AI tools/agents/local models, rules 7.4, 8.1-8.3)"
hits=$(ps -axo pid=,comm= | awk '{p=$1; $1=""; n=split($0,a,"/"); b=tolower(a[n]); sub(/^ /,"",b)} b ~ /^(claude|ollama|lms|llama-server|codex|gemini|cursor|copilot-runtime|aider|goose)$/ {print p, b}' || true)
if [ -n "$hits" ]; then echo "  WARNING: these look like AI tools - close them yourself before the game:"; echo "$hits" | sed 's/^/    /'
else echo "  none found (also check your editor extensions and browser tabs)"; fi

section "2. Local mock board / rehearsal processes"
if pgrep -f "mock_forcad.py" >/dev/null; then run pkill -f "mock_forcad.py"; else echo "  none running"; fi
for f in .xa-webapp.pid .forcad-watch.pid; do
  if [ -f "$HERE/$f" ]; then pid=$(cat "$HERE/$f"); kill -0 "$pid" 2>/dev/null && run kill "$pid"; run rm -f "$HERE/$f"; fi
done

section "3. Farm: stop and erase all rehearsal data (database, exploits, flags, assignments)"
if command -v docker >/dev/null && docker compose -p exploitfarm ls 2>/dev/null | grep -q exploitfarm; then
  run python3 "$FARM/run.py" stop --clear
else echo "  no exploitfarm containers"; fi
if command -v docker >/dev/null && docker compose -p tests ls 2>/dev/null | grep -q tests; then
  run docker compose -p tests -f "$FARM/tests/docker-compose.test.yml" down -v
fi

section "4. Web app state in $HERE (captures database, sessions, watcher state, logs)"
for f in xa.db xa.db-wal xa.db-shm xa-sessions.json forcad-watch-state.json webapp.log watch.log; do
  [ -e "$HERE/$f" ] && run rm -f "$HERE/$f"; done
if [ "$WIPE_USERS" = 1 ]; then [ -e "$HERE/xa-users.json" ] && run rm -f "$HERE/xa-users.json"
else [ -e "$HERE/xa-users.json" ] && echo "  keeping xa-users.json (logins); --wipe-users removes it"; fi
[ -d "$HERE/caps" ] && run rm -rf "$HERE/caps"

section "5. xfarm client config (old server address and key)"
cfg=$(python3 -c 'from exploitfarm.utils.paths import get_config_dir; print(get_config_dir())' 2>/dev/null || true)
if [ -n "$cfg" ] && [ -d "$cfg" ]; then run rm -rf "$cfg"; else echo "  not found (run 'xfarm config' yourself, or delete its config dir)"; fi

section "6. Bytecode caches"
if [ "$YES" = 1 ]; then find "$HERE/.." -name __pycache__ -not -path "*/node_modules/*" -prune -exec rm -rf {} + 2>/dev/null; echo "  removed"
else echo "  would remove all __pycache__ dirs"; fi

section "7. Your code: uncommitted changes"
top=$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null || true)
if [ -n "$top" ] && [ -n "$(git -C "$top" status --porcelain)" ]; then echo "  WARNING: uncommitted changes in $top:"; git -C "$top" status --short | head -10 | sed 's/^/    /'
else echo "  clean"; fi

echo; [ "$YES" = 1 ] && echo "Done. Next: ./live_setup.sh when the competition servers are up." || echo "Dry run finished."
