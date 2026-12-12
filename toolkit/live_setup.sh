#!/usr/bin/env bash
# One-shot setup for when the live competition servers come up (captain's laptop).
#
#   cp live.env.example live.env   # fill in once, then:
#   ./live_setup.sh                # starts farm, imports teams, starts web app + board watcher
#   ./live_setup.sh --npc          # NPC phase: also attack the NPC team (to test the pipeline)
#   ./live_setup.sh --dry-run      # show what it would do
#
# Attacks run ONLY from laptops (rules 3.6, 3.7). Nothing here touches the vulnbox or the network config.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; FARM="$HERE/../exploitfarm"
NPC=""; DRY=0
for a in "$@"; do case "$a" in --npc) NPC="--include-npc";; --dry-run) DRY=1;; -h|--help) sed -n '2,8p' "$0"; exit 0;;
  *) echo "unknown option $a" >&2; exit 2;; esac; done

ENVFILE="${LIVE_ENV:-$HERE/live.env}"
[ -f "$ENVFILE" ] || { echo "missing $ENVFILE - copy live.env.example and fill it in" >&2; exit 1; }
set -a; . "$ENVFILE"; set +a
for v in BOARD_URL TEAM_TOKEN ME FARM_PASSWORD; do [ -n "${!v:-}" ] || { echo "$v is empty in $ENVFILE" >&2; exit 1; }; done
BOARD_URL="${BOARD_URL%/}"; FARM_PORT="${FARM_PORT:-5050}"; WEB_PORT="${WEB_PORT:-8080}"
CAPS_DIR="${CAPS_DIR:-$HERE/caps}"; BOARD_HOST=$(printf '%s' "$BOARD_URL" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')
LAN_IP=$(ipconfig getifaddr en0 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo "<this-laptop-ip>")
say() { echo; echo "== $*"; }
do_() { if [ "$DRY" = 1 ]; then echo "  would: $*"; else "$@"; fi; }

say "1. Preflight"
for c in docker python3 curl; do command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 1; }; done
docker info >/dev/null 2>&1 || { echo "docker is not running" >&2; exit 1; }
if curl -fsS -m 5 "$BOARD_URL/api/v1/client/status/" >/dev/null; then echo "  board reachable: $BOARD_URL"
else echo "  board NOT reachable at $BOARD_URL - are you on the competition network/VPN?" >&2; [ "$DRY" = 1 ] || exit 1; fi

PY=python3
if ! python3 -c 'import exploitfarm, requests' 2>/dev/null; then
  PY="$HERE/.venv/bin/python"
  if [ ! -x "$PY" ] || ! "$PY" -c 'import exploitfarm' 2>/dev/null; then
    echo "  installing the xfarm client into $HERE/.venv (needs internet; do this BEFORE the game if you can)"
    do_ python3 -m venv "$HERE/.venv"; do_ "$PY" -m pip install -q "$FARM/client" requests
  fi
fi

say "2. Farm (http://localhost:$FARM_PORT)"
if curl -fsS -m 3 "http://localhost:$FARM_PORT/api/status" >/dev/null 2>&1; then echo "  already running, keeping it"
else do_ python3 "$FARM/run.py" start --port "$FARM_PORT" --password "$FARM_PASSWORD"
  if [ "$DRY" = 0 ]; then for _ in $(seq 1 60); do curl -fsS -m 3 "http://localhost:$FARM_PORT/api/status" >/dev/null 2>&1 && break; sleep 2; done
    curl -fsS -m 3 "http://localhost:$FARM_PORT/api/status" >/dev/null || { echo "farm did not come up" >&2; exit 1; }; fi; fi

say "3. Import teams and services from the board, install the submitter"
args=(--url "$BOARD_URL" --token "$TEAM_TOKEN" --me "$ME" --password "$FARM_PASSWORD" -y)
[ -n "${START_TIME:-}" ] && args+=(--start-time "$START_TIME")
[ -n "${HOST_TEMPLATE:-}" ] && args+=(--host-template "$HOST_TEMPLATE")
[ -n "$NPC" ] && args+=("$NPC")
[ "$DRY" = 1 ] && args+=(--dry-run)
if [ "$DRY" = 1 ] && ! "$PY" -c 'import exploitfarm' 2>/dev/null; then echo "  would run: forcad_auto_setup.py ${args[*]/$TEAM_TOKEN/***}"
else "$PY" "$FARM/scripts/forcad_auto_setup.py" "${args[@]}"; fi

say "4. Team web app (traffic analyzer + tracker) on port $WEB_PORT"
cd "$HERE"; mkdir -p "$CAPS_DIR"
if [ ! -f xa-users.json ] && [ "$DRY" = 0 ]; then echo "  no logins yet - create the admin:"; ./webapp.sh users add admin --role admin; fi
if [ -f .xa-webapp.pid ] && kill -0 "$(cat .xa-webapp.pid)" 2>/dev/null; then echo "  already running"
else
  deny=(--replay-deny "$BOARD_HOST")                       # never replay at the board/organisers (rule 8.6)
  ports=(); for p in ${SERVICE_PORTS:-}; do ports+=(--port "$p"); done
  if [ "$DRY" = 1 ]; then echo "  would start: webapp.sh serve --host 0.0.0.0 --web-port $WEB_PORT --watch $CAPS_DIR ${ports[*]:-} ${deny[*]}"
  else nohup ./webapp.sh serve --host 0.0.0.0 --web-port "$WEB_PORT" --watch "$CAPS_DIR" ${ports[@]+"${ports[@]}"} "${deny[@]}" \
         --link "farm=http://$LAN_IP:$FARM_PORT" --link "board=$BOARD_URL" >webapp.log 2>&1 & echo $! > .xa-webapp.pid; echo "  started (log: webapp.log)"; fi
fi

say "5. Board watcher (alerts on score/status changes of our team)"
if [ -f .forcad-watch.pid ] && kill -0 "$(cat .forcad-watch.pid)" 2>/dev/null; then echo "  already running"
elif [ "$DRY" = 1 ]; then echo "  would start: watch/forcad_watch.py --me $ME --url $BOARD_URL"
else nohup python3 watch/forcad_watch.py --me "$ME" --url "$BOARD_URL" --bell >watch.log 2>&1 & echo $! > .forcad-watch.pid; echo "  started (log: watch.log)"; fi

cat <<TXT

== Ready. Remaining manual steps
  Farm UI:    http://$LAN_IP:$FARM_PORT      (password from live.env)
  Team app:   http://$LAN_IP:$WEB_PORT       (create teammates:  ./webapp.sh users add NAME)
  Teammates:  python3 -m venv ~/xvenv && . ~/xvenv/bin/activate && pip install ./exploitfarm/client requests pwntools
              xfarm login     # address $LAN_IP, port $FARM_PORT
  Vulnbox:    ./deploy.sh user@vulnbox   then on it:  vbox.py discover <dir>; vbox.py snapshot -m original; sudo capture.sh -p "<ports>"
              (copy the captures into $CAPS_DIR with ./capture/pull.sh)
  Attack:     from each exploit folder:  xfarm start .      (laptops only, never the vulnbox)
TXT
