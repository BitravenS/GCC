#!/usr/bin/env bash
# Launcher for the team web app from any directory:   ./webapp.sh users add alice --role admin
#                                                      ./webapp.sh serve --host 0.0.0.0 --watch ./caps --port 8080
# The database (xa.db) and logins (xa-users.json) are created in the *current* directory.
exec env PYTHONPATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/xa${PYTHONPATH:+:$PYTHONPATH}" python3 -m xa "$@"
