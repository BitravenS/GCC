#!/usr/bin/env python3
"""Watch the ForcAD board and shout when something about YOUR team changes.

    export FORCAD_URL=http://10.10.0.1
    python3 forcad_watch.py --me "Team 1"            # id, name or ip

The scoreboard JSON is not documented in specs/API.md, so this does not assume a layout: it finds
every record that mentions your team, flattens it, and reports each change of any field (score,
status, lost/stolen counters, SLA, ...) with the path, old and new value. Status-like fields that
turn non-OK and counters named lost/stolen/capture are flagged ALERT. Also prints the round.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request

ALERT_WORDS = ("lost", "stolen", "capture")
BAD_STATUS = {"down", "mumble", "corrupt", "check failed", "check_failed", "error", "102", "103", "104", "110"}


def fetch(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.load(r)


def flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def mentions(rec: dict, me: str) -> bool:
    me = me.lower()
    return any(str(v).lower() == me for k, v in rec.items()
               if k in ("id", "team_id", "name", "team", "ip", "host", "address", "short_name"))


def find_mine(doc, me: str):
    """Yield (path, record) for every dict in `doc` that identifies team `me`."""
    stack = [("", doc)]
    while stack:
        path, node = stack.pop()
        if isinstance(node, dict):
            if mentions(node, me) and len(node) > 2:
                yield path, node
                continue                      # do not also report its children
            stack += [(f"{path}.{k}" if path else k, v) for k, v in node.items()]
        elif isinstance(node, list):
            stack += [(f"{path}[{i}]", v) for i, v in enumerate(node)]


def snapshot(doc, me):
    out = {}
    for path, rec in find_mine(doc, me):
        for k, v in flatten(rec):
            out[f"{path}:{k}"] = v
    return out


def severity(key, old, new):
    leaf = key.rsplit(":", 1)[-1].lower()
    if "status" in leaf or "state" in leaf:
        return "ALERT" if str(new).lower() in BAD_STATUS else "info"
    if any(w in leaf for w in ALERT_WORDS) and isinstance(new, (int, float)) and isinstance(old, (int, float)):
        return "ALERT" if new > old else "info"
    return "info"


def diff(old, new):
    for k in sorted(set(old) | set(new)):
        if old.get(k) != new.get(k) and not k.endswith(("updated", "timestamp", "ts", "time")):
            yield severity(k, old.get(k), new.get(k)), k, old.get(k), new.get(k)


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_state(path, snap):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(snap, f)
    os.replace(tmp, path)             # atomic: a crash mid-write never leaves a corrupt file


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--me", required=True)
    ap.add_argument("--url", default=os.environ.get("FORCAD_URL", ""))
    ap.add_argument("--every", type=float, default=10)
    ap.add_argument("--bell", action="store_true", help="ring the terminal bell on ALERT")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--state", default="forcad-watch-state.json",
                    help="remembers the last scoreboard so a restart still reports what changed while it was down")
    a = ap.parse_args(argv)
    if not a.url:
        sys.exit("set FORCAD_URL or pass --url")
    base = a.url.rstrip("/")
    prev, last_round = load_state(a.state), None
    while True:
        now = time.strftime("%H:%M:%S")
        try:
            status = fetch(f"{base}/api/v1/client/status/")
            rnd = next((v for k, v in flatten(status) if k.split(".")[-1] == "round"), None)
            if rnd != last_round:
                print(f"{now}  round {rnd}", flush=True)
                last_round = rnd
            cur = snapshot(fetch(f"{base}/api/v1/client/scoreboard/"), a.me)
            if not cur and prev is None:
                print(f"{now}  WARNING: no scoreboard record mentions {a.me!r}", flush=True)
            if prev is not None:
                for sev, key, old, new in diff(prev, cur):
                    print(f"{now}  {sev:5}  {key}: {old} -> {new}" + ("\a" if a.bell and sev == "ALERT" else ""), flush=True)
            prev = cur
            save_state(a.state, cur)
        except Exception as e:
            print(f"{now}  board unreachable: {type(e).__name__}: {e}", flush=True)
        if a.once:
            return
        time.sleep(a.every)


if __name__ == "__main__":
    main()
