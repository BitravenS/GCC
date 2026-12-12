"""Access / container log line parsing (nginx & apache combined, docker --timestamps, generic)."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

NGINX = re.compile(r'^(?P<ip>[0-9a-fA-F:.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
                   r'(?P<status>\d{3}) (?P<size>\d+|-)')
ISO = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REQ = re.compile(r'"?\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+)')


def _iso(m) -> float:
    frac = (m.group(3) or "")[1:7].ljust(6, "0")      # docker logs use nanoseconds; python < 3.11 wants 3 or 6 digits
    s = f"{m.group(1)}T{m.group(2)}" + (f".{frac}" if m.group(3) else "")
    tz = m.group(4)
    dt = datetime.fromisoformat(s)
    if tz and tz != "Z":
        dt = dt.replace(tzinfo=datetime.strptime(tz.replace(":", ""), "%z").tzinfo)
    else:
        dt = dt.replace(tzinfo=timezone.utc) if tz == "Z" else dt.astimezone()  # naive = local time
    return dt.timestamp()


def parse_line(line: str):
    line = line.rstrip("\n")
    m = NGINX.match(line)
    if m:
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            ts = time.time()
        size = int(m["size"]) if m["size"].isdigit() else 0
        return {"ts": ts, "ip": m["ip"], "method": m["method"], "path": m["path"],
                "status": int(m["status"]), "size": size}
    t = ISO.search(line)
    if not t:
        return None
    ip = IP.search(line[t.end():]) or IP.search(line)
    r = REQ.search(line)
    st = re.search(r'" (\d{3}) ', line)
    try:
        ts = _iso(t)
    except ValueError:
        return None
    return {"ts": ts, "ip": ip.group() if ip else "", "method": r.group(1) if r else "",
            "path": r.group(2) if r else "", "status": int(st.group(1)) if st else 0, "size": 0}
