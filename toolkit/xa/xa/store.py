"""SQLite store: ingest pcaps and logs, tag streams, build chains, answer UI queries."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import threading
import time

from . import httpparse as hp
from .pcap import streams_from_pcap

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures(path TEXT PRIMARY KEY, size INTEGER, mtime REAL, ingested REAL, n_streams INTEGER);
CREATE TABLE IF NOT EXISTS streams(
  id INTEGER PRIMARY KEY, capture TEXT, start REAL, end REAL,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
  kind TEXT, n_msgs INTEGER, bytes_c INTEGER, bytes_s INTEGER, summary TEXT, status INTEGER,
  sig TEXT, flags TEXT, flag_count INTEGER, src_tag TEXT, chain_id INTEGER, truncated INTEGER DEFAULT 0, n_exch INTEGER);
CREATE INDEX IF NOT EXISTS ix_streams_start ON streams(start);
CREATE INDEX IF NOT EXISTS ix_streams_src ON streams(src_ip);
CREATE INDEX IF NOT EXISTS ix_streams_port ON streams(dst_port);
CREATE INDEX IF NOT EXISTS ix_streams_sig ON streams(sig);
CREATE INDEX IF NOT EXISTS ix_streams_chain ON streams(chain_id);
CREATE INDEX IF NOT EXISTS ix_streams_cap ON streams(capture);
CREATE TABLE IF NOT EXISTS messages(stream_id INTEGER, idx INTEGER, dir INTEGER, ts REAL, data BLOB);
CREATE INDEX IF NOT EXISTS ix_messages ON messages(stream_id, idx);
CREATE TABLE IF NOT EXISTS exchanges(
  stream_id INTEGER, idx INTEGER, method TEXT, target TEXT, status INTEGER, sig TEXT, ts REAL,
  req BLOB, resp BLOB);
CREATE INDEX IF NOT EXISTS ix_exch ON exchanges(stream_id, idx);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY, ts REAL, service TEXT, src_ip TEXT, method TEXT, path TEXT, status INTEGER,
  size INTEGER, line TEXT, source TEXT);
CREATE INDEX IF NOT EXISTS ix_logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS ix_logs_ip ON logs(src_ip);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS tracker(
  id INTEGER PRIMARY KEY, service TEXT, title TEXT, kind TEXT, status TEXT, owner TEXT, notes TEXT,
  created REAL, updated REAL, updated_by TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, user TEXT, action TEXT, detail TEXT);
"""
MAX_STREAM_BYTES = 2 << 20     # keep at most 2 MiB of payload per stream
SORTABLE = {"start", "src_ip", "dst_port", "kind", "bytes_c", "bytes_s", "flag_count", "status", "sig",
            "n_msgs", "id", "summary", "src_tag", "n_exch"}
DEFAULTS = {"checker": [], "own": [], "flag_regex": r"[A-Z0-9]{31}=", "chain_gap": 30.0, "links": []}
TRACKER_KINDS = ("vuln", "patch", "exploit", "note")
TRACKER_STATUS = ("todo", "in-progress", "done", "blocked")


def _raw_summary(messages, parts=3, width=48) -> str:
    """Opening of a plain-TCP conversation, both sides: 'S: == Vault == ⏎ 1) login | C: 1⏎ | S: user:'."""
    out = []
    for m in messages[:parts]:
        text = "".join("⏎" if c == 10 else "·" if not (32 <= c < 127) else chr(c) for c in m.data[:width])
        out.append(f"{'C' if m.direction == 0 else 'S'}: {text.strip()}")
    return " │ ".join(out) + (" …" if len(messages) > parts else "")


class Store:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.execute("PRAGMA journal_mode=WAL") if path != ":memory:" else None

    # ---------------------------------------------------------- settings
    def get(self, key):
        with self.lock:
            r = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(r["value"]) if r else DEFAULTS[key]

    def set(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, json.dumps(value)))
            self.db.commit()
        if key in ("checker", "own"):
            self.retag()

    def _tag(self, ip: str) -> str:
        for key, tag in (("checker", "checker"), ("own", "own")):
            for net in self.get(key):
                try:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False):
                        return tag
                except ValueError:
                    continue
        return "other"

    def retag(self):
        with self.lock:
            ips = [r[0] for r in self.db.execute("SELECT DISTINCT src_ip FROM streams")]
            for ip in ips:
                self.db.execute("UPDATE streams SET src_tag=? WHERE src_ip=?", (self._tag(ip), ip))
            self.db.commit()

    # ---------------------------------------------------------- ingest
    def ingest_pcap(self, path, service_ports=None, force=False) -> int:
        st = os.stat(path)
        with self.lock:
            row = self.db.execute("SELECT size FROM captures WHERE path=?", (path,)).fetchone()
            if row and row["size"] == st.st_size and not force:
                return 0
        streams = streams_from_pcap(path, service_ports)
        regex = re.compile(self.get("flag_regex").encode())
        gap = self.get("chain_gap")
        touched = set()
        with self.lock:
            self._drop_capture(path)
            for s in streams:
                self._insert_stream(path, s, regex)
                touched.add((s.client[0], s.server[1]))
            self.db.execute("INSERT OR REPLACE INTO captures VALUES(?,?,?,?,?)",
                            (path, st.st_size, st.st_mtime, time.time(), len(streams)))
            for src, port in touched:
                self._rebuild_chains(src, port, gap)
            self.db.commit()
        return len(streams)

    def _drop_capture(self, path):
        ids = [r[0] for r in self.db.execute("SELECT id FROM streams WHERE capture=?", (path,))]
        for i in range(0, len(ids), 500):
            chunk = ",".join("?" * len(ids[i:i + 500]))
            for t in ("messages", "exchanges"):
                self.db.execute(f"DELETE FROM {t} WHERE stream_id IN ({chunk})", ids[i:i + 500])
        self.db.execute("DELETE FROM streams WHERE capture=?", (path,))

    def _insert_stream(self, path, s, regex):
        c = b"".join(m.data for m in s.messages if m.direction == 0)
        sv = b"".join(m.data for m in s.messages if m.direction == 1)
        exchanges = hp.parse_exchanges(s)
        flags = sorted({f.decode() for f in regex.findall(sv)})
        if exchanges:
            kind, first = "http", exchanges[0]
            summary = f"{first.method} {first.target}" + (f"  (+{len(exchanges) - 1} more)" if len(exchanges) > 1 else "")
            sig = " | ".join(dict.fromkeys(hp.http_signature(e) for e in exchanges))[:300]
            status = exchanges[-1].status or None
        else:
            kind = "raw"
            summary = _raw_summary(s.messages)
            first = s.messages[0]
            sig, status = hp.raw_signature(first.data, first.direction), None
        total, trunc = 0, 0
        cur = self.db.execute(
            "INSERT INTO streams(capture,start,end,src_ip,src_port,dst_ip,dst_port,kind,n_msgs,bytes_c,bytes_s,"
            "summary,status,sig,flags,flag_count,src_tag,truncated,n_exch) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (path, s.start, s.end, s.client[0], s.client[1], s.server[0], s.server[1], kind, len(s.messages),
             len(c), len(sv), summary, status, sig, json.dumps(flags), len(flags), self._tag(s.client[0]), 0,
             len(exchanges)))
        sid = cur.lastrowid
        for i, m in enumerate(s.messages):
            data = m.data
            if total + len(data) > MAX_STREAM_BYTES:
                data, trunc = data[:max(0, MAX_STREAM_BYTES - total)], 1
            total += len(data)
            self.db.execute("INSERT INTO messages VALUES(?,?,?,?,?)", (sid, i, m.direction, m.ts, data))
        for i, e in enumerate(exchanges):
            self.db.execute("INSERT INTO exchanges VALUES(?,?,?,?,?,?,?,?,?)",
                            (sid, i, e.method, e.target, e.status, hp.http_signature(e), e.req_ts,
                             e.req_raw[:MAX_STREAM_BYTES], e.resp_raw[:MAX_STREAM_BYTES]))
        if trunc:
            self.db.execute("UPDATE streams SET truncated=1 WHERE id=?", (sid,))
        return sid

    def _rebuild_chains(self, src, port, gap):
        rows = self.db.execute("SELECT id,start FROM streams WHERE src_ip=? AND dst_port=? ORDER BY start",
                               (src, port)).fetchall()
        chain, last = None, None
        for r in rows:
            if chain is None or r["start"] - last > gap:
                chain = r["id"]
            last = r["start"]
            self.db.execute("UPDATE streams SET chain_id=? WHERE id=?", (chain, r["id"]))

    def ingest_logs(self, lines, service="", source="") -> int:
        from .logparse import parse_line
        n = 0
        with self.lock:
            for ln in lines:
                rec = parse_line(ln)
                if rec is None:
                    continue
                self.db.execute("INSERT INTO logs(ts,service,src_ip,method,path,status,size,line,source) "
                                "VALUES(?,?,?,?,?,?,?,?,?)",
                                (rec["ts"], service, rec["ip"], rec["method"], rec["path"], rec["status"],
                                 rec["size"], ln.rstrip("\n")[:2000], source))
                n += 1
            self.db.commit()
        return n

    # ---------------------------------------------------------- queries
    def _where(self, f):
        w, a = [], []
        if f.get("q"):
            like = f"%{f['q']}%"
            w.append("(summary LIKE ? OR sig LIKE ? OR src_ip LIKE ? OR flags LIKE ?)")
            a += [like] * 4
        if f.get("body"):   # raw payload search, either direction (slower: scans message blobs)
            w.append("EXISTS(SELECT 1 FROM messages m WHERE m.stream_id=streams.id AND instr(m.data, ?)>0)")
            a.append(f["body"].encode())
        for col in ("src_ip", "dst_port", "kind", "src_tag", "status", "chain_id", "sig"):
            if f.get(col) not in (None, ""):
                w.append(f"{col}=?")
                a.append(f[col])
        if f.get("leak") == "1":
            w.append("flag_count>0 AND src_tag!='checker'")
        if f.get("hide_checker") == "1":
            w.append("src_tag!='checker'")
        if f.get("since"):
            w.append("start>=?"); a.append(float(f["since"]))
        if f.get("until"):
            w.append("start<=?"); a.append(float(f["until"]))
        return (" WHERE " + " AND ".join(w)) if w else "", a

    def streams(self, f, sort="start", desc=True, limit=200, offset=0):
        sort = sort if sort in SORTABLE else "start"
        where, a = self._where(f)
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM streams{where}", a).fetchone()[0]
            rows = self.db.execute(
                f"SELECT * FROM streams{where} ORDER BY {sort} {'DESC' if desc else 'ASC'}, id DESC LIMIT ? OFFSET ?",
                a + [limit, offset]).fetchall()
        return total, [dict(r) for r in rows]

    def stream(self, sid):
        with self.lock:
            s = self.db.execute("SELECT * FROM streams WHERE id=?", (sid,)).fetchone()
            if not s:
                return None
            msgs = self.db.execute("SELECT idx,dir,ts,data FROM messages WHERE stream_id=? ORDER BY idx", (sid,)).fetchall()
            ex = self.db.execute("SELECT * FROM exchanges WHERE stream_id=? ORDER BY idx", (sid,)).fetchall()
            logs = self.db.execute("SELECT * FROM logs WHERE src_ip=? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 50",
                                   (s["src_ip"], s["start"] - 5, s["end"] + 5)).fetchall()
        return {"stream": dict(s), "messages": [dict(m) for m in msgs], "exchanges": [dict(e) for e in ex],
                "logs": [dict(l) for l in logs]}

    def chain(self, chain_id):
        with self.lock:
            rows = self.db.execute("SELECT id FROM streams WHERE chain_id=? ORDER BY start", (chain_id,)).fetchall()
        return [self.stream(r["id"]) for r in rows]

    def sigs(self, hide_checker=True):
        w = "WHERE src_tag!='checker'" if hide_checker else ""
        with self.lock:
            rows = self.db.execute(
                f"SELECT sig, dst_port, COUNT(*) n, COUNT(DISTINCT src_ip) sources, SUM(flag_count>0) leaks, "
                f"MIN(start) first, MAX(start) last, MIN(id) example FROM streams {w} "
                f"GROUP BY sig, dst_port ORDER BY leaks DESC, n DESC LIMIT 500").fetchall()
        return [dict(r) for r in rows]

    def chains(self, limit=200, leak_only=False):
        having = "HAVING SUM(flag_count)>0" if leak_only else ""
        with self.lock:
            rows = self.db.execute(
                f"SELECT chain_id, src_ip, dst_port, COUNT(*) n, SUM(flag_count) flags, MIN(start) start, MAX(end) end, "
                f"GROUP_CONCAT(DISTINCT kind) kinds FROM streams WHERE src_tag!='checker' GROUP BY chain_id {having} "
                f"ORDER BY flags DESC, start DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self):
        with self.lock:
            q = lambda sql, *a: [dict(r) for r in self.db.execute(sql, a).fetchall()]
            totals = q("SELECT COUNT(*) streams, SUM(flag_count>0 AND src_tag!='checker') leaks, "
                       "COUNT(DISTINCT src_ip) sources, MIN(start) first, MAX(start) last FROM streams")[0]
            per_min = q("SELECT CAST(start/60 AS INTEGER)*60 t, COUNT(*) n, SUM(flag_count>0 AND src_tag!='checker') leaks "
                        "FROM streams GROUP BY t ORDER BY t DESC LIMIT 120")
            top_src = q("SELECT src_ip, src_tag, COUNT(*) n, SUM(flag_count>0) leaks FROM streams "
                        "GROUP BY src_ip ORDER BY leaks DESC, n DESC LIMIT 25")
            ports = q("SELECT dst_port, COUNT(*) n, SUM(flag_count>0 AND src_tag!='checker') leaks FROM streams "
                      "GROUP BY dst_port ORDER BY n DESC LIMIT 20")
        return {"totals": totals, "per_minute": per_min[::-1], "top_sources": top_src, "ports": ports,
                "settings": {k: self.get(k) for k in DEFAULTS}}

    def logs(self, f, limit=300, offset=0):
        w, a = [], []
        if f.get("q"):
            w.append("line LIKE ?"); a.append(f"%{f['q']}%")
        for col in ("src_ip", "service", "status"):
            if f.get(col) not in (None, ""):
                w.append(f"{col}=?"); a.append(f[col])
        where = (" WHERE " + " AND ".join(w)) if w else ""
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM logs{where}", a).fetchone()[0]
            rows = self.db.execute(f"SELECT * FROM logs{where} ORDER BY ts DESC LIMIT ? OFFSET ?",
                                   a + [limit, offset]).fetchall()
        return total, [dict(r) for r in rows]

    # ---------------------------------------------------------- team tracker + audit
    def tracker_list(self):
        with self.lock:
            rows = self.db.execute("SELECT * FROM tracker ORDER BY CASE status WHEN 'in-progress' THEN 0 "
                                   "WHEN 'todo' THEN 1 WHEN 'blocked' THEN 2 ELSE 3 END, updated DESC").fetchall()
        return [dict(r) for r in rows]

    def tracker_save(self, item: dict, user: str) -> dict:
        kind, status = item.get("kind", "note"), item.get("status", "todo")
        if kind not in TRACKER_KINDS or status not in TRACKER_STATUS:
            raise ValueError(f"kind must be one of {TRACKER_KINDS}, status one of {TRACKER_STATUS}")
        title = str(item.get("title", "")).strip()
        if not title:
            raise ValueError("title is required")
        fields = (str(item.get("service", ""))[:60], title[:200], kind, status,
                  str(item.get("owner", ""))[:60], str(item.get("notes", ""))[:5000])
        now = time.time()
        with self.lock:
            if item.get("id"):
                cur = self.db.execute("UPDATE tracker SET service=?,title=?,kind=?,status=?,owner=?,notes=?,"
                                      "updated=?,updated_by=? WHERE id=?", fields + (now, user, int(item["id"])))
                if cur.rowcount == 0:
                    raise ValueError("no such item")
                rid = int(item["id"])
            else:
                rid = self.db.execute("INSERT INTO tracker(service,title,kind,status,owner,notes,created,updated,updated_by)"
                                      " VALUES(?,?,?,?,?,?,?,?,?)", fields + (now, now, user)).lastrowid
            self.db.commit()
            return dict(self.db.execute("SELECT * FROM tracker WHERE id=?", (rid,)).fetchone())

    def tracker_delete(self, item_id: int):
        with self.lock:
            if self.db.execute("DELETE FROM tracker WHERE id=?", (int(item_id),)).rowcount == 0:
                raise ValueError("no such item")
            self.db.commit()

    def audit(self, user: str, action: str, detail: str = ""):
        with self.lock:
            self.db.execute("INSERT INTO audit(ts,user,action,detail) VALUES(?,?,?,?)",
                            (time.time(), user, action, detail[:1000]))
            self.db.commit()

    def audit_list(self, limit=300):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]
