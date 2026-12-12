"""Turn captured streams/chains into replayable code, and replay raw bytes at a target."""
from __future__ import annotations

import json
import re
import shlex
import socket
import ssl
import time

from . import httpparse as hp

DROP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "cookie", "keep-alive",
                "proxy-connection", "transfer-encoding"}
TOKEN = re.compile(r"[A-Za-z0-9_\-\.]{8,}")


# ---------------------------------------------------------------- request splitting
def _requests_of(stream_doc):
    """[(method, target, headers, body, resp_headers, resp_body, status)] of an http stream."""
    out = []
    for e in stream_doc["exchanges"]:
        reqs = hp._parse_requests(bytes(e["req"]))
        if not reqs:
            continue
        method, target, _v, hdrs, body, _raw = reqs[0]
        resps = hp._parse_responses(bytes(e["resp"]), [method]) if e["resp"] else []
        rh, rb, st = (resps[0][2], resps[0][3], resps[0][0]) if resps else ([], b"", 0)
        out.append((method, target, hdrs, body, rh, hp.decoded_body(rh, rb), st))
    return out


def _json_leaves(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _json_leaves(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            yield from _json_leaves(v, path + (i,))
    elif isinstance(obj, (str, int)) and not isinstance(obj, bool):
        s = str(obj)
        if (isinstance(obj, str) and len(s) >= 6) or (isinstance(obj, int) and len(s) >= 4):
            yield path, s


def _expr(text: str, known: dict) -> str:
    """Python expression for `text` with known dynamic values replaced by variables."""
    if not known:
        return repr(text)
    pat = re.compile("|".join(re.escape(v) for v in sorted(known, key=len, reverse=True)))
    parts, pos = [], 0
    for m in pat.finditer(text):
        if m.start() > pos:
            parts.append(repr(text[pos:m.start()]))
        parts.append(f"str({known[m.group()]})")
        pos = m.end()
    if pos < len(text):
        parts.append(repr(text[pos:]))
    return " + ".join(parts) if parts else "''"


# ---------------------------------------------------------------- python requests
def gen_requests(streams, flag_regex=r"[A-Z0-9]{31}=") -> str:
    """One requests.Session script replaying every HTTP exchange of the given streams, in order."""
    streams = [s for s in streams if s["stream"]["kind"] == "http"]
    if not streams:
        return "# no HTTP exchanges in the selection (use the raw replay script)\n"
    first = streams[0]["stream"]
    ids = ", ".join(str(s["stream"]["id"]) for s in streams)
    lines = [
        '#!/usr/bin/env python3',
        f'"""Replay of captured streams [{ids}] from {first["src_ip"]} against port {first["dst_port"]}.',
        'Usage: python3 exploit.py HOST [PORT]      (prints every flag it finds, ready for ExploitFarm)',
        'Review the NOTE comments: values that came from an earlier response must be extracted, not hardcoded."""',
        'import re, sys',
        'import requests',
        '',
        f'FLAG_RE = re.compile(r"{flag_regex}")',
        'host = sys.argv[1] if len(sys.argv) > 1 else __import__("os").environ.get("XFARM_HOST", "127.0.0.1")',
        f'port = int(sys.argv[2]) if len(sys.argv) > 2 else {first["dst_port"]}',
        'base = f"http://{host}:{port}"',
        's = requests.Session()',
        'found = []',
        '',
        'def jget(resp, *path):',
        '    try:',
        '        v = resp.json()',
        '        for p in path:',
        '            v = v[p]',
        '        return v',
        '    except Exception:',
        '        return ""',
        '',
    ]
    known: dict[str, str] = {}          # value text -> python expression
    history: list[tuple[int, str]] = []  # (request number, decoded response text)
    n = 0
    for doc in streams:
        for (method, target, hdrs, body, rh, rbody, status) in _requests_of(doc):
            n += 1
            lines.append(f"# --- request {n}: {method} {target.split('?')[0]}   (stream {doc['stream']['id']}, "
                         f"captured status {status})")
            kw = []
            hd = {k: v for k, v in hdrs if k.lower() not in DROP_HEADERS}
            if hd:
                kw.append("headers={" + ", ".join(f"{k!r}: {_expr(v, known)}" for k, v in hd.items()) + "}")
            if body:
                try:
                    text = body.decode()
                    kw.append(f"data=({_expr(text, known)}).encode()")
                except UnicodeDecodeError:
                    kw.append(f"data={body!r}")
            lines.append(f"r{n} = s.request({method!r}, base + ({_expr(target, known)}), "
                         + ", ".join(kw + ["timeout=10, allow_redirects=False"]) + ")")
            lines.append(f"found += FLAG_RE.findall(r{n}.text)")
            # notes about tokens that came from earlier responses but could not be substituted
            req_text = target + body.decode("latin1") + " ".join(v for k, v in hdrs if k.lower() not in DROP_HEADERS)
            for rn, rtext in history:
                for tok in set(TOKEN.findall(rtext)):
                    if tok in req_text and tok not in known and (any(c.isdigit() for c in tok) or len(tok) > 14):
                        lines.append(f"# NOTE: {tok!r} also appears in the response to request {rn}: "
                                     f"extract it (regex / jget) instead of hardcoding")
            # learn dynamic values from this response
            try:
                obj = json.loads(rbody.decode())
                for path, val in _json_leaves(obj):
                    known.setdefault(val, f"jget(r{n}, " + ", ".join(repr(p) for p in path) + ")")
            except (ValueError, UnicodeDecodeError):
                pass
            history.append((n, rbody.decode("latin1")))
            lines.append("")
    lines += ["for f in dict.fromkeys(found):", "    print(f)", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- raw sockets
def gen_raw(stream_doc, flag_regex=r"[A-Z0-9]{31}=") -> str:
    """Replay script for a plain TCP stream (waits for the prompts seen in the capture)."""
    from .rawtcp import gen_script
    return gen_script(stream_doc, flag_regex)


def gen_curl(stream_doc, index=0) -> str:
    reqs = _requests_of(stream_doc)
    if not reqs:
        return "# not an HTTP stream\n"
    method, target, hdrs, body, *_ = reqs[min(index, len(reqs) - 1)]
    host = next((v for k, v in hdrs if k.lower() == "host"), "$HOST")
    parts = ["curl -sS -i", f"-X {method}"]
    for k, v in hdrs:
        if k.lower() not in ("host", "content-length", "connection"):
            parts.append("-H " + shlex.quote(f"{k}: {v}"))
    if body:
        parts.append("--data-binary " + shlex.quote(body.decode("latin1")))
    parts.append(shlex.quote(f"http://{host}{target}"))
    return " ".join(parts) + "\n"


# ---------------------------------------------------------------- replay
def fix_content_length(data: bytes) -> bytes:
    """After hand-editing a request: normalise line endings and correct Content-Length."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = data.partition(b"\n\n")
        if not sep:
            return data
        head = head.replace(b"\n", b"\r\n")
        sep = b"\r\n\r\n"
    if not hp.looks_like_http_request(head):
        return data
    lines = [ln for ln in head.split(b"\r\n") if not ln.lower().startswith(b"content-length:")]
    if body or any(ln.lower().startswith((b"content-type:",)) for ln in lines) or lines[0].startswith(b"POST"):
        lines.append(b"Content-Length: " + str(len(body)).encode())
    return b"\r\n".join(lines) + sep + body


def replay(host: str, port: int, data: bytes, timeout=5.0, use_tls=False, max_bytes=1 << 20,
           fix_cl=False, idle=0.7) -> dict:
    """Send `data` over a fresh TCP connection and collect the answer."""
    if fix_cl:
        data = fix_content_length(data)
    t0 = time.time()
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        s.sendall(data)
        buf = b""
        s.settimeout(idle)
        deadline = t0 + timeout
        while len(buf) < max_bytes and time.time() < deadline:
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            buf += d
    finally:
        s.close()
    return {"sent": len(data), "response": buf, "elapsed": round(time.time() - t0, 3),
            "flags": hp.find_flags(buf)}
