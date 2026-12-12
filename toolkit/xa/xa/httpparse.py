"""HTTP/1.x parsing of reassembled streams, plus flag/signature helpers."""
from __future__ import annotations

import gzip
import re
import zlib
from dataclasses import dataclass, field

METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ")
FLAG_RE = re.compile(rb"[A-Z0-9]{31}=")


@dataclass
class Exchange:
    method: str = ""
    target: str = ""
    version: str = ""
    req_headers: list = field(default_factory=list)
    req_body: bytes = b""
    req_raw: bytes = b""
    status: int = 0
    reason: str = ""
    resp_headers: list = field(default_factory=list)
    resp_body: bytes = b""
    resp_raw: bytes = b""
    req_ts: float = 0.0
    resp_ts: float = 0.0

    @property
    def path(self):
        return self.target.split("?", 1)[0]


def looks_like_http_request(data: bytes) -> bool:
    return data.startswith(METHODS)


def _split_head(buf: bytes):
    i = buf.find(b"\r\n\r\n")
    if i >= 0:
        return buf[:i], i + 4
    j = buf.find(b"\n\n")
    return (None, None) if j < 0 else (buf[:j], j + 2)


def _headers(lines):
    out = []
    for ln in lines:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            out.append((k.decode("latin1").strip(), v.decode("latin1").strip()))
    return out


def _chunked(buf: bytes, pos: int):
    out, p = b"", pos
    while True:
        e = buf.find(b"\n", p)
        if e < 0:
            return out, len(buf)                       # truncated
        try:
            size = int(buf[p:e].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return buf[pos:], len(buf)
        p = e + 1
        if size == 0:                                  # consume optional trailers up to the blank line
            while True:
                e2 = buf.find(b"\n", p)
                if e2 < 0:
                    return out, len(buf)
                line = buf[p:e2].strip()
                p = e2 + 1
                if not line:
                    return out, p
        if p + size > len(buf):
            return out + buf[p:], len(buf)
        out += buf[p:p + size]
        p += size
        if buf[p:p + 2] == b"\r\n":
            p += 2
        elif buf[p:p + 1] == b"\n":
            p += 1


def _body(buf: bytes, pos: int, headers, is_response=False, status=0, method=""):
    h = {k.lower(): v for k, v in headers}
    if is_response and (status in (204, 304) or 100 <= status < 200 or method == "HEAD"):
        return b"", pos
    if "chunked" in h.get("transfer-encoding", "").lower():
        return _chunked(buf, pos)
    if "content-length" in h:
        try:
            n = int(h["content-length"])
        except ValueError:
            n = 0
        return buf[pos:pos + n], min(len(buf), pos + n)
    if is_response:
        return buf[pos:], len(buf)                     # body runs until the connection closes
    return b"", pos


def _parse_requests(buf: bytes):
    items, pos = [], 0
    while pos < len(buf):
        head, hl = _split_head(buf[pos:])
        if head is None:
            break
        first, *lines = head.split(b"\r\n" if b"\r\n" in head else b"\n")
        parts = first.split(b" ")
        if len(parts) < 2 or not first.startswith(METHODS):
            break
        hdrs = _headers(lines)
        body, end = _body(buf, pos + hl, hdrs)
        items.append((parts[0].decode(), parts[1].decode("latin1"),
                      parts[2].decode() if len(parts) > 2 else "", hdrs, body, buf[pos:end]))
        pos = end
    return items


def _parse_responses(buf: bytes, methods):
    items, pos = [], 0
    while pos < len(buf):
        head, hl = _split_head(buf[pos:])
        if head is None:
            break
        first, *lines = head.split(b"\r\n" if b"\r\n" in head else b"\n")
        m = re.match(rb"HTTP/(\d\.\d) (\d{3}) ?(.*)", first)
        if not m:
            break
        status = int(m.group(2))
        hdrs = _headers(lines)
        method = methods[len(items)] if len(items) < len(methods) else ""
        body, end = _body(buf, pos + hl, hdrs, True, status, method)
        items.append((status, m.group(3).decode("latin1"), hdrs, body, buf[pos:end]))
        pos = end
    return items


def parse_exchanges(stream) -> list:
    """Pair the requests and responses of a Stream. Empty list if it is not HTTP."""
    c = b"".join(m.data for m in stream.messages if m.direction == 0)
    s = b"".join(m.data for m in stream.messages if m.direction == 1)
    if not looks_like_http_request(c):
        return []
    req_ts = [m.ts for m in stream.messages if m.direction == 0]
    resp_ts = [m.ts for m in stream.messages if m.direction == 1]
    reqs = _parse_requests(c)
    resps = _parse_responses(s, [r[0] for r in reqs])
    out = []
    for i, (method, target, ver, hdrs, body, raw) in enumerate(reqs):
        ex = Exchange(method, target, ver, hdrs, body, raw,
                      req_ts=req_ts[min(i, len(req_ts) - 1)] if req_ts else 0)
        if i < len(resps):
            st, reason, rh, rb, rraw = resps[i]
            ex.status, ex.reason, ex.resp_headers, ex.resp_body, ex.resp_raw = st, reason, rh, rb, rraw
            ex.resp_ts = resp_ts[min(i, len(resp_ts) - 1)] if resp_ts else 0
        out.append(ex)
    return out


def decoded_body(headers, body: bytes) -> bytes:
    enc = next((v.lower() for k, v in headers if k.lower() == "content-encoding"), "")
    try:
        if "gzip" in enc:
            return gzip.decompress(body)
        if "deflate" in enc:
            return zlib.decompress(body)
    except (OSError, zlib.error, EOFError):
        pass
    return body


# ---------------------------------------------------------------- flags / signatures
def find_flags(data: bytes, regex=FLAG_RE) -> list:
    return [m.group().decode() for m in regex.finditer(data)]


_NORM = [
    (re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), "{uuid}"),
    (re.compile(r"[A-Z0-9]{31}="), "{flag}"),
    (re.compile(r"[0-9a-fA-F]{16,}"), "{hex}"),
    (re.compile(r"\d+"), "{n}"),
]


def normalize(text: str) -> str:
    for rx, rep in _NORM:
        text = rx.sub(rep, text)
    return text


def http_signature(ex: Exchange) -> str:
    path, _, query = ex.target.partition("?")
    keys = sorted({q.split("=", 1)[0] for q in query.split("&") if q})
    return f"{ex.method} {normalize(path)}" + (f"?{'&'.join(keys)}" if keys else "")


def raw_signature(first_msg: bytes, direction: int = 0) -> str:
    """Shape of a plain-TCP conversation: who speaks first and with what (numbers/hex normalised)."""
    line = first_msg.split(b"\n", 1)[0][:40]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in line)
    return f"RAW {'C' if direction == 0 else 'S'}:{normalize(text)}"
