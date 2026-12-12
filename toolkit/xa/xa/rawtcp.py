"""Plain-TCP (netcat style) sessions: an editable text format, an engine that replays it, and helpers.

Session format, one step per line (bytes are written with Python-style escapes):

    # comments and blank lines are ignored
    < Welcome to the vault\\n> \\x20        wait until the server has sent these bytes (empty "<" = wait for quiet)
    > 1\\n                               send these bytes (add \\n yourself where a newline is needed)
    < Enter key:
    > A\\x00\\x01B\\n

Escapes: \\n \\r \\t \\0 \\\\ \\xNN.  Everything else is literal.
"""
from __future__ import annotations

import re
import socket
import ssl
import time

from . import httpparse as hp

_ESC = {0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t", 0x5C: "\\\\"}


def escape(data: bytes) -> str:
    out = []
    for b in data:
        if b in _ESC:
            out.append(_ESC[b])
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def unescape(text: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(text):
        c = text[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        if i + 1 >= len(text):
            raise ValueError("dangling backslash")
        n = text[i + 1]
        if n == "x":
            hexs = text[i + 2:i + 4]
            if len(hexs) != 2 or any(h not in "0123456789abcdefABCDEF" for h in hexs):
                raise ValueError(f"bad \\x escape: {text[i:i + 4]!r}")
            out.append(int(hexs, 16))
            i += 4
            continue
        simple = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92}
        if n not in simple:
            raise ValueError(f"unknown escape \\{n}")
        out.append(simple[n])
        i += 2
    return bytes(out)


_DATA_LIKE = re.compile(rb"(?=[A-Za-z0-9+/=_-]*\d)[A-Za-z0-9+/=_-]{6,}|[A-Za-z0-9+/=_-]{16,}")


def stable_tail(data: bytes, size=16) -> bytes:
    """What to wait for after a server message: its prompt. The unterminated last line (b'> ', b'user: ') or a
    full last line that ends like a prompt (':' '?' '>' '$' '#'); never text that looks like data (a name,
    token, flag) because it breaks as soon as you edit what you send. b'' = just wait for the server to go quiet."""
    after = data[data.rfind(b"\n") + 1:]
    if after:
        cand = after[-size:]
    else:
        lines = data.rstrip(b"\r\n").split(b"\n")
        last = lines[-1].rstrip(b"\r")
        if not re.search(rb"[:?>$#]\s*$", last):
            return b""
        cand = last[-size:]
    return b"" if _DATA_LIKE.search(cand) else cand


def session_from_messages(messages) -> str:
    """Build a session script from captured messages ({dir, data})."""
    lines = ["# captured session. '>' sends, '<' waits for the server's text; edit freely."]
    for m in messages:
        data = bytes(m["data"])
        if m["dir"] == 0:
            lines.append(f"> {escape(data)}")
        else:
            lines.append(f"# server sent {len(data)} bytes: {escape(data[:70])}{'...' if len(data) > 70 else ''}")
            lines.append(f"< {escape(stable_tail(data))}")
    return "\n".join(lines) + "\n"


def parse_session(text: str):
    """-> list of ('send'|'expect', bytes). Raises ValueError('line N: ...')."""
    steps = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        op, rest = line[0], line[1:]
        rest = rest[1:] if rest.startswith(" ") else rest
        if op not in "<>":
            raise ValueError(f"line {n}: a step starts with '>' (send) or '<' (expect), got {line[:20]!r}")
        try:
            steps.append(("send" if op == ">" else "expect", unescape(rest)))
        except ValueError as e:
            raise ValueError(f"line {n}: {e}")
    return steps


def run_session(host, port, steps, step_timeout=5.0, total_timeout=60.0, use_tls=False,
                quiet=0.6, max_bytes=2 << 20, flag_re=hp.FLAG_RE) -> dict:
    """Execute steps over one TCP connection. Never raises on protocol trouble; reports it."""
    t0 = time.time()
    transcript, warnings, got = [], [], b""
    s = socket.create_connection((host, port), timeout=min(step_timeout, 10))
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        buf, closed = b"", False

        def pull(timeout):
            """One read, up to `timeout` seconds. Returns bytes or None on timeout."""
            nonlocal got, closed
            s.settimeout(max(0.01, timeout))
            try:
                d = s.recv(65536)
            except socket.timeout:
                return None
            except OSError:
                closed = True
                return b""
            if not d:
                closed = True
            else:
                got += d
                transcript.append({"dir": 1, "data": d})
            return d

        for i, (op, data) in enumerate(steps, 1):
            if time.time() - t0 > total_timeout or len(got) > max_bytes:
                warnings.append(f"step {i}: stopped (limit reached)")
                break
            if op == "send":
                try:
                    s.sendall(data)
                    transcript.append({"dir": 0, "data": data})
                except OSError as e:
                    warnings.append(f"step {i}: send failed ({type(e).__name__}); server closed the connection")
                    break
                continue
            deadline = time.time() + step_timeout
            if data == b"":                            # wait for quiet
                while not closed and time.time() < deadline:
                    d = pull(quiet)
                    if d is None:
                        break
                    buf += d
                continue
            while data not in buf and not closed and time.time() < deadline:
                d = pull(deadline - time.time())
                if d:
                    buf += d
            idx = buf.find(data)
            if idx >= 0:
                buf = buf[idx + len(data):]
            else:
                warnings.append(f"step {i}: never saw {escape(data)!r}"
                                + (" (connection closed)" if closed else " (timeout)"))
        end = time.time() + quiet                       # collect whatever is still coming
        while not closed and time.time() < end and len(got) < max_bytes:
            if pull(end - time.time()) is None:
                break
    finally:
        s.close()
    return {"transcript": transcript, "warnings": warnings, "elapsed": round(time.time() - t0, 3),
            "flags": list(dict.fromkeys(m.decode() for m in flag_re.findall(got))), "received": len(got)}


def gen_script(stream_doc, flag_regex=r"[A-Z0-9]{31}=") -> str:
    """Standalone python3 script replaying a captured plain-TCP stream, waiting for prompts."""
    st, msgs = stream_doc["stream"], stream_doc["messages"]
    out = [
        "#!/usr/bin/env python3",
        f'"""Replay of plain-TCP stream {st["id"]} ({st["src_ip"]} -> port {st["dst_port"]}).',
        "Usage: python3 exploit.py HOST [PORT]       prints every flag found (ExploitFarm picks them up).",
        'Each `expect()` waits for the prompt the server sent in the capture; empty = wait until quiet."""',
        "import os, re, socket, sys, time",
        f'FLAG_RE = re.compile(rb"{flag_regex}")',
        'host = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("XFARM_HOST", "127.0.0.1")',
        f'port = int(sys.argv[2]) if len(sys.argv) > 2 else {st["dst_port"]}',
        "s = socket.create_connection((host, port), timeout=10)",
        "got = b''      # everything received, for flag search",
        "buf = b''      # received and not yet matched by expect()",
        "",
        "def expect(marker=b'', timeout=5.0):",
        "    global buf, got",
        "    end = time.time() + timeout",
        "    while time.time() < end:",
        "        if marker and marker in buf:",
        "            buf = buf[buf.index(marker) + len(marker):]",
        "            return True",
        "        s.settimeout(0.6 if not marker else max(0.05, end - time.time()))",
        "        try:",
        "            d = s.recv(65536)",
        "        except socket.timeout:",
        "            if not marker:",
        "                return True",
        "            continue",
        "        if not d:",
        "            break",
        "        got += d; buf += d",
        "    return not marker",
        "",
    ]
    for m in msgs:
        data = bytes(m["data"])
        if m["dir"] == 0:
            out.append(f"s.sendall({data!r})")
        else:
            tail = stable_tail(data)
            out.append(f"expect({tail!r})   # captured {len(data)} bytes: {escape(data[:50])}")
    out += ["expect()", "s.close()", "for f in dict.fromkeys(FLAG_RE.findall(got)):", "    print(f.decode())", ""]
    return "\n".join(out)
