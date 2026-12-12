"""Web app + JSON API (stdlib only).

Without users it only answers on loopback (Host/Origin checked). With a users file it can listen on
the LAN: every API call needs a session cookie (login page) or HTTP Basic credentials, every POST needs
the X-XA header (so a foreign web page cannot make your browser act), cookies are HttpOnly+SameSite=Strict,
logins are throttled, and replays are audited and restricted by allow/deny lists.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import codegen, rawtcp
from .auth import LoginLimiter, Sessions, UserStore

STATIC = Path(__file__).parent / "static"
COOKIE = "xa_session"
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
ADMIN_POST = {"/api/settings", "/api/users", "/api/users/delete", "/api/users/password"}
LOOPBACK = ("127.0.0.1", "localhost", "[::1]", "::1")


def _b64(b):
    return base64.b64encode(bytes(b)).decode()


def _text(b):
    return bytes(b).decode("utf-8", "replace")


def render_stream(doc):
    """Make a Store.stream() document JSON-safe (bytes -> b64 + text)."""
    if doc is None:
        return None
    return {
        "session": rawtcp.session_from_messages(doc["messages"]) if doc["stream"]["kind"] == "raw" else "",
        "stream": doc["stream"],
        "messages": [{**m, "data": None, "b64": _b64(m["data"]), "text": _text(m["data"])} for m in doc["messages"]],
        "exchanges": [{**e, "req": None, "resp": None, "req_b64": _b64(e["req"]), "resp_b64": _b64(e["resp"] or b""),
                       "req_text": _text(e["req"]), "resp_text": _text(e["resp"] or b"")} for e in doc["exchanges"]],
        "logs": doc["logs"],
    }


@dataclass
class App:
    store: object
    users: UserStore | None = None
    allow_replay: bool = True
    replay_allow: list = field(default_factory=list)      # CIDRs; empty = any target
    replay_deny: list = field(default_factory=list)       # CIDRs; always wins
    secure_cookie: bool = False
    sessions: Sessions = field(default_factory=Sessions)
    limiter: LoginLimiter = field(default_factory=LoginLimiter)

    def target_problem(self, host: str):
        """None if replaying to `host` is allowed, else the reason."""
        try:
            ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in socket.getaddrinfo(host, None)}
        except (socket.gaierror, ValueError, UnicodeError):
            return f"cannot resolve {host!r}"
        nets = lambda lst: [ipaddress.ip_network(n, strict=False) for n in lst]
        for ip in ips:
            if any(ip in n for n in nets(self.replay_deny)):
                return f"{ip} is on the replay deny list (organisers' infrastructure?)"
        if self.replay_allow and not all(any(ip in n for n in nets(self.replay_allow)) for ip in ips):
            return f"{host} is not in the replay allow list {self.replay_allow}"
        return None


def make_handler(app: App):
    store = app.store

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        # ---------------------------------------------------------- plumbing
        def _send(self, code, body, ctype="application/json", headers=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _origin_ok(self):
            host = self.headers.get("Host", "")
            origin = self.headers.get("Origin")
            if app.users is None:                       # unauthenticated: loopback only
                if host.rsplit(":", 1)[0] not in LOOPBACK and not os.environ.get("XA_ALLOW_ANY_HOST"):
                    return False
                if origin and urlparse(origin).hostname not in ("127.0.0.1", "localhost", "::1"):
                    return False
                return True
            return not origin or urlparse(origin).netloc == host

        def _cookie(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE:
                    return v
            return None

        def _identity(self):
            """{'user','role'} or None.  No users configured = local single user."""
            if app.users is None:
                return {"user": "local", "role": "admin"}
            s = app.sessions.get(self._cookie())
            if s:
                return s
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
                except (ValueError, UnicodeError):
                    return None
                ip = self.client_address[0]
                if app.limiter.locked_for(f"ip:{ip}") or app.limiter.locked_for(f"user:{user.lower()}"):
                    return None
                role = app.users.check(user, pw)
                if role:
                    return {"user": user, "role": role}
                app.limiter.fail(f"ip:{ip}"); app.limiter.fail(f"user:{user.lower()}")
            return None

        def _body(self):
            n = int(self.headers.get("Content-Length", 0))
            if n > 4 << 20:
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        # ---------------------------------------------------------- GET
        def do_GET(self):
            try:
                self._get()
            except FileNotFoundError:
                self._send(404, {"error": "not found"})
            except (KeyError, ValueError, IndexError) as e:
                self._send(400, {"error": f"bad request: {e}"})
            except Exception as e:                      # a bug must not drop the connection
                self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def _get(self):
            if not self._origin_ok():
                return self._send(403, {"error": "forbidden host/origin"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            me = self._identity()
            if u.path in ("/", "/index.html"):
                page = "index.html" if me else "login.html"
                return self._send(200, (STATIC / page).read_bytes(), "text/html; charset=utf-8")
            if me is None:
                return self._send(401, {"error": "login required"})
            if u.path == "/api/me":
                return self._send(200, {"user": me["user"], "role": me["role"], "auth": app.users is not None,
                                        "links": store.get("links"), "replay": app.allow_replay})
            if u.path == "/api/stats":
                return self._send(200, store.stats())
            if u.path == "/api/streams":
                total, rows = store.streams(q, q.get("sort", "start"), q.get("dir", "desc") != "asc",
                                            min(int(q.get("limit", 200)), 1000), int(q.get("offset", 0)))
                return self._send(200, {"total": total, "rows": rows})
            if u.path.startswith("/api/stream/"):
                doc = render_stream(store.stream(int(u.path.rsplit("/", 1)[1])))
                return self._send(200 if doc else 404, doc or {"error": "not found"})
            if u.path == "/api/chains":
                return self._send(200, store.chains(leak_only=q.get("leak") == "1"))
            if u.path.startswith("/api/chain/"):
                return self._send(200, [render_stream(d) for d in store.chain(int(u.path.rsplit("/", 1)[1]))])
            if u.path == "/api/sigs":
                return self._send(200, store.sigs(q.get("hide_checker", "1") == "1"))
            if u.path == "/api/logs":
                total, rows = store.logs(q, int(q.get("limit", 300)), int(q.get("offset", 0)))
                return self._send(200, {"total": total, "rows": rows})
            if u.path == "/api/tracker":
                return self._send(200, store.tracker_list())
            if u.path == "/api/audit":
                if me["role"] != "admin":
                    return self._send(403, {"error": "admin only"})
                return self._send(200, store.audit_list())
            if u.path == "/api/users":
                if me["role"] != "admin":
                    return self._send(403, {"error": "admin only"})
                return self._send(200, app.users.list() if app.users else [])
            if u.path == "/api/gen":
                rx = store.get("flag_regex")
                docs = store.chain(int(q["chain"])) if "chain" in q else [store.stream(int(q["stream"]))]
                docs = [d for d in docs if d]
                fmt = q.get("fmt", "requests")
                if fmt == "requests":
                    code = codegen.gen_requests(docs, rx)
                elif fmt == "raw":
                    code = "\n\n".join(codegen.gen_raw(d, rx) for d in docs[:1])
                else:
                    code = codegen.gen_curl(docs[0], int(q.get("n", 0)))
                return self._send(200, code.encode(), "text/plain; charset=utf-8")
            return self._send(404, {"error": "not found"})

        # ---------------------------------------------------------- POST
        def do_POST(self):
            try:
                self._post()
            except (KeyError, ValueError, OSError) as e:
                self._send(400, {"error": f"{type(e).__name__}: {e}"})
            except Exception as e:
                self._send(500, {"error": f"{type(e).__name__}: {e}"})

        def _post(self):
            if not self._origin_ok():
                return self._send(403, {"error": "forbidden host/origin"})
            if self.headers.get("X-XA") != "1":
                return self._send(403, {"error": "missing X-XA header"})
            path = urlparse(self.path).path
            body = self._body()
            if path == "/api/login":
                return self._login(body)
            me = self._identity()
            if me is None:
                return self._send(401, {"error": "login required"})
            if path in ADMIN_POST and me["role"] != "admin":
                return self._send(403, {"error": "admin only"})
            if path == "/api/logout":
                app.sessions.delete(self._cookie())
                return self._send(200, {"ok": True}, headers={"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/"})
            if path == "/api/replay":
                return self._replay(me, body)
            if path == "/api/settings":
                for k in ("checker", "own", "flag_regex", "chain_gap", "links"):
                    if k in body:
                        store.set(k, body[k])
                store.audit(me["user"], "settings", json.dumps({k: body[k] for k in body})[:500])
                return self._send(200, store.stats()["settings"])
            if path == "/api/tracker":
                return self._send(200, store.tracker_save(body, me["user"]))
            if path == "/api/tracker/delete":
                store.tracker_delete(body["id"])
                return self._send(200, {"ok": True})
            if path == "/api/password":
                if app.users is None:
                    raise ValueError("no users configured")
                if not app.users.check(me["user"], body.get("old", "")):
                    store.audit(me["user"], "password-change-failed")
                    return self._send(403, {"error": "current password is wrong"})
                app.users.set_password(me["user"], body["new"])
                store.audit(me["user"], "password-changed")
                return self._send(200, {"ok": True})
            if path.startswith("/api/users"):
                if app.users is None:
                    raise ValueError("no users configured")
                if path == "/api/users":
                    app.users.add(body["name"], body["password"], body.get("role", "member"))
                elif path == "/api/users/delete":
                    app.users.remove(body["name"]); app.sessions.drop_user(body["name"])
                else:
                    app.users.set_password(body["name"], body["password"]); app.sessions.drop_user(body["name"])
                store.audit(me["user"], path.replace("/api/", ""), str(body.get("name")))
                return self._send(200, app.users.list())
            return self._send(404, {"error": "not found"})

        def _login(self, body):
            if app.users is None:
                return self._send(200, {"user": "local", "role": "admin"})
            ip, user = self.client_address[0], str(body.get("user", ""))
            wait = max(app.limiter.locked_for(f"ip:{ip}"), app.limiter.locked_for(f"user:{user.lower()}"))
            if wait:
                return self._send(429, {"error": f"too many attempts, try again in {int(wait) + 1}s"},
                                  headers={"Retry-After": str(int(wait) + 1)})
            role = app.users.check(user, str(body.get("password", "")))
            if not role:
                app.limiter.fail(f"ip:{ip}"); app.limiter.fail(f"user:{user.lower()}")
                store.audit(user[:32], "login-failed", ip)
                return self._send(401, {"error": "wrong user name or password"})
            app.limiter.success(f"ip:{ip}"); app.limiter.success(f"user:{user.lower()}")
            token = app.sessions.create(user, role)
            store.audit(user, "login", ip)
            cookie = f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={int(app.sessions.ttl)}"
            if app.secure_cookie:
                cookie += "; Secure"
            return self._send(200, {"user": user, "role": role}, headers={"Set-Cookie": cookie})

        def _replay(self, me, body):
            if not app.allow_replay:
                return self._send(403, {"error": "replay disabled (--no-replay)"})
            host, port = str(body["host"]), int(body["port"])
            problem = app.target_problem(host)
            if problem:
                store.audit(me["user"], "replay-blocked", f"{host}:{port} {problem}")
                return self._send(403, {"error": problem})
            if body.get("mode") == "session":
                steps = rawtcp.parse_session(body["text"])
                store.audit(me["user"], "replay-session", f"{host}:{port} {len(steps)} steps")
                res = rawtcp.run_session(host, port, steps, float(body.get("timeout", 5)), use_tls=bool(body.get("tls")),
                                         flag_re=re.compile(store.get("flag_regex").encode()))
                tr = [{"dir": t["dir"], "text": rawtcp.escape(t["data"]), "b64": _b64(t["data"])}
                      for t in res.pop("transcript")]
                return self._send(200, {**res, "transcript": tr})
            data = base64.b64decode(body["b64"]) if "b64" in body else body["text"].encode()
            store.audit(me["user"], "replay", f"{host}:{port} {len(data)} bytes")
            res = codegen.replay(host, port, data, float(body.get("timeout", 5)), bool(body.get("tls")),
                                 fix_cl=bool(body.get("fix_cl")))
            return self._send(200, {**res, "b64": _b64(res["response"]), "text": _text(res["response"]),
                                    "response": None})

    return H


def watch(store, directory, service_ports, interval=5.0, settle=3.0, stop=None):
    """Ingest every *.pcap in `directory` once it stops growing (tcpdump rotates files)."""
    stop = stop or threading.Event()
    while not stop.is_set():
        for p in sorted(Path(directory).glob("*.pcap")):
            try:
                if time.time() - p.stat().st_mtime < settle:
                    continue
                store.ingest_pcap(str(p), service_ports)
            except Exception as e:           # a bad file must not stop the watcher
                print(f"[watch] {p.name}: {e}")
        stop.wait(interval)


def serve(store, host="127.0.0.1", port=8088, allow_replay=True, users=None, replay_allow=(), replay_deny=(),
          tls=None, secure_cookie=False, session_ttl=12 * 3600, sessions_file=None):
    """Create the HTTP(S) server. `users` is a UserStore; hosts other than loopback require one."""
    if host not in ("127.0.0.1", "localhost", "::1") and users is None and not os.environ.get("XA_ALLOW_ANY_HOST"):
        raise ValueError("listening beyond loopback requires users (xa users add NAME) - refusing to expose "
                         "traffic captures and replay without a login")
    app = App(store, users, allow_replay, list(replay_allow), list(replay_deny), secure_cookie or bool(tls),
              Sessions(session_ttl, sessions_file))
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    srv.daemon_threads = True
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.app = app
    return srv
