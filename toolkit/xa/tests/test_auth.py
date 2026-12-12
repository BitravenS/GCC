import base64
import http.client
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from xa import __main__ as cli, auth, server  # noqa: E402
from xa.store import Store  # noqa: E402

PW = "correct horse battery"


# ---------------------------------------------------------------- users, hashing, throttling
def test_password_hash_format_and_verification():
    h = auth.hash_password("s3cret-pass")
    algo, iters, salt, digest = h.split("$")
    assert algo == "pbkdf2_sha256" and int(iters) >= 100_000 and len(salt) == 32 and len(digest) == 64
    assert auth.verify_password("s3cret-pass", h) and not auth.verify_password("s3cret-pasS", h)
    assert auth.hash_password("s3cret-pass") != h                         # salted
    for junk in ("", "x", "a$b$c$d", "pbkdf2_sha256$x$zz$yy", None):
        assert auth.verify_password("s3cret-pass", junk) is False


def test_user_store_rules(tmp_path):
    f = tmp_path / "u.json"
    u = auth.UserStore(f)
    u.add("alice", PW, "admin")
    u.add("bob", PW)
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600 and PW not in f.read_text()
    assert u.check("alice", PW) == "admin" and u.check("bob", PW) == "member"
    assert u.check("alice", "nope") is None and u.check("ghost", PW) is None and u.check(None, None) is None
    for bad in (("x y", PW), ("a" * 33, PW), ("../x", PW), ("carol", "short")):
        with pytest.raises(ValueError):
            u.add(*bad)
    with pytest.raises(ValueError, match="exists"):
        u.add("alice", PW)
    with pytest.raises(ValueError, match="last admin"):
        u.remove("alice")
    with pytest.raises(ValueError, match="last admin"):
        u.add("alice", PW, "member", overwrite=True)
    u.set_password("bob", "another long pass")
    assert u.check("bob", PW) is None and u.check("bob", "another long pass") == "member"
    u.remove("bob")
    assert [x["name"] for x in u.list()] == ["alice"]


def test_login_limiter_locks_doubles_and_resets():
    now = [1000.0]
    lim = auth.LoginLimiter(max_fail=3, window=100, base_lock=10, clock=lambda: now[0])
    for _ in range(2):
        lim.fail("k")
    assert lim.locked_for("k") == 0
    lim.fail("k")
    assert lim.locked_for("k") == 10
    now[0] += 11
    assert lim.locked_for("k") == 0
    for _ in range(3):
        lim.fail("k")
    assert lim.locked_for("k") == 20                                    # doubled
    lim.success("k")
    assert lim.locked_for("k") == 0
    lim.fail("z"); now[0] += 500; lim.fail("z"); lim.fail("z")           # old failures expire
    assert lim.locked_for("z") == 0


def test_sessions_expire_and_are_unguessable():
    s = auth.Sessions(ttl=0.2)
    t = s.create("alice", "admin")
    assert len(t) >= 40 and s.get(t)["user"] == "alice"
    time.sleep(0.3)
    assert s.get(t) is None and s.get("bogus") is None


# ---------------------------------------------------------------- http client + fixtures
class Client:
    def __init__(self, base, https=False):
        self.host, self.port = base
        self.https, self.cookie = https, None

    def req(self, method, path, body=None, headers=None, xa=True, cookie=True):
        h = dict(headers or {})
        if xa and method == "POST":
            h.setdefault("X-XA", "1")
        if body is not None:
            h["Content-Type"] = "application/json"
        if cookie and self.cookie:
            h["Cookie"] = f"xa_session={self.cookie}"
        if self.https:
            conn = http.client.HTTPSConnection(self.host, self.port, context=ssl._create_unverified_context(), timeout=10)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        conn.request(method, path, json.dumps(body) if body is not None else None, h)
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        try:
            data = json.loads(raw)
        except ValueError:
            data = raw.decode("utf-8", "replace")
        return r.status, r, data

    def login(self, user, pw=PW):
        st, r, d = self.req("POST", "/api/login", {"user": user, "password": pw})
        sc = r.getheader("Set-Cookie")
        if st == 200 and sc:
            self.cookie = sc.split(";")[0].split("=", 1)[1]
        return st, r, d


@pytest.fixture
def app(tmp_path):
    users = auth.UserStore(tmp_path / "users.json")
    users.add("alice", PW, "admin")
    users.add("bob", PW, "member")
    store = Store()
    srv = server.serve(store, "127.0.0.1", 0, users=users, replay_deny=["203.0.113.0/24"])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.client = lambda: Client(srv.server_address[:2])
    srv.store, srv.users = store, users
    yield srv
    srv.shutdown()


# ---------------------------------------------------------------- login flow
def test_anonymous_gets_login_page_and_401_on_api(app):
    c = app.client()
    st, _, page = c.req("GET", "/")
    assert st == 200 and "Sign in" in page and "api/login" in page
    for path in ("/api/stats", "/api/streams", "/api/me", "/api/tracker", "/api/gen?stream=1", "/api/users", "/api/audit"):
        assert c.req("GET", path)[0] == 401, path
    for path in ("/api/replay", "/api/settings", "/api/tracker", "/api/logout"):
        assert c.req("POST", path, {})[0] == 401, path


def test_login_sets_a_hardened_cookie_and_unlocks_the_app(app):
    c = app.client()
    assert c.login("alice", "wrong")[0] == 401 and c.login("nobody")[0] == 401
    st, r, d = c.login("alice")
    sc = r.getheader("Set-Cookie")
    assert st == 200 and d == {"user": "alice", "role": "admin"}
    assert "HttpOnly" in sc and "SameSite=Strict" in sc and "Path=/" in sc and "Max-Age=" in sc
    st, _, me = c.req("GET", "/api/me")
    assert st == 200 and me["user"] == "alice" and me["auth"] is True
    st, _, page = c.req("GET", "/")
    assert "Sign in" not in page and "Streams" in page                  # the real app now
    assert c.req("GET", "/api/stats")[0] == 200


def test_error_messages_do_not_reveal_whether_the_user_exists(app):
    c = app.client()
    a = c.login("alice", "wrong")[2]
    b = c.login("nobody", "wrong")[2]
    assert a == b


def test_lockout_after_repeated_failures_even_for_the_right_password(app):
    c = app.client()
    for _ in range(5):
        assert c.login("bob", "bad-password")[0] == 401
    st, r, d = c.login("bob")                                            # correct, but locked
    assert st == 429 and int(r.getheader("Retry-After")) > 0 and "try again" in d["error"]
    assert app.client().login("alice")[0] == 429                          # same client IP is locked too
    assert any(a["action"] == "login-failed" for a in app.store.audit_list())


def test_logout_invalidates_the_session(app):
    c = app.client(); c.login("alice")
    old = c.cookie
    st, r, _ = c.req("POST", "/api/logout", {})
    assert st == 200 and "Max-Age=0" in r.getheader("Set-Cookie")
    c.cookie = old
    assert c.req("GET", "/api/stats")[0] == 401


def test_http_basic_works_for_scripts_and_counts_failures(app):
    c = app.client()
    ok = {"Authorization": "Basic " + base64.b64encode(f"alice:{PW}".encode()).decode()}
    assert c.req("GET", "/api/stats", headers=ok, cookie=False)[0] == 200
    assert c.req("POST", "/api/tracker", {"title": "via curl"}, headers=ok, cookie=False)[0] == 200
    bad = {"Authorization": "Basic " + base64.b64encode(b"alice:nope").decode()}
    for _ in range(5):
        assert c.req("GET", "/api/stats", headers=bad, cookie=False)[0] == 401
    assert c.req("GET", "/api/stats", headers=ok, cookie=False)[0] == 401   # locked out now
    assert c.req("GET", "/api/stats", headers={"Authorization": "Basic !!!"}, cookie=False)[0] == 401


# ---------------------------------------------------------------- CSRF / origin / headers
def test_post_needs_the_xa_header_and_a_matching_origin(app):
    c = app.client(); c.login("alice")
    assert c.req("POST", "/api/tracker", {"title": "t"}, xa=False)[0] == 403
    host = f"127.0.0.1:{app.server_address[1]}"
    assert c.req("POST", "/api/tracker", {"title": "t"}, headers={"Origin": "http://evil.example"})[0] == 403
    assert c.req("POST", "/api/tracker", {"title": "t"}, headers={"Origin": f"http://{host}"})[0] == 200
    assert c.req("GET", "/api/stats", headers={"Origin": "http://evil.example"})[0] == 403


def test_security_headers_everywhere(app):
    c = app.client()
    for path in ("/", "/api/stats"):
        _, r, _ = c.req("GET", path)
        assert r.getheader("X-Frame-Options") == "DENY" and r.getheader("X-Content-Type-Options") == "nosniff"
        assert "default-src 'none'" in r.getheader("Content-Security-Policy") and "frame-ancestors 'none'" in r.getheader("Content-Security-Policy")
        assert r.getheader("Cache-Control") == "no-store"


# ---------------------------------------------------------------- roles
def test_members_cannot_administer(app):
    c = app.client(); c.login("bob")
    assert c.req("GET", "/api/stats")[0] == 200 and c.req("GET", "/api/tracker")[0] == 200
    for path, body in [("/api/settings", {"checker": ["1.2.3.4"]}), ("/api/users", {"name": "x", "password": PW}),
                       ("/api/users/delete", {"name": "alice"}), ("/api/users/password", {"name": "alice", "password": "hacked-password"})]:
        assert c.req("POST", path, body)[0] == 403, path
    assert c.req("GET", "/api/users")[0] == 403 and c.req("GET", "/api/audit")[0] == 403
    assert app.users.check("alice", PW) == "admin"                      # nothing changed


def test_admin_manages_users_and_sessions_are_dropped(app):
    a = app.client(); a.login("alice")
    assert a.req("POST", "/api/users", {"name": "carol", "password": "carol-long-pass", "role": "member"})[0] == 200
    c = app.client()
    assert c.login("carol", "carol-long-pass")[0] == 200 and c.req("GET", "/api/stats")[0] == 200
    assert a.req("POST", "/api/users", {"name": "carol", "password": "carol-long-pass"})[0] == 400   # duplicate
    assert a.req("POST", "/api/users", {"name": "x y", "password": "carol-long-pass"})[0] == 400
    assert a.req("POST", "/api/users/delete", {"name": "carol"})[0] == 200
    assert c.req("GET", "/api/stats")[0] == 401                          # live session killed with the user
    assert a.req("POST", "/api/users/delete", {"name": "alice"})[0] == 400   # last admin
    assert a.req("GET", "/api/audit")[2][0]["user"] == "alice"


def test_password_change_requires_the_old_one(app):
    c = app.client(); c.login("bob")
    assert c.req("POST", "/api/password", {"old": "wrong", "new": "brand new password"})[0] == 403
    assert c.req("POST", "/api/password", {"old": PW, "new": "short"})[0] == 400
    assert c.req("POST", "/api/password", {"old": PW, "new": "brand new password"})[0] == 200
    assert app.client().login("bob", PW)[0] == 401 and app.client().login("bob", "brand new password")[0] == 200


# ---------------------------------------------------------------- replay guard rails + audit
def test_replay_deny_and_allow_lists_and_audit(app, tmp_path):
    c = app.client(); c.login("bob")
    st, _, d = c.req("POST", "/api/replay", {"host": "203.0.113.9", "port": 80, "text": "GET / HTTP/1.1\r\n\r\n"})
    assert st == 403 and "deny list" in d["error"]
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
    threading.Thread(target=lambda: (lambda c_: (c_.recv(100), c_.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"), c_.close()))(ls.accept()[0]), daemon=True).start()
    st, _, d = c.req("POST", "/api/replay", {"host": "127.0.0.1", "port": ls.getsockname()[1], "text": "GET / HTTP/1.1\r\n\r\n"})
    assert st == 200 and d["text"].endswith("hi")
    log = app.client(); log.login("alice")
    actions = [(a["user"], a["action"]) for a in log.req("GET", "/api/audit")[2]]
    assert ("bob", "replay-blocked") in actions and ("bob", "replay") in actions
    app.app.replay_allow = ["10.60.0.0/16"]
    st, _, d = c.req("POST", "/api/replay", {"host": "127.0.0.1", "port": 1, "text": "x"})
    assert st == 403 and "allow list" in d["error"]
    assert c.req("POST", "/api/replay", {"host": "no-such-host.invalid", "port": 1, "text": "x"})[0] == 403


def test_replay_can_be_disabled(tmp_path):
    users = auth.UserStore(tmp_path / "u.json"); users.add("alice", PW, "admin")
    srv = server.serve(Store(), "127.0.0.1", 0, allow_replay=False, users=users)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = Client(srv.server_address[:2]); c.login("alice")
    assert c.req("POST", "/api/replay", {"host": "127.0.0.1", "port": 1, "text": "x"})[0] == 403
    srv.shutdown()


# ---------------------------------------------------------------- shared tracker
def test_tracker_crud_validation_and_attribution(app):
    a, b = app.client(), app.client(); a.login("alice"); b.login("bob")
    st, _, item = a.req("POST", "/api/tracker", {"service": "notes", "title": "SQLi in /login", "kind": "vuln", "owner": "alice"})
    assert st == 200 and item["status"] == "todo" and item["updated_by"] == "alice"
    st, _, upd = b.req("POST", "/api/tracker", {**item, "status": "in-progress", "notes": "patching now"})
    assert st == 200 and upd["updated_by"] == "bob" and upd["status"] == "in-progress"
    assert [i["status"] for i in a.req("GET", "/api/tracker")[2]] == ["in-progress"]
    for bad in ({"title": ""}, {"title": "x", "kind": "weird"}, {"title": "x", "status": "weird"}, {"id": 999, "title": "x"}):
        assert a.req("POST", "/api/tracker", bad)[0] == 400, bad
    assert a.req("POST", "/api/tracker/delete", {"id": item["id"]})[0] == 200
    assert a.req("POST", "/api/tracker/delete", {"id": item["id"]})[0] == 400
    assert a.req("GET", "/api/tracker")[2] == []


# ---------------------------------------------------------------- exposure rules, TLS, cli
def test_refuses_to_listen_beyond_loopback_without_users(tmp_path):
    with pytest.raises(ValueError, match="requires users"):
        server.serve(Store(), "0.0.0.0", 0)
    users = auth.UserStore(tmp_path / "u.json"); users.add("alice", PW, "admin")
    srv = server.serve(Store(), "0.0.0.0", 0, users=users)               # fine with a login
    srv.server_close()


def test_without_users_foreign_hosts_are_rejected():
    srv = server.serve(Store(), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = Client(srv.server_address[:2])
    assert c.req("GET", "/api/stats")[0] == 200
    assert c.req("GET", "/api/stats", headers={"Host": "evil.example"})[0] == 403
    srv.shutdown()


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")
def test_https_login_with_secure_cookie(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "k.pem"),
                    "-out", str(tmp_path / "c.pem"), "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
    users = auth.UserStore(tmp_path / "u.json"); users.add("alice", PW, "admin")
    srv = server.serve(Store(), "127.0.0.1", 0, users=users, tls=(str(tmp_path / "c.pem"), str(tmp_path / "k.pem")))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = Client(srv.server_address[:2], https=True)
    st, r, _ = c.login("alice")
    assert st == 200 and "Secure" in r.getheader("Set-Cookie") and c.req("GET", "/api/me")[0] == 200
    srv.shutdown()


def test_cli_users_commands(tmp_path, capsys):
    f = str(tmp_path / "u.json")
    cli.main(["--users-file", f, "users", "add", "alice", "--role", "admin", "--password", PW])
    cli.main(["--users-file", f, "users", "add", "bob", "--password", PW])
    cli.main(["--users-file", f, "users", "list"])
    out = capsys.readouterr().out
    assert "alice" in out and "admin" in out and "bob" in out and PW not in out
    cli.main(["--users-file", f, "users", "passwd", "bob", "--password", "new password 1"])
    assert auth.UserStore(f).check("bob", "new password 1") == "member"
    cli.main(["--users-file", f, "users", "del", "bob"])
    with pytest.raises(SystemExit, match="last admin"):
        cli.main(["--users-file", f, "users", "del", "alice"])
    with pytest.raises(SystemExit, match="at least 8"):
        cli.main(["--users-file", f, "users", "add", "carol", "--password", "short"])


def test_cli_serve_refuses_lan_without_users_and_says_how_to_fix_it(tmp_path):
    with pytest.raises(SystemExit) as e:
        cli.main(["--db", str(tmp_path / "x.db"), "--users-file", str(tmp_path / "none.json"), "serve", "--host", "0.0.0.0", "--web-port", "0"])
    assert "users add" in str(e.value)
