"""Plain TCP / netcat style services: banners, prompts, binary protocols, interactive replay."""
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcapgen import Conn, Net  # noqa: E402
from xa import codegen, rawtcp, server  # noqa: E402
from xa.store import Store  # noqa: E402

FLAG = "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234="
ATT, SRV = "10.60.7.1", "10.60.1.1"


# ---------------------------------------------------------------- fake services
class Vault:
    """Menu service. Sends its banner after `delay` s and DROPS anything received before that."""
    def __init__(self, delay=0.4):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(8)
        self.port, self.delay, self.stop = self.sock.getsockname()[1], delay, False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        ready, state, buf = threading.Event(), "menu", b""

        def banner():
            time.sleep(self.delay)
            c.sendall(b"== Vault ==\n1) login\n2) get secret\n> ")
            ready.set()
        threading.Thread(target=banner, daemon=True).start()
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    return
                if not ready.is_set():
                    continue                              # impatient clients lose their input
                buf += d
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if state == "menu" and line == b"1":
                        state = "user"; c.sendall(b"user: ")
                    elif state == "user":
                        state = "menu"; c.sendall(b"hello " + line + b"\n> ")
                    elif state == "menu" and line == b"2":
                        c.sendall(f"secret: {FLAG}\n> ".encode())
                    else:
                        c.sendall(b"?\n> ")
        except OSError:
            pass

    def close(self):
        self.stop = True; self.sock.close()


class Binary:
    """Needs exact bytes b'\\x00\\xffKEY\\x01'; answers with the flag."""
    def __init__(self):
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(4)
        self.port, self.seen = self.sock.getsockname()[1], []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            d = c.recv(100); self.seen.append(d)
            c.sendall(b"\xde\xad" + FLAG.encode() if d == b"\x00\xffKEY\x01" else b"no")
            c.close()


@pytest.fixture
def vault():
    v = Vault(); yield v; v.close()


def capture_vault(tmp_path):
    net = Net()
    c = Conn(net, 100, ATT, 40000, SRV, 31337)
    c.send(1, b"== Vault ==\n1) login\n2) get secret\n> ")
    c.send(0, b"1\n"); c.send(1, b"user: "); c.send(0, b"mallory\n"); c.send(1, b"hello mallory\n> ")
    c.send(0, b"2\n"); c.send(1, f"secret: {FLAG}\n> ".encode()); c.close()
    net.write(tmp_path / "v.pcap")
    st = Store(); st.ingest_pcap(str(tmp_path / "v.pcap"))
    return st, st.stream(1)


# ---------------------------------------------------------------- escapes and the session format
def test_escape_roundtrips_every_byte_value():
    data = bytes(range(256))
    assert rawtcp.unescape(rawtcp.escape(data)) == data
    assert "\n" not in rawtcp.escape(b"a\nb") and rawtcp.escape(b"a\\b\x00") == "a\\\\b\\x00"


@pytest.mark.parametrize("bad", ["\\", "\\q", "\\x1", "\\xZZ"])
def test_unescape_rejects_malformed(bad):
    with pytest.raises(ValueError):
        rawtcp.unescape(bad)


def test_parse_session_and_errors():
    steps = rawtcp.parse_session("# c\n\n> 1\\n\n< user: \n<\n>\\x00\\xff")
    assert steps == [("send", b"1\n"), ("expect", b"user: "), ("expect", b""), ("send", b"\x00\xff")]
    with pytest.raises(ValueError, match="line 2"):
        rawtcp.parse_session("> ok\nsend it\n")
    with pytest.raises(ValueError, match="line 1: unknown escape"):
        rawtcp.parse_session("> \\q")


def test_stable_tail_waits_for_prompts_not_for_data():
    assert rawtcp.stable_tail(b"== Vault ==\n1) login\n> ") == b"> "
    assert rawtcp.stable_tail(b"hello mallory\n> ") == b"> "                 # survives editing the name
    assert rawtcp.stable_tail(b"user: ") == b"user: "
    assert rawtcp.stable_tail(b"Password:") == b"Password:"
    assert rawtcp.stable_tail(b"Enter your name:\r\n") == b"Enter your name:"   # full line that ends like a prompt
    assert rawtcp.stable_tail(b"OK\r\n") == b""                               # plain status line: wait for quiet
    assert rawtcp.stable_tail(b"Welcome back, mallory\n") == b""            # data in the last line
    assert rawtcp.stable_tail(b"your token: aB3dE6gH9jK2mN5p") == b""        # random ending -> wait for quiet
    assert rawtcp.stable_tail(f"secret: {FLAG}\n".encode()) == b"" and rawtcp.stable_tail(b"") == b""


# ---------------------------------------------------------------- capture of a netcat session
def test_server_first_session_is_one_raw_stream_with_banner_summary(tmp_path):
    st, doc = capture_vault(tmp_path)
    s = doc["stream"]
    assert s["kind"] == "raw" and s["dst_port"] == 31337 and s["flag_count"] == 1
    assert [m["dir"] for m in doc["messages"]] == [1, 0, 1, 0, 1, 0, 1]
    assert s["summary"].startswith("S: == Vault == ⏎1) login⏎2) get secret⏎>") or s["summary"].startswith("S: == Vault ==")
    assert " │ C: 1⏎ │ S: user:" in s["summary"] and s["sig"] == "RAW S:== Vault =="
    assert "== Vault ==" in doc["messages"][0]["data"].decode()
    assert st.streams({"body": "mallory"})[0] == 1 and st.streams({"kind": "raw"})[0] == 1


def test_generated_session_text_has_prompts_and_sends(tmp_path):
    _, doc = capture_vault(tmp_path)
    text = rawtcp.session_from_messages(doc["messages"])
    steps = rawtcp.parse_session(text)
    assert [op for op, _ in steps] == ["expect", "send", "expect", "send", "expect", "send", "expect"]
    assert steps[1] == ("send", b"1\n") and steps[3] == ("send", b"mallory\n")


# ---------------------------------------------------------------- replay engine
def test_run_session_waits_for_the_prompts(vault, tmp_path):
    _, doc = capture_vault(tmp_path)
    steps = rawtcp.parse_session(rawtcp.session_from_messages(doc["messages"]))
    r = rawtcp.run_session("127.0.0.1", vault.port, steps, step_timeout=3)
    assert r["warnings"] == [] and r["flags"] == [FLAG]
    assert [t["dir"] for t in r["transcript"]][:2] == [1, 0]            # banner first, then our "1\n"


def test_an_impatient_replay_fails_proving_the_service_needs_prompt_waiting(vault):
    r = rawtcp.run_session("127.0.0.1", vault.port, [("send", b"1\n"), ("send", b"mallory\n"), ("send", b"2\n")],
                           step_timeout=1)
    assert r["flags"] == []                                            # input was dropped before the banner


def test_missing_prompt_is_a_warning_not_a_hang_or_crash(vault):
    t0 = time.time()
    r = rawtcp.run_session("127.0.0.1", vault.port, [("expect", b"never appears"), ("send", b"2\n")], step_timeout=1)
    assert 0.9 < time.time() - t0 < 4 and "never saw" in r["warnings"][0]


def test_server_closing_early_is_reported(tmp_path):
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
    threading.Thread(target=lambda: (lambda c: (c.sendall(b"bye"), c.close()))(ls.accept()[0]), daemon=True).start()
    r = rawtcp.run_session("127.0.0.1", ls.getsockname()[1],
                           [("expect", b"bye"), ("send", b"x"), ("send", b"y"), ("expect", b"more")], step_timeout=1)
    assert r["received"] == 3 and r["warnings"]                       # no exception


def test_binary_protocol_roundtrip():
    b = Binary()
    r = rawtcp.run_session("127.0.0.1", b.port, [("send", b"\x00\xffKEY\x01")], step_timeout=2)
    assert b.seen == [b"\x00\xffKEY\x01"] and r["flags"] == [FLAG]
    b.sock.close()


# ---------------------------------------------------------------- generated standalone script
def test_generated_script_exploits_the_vault(vault, tmp_path):
    _, doc = capture_vault(tmp_path)
    code = codegen.gen_raw(doc)
    assert "expect(" in code and "mallory" in code
    (tmp_path / "x.py").write_text(code)
    out = subprocess.run([sys.executable, str(tmp_path / "x.py"), "127.0.0.1", str(vault.port)],
                         capture_output=True, text=True, timeout=30)
    assert out.stdout.split() == [FLAG], out.stderr


def test_generated_script_for_binary_service(tmp_path):
    net = Net(); c = Conn(net, 100, ATT, 40000, SRV, 4444)
    c.send(0, b"\x00\xffKEY\x01"); c.send(1, b"\xde\xad" + FLAG.encode()); c.close()
    net.write(tmp_path / "b.pcap")
    st = Store(); st.ingest_pcap(str(tmp_path / "b.pcap"))
    b = Binary()
    (tmp_path / "b.py").write_text(codegen.gen_raw(st.stream(1)))
    out = subprocess.run([sys.executable, str(tmp_path / "b.py"), "127.0.0.1", str(b.port)],
                         capture_output=True, text=True, timeout=30)
    assert out.stdout.split() == [FLAG] and b.seen == [b"\x00\xffKEY\x01"]


# ---------------------------------------------------------------- web API
@pytest.fixture
def api(tmp_path):
    st, _ = capture_vault(tmp_path)
    srv = server.serve(st, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def jpost(url, body):
    return json.load(urllib.request.urlopen(
        urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "X-XA": "1"}), timeout=20))


def test_api_returns_session_text_and_replays_it(api, vault):
    d = json.load(urllib.request.urlopen(f"{api}/api/stream/1"))
    assert d["session"].startswith("# captured session") and "mallory" in d["session"]
    r = jpost(api + "/api/replay", {"mode": "session", "host": "127.0.0.1", "port": vault.port,
                                    "text": d["session"], "timeout": 3})
    assert r["flags"] == [FLAG] and r["warnings"] == []
    assert any(t["dir"] == 0 and "mallory" in t["text"] for t in r["transcript"])
    edited = d["session"].replace("mallory", "eve")
    r2 = jpost(api + "/api/replay", {"mode": "session", "host": "127.0.0.1", "port": vault.port, "text": edited})
    assert any("hello eve" in t["text"] for t in r2["transcript"])


def test_api_bad_session_gives_line_number(api, vault):
    with pytest.raises(urllib.error.HTTPError) as e:
        jpost(api + "/api/replay", {"mode": "session", "host": "127.0.0.1", "port": vault.port, "text": "> ok\nbad"})
    assert e.value.code == 400 and b"line 2" in e.value.read()
