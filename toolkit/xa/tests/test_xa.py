import gzip
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcapgen import Conn, Net, http_get, http_resp  # noqa: E402
from xa import codegen, httpparse as hp, logparse, pcap, server  # noqa: E402
from xa.store import Store  # noqa: E402

FLAG = "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234="      # 31 chars + '='
SRV, ATT, CHK = "10.60.1.1", "10.60.7.1", "10.10.10.10"


def build(tmp_path, fn, link=1, name="t.pcap", **kw):
    net = Net(link, **kw)
    fn(net)
    return net.write(tmp_path / name)


# ---------------------------------------------------------------- reassembly
def test_out_of_order_retransmitted_and_overlapping_segments(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        chunks = [b"AAAA", b"BBBB", b"CCCC", b"DDDD"]
        c.send_shuffled(0, chunks, order=[0, 2, 1, 3], dup=(1, 3))
        c.send(1, b"reply")
        c.close()
    s = pcap.streams_from_pcap(build(tmp_path, fn))
    assert len(s) == 1
    assert [(m.direction, m.data) for m in s[0].messages] == [(0, b"AAAABBBBCCCCDDDD"), (1, b"reply")]
    assert s[0].client == (ATT, 40000) and s[0].server == (SRV, 8080) and s[0].closed


def test_partial_overlap_retransmission(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        net.frame(101, ATT, 40000, SRV, 8080, c.cseq, c.sseq, 0x18, b"0123456789")
        net.frame(101.1, ATT, 40000, SRV, 8080, c.cseq + 5, c.sseq, 0x18, b"56789abcde")   # overlaps 5 bytes
    s = pcap.streams_from_pcap(build(tmp_path, fn))
    assert s[0].messages[0].data == b"0123456789abcde"


@pytest.mark.parametrize("link,kw", [(1, {}), (1, {"vlan": True}), (113, {}), (101, {})])
def test_link_types(tmp_path, link, kw):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        c.send(0, http_get("/x"))
        c.send(1, http_resp(b"hi"))
        c.close()
    s = pcap.streams_from_pcap(build(tmp_path, fn, link=link, **kw))
    assert len(s) == 1 and s[0].messages[0].data.startswith(b"GET /x")


def test_ipv6(tmp_path):
    def fn(net):
        c = Conn(net, 100, "fd00::7", 40000, "fd00::1", 8080)
        c.send(0, b"ping")
        c.close()
    s = pcap.streams_from_pcap(build(tmp_path, fn))
    assert s[0].client[0] == "fd00::7" and s[0].messages[0].data == b"ping"


def test_capture_started_mid_connection_and_truncated_file(tmp_path):
    def fn(net):
        Conn(net, 100, ATT, 40000, SRV, 8080, handshake=False).send(0, b"mid-stream data")
    path = build(tmp_path, fn, name="a.pcap")
    s = pcap.streams_from_pcap(path, service_ports=[8080])
    assert s[0].messages[0].data == b"mid-stream data" and s[0].client == (ATT, 40000)
    data = path.read_bytes()
    (tmp_path / "cut.pcap").write_bytes(data[:-5])          # tcpdump still writing the last packet
    assert pcap.streams_from_pcap(tmp_path / "cut.pcap") == []


def test_not_a_pcap_and_pcapng_give_clear_errors(tmp_path):
    (tmp_path / "x.pcap").write_bytes(b"garbage" * 10)
    with pytest.raises(pcap.PcapError, match="not a pcap"):
        list(pcap.read_pcap(tmp_path / "x.pcap"))
    (tmp_path / "ng.pcap").write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)
    with pytest.raises(pcap.PcapError, match="pcapng"):
        list(pcap.read_pcap(tmp_path / "ng.pcap"))


def test_port_reuse_makes_two_streams(tmp_path):
    def fn(net):
        t = Conn(net, 100, ATT, 40000, SRV, 8080)
        t.send(0, b"one"); t = t.close()
        c2 = Conn(net, t + 1, ATT, 40000, SRV, 8080, cseq=90000, sseq=70000)
        c2.send(0, b"two"); c2.close()
    s = pcap.streams_from_pcap(build(tmp_path, fn))
    assert [x.messages[0].data for x in s] == [b"one", b"two"]


# ---------------------------------------------------------------- http
def test_keepalive_pipelined_chunked_and_gzip(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        c.send(0, http_get("/a?x=1") + b"POST /b HTTP/1.1\r\nHost: s\r\nContent-Length: 3\r\n\r\nabc")
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        gz = gzip.compress(f"secret {FLAG}".encode())
        c.send(1, chunked + http_resp(gz, extra="Content-Encoding: gzip\r\n"))
        c.close()
    (st,) = pcap.streams_from_pcap(build(tmp_path, fn))
    ex = hp.parse_exchanges(st)
    assert [(e.method, e.target) for e in ex] == [("GET", "/a?x=1"), ("POST", "/b")]
    assert ex[0].resp_body == b"Wikipedia" and ex[1].req_body == b"abc"
    assert FLAG in hp.decoded_body(ex[1].resp_headers, ex[1].resp_body).decode()


def test_signatures_group_variants():
    a = hp.Exchange(method="GET", target="/note/123?id=5&b=2")
    b = hp.Exchange(method="GET", target="/note/99999?b=1&id=7")
    c = hp.Exchange(method="GET", target="/user/9f86d081884c7d659a2feaa0c55ad015")
    assert hp.http_signature(a) == hp.http_signature(b) == "GET /note/{n}?b&id"
    assert hp.http_signature(c) == "GET /user/{hex}"


# ---------------------------------------------------------------- store: tagging, leaks, chains
@pytest.fixture
def traffic(tmp_path):
    def fn(net):
        t = 1000.0
        # legit checker round-trip that *also* returns a flag (checker reads its own flags back)
        c = Conn(net, t, CHK, 50000, SRV, 8080)
        c.send(0, http_get("/notes/1")); c.send(1, http_resp(FLAG.encode())); c.close()
        # attacker chain: register -> login -> steal (3 connections within the gap)
        for i, (path, body) in enumerate([("/register", b"ok"), ("/login", b"token"), ("/steal", FLAG.encode())]):
            c = Conn(net, t + 10 + i * 2, ATT, 41000 + i, SRV, 8080)
            c.send(0, http_get(path)); c.send(1, http_resp(body)); c.close()
        # same attacker again, long after: a new chain
        c = Conn(net, t + 500, ATT, 42000, SRV, 8080)
        c.send(0, http_get("/steal")); c.send(1, http_resp(b"nothing")); c.close()
        # a non-http binary service on another port
        c = Conn(net, t + 20, "10.60.9.1", 43000, SRV, 31337)
        c.send(0, b"\x01\x02HELLO"); c.send(1, b"\xff\xfe" + FLAG.encode()); c.close()
    return build(tmp_path, fn)


def test_ingest_tags_leaks_and_hides_checker(traffic):
    st = Store()
    assert st.ingest_pcap(str(traffic)) == 6
    st.set("checker", [CHK])
    total, rows = st.streams({"leak": "1"})
    assert total == 2 and {r["src_ip"] for r in rows} == {ATT, "10.60.9.1"}
    assert all(FLAG in json.loads(r["flags"]) for r in rows)
    _, all_rows = st.streams({})
    assert next(r for r in all_rows if r["src_ip"] == CHK)["src_tag"] == "checker"
    assert st.streams({"hide_checker": "1"})[0] == 5
    kinds = {r["dst_port"]: r["kind"] for r in all_rows}
    assert kinds == {8080: "http", 31337: "raw"}


def test_payload_search_finds_bytes_in_either_direction(traffic):
    st = Store()
    st.ingest_pcap(str(traffic))
    assert st.streams({"body": "HELLO"})[0] == 1                 # request side of the raw service
    assert st.streams({"body": FLAG})[0] == 3                    # response side: checker + steal + raw
    assert st.streams({"body": "no such bytes"})[0] == 0
    assert st.streams({"body": "100%_'\"; DROP TABLE streams;--"})[0] == 0   # bound parameter, not SQL
    assert st.streams({})[0] == 6


def test_chains_group_by_source_and_gap(traffic):
    st = Store()
    st.ingest_pcap(str(traffic))
    _, rows = st.streams({"src_ip": ATT}, sort="start", desc=False)
    ids = [r["chain_id"] for r in rows]
    assert ids[0] == ids[1] == ids[2] != ids[3]
    chains = {c["chain_id"]: c for c in st.chains()}
    assert chains[ids[0]]["n"] == 3 and chains[ids[0]]["flags"] == 1
    leaky = {c["chain_id"]: c for c in st.chains(leak_only=True)}
    assert leaky[ids[0]]["n"] == 3 and ids[3] not in leaky       # whole chain is listed, quiet chains are not


def test_ingest_is_idempotent_and_reingests_growing_files(tmp_path):
    def fn(n):
        c = Conn(n, 100, ATT, 40000, SRV, 8080); c.send(0, http_get("/a")); c.send(1, http_resp(b"x")); c.close()
    path = build(tmp_path, fn)
    st = Store()
    assert st.ingest_pcap(str(path)) == 1
    assert st.ingest_pcap(str(path)) == 0                       # unchanged -> skipped
    net = Net()
    fn(net)
    c = Conn(net, 200, ATT, 40001, SRV, 8080); c.send(0, http_get("/b")); c.close()
    net.write(path)                                             # file grew
    assert st.ingest_pcap(str(path)) == 2
    assert st.streams({})[0] == 2                               # replaced, not duplicated


def test_sort_filter_and_sigs(traffic):
    st = Store()
    st.ingest_pcap(str(traffic))
    st.set("checker", [CHK])
    _, rows = st.streams({}, sort="bytes_s", desc=True)
    assert rows[0]["bytes_s"] >= rows[-1]["bytes_s"]
    assert st.streams({"q": "steal"})[0] == 2
    assert st.streams({"dst_port": 31337})[0] == 1
    sigs = {s["sig"]: s for s in st.sigs()}
    assert sigs["GET /steal"]["n"] == 2 and sigs["GET /steal"]["leaks"] == 1
    assert "GET /notes/{n}" not in sigs                          # checker traffic hidden
    stats = st.stats()
    assert stats["totals"]["streams"] == 6 and stats["totals"]["leaks"] == 2


def test_stream_detail_has_messages_exchanges_and_related_logs(traffic):
    st = Store()
    st.ingest_pcap(str(traffic))
    st.ingest_logs([f'{ATT} - - [01/Jan/1970:00:16:50 +0000] "GET /steal HTTP/1.1" 200 33 "-" "curl"'], "notes")
    sid = st.streams({"src_ip": ATT}, sort="start", desc=False)[1][0]["id"]
    doc = st.stream(sid)
    assert doc["exchanges"][0]["method"] == "GET" and doc["messages"][0]["dir"] == 0
    assert any(l["path"] == "/steal" for l in st.stream(st.streams({"src_ip": ATT}, "start", False)[1][2]["id"])["logs"])


def test_big_ingest_is_fast(tmp_path):
    def fn(net):
        for i in range(3000):
            c = Conn(net, 100 + i * 0.01, f"10.60.{i % 200}.1", 20000 + i % 40000, SRV, 8080)
            c.send(0, http_get(f"/n/{i}")); c.send(1, http_resp(b"ok")); c.close()
    path = build(tmp_path, fn)
    st = Store()
    t0 = time.time()
    assert st.ingest_pcap(str(path)) == 3000
    assert time.time() - t0 < 30
    assert st.streams({"q": "/n/2999"})[0] == 1


# ---------------------------------------------------------------- logs
def test_log_parsing():
    n = logparse.parse_line('1.2.3.4 - - [10/Oct/2026:13:55:36 +0400] "POST /login HTTP/1.1" 401 12 "-" "x"')
    assert (n["ip"], n["method"], n["path"], n["status"], n["size"]) == ("1.2.3.4", "POST", "/login", 401, 12)
    d = logparse.parse_line('2026-12-12T13:00:01.123456789Z 10.60.3.1 - "GET /a?b=1 HTTP/1.1" 500 -')
    assert d["ip"] == "10.60.3.1" and d["path"] == "/a?b=1" and d["status"] == 500
    assert logparse.parse_line("no timestamp here") is None


# ---------------------------------------------------------------- code generation (behavioural)
class App(BaseHTTPRequestHandler):
    tokens = set()

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/login" and body.get("user") == "mallory":
            tok = "tok-" + os.urandom(6).hex()          # a NEW token on every login
            App.tokens.add(tok)
            self._send(200, {"ok": True, "data": {"token": tok}})
        else:
            self._send(403, {"ok": False})

    def do_GET(self):
        tok = self.path.split("token=")[-1]
        if self.path.startswith("/secret") and tok in App.tokens:
            self._send(200, {"flag": FLAG})
        else:
            self._send(403, {"ok": False})


@pytest.fixture
def app():
    srv = HTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_generated_requests_script_substitutes_fresh_tokens(tmp_path, app):
    """Captured: login -> token OLD -> /secret?token=OLD.  Replay must use the *new* token."""
    old = "tok-aaaaaaaaaaaa"
    login_body = b'{"user": "mallory"}'

    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        c.send(0, b"POST /login HTTP/1.1\r\nHost: s\r\nContent-Type: application/json\r\nUser-Agent: evil/1\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(login_body) + login_body)
        c.send(1, http_resp(json.dumps({"ok": True, "data": {"token": old}}).encode(),
                            extra="Content-Type: application/json\r\n"))
        c.close()
        c = Conn(net, 101, ATT, 40001, SRV, 8080)
        c.send(0, http_get(f"/secret?token={old}"))
        c.send(1, http_resp(json.dumps({"flag": FLAG}).encode()))
        c.close()
    st = Store()
    st.ingest_pcap(str(build(tmp_path, fn)))
    chain_id = st.streams({})[1][0]["chain_id"]
    code = codegen.gen_requests(st.chain(chain_id))
    assert old not in code and "jget(r1, 'data', 'token')" in code
    script = tmp_path / "exploit.py"
    script.write_text(code)
    out = subprocess.run([sys.executable, str(script), "127.0.0.1", str(app)], capture_output=True, text=True,
                         timeout=20)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == [FLAG]


def test_generated_script_flags_unextractable_tokens(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        c.send(0, http_get("/page")); c.send(1, http_resp(b"<input name=csrf value=Zx9fQ2LmP7Rw>")); c.close()
        c = Conn(net, 101, ATT, 40001, SRV, 8080)
        c.send(0, http_get("/act?csrf=Zx9fQ2LmP7Rw")); c.send(1, http_resp(b"done")); c.close()
    st = Store()
    st.ingest_pcap(str(build(tmp_path, fn)))
    code = codegen.gen_requests(st.chain(st.streams({})[1][0]["chain_id"]))
    assert "NOTE: 'Zx9fQ2LmP7Rw'" in code
    compile(code, "x", "exec")


def test_generated_raw_script_replays_bytes_and_prints_flags(tmp_path):
    got = []
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)

    def serve_once():
        c, _ = ls.accept()
        got.append(c.recv(100))
        c.sendall(b"\xff\xfe leaked " + FLAG.encode())
        c.close()
    threading.Thread(target=serve_once, daemon=True).start()

    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 31337)
        c.send(0, b"\x01\x02HELLO\x00bin"); c.send(1, b"\xff\xfe" + FLAG.encode()); c.close()
    st = Store()
    st.ingest_pcap(str(build(tmp_path, fn)))
    code = codegen.gen_raw(st.stream(st.streams({})[1][0]["id"]))
    (tmp_path / "r.py").write_text(code)
    out = subprocess.run([sys.executable, str(tmp_path / "r.py"), "127.0.0.1", str(ls.getsockname()[1])],
                         capture_output=True, text=True, timeout=20)
    assert got == [b"\x01\x02HELLO\x00bin"] and out.stdout.split() == [FLAG]


def test_curl_generation(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080)
        c.send(0, b"POST /x HTTP/1.1\r\nHost: t:80\r\nX-A: it's\r\nContent-Length: 4\r\n\r\na'b\"")
        c.send(1, http_resp(b"k")); c.close()
    st = Store(); st.ingest_pcap(str(build(tmp_path, fn)))
    curl = codegen.gen_curl(st.stream(1))
    assert curl.startswith("curl -sS -i -X POST") and "http://t:80/x" in curl
    assert subprocess.run(["bash", "-n", "-c", curl]).returncode == 0     # valid shell quoting


def test_fix_content_length():
    raw = b"POST /a HTTP/1.1\nHost: x\nContent-Length: 1\n\nhello world"
    fixed = codegen.fix_content_length(raw)
    assert b"Content-Length: 11\r\n\r\nhello world" in fixed and b"\r\n" in fixed.split(b"\r\n\r\n")[0]
    assert codegen.fix_content_length(b"\x01\x02binary") == b"\x01\x02binary"


# ---------------------------------------------------------------- web API
@pytest.fixture
def api(traffic):
    st = Store()
    st.ingest_pcap(str(traffic))
    st.set("checker", [CHK])
    srv = server.serve(st, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base
    srv.shutdown()


def jget(url):
    return json.load(urllib.request.urlopen(url, timeout=5))


def jpost(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "X-XA": "1"})
    return json.load(urllib.request.urlopen(req, timeout=10))


def test_api_endpoints(api):
    assert b"<html" in urllib.request.urlopen(api + "/").read().lower()
    r = jget(api + "/api/streams?leak=1&sort=bytes_s&dir=desc")
    assert r["total"] == 2
    sid = r["rows"][0]["id"]
    d = jget(f"{api}/api/stream/{sid}")
    assert d["messages"][0]["b64"] and "text" in d["messages"][0]
    assert jget(api + "/api/chains?leak=1")
    assert jget(api + "/api/sigs")[0]["sig"]
    assert jget(api + "/api/stats")["totals"]["streams"] == 6
    code = urllib.request.urlopen(f"{api}/api/gen?stream={sid}&fmt=raw").read().decode()
    compile(code, "g", "exec")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(api + "/api/stream/99999")
    assert e.value.code == 404


def test_api_rejects_foreign_host_header(api):
    req = urllib.request.Request(api + "/api/stats", headers={"Host": "evil.example.com"})
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 403
    req = urllib.request.Request(api + "/api/settings", json.dumps({"checker": []}).encode(),
                                 {"Origin": "http://evil.example.com", "X-XA": "1"})
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 403


def test_api_replay_and_settings(api):
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
    seen = []

    def once():
        c, _ = ls.accept(); seen.append(c.recv(4096)); c.sendall(http_resp(FLAG.encode())); c.close()
    threading.Thread(target=once, daemon=True).start()
    text = "POST /x HTTP/1.1\nHost: a\nContent-Length: 1\n\nedited body"
    r = jpost(api + "/api/replay", {"host": "127.0.0.1", "port": ls.getsockname()[1], "text": text, "fix_cl": True})
    assert r["flags"] == [FLAG] and b"Content-Length: 11" in seen[0]
    bad = jpost(api + "/api/settings", {"chain_gap": 5})
    assert bad["chain_gap"] == 5
    with pytest.raises(urllib.error.HTTPError) as e:
        jpost(api + "/api/replay", {"host": "127.0.0.1", "port": 1, "text": "x"})   # refused connection
    assert e.value.code == 400


def test_watcher_ingests_settled_files_only(tmp_path):
    def fn(net):
        c = Conn(net, 100, ATT, 40000, SRV, 8080); c.send(0, http_get("/w")); c.send(1, http_resp(b"x")); c.close()
    d = tmp_path / "caps"; d.mkdir()
    build(d, fn, name="a.pcap")
    st = Store()
    stop = threading.Event()
    t = threading.Thread(target=server.watch, args=(st, d, None, 0.2, 0.5, stop), daemon=True)
    t.start()
    time.sleep(0.2)
    assert st.streams({})[0] == 0                                   # still "being written"
    time.sleep(1.0)
    assert st.streams({})[0] == 1
    (d / "bad.pcap").write_bytes(b"junk")                           # must not kill the watcher
    build(d, fn, name="b.pcap")
    time.sleep(1.5)
    stop.set()
    assert st.streams({})[0] >= 1


def test_sessions_survive_restart_and_store_only_hashes(tmp_path):
    from xa.auth import Sessions
    path = str(tmp_path / "s.json")
    a = Sessions(path=path)
    token = a.create("alice", "admin")
    assert token not in open(path).read()                      # only a hash is on disk
    assert oct((tmp_path / "s.json").stat().st_mode & 0o777) == "0o600"
    b = Sessions(path=path)                                    # "restart"
    assert b.get(token)["user"] == "alice"
    b.delete(token)
    assert Sessions(path=path).get(token) is None              # logout is persisted too


def test_expired_and_corrupt_session_files_are_ignored(tmp_path):
    from xa.auth import Sessions
    p = tmp_path / "s.json"
    p.write_text("{not json")
    assert Sessions(path=str(p)).data == {}
    s = Sessions(ttl=-1, path=str(p))
    t = s.create("bob", "member")
    assert Sessions(path=str(p)).get(t) is None
