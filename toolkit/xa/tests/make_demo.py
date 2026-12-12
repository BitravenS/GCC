#!/usr/bin/env python3
"""Write a demo pcap + access log: checker rounds, a 3-step attack chain, a scanner, a raw-protocol
exploit and a hostile payload (to check that the UI escapes everything).
    python tests/make_demo.py OUTDIR   &&   python -m xa --db OUTDIR/demo.db ingest OUTDIR/*.pcap"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pcapgen import Conn, Net, http_get, http_resp  # noqa: E402

FLAG = "Q7ZM2K9XB4TNLP0R5VDC8HGJ1YWS3AF="
SRV, CHK = "10.60.1.1", "10.10.10.10"
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
t0 = time.time() - 600
net, log = Net(), []


def http(t, src, sport, port, req, resp):
    c = Conn(net, t, src, sport, SRV, port)
    c.send(0, req); c.send(1, resp); return c.close()


port = 20000
for rnd in range(10):                                   # checker: put + get flag every round
    t = t0 + rnd * 60
    body = json.dumps({"user": f"u{rnd}", "note": FLAG[:-1] + "x="}).encode()
    http(t, CHK, port := port + 1, 8080, b"POST /api/notes HTTP/1.1\r\nHost: s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body, http_resp(b'{"id": %d}' % rnd))
    http(t + 1, CHK, port := port + 1, 8080, http_get(f"/api/notes/{rnd}"), http_resp(json.dumps({"note": FLAG}).encode(), extra="Content-Type: application/json\r\n"))
for rnd in range(0, 10, 3):                             # attack chain: register -> login -> steal
    t = t0 + rnd * 60 + 20
    reg = json.dumps({"user": "mallory", "pw": "pw"}).encode()
    http(t, "10.60.7.1", port := port + 1, 8080, b"POST /api/register HTTP/1.1\r\nHost: s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(reg) + reg, http_resp(b'{"ok": true}'))
    tok = f"tok-{rnd:02d}abcdef0123"
    http(t + 2, "10.60.7.1", port := port + 1, 8080, b"POST /api/login HTTP/1.1\r\nHost: s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(reg) + reg,
         http_resp(json.dumps({"ok": True, "data": {"token": tok}}).encode(), extra="Content-Type: application/json\r\n"))
    http(t + 4, "10.60.7.1", port := port + 1, 8080, http_get(f"/api/admin/export?token={tok}&id={rnd}"), http_resp(json.dumps({"flags": [FLAG]}).encode()))
    log.append(f'10.60.7.1 - - [{time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(t + 4))}] "GET /api/admin/export?token={tok} HTTP/1.1" 200 60 "-" "python-requests/2.31"')
for i in range(25):                                     # scanner
    http(t0 + 200 + i * 0.3, "10.60.8.1", port := port + 1, 8080, http_get(f"/{['admin','.git/config','wp-login.php','backup.zip','debug'][i % 5]}"), http_resp(b"nope", status="404 Not Found"))
c = Conn(net, t0 + 300, "10.60.9.1", port := port + 1, SRV, 31337)  # raw binary protocol exploit
c.send(0, b"\x01\x02GETKEY\x00" + b"A" * 64); c.send(1, b"\xff\xfeKEY:" + FLAG.encode()); c.close()
c = Conn(net, t0 + 330, "10.60.5.1", port := port + 1, SRV, 31338)   # interactive netcat session, server speaks first
c.send(1, b"== Vault ==\n1) login\n2) get secret\n> "); c.send(0, b"1\n"); c.send(1, b"user: ")
c.send(0, b"mallory\n"); c.send(1, b"hello mallory\n> "); c.send(0, b"2\n"); c.send(1, f"secret: {FLAG}\n> ".encode()); c.close()
http(t0 + 310, "10.60.6.1", port := port + 1, 8080,   # hostile payload in the traffic itself
     b"GET /<img src=x onerror=window.__pwned=1><script>window.__pwned=2</script> HTTP/1.1\r\nHost: s\r\n\r\n",
     http_resp(b"<img src=x onerror=window.__pwned=3>" + FLAG.encode()))
net.write(out / "demo.pcap")
(out / "access.log").write_text("\n".join(log) + "\n")
print("wrote", out)
