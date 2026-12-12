#!/usr/bin/env python3
"""Tiny netcat-style menu service for trying the analyzer on plain TCP:
    python tests/vault_service.py --port 31337          then:  nc 127.0.0.1 31337
It sends its banner after 0.4 s and ignores input that arrives earlier (like many CTF services)."""
import argparse
import socket
import threading
import time

FLAG = "Q7ZM2K9XB4TNLP0R5VDC8HGJ1YWS3AF="


def handle(c, flag, delay):
    ready, state, buf = threading.Event(), "menu", b""

    def banner():
        time.sleep(delay)
        c.sendall(b"== Vault ==\n1) login\n2) get secret\n> ")
        ready.set()
    threading.Thread(target=banner, daemon=True).start()
    try:
        while True:
            d = c.recv(4096)
            if not d:
                return
            if not ready.is_set():
                continue
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if state == "menu" and line == b"1":
                    state = "user"; c.sendall(b"user: ")
                elif state == "user":
                    state = "menu"; c.sendall(b"hello " + line + b"\n> ")
                elif state == "menu" and line == b"2":
                    c.sendall(f"secret: {flag}\n> ".encode())
                else:
                    c.sendall(b"?\n> ")
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=31337); ap.add_argument("--flag", default=FLAG)
    ap.add_argument("--delay", type=float, default=0.4)
    a = ap.parse_args()
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", a.port)); s.listen(16)
    print(f"vault on 127.0.0.1:{a.port}", flush=True)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, a.flag, a.delay), daemon=True).start()


if __name__ == "__main__":
    main()
