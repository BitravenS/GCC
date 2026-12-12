from __future__ import annotations
import argparse
import getpass
import sys
import threading
from pathlib import Path

from .auth import UserStore
from .server import serve, watch
from .store import Store


def pcaps(paths):
    for p in map(Path, paths):
        yield from (sorted(p.glob("*.pcap")) if p.is_dir() else [p])


def ask_password(given, confirm=True):
    if given:
        return given
    pw = getpass.getpass("password: ")
    if confirm and getpass.getpass("again:    ") != pw:
        sys.exit("passwords differ")
    return pw


def main(argv=None):
    ap = argparse.ArgumentParser(prog="xa", description="A/D toolkit web app: attack traffic analyzer, tracker, team login")
    ap.add_argument("--db", default="xa.db", help="database file (default xa.db)")
    ap.add_argument("--users-file", default="xa-users.json", help="login accounts (default xa-users.json)")
    ap.add_argument("--sessions-file", default="xa-sessions.json", help="keeps logins alive across restarts (default xa-sessions.json)")
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("users", help="manage logins for teammates")
    p.add_argument("action", choices=["add", "list", "del", "passwd"])
    p.add_argument("name", nargs="?"); p.add_argument("--role", default="member", choices=["admin", "member"])
    p.add_argument("--password", help="avoid: shows up in shell history; omit to be prompted")

    p = sp.add_parser("ingest", help="parse pcaps into the database")
    p.add_argument("paths", nargs="+"); p.add_argument("--port", type=int, action="append", help="service port(s)")
    p.add_argument("--force", action="store_true")
    p = sp.add_parser("logs", help="ingest access/container logs")
    p.add_argument("files", nargs="+"); p.add_argument("--service", default="")
    p = sp.add_parser("serve", help="run the web app")
    p.add_argument("--host", default="127.0.0.1", help="0.0.0.0 for teammates (requires users)")
    p.add_argument("--web-port", type=int, default=8088)
    p.add_argument("--watch", help="directory of rotating pcaps to ingest continuously")
    p.add_argument("--port", type=int, action="append", help="service port(s) to analyse")
    p.add_argument("--checker", action="append", help="checker IP/CIDR (hidden as legitimate traffic)")
    p.add_argument("--own", action="append", help="own team IP/CIDR")
    p.add_argument("--flag-regex")
    p.add_argument("--no-replay", action="store_true")
    p.add_argument("--replay-allow", action="append", help="only allow replay to these CIDRs (e.g. 10.60.0.0/16)")
    p.add_argument("--replay-deny", action="append",
                   help="never replay to these (the board, the checker, organisers: rule 8.6)")
    p.add_argument("--link", action="append", metavar="NAME=URL", help="shortcut shown in the app (farm, board, ...)")
    p.add_argument("--tls-cert"); p.add_argument("--tls-key")
    p = sp.add_parser("gen", help="print a replay script")
    p.add_argument("--stream", type=int); p.add_argument("--chain", type=int)
    p.add_argument("--fmt", default="requests", choices=["requests", "raw", "curl"])
    a = ap.parse_args(argv)

    users = UserStore(a.users_file)
    if a.cmd == "users":
        try:
            if a.action == "list":
                for u in users.list():
                    print(f"{u['name']:20} {u['role']}")
                return
            if not a.name:
                sys.exit("give a user name")
            if a.action == "add":
                users.add(a.name, ask_password(a.password), a.role)
                print(f"added {a.name} ({a.role})")
            elif a.action == "passwd":
                users.set_password(a.name, ask_password(a.password))
                print(f"password changed for {a.name}")
            else:
                users.remove(a.name)
                print(f"removed {a.name}")
        except ValueError as e:
            sys.exit(f"error: {e}")
        return

    st = Store(a.db)
    if a.cmd == "ingest":
        for f in pcaps(a.paths):
            print(f"{f}: {st.ingest_pcap(str(f), a.port, a.force)} streams")
    elif a.cmd == "logs":
        for f in a.files:
            with open(f, errors="replace") as fh:
                print(f"{f}: {st.ingest_logs(fh, a.service, f)} lines")
    elif a.cmd == "gen":
        from . import codegen
        docs = st.chain(a.chain) if a.chain else [st.stream(a.stream)]
        rx = st.get("flag_regex")
        print(codegen.gen_requests(docs, rx) if a.fmt == "requests" else
              codegen.gen_raw(docs[0], rx) if a.fmt == "raw" else codegen.gen_curl(docs[0]))
    elif a.cmd == "serve":
        if a.checker: st.set("checker", a.checker)
        if a.own: st.set("own", a.own)
        if a.flag_regex: st.set("flag_regex", a.flag_regex)
        if a.link:
            st.set("links", [{"name": n, "url": u} for n, _, u in (x.partition("=") for x in a.link)])
        if bool(a.tls_cert) != bool(a.tls_key):
            sys.exit("--tls-cert and --tls-key go together")
        use_users = users if users.count() else None
        try:
            srv = serve(st, a.host, a.web_port, not a.no_replay, use_users, a.replay_allow or (), a.replay_deny or (),
                        (a.tls_cert, a.tls_key) if a.tls_cert else None, sessions_file=a.sessions_file)
        except ValueError as e:
            sys.exit(f"error: {e}\n  create a login first:  python -m xa users add alice --role admin")
        if a.watch:
            threading.Thread(target=watch, args=(st, a.watch, a.port), daemon=True).start()
        scheme = "https" if a.tls_cert else "http"
        print(f"{scheme}://{a.host}:{a.web_port}   db={a.db}   login={'on (' + str(users.count()) + ' users)' if use_users else 'OFF (loopback only)'}", flush=True)
        if use_users and not a.tls_cert and a.host not in ("127.0.0.1", "localhost"):
            print("note: plain HTTP - passwords cross the LAN unencrypted; use --tls-cert/--tls-key for HTTPS", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    sys.exit(main())
