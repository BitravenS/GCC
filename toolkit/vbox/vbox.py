#!/usr/bin/env python3
"""vbox - snapshot / patch / restore for the services on your vulnbox.  (python3.8+, stdlib only)

    vbox.py add notes /srv/notes --restart "docker compose up -d --build" \
            --health "curl -fsS http://127.0.0.1:8080/ >/dev/null" --data /srv/notes/data
    vbox.py discover /srv                  # find compose projects and register them
    vbox.py snapshot notes -m "original"   # do this FIRST, for every service
    vbox.py diff notes                     # what changed since the last snapshot (patch format)
    vbox.py patch notes fix.patch          # snapshot -> dry run -> apply -> restart -> health -> rollback on failure
    vbox.py restore notes                  # back to the latest snapshot (a safety snapshot is taken first)
    vbox.py list / status / health / restart

Data directories (databases, uploads) are never touched by restore unless --with-data is given:
the checker keeps old flags in them and a restore that wipes them turns into CORRUPT.
Nothing here changes network settings, firewalls or system accounts (rules 8.9-8.12).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HOME = Path(os.environ.get("VBOX_HOME", Path.home() / ".vbox"))
CONFIG = HOME / "config.json"
DEFAULT_EXCLUDES = [".git", "node_modules", "__pycache__", "*.pyc", "*.log", "*.orig", "*.rej"]


class VboxError(Exception):
    pass


# ------------------------------------------------------------------ config
def load_config() -> dict:
    if CONFIG.exists():
        return json.loads(CONFIG.read_text())
    return {"services": {}, "health_retries": 5, "health_delay": 3.0}


def save_config(cfg: dict):
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2))
    os.replace(tmp, CONFIG)


def service(cfg: dict, name: str) -> dict:
    try:
        return cfg["services"][name]
    except KeyError:
        raise VboxError(f"unknown service {name!r}; known: {', '.join(cfg['services']) or '(none)'}")


def backups_dir(name: str) -> Path:
    d = HOME / "backups" / name
    d.mkdir(parents=True, exist_ok=True)
    return d


# ------------------------------------------------------------------ file selection
def _excluded(rel: str, patterns) -> bool:
    import fnmatch
    parts = rel.split("/")
    return any(fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(rel, pat) for pat in patterns for p in parts)


def _rel_data(svc) -> list:
    root = Path(svc["path"]).resolve()
    out = []
    for d in svc.get("data", []):
        p = Path(d)
        p = (root / p) if not p.is_absolute() else p
        try:
            out.append(p.resolve().relative_to(root).as_posix())
        except ValueError:
            pass  # data outside the service dir is never part of a snapshot
    return out


def iter_files(svc, include_data=False):
    """Yield (relative posix path, absolute Path) for everything a snapshot covers."""
    root = Path(svc["path"])
    excludes = svc.get("exclude", DEFAULT_EXCLUDES)
    data = [] if include_data else _rel_data(svc)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirnames:
            rel = f"{rel_dir}/{d}".lstrip("/")
            if _excluded(rel, excludes) or rel in data:
                continue
            keep.append(d)
            if os.path.islink(os.path.join(dirpath, d)):
                yield rel, Path(dirpath) / d       # symlinked dir is stored as a link, not followed
                keep.remove(d)
        dirnames[:] = keep
        for f in filenames:
            rel = f"{rel_dir}/{f}".lstrip("/")
            if not _excluded(rel, excludes):
                yield rel, Path(dirpath) / f


def sha256(path: Path) -> str:
    if path.is_symlink():
        return "link:" + os.readlink(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ snapshots
def list_snapshots(name: str) -> list:
    out = []
    for p in sorted(backups_dir(name).glob("*.json")):
        try:
            out.append(json.loads(p.read_text()))
        except ValueError:
            continue
    return out


def find_snapshot(name: str, ref: str | None) -> dict:
    snaps = list_snapshots(name)
    if not snaps:
        raise VboxError(f"no snapshots for {name}; run: vbox.py snapshot {name}")
    if ref in (None, "", "latest"):
        return snaps[-1]
    if ref.startswith("~") and ref[1:].isdigit():       # ~1 = one before the latest
        i = int(ref[1:])
        if i >= len(snaps):
            raise VboxError(f"only {len(snaps)} snapshots")
        return snaps[-1 - i]
    for s in reversed(snaps):
        if s["id"] == ref or s["id"].startswith(ref) or s.get("label") == ref:
            return s
    raise VboxError(f"no snapshot matches {ref!r}")


def take_snapshot(cfg, name: str, label: str = "", with_data=False) -> dict:
    svc = service(cfg, name)
    root = Path(svc["path"])
    if not root.is_dir():
        raise VboxError(f"{root} is not a directory")
    snap_id = time.strftime("%Y%m%d-%H%M%S") + f"-{int((time.time() % 1) * 1000):03d}"
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)[:40]
    base = f"{snap_id}{'_' + safe if safe else ''}"
    archive = backups_dir(name) / f"{base}.tar.gz"
    manifest = {"id": base, "label": label, "service": name, "path": str(root), "time": time.time(),
                "with_data": with_data, "files": {}}
    tmp = archive.with_suffix(".part")
    with tarfile.open(tmp, "w:gz") as tar:
        for rel, p in iter_files(svc, with_data):
            try:
                tar.add(p, arcname=rel, recursive=False)
                manifest["files"][rel] = sha256(p)
            except (OSError, PermissionError) as e:
                print(f"warning: skipped {rel}: {e}", file=sys.stderr)
    os.replace(tmp, archive)
    (backups_dir(name) / f"{base}.json").write_text(json.dumps(manifest))
    return manifest


def open_snapshot(name: str, snap: dict) -> tarfile.TarFile:
    return tarfile.open(backups_dir(name) / f"{snap['id']}.tar.gz", "r:gz")


# ------------------------------------------------------------------ diff
def _is_text(b: bytes) -> bool:
    return b"\0" not in b[:8000]


def make_diff(cfg, name: str, ref: str | None = None) -> str:
    """Unified diff (a/ b/ prefixes, apply with -p1) from a snapshot to the live tree."""
    svc = service(cfg, name)
    snap = find_snapshot(name, ref)
    out = []
    current = dict(iter_files(svc, snap.get("with_data", False)))
    with open_snapshot(name, snap) as tar:
        members = {m.name: m for m in tar.getmembers() if m.isfile()}
        for rel in sorted(set(members) | set(current)):
            old = tar.extractfile(members[rel]).read() if rel in members else None
            p = current.get(rel)
            new = p.read_bytes() if p is not None and p.is_file() and not p.is_symlink() else None
            if old == new:
                continue
            if (old is not None and not _is_text(old)) or (new is not None and not _is_text(new)):
                out.append(f"Binary file {rel} differs\n")
                continue
            a = (old or b"").decode("utf-8", "replace").splitlines(keepends=True)
            b = (new or b"").decode("utf-8", "replace").splitlines(keepends=True)
            fa = f"a/{rel}" if old is not None else "/dev/null"
            fb = f"b/{rel}" if new is not None else "/dev/null"
            out.extend(difflib.unified_diff(a, b, fa, fb))
            if a and not a[-1].endswith("\n") or b and not b[-1].endswith("\n"):
                out.append("\n\\ No newline at end of file\n")
    return "".join(out)


# ------------------------------------------------------------------ commands run on the box
def run_shell(cmd: str, cwd: str, timeout=600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def default_restart(svc) -> str:
    root = Path(svc["path"])
    for f in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        if (root / f).exists():
            return "docker compose up -d --build"
    raise VboxError("no restart command: use `add --restart CMD`")


def restart(cfg, name: str) -> bool:
    svc = service(cfg, name)
    cmd = svc.get("restart") or default_restart(svc)
    print(f"[{name}] restart: {cmd}")
    r = run_shell(cmd, svc["path"])
    if r.returncode != 0:
        print((r.stdout + r.stderr)[-2000:], file=sys.stderr)
    return r.returncode == 0


def health(cfg, name: str, retries=None, delay=None) -> bool:
    svc = service(cfg, name)
    checks = svc.get("health", [])
    if not checks:
        print(f"[{name}] no health checks configured (add --health); assuming healthy")
        return True
    retries = cfg.get("health_retries", 5) if retries is None else retries
    delay = cfg.get("health_delay", 3.0) if delay is None else delay
    for attempt in range(1, retries + 1):
        failed = [c for c in checks if run_shell(c, svc["path"], timeout=60).returncode != 0]
        if not failed:
            print(f"[{name}] healthy")
            return True
        print(f"[{name}] health attempt {attempt}/{retries} failed: {failed[0]}")
        if attempt < retries:
            time.sleep(delay)
    return False


# ------------------------------------------------------------------ restore
def restore_tree(cfg, name: str, snap: dict, with_data=False):
    svc = service(cfg, name)
    root = Path(svc["path"])
    data = [] if with_data else _rel_data(svc)
    with open_snapshot(name, snap) as tar:
        wanted = {m.name for m in tar.getmembers()}
        # 1. delete what the snapshot does not have (but never data dirs / excluded files)
        for rel, p in sorted(iter_files(svc, include_data=with_data), reverse=True):
            if rel not in wanted:
                try:
                    p.unlink() if (p.is_file() or p.is_symlink()) else None
                except OSError as e:
                    print(f"warning: cannot remove {rel}: {e}", file=sys.stderr)
        # 2. write every snapshot member back
        try:   # same filesystem as the service if we can, so the final replace is atomic
            tmpdir = tempfile.TemporaryDirectory(dir=root.parent)
        except OSError:
            tmpdir = tempfile.TemporaryDirectory()
        trusted = {"filter": "fully_trusted"} if hasattr(tarfile, "fully_trusted_filter") else {}
        with tmpdir as tmp:
            for m in tar.getmembers():
                if m.name.startswith("/") or ".." in Path(m.name).parts:
                    raise VboxError(f"unsafe path in snapshot: {m.name}")
                if any(m.name == d or m.name.startswith(d + "/") for d in data):
                    continue
                tar.extract(m, tmp, **trusted)
                src, dst = Path(tmp) / m.name, root / m.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                if dst.is_symlink() or dst.is_file():
                    dst.unlink()
                os.replace(src, dst) if not m.isdir() else dst.mkdir(exist_ok=True)
    # remove directories left empty by step 1
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        rel = Path(dirpath).relative_to(root).as_posix()
        if rel != "." and not dirnames and not filenames and not _excluded(rel, svc.get("exclude", DEFAULT_EXCLUDES)) \
                and rel not in data:
            try:
                os.rmdir(dirpath)
            except OSError:
                pass


# ------------------------------------------------------------------ patch
def deleted_by_patch(patch_text: str, strip: int) -> list:
    """Paths a unified diff deletes ('--- a/x' followed by '+++ /dev/null')."""
    out, lines = [], patch_text.splitlines()
    for i, line in enumerate(lines[:-1]):
        if line.startswith("--- ") and lines[i + 1].startswith("+++ /dev/null"):
            name = line[4:].split("\t")[0].strip()
            out.append("/".join(name.split("/")[strip:]))
    return out


def cmd_patch(cfg, name, patch_text: str, strip=1, do_restart=True, rollback=True, label=""):
    svc = service(cfg, name)
    root = svc["path"]
    snap = take_snapshot(cfg, name, f"pre-patch {label}".strip())
    print(f"[{name}] snapshot {snap['id']} ({len(snap['files'])} files)")
    saved = backups_dir(name) / "patches"
    saved.mkdir(exist_ok=True)
    pfile = saved / f"{snap['id']}.patch"
    pfile.write_text(patch_text)
    base = ["patch", f"-p{strip}", "-d", root, "-i", str(pfile)]
    before = {rel for rel, _ in iter_files(svc)}
    dry = subprocess.run(base + ["--dry-run"], capture_output=True, text=True)
    if dry.returncode != 0:
        raise VboxError("patch does not apply cleanly (nothing was changed):\n" + dry.stdout + dry.stderr)
    real = subprocess.run(base, capture_output=True, text=True)
    if real.returncode != 0:
        restore_tree(cfg, name, snap)
        raise VboxError("patch failed halfway, tree restored:\n" + real.stdout + real.stderr)
    for rel in deleted_by_patch(patch_text, strip):      # BSD patch leaves deleted files behind, empty
        f = Path(root) / rel
        if f.is_file() and f.stat().st_size == 0:
            f.unlink()
    for rel, p in list(iter_files(svc)):                 # tidy backup files created by patch(1)
        if rel not in before and rel.endswith((".orig", ".rej")):
            p.unlink()
    print(real.stdout.strip())
    if not do_restart:
        return True
    ok = restart(cfg, name) and health(cfg, name)
    if ok:
        print(f"[{name}] patch applied, service healthy")
        return True
    print(f"[{name}] SERVICE UNHEALTHY after patch", file=sys.stderr)
    if rollback:
        restore_tree(cfg, name, snap)
        restart(cfg, name)
        healthy = health(cfg, name)
        print(f"[{name}] rolled back to {snap['id']} ({'healthy' if healthy else 'STILL UNHEALTHY'})",
              file=sys.stderr)
    return False


# ------------------------------------------------------------------ cli
def discover(root: str) -> list:
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        depth = Path(dirpath).relative_to(root).parts
        if len(depth) > 3:
            dirnames[:] = []
            continue
        if any(f in filenames for f in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")):
            found.append(dirpath)
            dirnames[:] = []                      # do not descend into a project
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("add"); p.add_argument("name"); p.add_argument("path")
    p.add_argument("--restart"); p.add_argument("--health", action="append", default=[])
    p.add_argument("--data", action="append", default=[]); p.add_argument("--exclude", action="append")
    p = sp.add_parser("discover"); p.add_argument("root")
    p = sp.add_parser("snapshot"); p.add_argument("name", nargs="?"); p.add_argument("-m", "--message", default="")
    p.add_argument("--with-data", action="store_true")
    p = sp.add_parser("list"); p.add_argument("name", nargs="?")
    p = sp.add_parser("diff"); p.add_argument("name"); p.add_argument("snapshot", nargs="?")
    p = sp.add_parser("patch"); p.add_argument("name"); p.add_argument("file", help="patch file or - for stdin")
    p.add_argument("-p", "--strip", type=int, default=1); p.add_argument("--no-restart", action="store_true")
    p.add_argument("--no-rollback", action="store_true"); p.add_argument("-m", "--message", default="")
    p = sp.add_parser("restore"); p.add_argument("name"); p.add_argument("snapshot", nargs="?")
    p.add_argument("--with-data", action="store_true"); p.add_argument("--no-restart", action="store_true")
    for c in ("restart", "health"):
        p = sp.add_parser(c); p.add_argument("name", nargs="?")
    sp.add_parser("status")
    a = ap.parse_args(argv)

    cfg = load_config()
    try:
        names = [a.name] if getattr(a, "name", None) else list(cfg["services"])
        if a.cmd == "add":
            cfg["services"][a.name] = {"path": str(Path(a.path).resolve()), "restart": a.restart,
                                       "health": a.health, "data": a.data,
                                       "exclude": a.exclude or DEFAULT_EXCLUDES}
            save_config(cfg)
            print(f"added {a.name}")
        elif a.cmd == "discover":
            for d in discover(a.root):
                n = Path(d).name
                cfg["services"].setdefault(n, {"path": d, "restart": None, "health": [], "data": [],
                                               "exclude": DEFAULT_EXCLUDES})
                print(f"found {n}: {d}")
            save_config(cfg)
        elif a.cmd == "snapshot":
            for n in names:
                s = take_snapshot(cfg, n, a.message, a.with_data)
                print(f"[{n}] {s['id']}  {len(s['files'])} files")
        elif a.cmd == "list":
            for n in names:
                for s in list_snapshots(n):
                    print(f"{n:15} {s['id']:36} {len(s['files']):5} files  {s.get('label', '')}")
        elif a.cmd == "diff":
            sys.stdout.write(make_diff(cfg, a.name, a.snapshot))
        elif a.cmd == "patch":
            text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text()
            return 0 if cmd_patch(cfg, a.name, text, a.strip, not a.no_restart, not a.no_rollback,
                                  a.message) else 2
        elif a.cmd == "restore":
            snap = find_snapshot(a.name, a.snapshot)
            safety = take_snapshot(cfg, a.name, "pre-restore", with_data=False)
            print(f"[{a.name}] safety snapshot {safety['id']}")
            restore_tree(cfg, a.name, snap, a.with_data)
            print(f"[{a.name}] restored {snap['id']}")
            if not a.no_restart:
                return 0 if restart(cfg, a.name) and health(cfg, a.name) else 2
        elif a.cmd == "restart":
            return 0 if all([restart(cfg, n) for n in names]) else 2
        elif a.cmd == "health":
            return 0 if all([health(cfg, n, retries=1) for n in names]) else 2
        elif a.cmd == "status":
            for n, s in cfg["services"].items():
                snaps = list_snapshots(n)
                last = snaps[-1]["id"] if snaps else "NO SNAPSHOT"
                print(f"{n:15} {s['path']:30} snapshots={len(snaps)} last={last}")
    except VboxError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
