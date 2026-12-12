import io
import os
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vbox  # noqa: E402


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(vbox, "HOME", home)
    monkeypatch.setattr(vbox, "CONFIG", home / "config.json")
    root = tmp_path / "svc"
    (root / "app").mkdir(parents=True)
    (root / "data").mkdir()
    (root / ".git").mkdir()
    (root / "app" / "main.py").write_text("print('v1')\nflag = True\n")
    (root / "app" / "util.py").write_text("x = 1\n")
    (root / "data" / "db.sqlite").write_text("rows-v1")
    (root / ".git" / "HEAD").write_text("ref")
    (root / "app.log").write_text("log")
    os.symlink("app/main.py", root / "link")
    ok = tmp_path / "healthy"
    ok.write_text("1")
    run = lambda *a: vbox.main([str(x) for x in a])
    run("add", "notes", root, "--restart", f"echo restarted >> {tmp_path}/restarts",
        "--health", f"test -f {ok}", "--data", "data")
    return type("E", (), {"root": root, "run": staticmethod(run), "tmp": tmp_path, "ok": ok})


def read(p):
    return Path(p).read_text()


def test_snapshot_excludes_data_and_junk(env):
    env.run("snapshot", "notes", "-m", "original")
    snap = vbox.list_snapshots("notes")[0]
    assert set(snap["files"]) == {"app/main.py", "app/util.py", "link"}   # no data/, .git, *.log


def test_diff_roundtrips_through_patch(env):
    env.run("snapshot", "notes")
    (env.root / "app" / "main.py").write_text("print('v2')\nflag = False\n")
    (env.root / "app" / "new.py").write_text("n = 1\n")
    (env.root / "app" / "util.py").unlink()
    cfg = vbox.load_config()
    diff = vbox.make_diff(cfg, "notes")
    assert "-print('v1')" in diff and "+print('v2')" in diff and "+++ b/app/new.py" in diff
    env.run("restore", "notes")
    assert read(env.root / "app" / "main.py").startswith("print('v1')")
    assert (env.root / "app" / "util.py").exists() and not (env.root / "app" / "new.py").exists()
    pf = env.tmp / "fix.patch"
    pf.write_text(diff)
    assert env.run("patch", "notes", pf) == 0
    assert read(env.root / "app" / "main.py") == "print('v2')\nflag = False\n"
    assert (env.root / "app" / "new.py").exists() and not (env.root / "app" / "util.py").exists()
    assert not list(env.root.rglob("*.orig")) and not list(env.root.rglob("*.rej"))
    assert "restarted" in read(env.tmp / "restarts")


def test_patch_that_breaks_health_is_rolled_back(env):
    env.run("add", "notes", env.root, "--restart", f"rm -f {env.ok}",   # restart "breaks" the service
            "--health", f"test -f {env.ok}", "--data", "data")
    cfg = vbox.load_config(); cfg["health_delay"] = 0; cfg["health_retries"] = 2; vbox.save_config(cfg)
    env.run("snapshot", "notes")
    (env.root / "app" / "main.py").write_text("print('bad')\n")
    patch = vbox.make_diff(vbox.load_config(), "notes")
    (env.root / "app" / "main.py").write_text("print('v1')\nflag = True\n")
    pf = env.tmp / "bad.patch"; pf.write_text(patch)
    # after rollback the restart command runs again, so make the second restart heal it
    cfg = vbox.load_config(); calls = env.tmp / "calls"
    cfg["services"]["notes"]["restart"] = f"if [ -f {calls} ]; then echo 1 > {env.ok}; else touch {calls}; rm -f {env.ok}; fi"
    vbox.save_config(cfg)
    assert env.run("patch", "notes", pf) == 2
    assert read(env.root / "app" / "main.py") == "print('v1')\nflag = True\n"
    assert env.ok.exists()


def test_patch_that_does_not_apply_changes_nothing_and_does_not_restart(env):
    env.run("snapshot", "notes")
    pf = env.tmp / "stale.patch"
    pf.write_text("--- a/app/main.py\n+++ b/app/main.py\n@@ -1,2 +1,2 @@\n-print('nope')\n+print('x')\n flag = True\n")
    assert env.run("patch", "notes", pf) == 1
    assert read(env.root / "app" / "main.py") == "print('v1')\nflag = True\n"
    assert not (env.tmp / "restarts").exists()


def test_restore_never_touches_data_unless_asked(env):
    env.run("snapshot", "notes", "--with-data", "-m", "full")
    env.run("snapshot", "notes", "-m", "code")
    (env.root / "data" / "db.sqlite").write_text("rows-v2-new-flags")
    (env.root / "app" / "main.py").write_text("broken")
    (env.root / "app.log").write_text("keep me")
    env.run("restore", "notes", "code")
    assert read(env.root / "data" / "db.sqlite") == "rows-v2-new-flags"
    assert read(env.root / "app.log") == "keep me" and (env.root / ".git" / "HEAD").exists()
    env.run("restore", "notes", "full", "--with-data")
    assert read(env.root / "data" / "db.sqlite") == "rows-v1"


def test_restore_takes_a_safety_snapshot_first(env):
    env.run("snapshot", "notes", "-m", "good")
    (env.root / "app" / "main.py").write_text("my unsaved work")
    env.run("restore", "notes", "good")
    labels = [s["label"] for s in vbox.list_snapshots("notes")]
    assert "pre-restore" in labels
    env.run("restore", "notes", "pre-restore")
    assert read(env.root / "app" / "main.py") == "my unsaved work"


def test_snapshot_references(env):
    env.run("snapshot", "notes", "-m", "one")
    (env.root / "app" / "main.py").write_text("two")
    env.run("snapshot", "notes", "-m", "two")
    assert vbox.find_snapshot("notes", "~1")["label"] == "one"
    assert vbox.find_snapshot("notes", None)["label"] == "two"
    assert vbox.find_snapshot("notes", "one")["label"] == "one"
    with pytest.raises(vbox.VboxError):
        vbox.find_snapshot("notes", "missing")


def test_restore_rejects_path_traversal_in_archive(env):
    env.run("snapshot", "notes")
    snap = vbox.list_snapshots("notes")[0]
    path = vbox.backups_dir("notes") / f"{snap['id']}.tar.gz"
    with tarfile.open(path, "w:gz") as t:
        data = b"pwn"
        ti = tarfile.TarInfo("../evil"); ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    with pytest.raises(vbox.VboxError):
        vbox.restore_tree(vbox.load_config(), "notes", snap)
    assert not (env.root.parent / "evil").exists()


def test_symlinks_survive_restore(env):
    env.run("snapshot", "notes")
    os.unlink(env.root / "link")
    env.run("restore", "notes")
    assert os.readlink(env.root / "link") == "app/main.py"


def test_discover_finds_compose_projects(env, tmp_path):
    (tmp_path / "srv" / "chat").mkdir(parents=True)
    (tmp_path / "srv" / "chat" / "docker-compose.yml").write_text("services: {}")
    (tmp_path / "srv" / "vault" / "deep").mkdir(parents=True)
    (tmp_path / "srv" / "vault" / "compose.yaml").write_text("services: {}")
    env.run("discover", tmp_path / "srv")
    assert {"chat", "vault"} <= set(vbox.load_config()["services"])


def test_unknown_service_is_a_clean_error(env, capsys):
    assert env.run("snapshot", "nope") == 1
    assert "unknown service" in capsys.readouterr().err
