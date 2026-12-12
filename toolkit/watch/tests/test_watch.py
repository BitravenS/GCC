import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import forcad_watch as w  # noqa: E402

BOARD = {"round": 5, "teams": [
    {"id": 1, "name": "Team 1", "ip": "10.60.1.1", "score": 100.0,
     "tasks": [{"name": "notes", "status": "UP", "lost": 0, "stolen": 2, "checks": 5},
               {"name": "vault", "status": "UP", "lost": 1, "stolen": 0, "checks": 5}]},
    {"id": 2, "name": "Team 2", "ip": "10.60.2.1", "score": 90.0, "tasks": [{"name": "notes", "status": "UP", "lost": 9}]}]}


def mutate(f):
    import copy
    b = copy.deepcopy(BOARD); f(b); return b


def test_finds_my_record_by_id_name_or_ip_and_ignores_others():
    for me in ("1", "team 1", "10.60.1.1"):
        snap = w.snapshot(BOARD, me)
        assert snap["teams[0]:name"] == "Team 1" and not any("teams[1]" in k for k in snap)


def test_alerts_on_service_down_and_lost_flags_but_not_on_my_captures():
    old = w.snapshot(BOARD, "Team 1")
    new = w.snapshot(mutate(lambda b: (b["teams"][0]["tasks"][0].update(status="DOWN"),
                                        b["teams"][0]["tasks"][1].update(lost=3),
                                        b["teams"][0]["tasks"][0].update(stolen=7),
                                        b["teams"][0].update(score=95.5))), "Team 1")
    by_leaf = {}
    for s, k, o, n in w.diff(old, new):
        by_leaf[k.rsplit(":", 1)[-1]] = s
    assert by_leaf["tasks[0].status"] == "ALERT"          # UP -> DOWN
    assert by_leaf["tasks[1].lost"] == "ALERT"            # we lost 2 more flags
    assert by_leaf["tasks[0].stolen"] == "ALERT"          # counted as alert-worthy event (a capture)
    assert by_leaf["score"] == "info"


def test_recovery_is_info_not_alert():
    down = w.snapshot(mutate(lambda b: b["teams"][0]["tasks"][0].update(status="DOWN")), "Team 1")
    up = w.snapshot(BOARD, "Team 1")
    assert [s for s, *_ in w.diff(down, up)] == ["info"]


def test_unknown_team_gives_empty_snapshot_and_unrelated_changes_are_silent():
    assert w.snapshot(BOARD, "Nobody") == {}
    old = w.snapshot(BOARD, "Team 1")
    other = w.snapshot(mutate(lambda b: b["teams"][1].update(score=1)), "Team 1")
    assert list(w.diff(old, other)) == []


def test_end_to_end_against_mock_board(tmp_path):
    import subprocess, threading, time, json, socket
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "exploitfarm" / "tests"))
    import mock_forcad, uvicorn
    b = mock_forcad.Board(teams=3, round_seconds=3600)
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    srv = uvicorn.Server(uvicorn.Config(mock_forcad.build_app(b), host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    time.sleep(1.0)
    try:
        p = subprocess.Popen([sys.executable, str(Path(w.__file__)), "--me", "Team 1", "--url", f"http://127.0.0.1:{port}",
                              "--every", "0.5"], stdout=subprocess.PIPE, text=True)
        time.sleep(1.5)
        b.tick()
        import urllib.request
        flags = [f for f, i in b.flags.items() if i["team"] == 2][:2]
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/flags", json.dumps(flags).encode(),
                               {"X-Team-Token": "token-1", "Content-Type": "application/json"}, method="PUT"))
        time.sleep(1.5)
        p.terminate(); out = p.communicate(timeout=5)[0]
    finally:
        srv.should_exit = True
    assert "round 1" in out and "captures: 0 -> 2" in out


def test_state_roundtrip_and_corrupt_file(tmp_path):
    p = str(tmp_path / "state.json")
    assert w.load_state(p) is None                            # first run: no file
    w.save_state(p, {"a:status": "UP"})
    assert w.load_state(p) == {"a:status": "UP"}
    open(p, "w").write("{broken")
    assert w.load_state(p) is None                            # never crashes the watcher
