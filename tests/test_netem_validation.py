"""B3 tests: the netem validation tooling works (the tc/Docker part itself needs Docker and is run by hand)."""
import base64
import csv
import json
import statistics as st
import threading
from pathlib import Path

import pytest

from backend.network import RURAL_2G, URBAN_5G
from backend.network.validate import compare as cmp
from backend.network.validate.capture_traces import capture
from backend.network.validate.netem import netem_commands
from backend.network.validate.peer import load_trace, run_client, serve
from backend.network.validate.run_validation import main as run_validation_main


def synthetic_trace(path: Path, sizes=(3000, 5000, 1200, 40)):
    kinds = ["up", "down", "up", "down"]
    msgs = [{"dir": d, "kind": f"M{i}", "size": s, "data_b64": base64.b64encode(bytes([i + 1]) * s).decode()}
            for i, (d, s) in enumerate(zip(kinds, sizes))]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"name": path.stem, "messages": msgs}))


@pytest.fixture
def server(tmp_path):
    traces = tmp_path / "netem" / "traces"
    synthetic_trace(traces / "t.json")
    stop, ready = threading.Event(), threading.Event()
    # port 0 is not reported back, so pick a free port first
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    th = threading.Thread(target=serve, args=("127.0.0.1", port, traces, stop, ready), daemon=True)
    th.start()
    assert ready.wait(5)
    yield port, tmp_path
    stop.set()
    th.join(3)


def test_real_tcp_replay_over_loopback(server):
    port, tmp = server
    rows = run_client("127.0.0.1", port, "t", tmp / "netem" / "traces", runs=5, label="none",
                      out=tmp / "netem" / "measured_none_t.csv", warmup=1)
    assert len(rows) == 5 and all(r["session_s"] > 0 for r in rows)
    assert len(rows[0]["per_message_s"].split(";")) == 4
    with open(tmp / "netem" / "measured_none_t.csv") as f:
        assert len(list(csv.DictReader(f))) == 5


def test_trace_must_end_with_server_message(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"messages": [{"dir": "up", "data_b64": base64.b64encode(b"x").decode()}]}))
    with pytest.raises(ValueError):
        load_trace(p)


def test_netem_commands_follow_the_preset():
    cmds = " && ".join(netem_commands(RURAL_2G))
    assert "delay 150.000ms 80.000ms" in cmds          # RTT/2 per direction, preset jitter
    assert "loss 5.0000%" in cmds and "rate 100kbit" in cmds and "mtu 576" in cmds
    fast = " && ".join(netem_commands(URBAN_5G))
    assert "rate 176000kbit" in fast and "loss 0.4000%" in fast and "mtu 1500" in fast


def test_dry_run_touches_no_docker(capsys):
    assert run_validation_main(["--dry-run", "--presets", "urban_5g", "--runs", "2"]) == 0
    out = capsys.readouterr().out
    assert "tc qdisc add dev eth0 root netem" in out and "--runs 2" in out and "docker compose" in out


def test_percent_difference_sign():
    assert cmp.pct_diff(90, 100) == pytest.approx(-10.0)      # model faster than real
    assert cmp.pct_diff(110, 100) == pytest.approx(10.0)


def test_compare_gives_about_zero_when_real_equals_model(tmp_path):
    sizes = [3000, 5000, 1200, 40]
    synthetic_trace(tmp_path / "netem" / "traces" / "t.json", tuple(sizes))
    model_times, _ = cmp.model_runs(URBAN_5G, sizes, n=3000)
    mean = st.mean(model_times)
    with open(tmp_path / "netem" / "measured_urban_5g_t.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "preset", "trace", "connect_s", "session_s", "retransmitted_segments", "per_message_s"])
        for i in range(50):
            w.writerow([i, "urban_5g", "t", 0.02, mean, 0, ""])
    rows = cmp.compare(str(tmp_path), n_model=3000)
    assert len(rows) == 1 and abs(rows[0]["diff_pct"]) < 3
    assert "Urban 5G" in cmp.write(rows, str(tmp_path))


def test_capture_real_handshake_traces(tmp_path):
    traces = capture(str(tmp_path / "traces"))
    by = {t["name"]: t for t in traces}
    assert [m["kind"] for m in by["baseline_first"]["messages"]] == \
        ["CLIENT_HELLO", "SERVER_HELLO", "CLIENT_FINISH", "HANDSHAKE_RESULT"]
    total = lambda n: sum(m["size"] for m in by[n]["messages"])
    assert total("combined_repeat") < total("combined_first") < total("baseline_first")
    assert by["combined_repeat"]["messages"][0]["size"] < 200          # fingerprint hello, certificate cache hit
