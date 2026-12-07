"""
capture_traces.py — records the REAL handshake messages for the netem validation (owner: B, task B3).

Needs liboqs, so run it where the project runs (your machine or the dashboard container):

    python -m backend.network.validate.capture_traces
    docker compose exec dashboard python -m backend.network.validate.capture_traces

Writes results/netem/traces/<name>.json with the exact bytes of every device<->gateway handshake message:
  baseline_first    PQC baseline, first connection (full certificate chain both ways)
  combined_first    all three optimizations, first connection (leaf only, intermediate not resent)
  combined_repeat   all three optimizations, repeat connection (32-byte fingerprint, certificate cache hit)
"""
import base64
import json
from pathlib import Path

from backend.gateway.config import BASELINE, COMBINED
from backend.gateway.link import DirectLink
from backend.gateway.messages import MsgType
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed


class RecordingLink(DirectLink):
    """DirectLink that remembers every device<->gateway message in order."""

    def __init__(self):
        super().__init__()
        self.sent = []

    def up(self, data):
        self.sent.append(("up", data))
        return super().up(data)

    def down(self, data):
        self.sent.append(("down", data))
        return super().down(data)


def record(config, connection_sequence):
    """Run sessions with no telemetry; return the recorded messages of the LAST session."""
    tb = build_testbed(config, 1)
    link = None
    for connection in connection_sequence:
        link = RecordingLink()
        rec = run_session(tb.devices[0], tb.gateway, tb.grid, [], connection, link)
        assert rec.success, rec.reason
    return link.sent


def to_trace(name, config, connection, sent):
    return {"name": name, "config": config.name, "connection": connection,
            "messages": [{"dir": d, "kind": MsgType(b[0]).name, "size": len(b),
                          "data_b64": base64.b64encode(b).decode()} for d, b in sent]}


def capture(out_dir="results/netem/traces") -> list[dict]:
    plans = [("baseline_first", BASELINE, ["first"]),
             ("combined_first", COMBINED, ["first"]),
             ("combined_repeat", COMBINED, ["first", "repeat"])]
    out, traces = Path(out_dir), []
    out.mkdir(parents=True, exist_ok=True)
    for name, cfg, seq in plans:
        t = to_trace(name, cfg, seq[-1], record(cfg, seq))
        assert t["messages"][-1]["dir"] == "down", "handshake must end with the gateway's answer"
        (out / f"{name}.json").write_text(json.dumps(t))
        traces.append(t)
        sizes = ", ".join(f"{m['kind']} {m['size']} B" for m in t["messages"])
        print(f"{name:16}{sum(m['size'] for m in t['messages']):>7} B total   [{sizes}]")
    return traces


if __name__ == "__main__":
    capture()
