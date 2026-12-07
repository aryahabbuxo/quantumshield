"""
peer.py — real TCP peer for validating the network model against Linux tc netem (owner: B, task B3).

Standard library only, so it runs in a tiny container without liboqs.

  server:  python peer.py server --port 9000 --traces /results/netem/traces
  client:  python peer.py client --server server --port 9000 --trace baseline_first --runs 100 \
                                 --label urban_5g --out /results/netem/measured_urban_5g_baseline_first.csv

A trace is a recorded handshake (see capture_traces.py): the REAL bytes of each message, in order, with a
direction ("up" = device->gateway, "down" = gateway->device). For every run the client opens a new TCP
connection and replays the trace: it sends the "up" messages and the server sends back the "down" messages,
exactly as the real handshake would. The server checks that it received the exact bytes.

Timing (client side, time.perf_counter): `connect_s` = TCP connect; `session_s` = first byte sent until the
last byte received. Compute time is zero on both sides, like the model, which only models the network.
After the trace the server reports how many TCP segments it retransmitted; the client adds its own.
"""
import argparse
import base64
import csv
import json
import socket
import statistics
import threading
import time
from pathlib import Path


def recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ConnectionError(f"connection closed after {len(buf)} of {n} bytes")
        buf += chunk
    return bytes(buf)


def read_line(sock: socket.socket) -> str:
    out = bytearray()
    while not out.endswith(b"\n"):
        c = sock.recv(1)
        if not c:
            raise ConnectionError("connection closed while reading a line")
        out += c
    return out.decode().strip()


def tcp_retrans_segments() -> int:
    """Segments this network namespace has retransmitted so far (from /proc/net/snmp); -1 if unavailable."""
    try:
        lines = [l.split() for l in Path("/proc/net/snmp").read_text().splitlines() if l.startswith("Tcp:")]
        return int(dict(zip(lines[0][1:], lines[1][1:]))["RetransSegs"])
    except Exception:
        return -1


def load_trace(path: Path) -> list[dict]:
    t = json.loads(Path(path).read_text())
    msgs = [{"dir": m["dir"], "kind": m.get("kind", ""), "data": base64.b64decode(m["data_b64"])}
            for m in t["messages"]]
    if not msgs or msgs[-1]["dir"] != "down":
        raise ValueError("a trace must end with a server message (so the client can stop the clock)")
    return msgs


# ------------------------------------------------------------------- server ---
def handle(conn: socket.socket, traces_dir: Path) -> None:
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        cmd, name = read_line(conn).split(maxsplit=1)
        assert cmd == "TRACE" and "/" not in name and ".." not in name
        msgs = load_trace(traces_dir / f"{name}.json")
        conn.sendall(b"OK\n")
        retx0 = tcp_retrans_segments()
        for m in msgs:
            if m["dir"] == "up":
                if recv_exactly(conn, len(m["data"])) != m["data"]:
                    raise ValueError(f"bytes of {m['kind']} were corrupted in transit")
            else:
                conn.sendall(m["data"])
        retx1 = tcp_retrans_segments()
        conn.sendall(f"RETX {retx1 - retx0 if retx0 >= 0 else -1}\n".encode())
    except Exception as e:       # keep serving other runs; the client will see the failure
        print(f"[server] session error: {type(e).__name__}: {e}", flush=True)
    finally:
        conn.close()


def serve(host: str, port: int, traces_dir: Path, stop: threading.Event | None = None,
          ready: threading.Event | None = None) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(16)
    srv.settimeout(0.2)
    if ready:
        ready.set()
    print(f"[server] listening on {host}:{srv.getsockname()[1]}, traces in {traces_dir}", flush=True)
    while not (stop and stop.is_set()):
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        handle(conn, traces_dir)          # one run at a time: runs must not compete with each other
    srv.close()


# ------------------------------------------------------------------- client ---
def one_run(server: str, port: int, trace_name: str, msgs: list[dict], timeout: float = 120.0) -> dict:
    t_conn = time.perf_counter()
    sock = socket.create_connection((server, port), timeout=timeout)
    connect_s = time.perf_counter() - t_conn
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.sendall(f"TRACE {trace_name}\n".encode())
        if read_line(sock) != "OK":
            raise RuntimeError("server refused the trace")
        retx0 = tcp_retrans_segments()
        per_message = []
        t0 = time.perf_counter()
        last = t0
        for m in msgs:
            if m["dir"] == "up":
                sock.sendall(m["data"])
            else:
                if recv_exactly(sock, len(m["data"])) != m["data"]:
                    raise ValueError(f"bytes of {m['kind']} were corrupted in transit")
            now = time.perf_counter()
            per_message.append(now - last)
            last = now
        session_s = last - t0
        retx_client = tcp_retrans_segments() - retx0 if retx0 >= 0 else -1
        trailer = read_line(sock)                       # "RETX n" (server side), outside the timed part
        retx_server = int(trailer.split()[1])
    finally:
        sock.close()
    retx = retx_client + retx_server if retx_client >= 0 and retx_server >= 0 else -1
    return {"connect_s": connect_s, "session_s": session_s, "retransmitted_segments": retx,
            "per_message_s": ";".join(f"{x:.6f}" for x in per_message)}


def run_client(server: str, port: int, trace_name: str, traces_dir: Path, runs: int, label: str,
               out: Path, warmup: int = 3) -> list[dict]:
    msgs = load_trace(traces_dir / f"{trace_name}.json")
    for _ in range(warmup):                              # warm caches/ARP, not recorded
        one_run(server, port, trace_name, msgs)
    rows = []
    for i in range(runs):
        r = one_run(server, port, trace_name, msgs)
        rows.append({"run": i + 1, "preset": label, "trace": trace_name, **r})
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    s = [r["session_s"] for r in rows]
    print(f"[client] {label}/{trace_name}: {runs} runs, mean {statistics.mean(s):.4f} s, "
          f"median {statistics.median(s):.4f} s -> {out}", flush=True)
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("server")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=9000)
    s.add_argument("--traces", default="/results/netem/traces")
    c = sub.add_parser("client")
    c.add_argument("--server", default="server")
    c.add_argument("--port", type=int, default=9000)
    c.add_argument("--traces", default="/results/netem/traces")
    c.add_argument("--trace", required=True)
    c.add_argument("--runs", type=int, default=100)
    c.add_argument("--label", required=True)
    c.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.mode == "server":
        serve(a.host, a.port, Path(a.traces))
    else:
        run_client(a.server, a.port, a.trace, Path(a.traces), a.runs, a.label, Path(a.out))
