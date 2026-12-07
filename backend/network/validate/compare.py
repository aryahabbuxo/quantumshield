"""
compare.py — model versus real TCP under tc netem (owner: B, task B3).

    python -m backend.network.validate.compare
        reads  results/netem/measured_<preset>_<trace>.csv   (from peer.py / run_validation.py)
               results/netem/traces/<trace>.json             (the real handshake bytes)
        writes results/netem_validation.csv and results/netem_validation.md

For every (network, handshake) the model's time is the mean of many simulated handshakes using the SAME message
sizes: the sum of simulate_transfer() over the messages (network time only, like the real test, which has no
compute time). % difference = (model - real) / real x 100: negative means the model is faster than real TCP.
"""
import argparse
import csv
import json
import random
import statistics as st
from pathlib import Path

from backend.network.model import simulate_transfer
from backend.network.presets import SOURCED_PRESETS


def ci95(xs):
    return 1.96 * st.stdev(xs) / len(xs) ** 0.5 if len(xs) > 1 else 0.0


def pct_diff(model: float, real: float) -> float:
    return (model - real) / real * 100.0


def model_runs(cfg, sizes, n=5000, seed=1):
    """Return (times_s, retransmissions) for n simulated handshakes over the given message sizes."""
    rng, times, retx = random.Random(seed), [], []
    for _ in range(n):
        t = r = 0
        ok = True
        for s in sizes:
            res = simulate_transfer(cfg, s, rng)
            t += res.latency_s
            r += res.retransmissions
            ok &= res.success
        if ok:
            times.append(t)
            retx.append(r)
    return times, retx


def read_measured(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def compare(results_dir="results", n_model=5000):
    rd = Path(results_dir)
    rows = []
    for csv_path in sorted((rd / "netem").glob("measured_*.csv")):
        data = read_measured(csv_path)
        key, trace = data[0]["preset"], data[0]["trace"]
        if key not in SOURCED_PRESETS:               # e.g. the "none" calibration run
            continue
        t = json.loads((rd / "netem" / "traces" / f"{trace}.json").read_text())
        sizes = [m["size"] for m in t["messages"]]
        real = [float(r["session_s"]) for r in data]
        m_times, m_retx = model_runs(SOURCED_PRESETS[key], sizes, n_model)
        real_retx = [int(r["retransmitted_segments"]) for r in data if int(r["retransmitted_segments"]) >= 0]
        rows.append({
            "network": SOURCED_PRESETS[key].name, "handshake": trace, "bytes": sum(sizes),
            "real_runs": len(real), "real_mean_s": round(st.mean(real), 4), "real_ci95_s": round(ci95(real), 4),
            "real_median_s": round(st.median(real), 4),
            "model_runs": len(m_times), "model_mean_s": round(st.mean(m_times), 4),
            "model_ci95_s": round(ci95(m_times), 4),
            "diff_pct": round(pct_diff(st.mean(m_times), st.mean(real)), 1),
            "real_retx_per_run": round(st.mean(real_retx), 2) if real_retx else "",
            "model_retx_per_run": round(st.mean(m_retx), 2),
            "tcp_connect_mean_s": round(st.mean(float(r["connect_s"]) for r in data), 4),
        })
    return rows


def write(rows, results_dir="results"):
    rd = Path(results_dir)
    with open(rd / "netem_validation.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    md = ["| Network | Handshake | Bytes | Real TCP + netem (s) | Model (s) | Difference | Retx real / model |",
          "|---|---|---:|---:|---:|---:|---:|"]
    for r in rows:
        md.append(f"| {r['network']} | {r['handshake']} | {r['bytes']:,} | "
                  f"{r['real_mean_s']:.3f} ± {r['real_ci95_s']:.3f} | {r['model_mean_s']:.3f} ± {r['model_ci95_s']:.3f} | "
                  f"{r['diff_pct']:+.1f} % | {r['real_retx_per_run']} / {r['model_retx_per_run']} |")
    (rd / "netem_validation.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return "\n".join(md)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    ap.add_argument("--model-runs", type=int, default=5000)
    a = ap.parse_args()
    out = compare(a.results, a.model_runs)
    if not out:
        raise SystemExit("no results/netem/measured_*.csv found: run run_validation.py first")
    print(write(out, a.results))
