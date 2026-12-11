"""
Scaling chart (owner: B, task B2) — turns results/scale_results.csv into a figure and a summary table.

    python scale_test.py                 # writes results/scale_results.csv (1, 10, 100, 1,000 devices)
    python scale_chart.py                # writes results/scale_chart.png and results/scale_summary.csv

Top row    : session latency (mean and 95th percentile) against fleet size, one panel per network.
Bottom row : total bytes on the wire for one round of the whole fleet (all devices connect once).
Every number is computed from the CSV. Nothing is typed by hand.

Reading the chart (state in the paper): the network model has no shared bottleneck or queueing, so
per-session latency is expected to stay flat as the fleet grows, while total traffic grows linearly.
The optimized configuration lowers both. This shows the cost scales with the number of devices,
not that a real cell tower would behave the same under 1,000 simultaneous connections.
"""
import argparse
import csv
import statistics as st
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PRESET_ORDER = ["Urban 5G", "Highway 4G", "Rural 2G (lossy)"]
CONFIG_STYLE = {"baseline": ("#c0392b", "o"), "cache+chain+assisted": ("#1f77b4", "s")}


def p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(0.95 * len(xs)))]


def load(csv_path):
    with open(csv_path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def summarize(rows):
    """One row per (network, config, fleet size)."""
    groups = defaultdict(list)
    for r in rows:
        groups[(r["network"], r["config"], int(r["fleet_size"]))].append(r)
    out = []
    for (network, config, n), rs in groups.items():
        ok = [r for r in rs if r["success"] == "True"]
        lat = [float(r["latency_ms"]) for r in ok] or [float("nan")]
        rounds = max(1, round(len(rs) / n))                      # sessions per device
        wire_total = sum(int(r["wire_bytes"]) for r in rs)
        out.append({
            "network": network, "config": config, "fleet_size": n, "sessions": len(rs),
            "success_pct": round(100 * len(ok) / len(rs), 2),
            "mean_latency_ms": round(st.mean(lat), 1), "p95_latency_ms": round(p95(lat), 1),
            "mean_wire_kb_per_session": round(wire_total / len(rs) / 1024, 2),
            "fleet_wire_mb_per_round": round(wire_total / rounds / 1e6, 3),
            "mean_retransmissions": round(st.mean(int(r["retransmissions"]) for r in rs), 3),
        })
    order = {p: i for i, p in enumerate(PRESET_ORDER)}
    return sorted(out, key=lambda r: (order.get(r["network"], 99), r["config"], r["fleet_size"]))


def make_chart(csv_path="results/scale_results.csv", out_png="results/scale_chart.png",
               summary_csv="results/scale_summary.csv"):
    summary = summarize(load(csv_path))
    Path(out_png).parent.mkdir(parents=True, exist_ok=True)
    with open(summary_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)

    networks = [p for p in PRESET_ORDER if any(r["network"] == p for r in summary)]
    sizes = sorted({r["fleet_size"] for r in summary})
    fig, axes = plt.subplots(2, len(networks), figsize=(4.6 * len(networks), 7.2), squeeze=False)
    for col, net in enumerate(networks):
        top, bottom = axes[0][col], axes[1][col]
        for cfg, (color, marker) in CONFIG_STYLE.items():
            pts = sorted((r for r in summary if r["network"] == net and r["config"] == cfg),
                         key=lambda r: r["fleet_size"])
            if not pts:
                continue
            xs = [r["fleet_size"] for r in pts]
            top.plot(xs, [r["mean_latency_ms"] for r in pts], marker=marker, color=color, label=f"{cfg} (mean)")
            top.plot(xs, [r["p95_latency_ms"] for r in pts], marker=marker, color=color, ls="--", alpha=0.6,
                     label=f"{cfg} (p95)")
            bottom.plot(xs, [r["fleet_wire_mb_per_round"] for r in pts], marker=marker, color=color, label=cfg)
        top.set_title(net, fontweight="bold")
        top.set_xscale("log")
        top.set_xticks(sizes)
        top.set_xticklabels([f"{s:,}" for s in sizes])
        top.set_ylim(bottom=0)
        top.set_ylabel("Session latency (ms)")
        top.grid(alpha=0.3)
        bottom.set_xscale("log")
        bottom.set_yscale("log")
        bottom.set_xticks(sizes)
        bottom.set_xticklabels([f"{s:,}" for s in sizes])
        bottom.set_xlabel("Devices in the fleet")
        bottom.set_ylabel("Fleet traffic per round (MB on the wire)")
        bottom.grid(alpha=0.3, which="both")
        if col == 0:
            top.legend(fontsize=7)
            bottom.legend(fontsize=8)
    fig.suptitle("Scaling from 1 to 1,000 devices: real PQC handshakes over the network model", fontsize=12)
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(out_png, dpi=200)
    plt.close(fig)
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="results/scale_results.csv")
    ap.add_argument("--out", default="results/scale_chart.png")
    ap.add_argument("--summary", default="results/scale_summary.csv")
    a = ap.parse_args()
    rows = make_chart(a.csv, a.out, a.summary)
    print(f"{len(rows)} summary rows -> {a.summary}\nchart -> {a.out}")
