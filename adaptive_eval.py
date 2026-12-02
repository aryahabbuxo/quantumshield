"""
adaptive_eval.py — does the adaptive gateway (C2) beat every fixed configuration?

Experiment 1, mixed fleet: three substation sites (Urban 5G, Highway 4G, Rural 2G), 20 devices
each, the same 5-second p95 session-time budget everywhere. Each strategy runs all three sites.
Experiment 2, changing conditions: a highway site whose coverage falls back to 2G for a while.

Run:  python adaptive_eval.py
  ->  results/adaptive_eval.csv, results/adaptive_timeline.csv, results/adaptive_timeline.png
"""
import csv
import statistics as st
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from backend.gateway.adaptive import LEVELS, AdaptiveGateway
from backend.gateway.config import BASELINE, COMBINED
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed
from backend.network import EmulatedLink, get_preset

OUT = Path("results")
OUT.mkdir(exist_ok=True)
BUDGET_S, DEVICES, READINGS, READING = 5.0, 20, 5, b'{"kw": 7.4, "v": 231.0, "soc": 55, "state": "charging"}'
SITES = ["urban_5g", "highway_4g", "rural_2g"]

FIXED = {"Baseline (Phase 1)": BASELINE, "All 3 optimizations (Phase 2)": COMBINED,
         **{f"Fixed {lv.name}": lv.config for lv in LEVELS}}


def proof_of(cfg) -> str:
    return "device" if not cfg.gateway_assisted else "gateway" if cfg.batching else "none"


def exposure_min(cfg) -> float:
    return cfg.cache_ttl_s / 60 if cfg.cache else 0.0


def run_site(cfg_or_adaptive, preset_for_round, rounds: int, seed: int = 0) -> list[dict]:
    """One site: DEVICES devices, `rounds` connections each. preset_for_round(r) -> network preset."""
    adaptive = cfg_or_adaptive == "adaptive"
    tb = build_testbed(LEVELS[0].config if adaptive else cfg_or_adaptive, n_devices=DEVICES)
    ctl = AdaptiveGateway(tb.gateway, tb.devices, tb.grid, budget_s=BUDGET_S, readings=READINGS,
                          reading_bytes=len(READING)) if adaptive else None
    rows = []
    for r in range(rounds):
        for i, dev in enumerate(tb.devices):
            cfg = dev.config
            link = EmulatedLink(get_preset(preset_for_round(r)), seed=seed + 1000 * r + i)
            rec = run_session(dev, tb.gateway, tb.grid, [READING] * READINGS, "first" if r == 0 else "repeat", link=link)
            rows.append({"round": r, "network": preset_for_round(r), "level": ctl.level.name if ctl else "",
                         "success": rec.success, "time_s": rec.network_ms / 1000, "bytes": rec.total_bytes,
                         "proof": proof_of(cfg), "exposure_min": exposure_min(cfg)})
            if ctl:
                ctl.observe(link)
    return rows


def summarise(name: str, rows: list[dict]) -> dict:
    steady = [x for x in rows if x["round"] >= 2]            # after first connections + adaptation
    times = sorted(x["time_s"] for x in steady)
    return {"strategy": name,
            "within_budget_pct": round(100 * sum(t <= BUDGET_S for t in times) / len(times), 1),
            "p95_time_s_2g": round(sorted(x["time_s"] for x in steady if x["network"] == "rural_2g")[
                int(0.95 * sum(x["network"] == "rural_2g" for x in steady)) - 1], 2),
            "mean_bytes": round(st.mean(x["bytes"] for x in steady)),
            "device_signed_pct": round(100 * sum(x["proof"] == "device" for x in steady) / len(steady), 1),
            "any_proof_pct": round(100 * sum(x["proof"] != "none" for x in steady) / len(steady), 1),
            "mean_exposure_min": round(st.mean(x["exposure_min"] for x in steady), 1),
            "success_pct": round(100 * st.mean(x["success"] for x in steady), 1)}


def experiment_mixed_fleet() -> list[dict]:
    results = []
    for name, strategy in [*FIXED.items(), ("Adaptive (C2)", "adaptive")]:
        rows = [row for k, site in enumerate(SITES) for row in run_site(strategy, lambda r, s=site: s, 6, 10000 * k)]
        results.append(summarise(name, rows))
    with open(OUT / "adaptive_eval.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=results[0].keys())
        w.writeheader()
        w.writerows(results)
    print(f"\nMixed fleet: 3 sites x {DEVICES} devices, budget p95 <= {BUDGET_S:.0f} s (rounds 2-5)\n")
    print(f"{'strategy':<34}{'in budget':>10}{'2G p95':>8}{'bytes':>8}{'device-signed':>15}{'any proof':>11}"
          f"{'exposure':>10}")
    for r in results:
        print(f"{r['strategy']:<34}{r['within_budget_pct']:>9}%{r['p95_time_s_2g']:>7}s{r['mean_bytes']:>8,}"
              f"{r['device_signed_pct']:>14}%{r['any_proof_pct']:>10}%{r['mean_exposure_min']:>7} min")
    return results


def experiment_degradation():
    degraded = lambda r: "rural_2g" if 10 <= r < 20 else "highway_4g"
    series = {}
    for name, strategy in [("Fixed L0 end-to-end", LEVELS[0].config), ("Fixed L3 batch + cache", LEVELS[3].config),
                           ("Adaptive (C2)", "adaptive")]:
        rows = run_site(strategy, degraded, 30, seed=777)
        series[name] = [(r, st.mean(x["time_s"] for x in rows if x["round"] == r),
                         next(x["level"] for x in rows if x["round"] == r)) for r in range(30)]
    with open(OUT / "adaptive_timeline.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["strategy", "round", "mean_time_s", "adaptive_level"])
        for name, pts in series.items():
            w.writerows([name, r, round(t, 3), lv] for r, t, lv in pts)

    fig, ax = plt.subplots(figsize=(9, 4.8))
    ax.axvspan(9.5, 19.5, color="#f39c12", alpha=0.12, label="Coverage falls back to 2G")
    ax.axhline(BUDGET_S, color="#555", ls=":", label=f"Budget ({BUDGET_S:.0f} s)")
    colours = {"Fixed L0 end-to-end": "#c0392b", "Fixed L3 batch + cache": "#27ae60", "Adaptive (C2)": "#2a6fdb"}
    for name, pts in series.items():
        ax.plot([r for r, _, _ in pts], [t for _, t, _ in pts], "o-", ms=3.5, color=colours[name], label=name,
                lw=2.2 if name.startswith("Adaptive") else 1.4)
    switches = [(r, lv) for (r, _, lv), (_, _, prev) in zip(series["Adaptive (C2)"][1:], series["Adaptive (C2)"])
                if lv != prev]
    for k, (r, lv) in enumerate(switches):
        ax.annotate(f"switch to {lv.split()[0]}", (r, BUDGET_S), xytext=(r + 0.3, BUDGET_S + 0.35 + 0.45 * k),
                    fontsize=8.5, color="#2a6fdb")
    ax.set_xlabel("Round (each of 20 devices connects once per round)")
    ax.set_ylabel("Mean session time (s)")
    ax.set_title("Adaptive gateway: strongest security when the link allows, lighter when it degrades")
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8.5, loc="upper left")
    fig.tight_layout()
    fig.savefig(OUT / "adaptive_timeline.png", dpi=150)
    print("\nChanging conditions (highway site, 2G fallback in rounds 10-19): adaptive switched at "
          + ", ".join(f"round {r} -> {lv}" for r, lv in switches))


if __name__ == "__main__":
    experiment_mixed_fleet()
    experiment_degradation()
    print(f"\nSaved results/adaptive_eval.csv, results/adaptive_timeline.csv, results/adaptive_timeline.png\n")
