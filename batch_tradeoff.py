"""
batch_tradeoff.py — batch signing: upstream bytes per reading vs batch size (C1).

Compares plain gateway-assisted (no proof of origin), batch signing at several batch sizes,
and end-to-end (device signs every reading). Also reports the price of batching: a reading
waits until its batch is full before it reaches the grid.

Run:  python batch_tradeoff.py   ->  results/batch_tradeoff.csv, results/batch_tradeoff.png
"""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from backend.gateway.config import OptimizationConfig
from backend.gateway.link import DirectLink
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed

OUT = Path("results")
OUT.mkdir(exist_ok=True)
DEVICES, READINGS = 40, 5                  # 200 readings per configuration
REPORT_EVERY_S = 60                        # each device reports once a minute (delay estimate)
BATCH_SIZES = [1, 2, 5, 10, 20, 50, 100]


def upstream_per_reading(cfg: OptimizationConfig) -> float:
    tb = build_testbed(cfg, n_devices=DEVICES)
    link = DirectLink()
    for d in tb.devices:
        assert run_session(d, tb.gateway, tb.grid, [b'{"kw": 7.4, "v": 231}'] * READINGS, link=link).success
    for up in tb.gateway.flush() if cfg.batching else []:
        tb.grid.receive(link.upstream(up))
    assert len(tb.grid.readings) == DEVICES * READINGS
    return link.bytes_upstream / (DEVICES * READINGS)


def main():
    assisted = upstream_per_reading(OptimizationConfig(gateway_assisted=True))
    e2e = upstream_per_reading(OptimizationConfig())
    rows = [{"mode": "assisted (no proof of origin)", "batch_size": "", "upstream_bytes_per_reading": round(assisted, 1),
             "max_wait_s": 0}]
    for n in BATCH_SIZES:
        b = upstream_per_reading(OptimizationConfig(gateway_assisted=True, batch_sign=True, batch_size=n))
        # the gateway receives DEVICES / REPORT_EVERY_S readings per second, so a batch fills in:
        rows.append({"mode": "batch signing", "batch_size": n, "upstream_bytes_per_reading": round(b, 1),
                     "max_wait_s": round(n * REPORT_EVERY_S / DEVICES, 1)})
    rows.append({"mode": "end-to-end (device signs every reading)", "batch_size": "",
                 "upstream_bytes_per_reading": round(e2e, 1), "max_wait_s": 0})

    with open(OUT / "batch_tradeoff.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    print(f"\nUpstream bytes per reading ({DEVICES} devices x {READINGS} readings)\n")
    print(f"{'mode':<42}{'batch':>6}{'bytes/reading':>15}{'max wait (s)':>14}")
    for r in rows:
        print(f"{r['mode']:<42}{str(r['batch_size']):>6}{r['upstream_bytes_per_reading']:>15,.1f}{r['max_wait_s']:>14}")

    batch = [r for r in rows if r["mode"] == "batch signing"]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.plot([r["batch_size"] for r in batch], [r["upstream_bytes_per_reading"] for r in batch],
            "o-", color="#2a6fdb", label="Batch signing (gateway ML-DSA per batch)")
    ax.axhline(e2e, color="#c0392b", ls="--", label=f"End-to-end: {e2e:,.0f} B")
    ax.axhline(assisted, color="#27ae60", ls="--", label=f"Assisted, no proof of origin: {assisted:,.0f} B")
    ax.set_xscale("log")
    ax.set_xticks(BATCH_SIZES, [str(n) for n in BATCH_SIZES])
    ax.set_xlabel("Batch size (readings per gateway signature)")
    ax.set_ylabel("Upstream bytes per reading")
    ax.set_title("Batch signing: proof of origin at a fraction of the end-to-end cost")
    ax.grid(alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(OUT / "batch_tradeoff.png", dpi=150)
    print(f"\nSaved {OUT / 'batch_tradeoff.csv'} and {OUT / 'batch_tradeoff.png'}\n")


if __name__ == "__main__":
    main()
