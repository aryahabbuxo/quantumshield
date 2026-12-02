"""
byte_validation.py — predicted (analytical) vs measured handshake bytes.

Run:  python byte_validation.py      ->  results/byte_validation.csv + printed tables
"""
import csv
from pathlib import Path

from backend.gateway.config import ALL_CONFIGS
from backend.gateway.protocol import run_session
from backend.gateway.size_model import Sizes, breakdown, predict_handshake
from backend.gateway.testbed import build_testbed

OUT = Path("results")
OUT.mkdir(exist_ok=True)


def main():
    sz = Sizes.from_liboqs()
    rows = []
    for cfg in ALL_CONFIGS:
        tb = build_testbed(cfg, n_devices=1)
        dev = tb.devices[0]
        for connection in ("first", "repeat"):
            rec = run_session(dev, tb.gateway, tb.grid, [b"reading"], connection)
            pred = predict_handshake(cfg, connection, sz, dev.device_id)["total"]
            rows.append({"config": cfg.name, "connection": connection, "predicted_bytes": pred,
                         "measured_bytes": rec.handshake_bytes, "difference": rec.handshake_bytes - pred,
                         "success": rec.success})

    with open(OUT / "byte_validation.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    print(f"\nPredicted vs measured handshake bytes ({sz.sig_alg}, KEM pk {sz.kem_pk} B)\n")
    print(f"{'configuration':<24}{'connection':<12}{'predicted':>11}{'measured':>11}{'diff':>7}")
    for r in rows:
        print(f"{r['config']:<24}{r['connection']:<12}{r['predicted_bytes']:>11,}{r['measured_bytes']:>11,}{r['difference']:>7}")
    exact = sum(r["difference"] == 0 for r in rows)
    print(f"\n{exact}/{len(rows)} sessions match the model exactly.\n")

    b = breakdown(sz)
    print("Where the baseline handshake's bytes go (analytical):")
    for k, v in b.items():
        if k != "total":
            print(f"  {k:<22}{v:>8,} B  {100 * v / b['total']:5.1f}%")
    print(f"  {'total':<22}{b['total']:>8,} B\n")


if __name__ == "__main__":
    main()
