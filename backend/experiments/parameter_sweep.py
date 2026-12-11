"""
parameter_sweep.py: A2, what do the other ML-KEM / ML-DSA parameter sets cost?

  ML-KEM-512 / 768 / 1024   (NIST security level 1 / 3 / 5)
  ML-DSA-44  / 65  / 87     (NIST security level 2 / 3 / 5)

Two measurements, both from the real implementations (liboqs), nothing looked up or typed:

  1. PRIMITIVES   key / ciphertext / signature sizes and median run time of every operation.
                  Times are from THIS machine; they show relative cost, not what a constrained
                  microcontroller would take.
  2. HANDSHAKE    the full device<->gateway handshake with every KEM x signature combination
                  (3 x 3), baseline and combined optimizations, so the byte cost of a
                  parameter choice is read straight from the protocol. 768 / 65 stays the default.

Run:  python -m backend.experiments.parameter_sweep [--iterations 200] [--trials 5] [--out results]
Out:  results/parameter_sweep_primitives.csv   results/parameter_sweep_handshake.csv
"""
from __future__ import annotations

import argparse
import csv
import statistics as st
import sys
import time
from pathlib import Path

from backend.crypto import pqc
from backend.crypto.suite import CryptoSuite
from backend.gateway.config import BASELINE, COMBINED
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed

KEMS = [("ML-KEM-512", 1), ("ML-KEM-768", 3), ("ML-KEM-1024", 5)]
SIGS = [("ML-DSA-44", 2), ("ML-DSA-65", 3), ("ML-DSA-87", 5)]
DEFAULT_KEM, DEFAULT_SIG = "ML-KEM-768", "ML-DSA-65"
MESSAGE = b"quantumshield-grid parameter sweep probe" * 4


def _median_ms(fn, iterations: int) -> float:
    samples = []
    for _ in range(iterations):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return round(st.median(samples), 4)


def primitives(iterations: int) -> list[dict]:
    rows = []
    for alg, level in KEMS:
        kp = pqc.kem_keygen(alg)
        ct, ss = pqc.encapsulate(kp.public_key, alg)
        assert pqc.decapsulate(ct, kp) == ss
        sz = pqc.algorithm_sizes(kem_alg=alg)
        rows.append({
            "kind": "KEM", "alg": alg, "nist_level": level, "default": alg == DEFAULT_KEM,
            "public_key_bytes": len(kp.public_key), "secret_key_bytes": len(kp.secret_key),
            "ciphertext_or_signature_bytes": len(ct), "shared_secret_bytes": sz["kem_shared_secret"],
            "keygen_ms": _median_ms(lambda a=alg: pqc.kem_keygen(a), iterations),
            "encaps_or_sign_ms": _median_ms(lambda p=kp.public_key, a=alg: pqc.encapsulate(p, a), iterations),
            "decaps_or_verify_ms": _median_ms(lambda c=ct, k=kp: pqc.decapsulate(c, k), iterations),
        })
    for alg, level in SIGS:
        kp = pqc.sig_keygen(alg)
        sig = pqc.sign(MESSAGE, kp)
        assert pqc.verify(MESSAGE, sig, kp.public_key, alg)
        rows.append({
            "kind": "SIG", "alg": alg, "nist_level": level, "default": alg == DEFAULT_SIG,
            "public_key_bytes": len(kp.public_key), "secret_key_bytes": len(kp.secret_key),
            "ciphertext_or_signature_bytes": len(sig), "shared_secret_bytes": "",
            "keygen_ms": _median_ms(lambda a=alg: pqc.sig_keygen(a), iterations),
            "encaps_or_sign_ms": _median_ms(lambda k=kp: pqc.sign(MESSAGE, k), iterations),
            "decaps_or_verify_ms": _median_ms(lambda k=kp, s=sig: pqc.verify(MESSAGE, s, k.public_key, k.alg), iterations),
        })
    return rows


def handshakes(trials: int) -> list[dict]:
    rows = []
    for kem, _ in KEMS:
        for sig, _ in SIGS:
            suite = CryptoSuite(f"{kem}+{sig}", kex=kem, sig=sig)
            for cfg in (BASELINE, COMBINED):
                first, repeat, ok = [], [], 0
                for _ in range(trials):
                    tb = build_testbed(cfg, n_devices=1, suite=suite, device_ids=["EV_001"])
                    r1 = run_session(tb.devices[0], tb.gateway, tb.grid, [b"x" * 128] * 5, "first")
                    r2 = run_session(tb.devices[0], tb.gateway, tb.grid, [b"x" * 128] * 5, "repeat")
                    ok += r1.success and r2.success
                    first.append(r1.handshake_bytes)
                    repeat.append(r2.handshake_bytes)
                rows.append({
                    "kem": kem, "sig": sig, "config": cfg.name, "trials": trials,
                    "default_pair": (kem, sig) == (DEFAULT_KEM, DEFAULT_SIG),
                    "all_sessions_ok": ok == trials,
                    "first_handshake_bytes": round(st.mean(first), 1),
                    "repeat_handshake_bytes": round(st.mean(repeat), 1),
                })
    base = {(r["config"]): r["first_handshake_bytes"] for r in rows if r["default_pair"]}
    for r in rows:
        r["first_vs_default_pct"] = round(100.0 * r["first_handshake_bytes"] / base[r["config"]], 2)
    return rows


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A2: ML-KEM / ML-DSA parameter-set sweep")
    ap.add_argument("--iterations", type=int, default=200, help="timing repetitions per operation")
    ap.add_argument("--trials", type=int, default=5, help="handshake trials per combination")
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)
    out = Path(a.out)

    prim = primitives(a.iterations)
    print(f"{'alg':13s}{'lvl':>4s}{'pk':>7s}{'ct/sig':>8s}{'keygen ms':>11s}{'enc/sign ms':>13s}{'dec/verify ms':>15s}")
    for r in prim:
        mark = " *" if r["default"] else ""
        print(f"{r['alg']:13s}{r['nist_level']:>4d}{r['public_key_bytes']:>7d}{r['ciphertext_or_signature_bytes']:>8d}"
              f"{r['keygen_ms']:>11.3f}{r['encaps_or_sign_ms']:>13.3f}{r['decaps_or_verify_ms']:>15.3f}{mark}")
    _write(out / "parameter_sweep_primitives.csv", prim)

    hs = handshakes(a.trials)
    print(f"\n{'KEM':13s}{'signature':11s}{'config':24s}{'first hs B':>11s}{'repeat hs B':>12s}{'vs 768/65':>10s}")
    for r in hs:
        mark = " *" if r["default_pair"] else ""
        print(f"{r['kem']:13s}{r['sig']:11s}{r['config']:24s}{r['first_handshake_bytes']:>11.0f}"
              f"{r['repeat_handshake_bytes']:>12.0f}{str(r['first_vs_default_pct']) + '%':>10s}{mark}")
    _write(out / "parameter_sweep_handshake.csv", hs)
    print(f"[+] wrote {out / 'parameter_sweep_primitives.csv'} and {out / 'parameter_sweep_handshake.csv'}  (* = default)")
    return 0 if all(r["all_sessions_ok"] for r in hs) else 1


if __name__ == "__main__":
    sys.exit(main())
