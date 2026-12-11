"""
crypto_baselines.py: A1, classical vs post-quantum vs hybrid handshake cost.

Runs the SAME device-to-gateway protocol in three crypto suites and measures what goes on the wire:

    suite       key exchange           signatures / certificates
    classical   X25519                 ECDSA P-256
    pqc         ML-KEM-768             ML-DSA-65
    hybrid      X25519 + ML-KEM-768    ML-DSA-65

Run:
    python -m backend.experiments.crypto_baselines                  # 100 trials, baseline config, direct link
    python -m backend.experiments.crypto_baselines --configs baseline combined \
                                                  --networks direct urban_5g highway_4g rural_2g
    python -m backend.experiments.crypto_baselines --trials 5 --skip-attacks      # quick smoke run

Outputs (all numbers come from here, nothing is typed by hand):
    results/crypto_baselines.csv           one summary row per suite x config x network x connection
    results/crypto_baselines_runs.csv      every raw session
    results/crypto_baselines_sizes.csv     key / signature / certificate sizes per suite
    results/crypto_baselines_attacks.csv   the attack matrix per suite (every attack must be blocked)

What this file uses from the other roles (it does not change any of it):
    C  backend.gateway   build_testbed(), run_session(), OptimizationConfig
    B  backend.network   EmulatedLink and the presets (only for the non-"direct" networks)
    D  backend.attacks   run_attack_suite(), verify_security()   ;   backend.metrics  calculate_distribution_stats()

Seeds: trial t uses link seeds 2t (first connection) and 2t+1 (repeat), the same convention as
backend/experiments/benchmark.py, so every trial has its own loss pattern. The three suites use
the SAME seeds (a paired comparison). Key generation and nonces come from the OS random source
and liboqs, which cannot be seeded; that is why byte counts of ECDSA vary by a byte or two.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics as st
import sys
from pathlib import Path

from backend.attacks.suite import FULL_CONFIG_BATTERY, run_attack_suite, verify_security
from backend.crypto.suite import CLASSICAL, HYBRID, PQC, SUITES, CryptoSuite
from backend.gateway.config import BASELINE, COMBINED, OptimizationConfig
from backend.gateway.protocol import SessionRecord, run_session
from backend.gateway.testbed import build_testbed
from backend.metrics.exporter import calculate_distribution_stats
from backend.network.model import EmulatedLink
from backend.network.presets import PRESETS

SUITE_ORDER = [CLASSICAL, PQC, HYBRID]
CONFIGS = {"baseline": BASELINE, "combined": COMBINED}
READINGS_PER_SESSION = 5          # same as backend/experiments/configs.yaml
READING_BYTES = 128               # same as backend/experiments/configs.yaml
N_DEVICES = 3


def _reading(device_id: str, i: int) -> bytes:
    """A fixed-size telemetry payload so that every suite and every trial sends identical data."""
    body = json.dumps({"device_id": device_id, "seq": i + 1, "voltage_v": 230.0, "current_a": 15.0,
                       "active_power_kw": 3.45, "status": "NORMAL_OPERATION"}).encode()
    return body.ljust(READING_BYTES, b" ")[:READING_BYTES]


def run_trials(suite: CryptoSuite, config: OptimizationConfig, network: str, trials: int,
               base_seed: int = 0) -> list[tuple[SessionRecord, str]]:
    """One trial = fresh testbed (fresh keys and PKI), one first connection, one repeat connection."""
    out = []
    for t in range(trials):
        tb = build_testbed(config, n_devices=N_DEVICES, suite=suite)
        dev = tb.devices[t % N_DEVICES]
        readings = [_reading(dev.device_id, i) for i in range(READINGS_PER_SESSION)]
        for k, connection in enumerate(("first", "repeat")):
            link = None if network == "direct" else EmulatedLink(preset=PRESETS[network],
                                                                 seed=base_seed + 2 * t + k)
            rec = run_session(dev, tb.gateway, tb.grid, readings, connection=connection, link=link)
            out.append((rec, suite.name))
    return out


def summarise(rows: list[tuple[SessionRecord, str]], config: str, network: str) -> list[dict]:
    """Mean / std / median / p95 / 95% CI per suite and connection type."""
    summary = []
    for suite in SUITE_ORDER:
        for connection in ("first", "repeat"):
            recs = [r for r, s in rows if s == suite.name and r.connection == connection]
            if not recs:
                continue
            hs = calculate_distribution_stats([r.handshake_bytes for r in recs])
            tot = calculate_distribution_stats([r.total_bytes for r in recs])
            lat = calculate_distribution_stats([r.latency_ms for r in recs])
            summary.append({
                "suite": suite.name, "kex": suite.kex, "sig": suite.sig,
                "post_quantum_kex": suite.post_quantum_kex, "post_quantum_auth": suite.post_quantum_auth,
                "config": config, "network": network, "connection": connection,
                "trials": len(recs),
                "success_rate_pct": round(100.0 * sum(r.success for r in recs) / len(recs), 2),
                "hs_mean_bytes": hs["mean"], "hs_std_bytes": hs["std"], "hs_median_bytes": hs["median"],
                "hs_p95_bytes": hs["p95"], "hs_ci95_margin": hs["ci95_margin"],
                "total_mean_bytes": tot["mean"], "total_ci95_margin": tot["ci95_margin"],
                "packets_mean": round(st.mean(r.packets for r in recs), 2),
                "wire_bytes_mean": round(st.mean(r.wire_bytes for r in recs), 1),
                "retransmissions_mean": round(st.mean(r.retransmissions for r in recs), 3),
                "latency_mean_ms": lat["mean"], "latency_p95_ms": lat["p95"],
                "latency_ci95_margin": lat["ci95_margin"],
                "device_ms_mean": round(st.mean(r.device_ms for r in recs), 3),
                "gateway_ms_mean": round(st.mean(r.gateway_ms for r in recs), 3),
            })
    # compare every suite with PQC (same config, network, connection)
    pqc_mean = {(r["connection"]): r["hs_mean_bytes"] for r in summary if r["suite"] == "pqc"}
    for r in summary:
        base = pqc_mean.get(r["connection"])
        r["hs_vs_pqc_pct"] = round(100.0 * r["hs_mean_bytes"] / base, 2) if base else ""
    return summary


def size_table() -> list[dict]:
    """Key, signature and certificate sizes per suite, MEASURED from a real PKI (not looked up)."""
    rows = []
    for suite in SUITE_ORDER:
        tb = build_testbed(BASELINE, n_devices=1, suite=suite)
        dev, gw = tb.devices[0], tb.gateway
        from backend.crypto import pqc
        kp = pqc.kem_keygen(suite.kex)
        ct, _ = pqc.encapsulate(kp.public_key, suite.kex)
        sig_pk = len(dev.keypair.public_key)
        sig_len = len(pqc.sign(b"size probe", dev.keypair))
        rows.append({
            "suite": suite.name, "kex": suite.kex, "sig": suite.sig,
            "kex_public_key_bytes": len(kp.public_key), "kex_ciphertext_bytes": len(ct),
            "sig_public_key_bytes": sig_pk, "signature_bytes": sig_len,
            "device_cert_bytes": len(dev.cert.to_bytes()),
            "intermediate_cert_bytes": len(tb.intermediate.cert.to_bytes()),
            "gateway_cert_bytes": len(gw.cert.to_bytes()),
            "full_chain_bytes (leaf+intermediate)": len(dev.cert.to_bytes()) + len(tb.intermediate.cert.to_bytes()),
        })
    return rows


def run_attacks(trials_devices: int = 2) -> list[dict]:
    """Every attack x every optimization config x every suite. All must be blocked."""
    rows = []
    for suite in SUITE_ORDER:
        results = run_attack_suite(FULL_CONFIG_BATTERY, n_devices=trials_devices, crypto_suite=suite)
        audit = verify_security(results)
        for r in results:
            rows.append({"suite": suite.name, "attack": r.attack_name, "category": r.attack_category,
                         "config": r.config_name, "blocked": r.blocked, "rejection_reason": r.rejection_reason})
        print(f"  attacks [{suite.name:9s}] {audit['blocked_attacks']}/{audit['total_attacks']} blocked")
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def print_table(summary: list[dict]) -> None:
    head = f"{'suite':10s}{'config':10s}{'network':13s}{'conn':8s}{'hs bytes':>10s} {'+/-CI95':>8s}{'vs PQC':>9s}{'packets':>9s}{'latency ms':>12s}{'ok %':>7s}"
    print(head + "\n" + "-" * len(head))
    for r in summary:
        print(f"{r['suite']:10s}{r['config']:10s}{r['network']:13s}{r['connection']:8s}"
              f"{r['hs_mean_bytes']:>10.0f} {r['hs_ci95_margin']:>8.1f}"
              f"{(str(r['hs_vs_pqc_pct']) + '%'):>9s}{r['packets_mean']:>9.1f}{r['latency_mean_ms']:>12.1f}"
              f"{r['success_rate_pct']:>7.1f}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A1: classical / pqc / hybrid handshake baselines")
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--configs", nargs="+", default=["baseline"], choices=sorted(CONFIGS))
    ap.add_argument("--networks", nargs="+", default=["direct"], choices=["direct", *sorted(PRESETS)])
    ap.add_argument("--out", default="results")
    ap.add_argument("--seed", type=int, default=0, help="base for the per-trial link seeds")
    ap.add_argument("--skip-attacks", action="store_true")
    a = ap.parse_args(argv)

    out = Path(a.out)
    print(f"[*] crypto baselines: {a.trials} trials x {len(SUITE_ORDER)} suites, "
          f"configs={a.configs}, networks={a.networks}")
    all_rows: list[tuple[SessionRecord, str]] = []
    summary: list[dict] = []
    raw: list[dict] = []
    for cfg_name in a.configs:
        for network in a.networks:
            rows = []
            for suite in SUITE_ORDER:
                rows += run_trials(suite, CONFIGS[cfg_name], network, a.trials, a.seed)
            summary += summarise(rows, cfg_name, network)
            raw += [{"suite": s, "config_name": cfg_name, **r.to_dict()} for r, s in rows]
            all_rows += rows

    print_table(summary)
    write_csv(out / "crypto_baselines.csv", summary)
    write_csv(out / "crypto_baselines_runs.csv", raw)
    write_csv(out / "crypto_baselines_sizes.csv", size_table())
    print(f"[+] wrote {out / 'crypto_baselines.csv'} ({len(summary)} rows), "
          f"{out / 'crypto_baselines_runs.csv'} ({len(raw)} sessions), {out / 'crypto_baselines_sizes.csv'}")

    exit_code = 0
    if not a.skip_attacks:
        print("[*] attack suite in every crypto suite ...")
        att = run_attacks()
        write_csv(out / "crypto_baselines_attacks.csv", att)
        leaked = [r for r in att if not r["blocked"]]
        print(f"[+] wrote {out / 'crypto_baselines_attacks.csv'}: {len(att) - len(leaked)}/{len(att)} blocked")
        if leaked:
            print("!! SECURITY: an attack was NOT blocked. Do not adjust the test; report it:", file=sys.stderr)
            for r in leaked:
                print("   ", r, file=sys.stderr)
            exit_code = 2
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
