"""A2 tests: parameter-set sweep reports the standard sizes and a sane protocol cost."""
import csv

from backend.experiments import parameter_sweep as ps

STANDARD = {   # FIPS 203 / FIPS 204 object sizes in bytes: (public key, ciphertext or signature)
    "ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568),
    "ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627),
}


def test_measured_sizes_match_the_fips_values():
    rows = {r["alg"]: r for r in ps.primitives(iterations=2)}
    assert set(rows) == set(STANDARD)
    for alg, (pk, ct_or_sig) in STANDARD.items():
        assert (rows[alg]["public_key_bytes"], rows[alg]["ciphertext_or_signature_bytes"]) == (pk, ct_or_sig), alg
    assert all(r["keygen_ms"] > 0 and r["decaps_or_verify_ms"] > 0 for r in rows.values())


def test_exactly_one_default_per_kind():
    rows = ps.primitives(iterations=1)
    assert [r["alg"] for r in rows if r["default"]] == ["ML-KEM-768", "ML-DSA-65"]


def test_handshake_cost_grows_with_the_parameter_level():
    rows = ps.handshakes(trials=1)
    assert len(rows) == 18 and all(r["all_sessions_ok"] for r in rows)
    b = {(r["kem"], r["sig"]): r["first_handshake_bytes"] for r in rows if r["config"] == "baseline"}
    for sig in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        assert b[("ML-KEM-512", sig)] < b[("ML-KEM-768", sig)] < b[("ML-KEM-1024", sig)]
    for kem in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        assert b[(kem, "ML-DSA-44")] < b[(kem, "ML-DSA-65")] < b[(kem, "ML-DSA-87")]
    default = [r for r in rows if r["default_pair"]]
    assert len(default) == 2 and all(r["first_vs_default_pct"] == 100.0 for r in default)
    # the default pair must reproduce the protocol's existing baseline for this device
    assert b[("ML-KEM-768", "ML-DSA-65")] == 25057


def test_script_writes_both_csvs(tmp_path):
    assert ps.main(["--iterations", "2", "--trials", "1", "--out", str(tmp_path)]) == 0
    assert len(list(csv.DictReader(open(tmp_path / "parameter_sweep_primitives.csv")))) == 6
    assert len(list(csv.DictReader(open(tmp_path / "parameter_sweep_handshake.csv")))) == 18
