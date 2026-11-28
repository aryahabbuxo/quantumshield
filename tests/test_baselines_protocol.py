"""
A1 protocol-level tests: the same device<->gateway handshake in classical / pqc / hybrid.

Needs the other roles' code (it only READS it):
    C  backend.gateway     build_testbed, run_session, DeviceClient, messages
    B  backend.network     EmulatedLink (one test)
    D  backend.attacks     run_attack_suite, verify_security
"""
import itertools

import pytest

from backend.attacks.suite import run_attack_suite, verify_security
from backend.crypto import pqc
from backend.crypto.suite import CLASSICAL, HYBRID, PQC
from backend.experiments import crypto_baselines
from backend.gateway.client import DeviceClient
from backend.gateway.config import BASELINE, CACHE_ONLY, COMBINED
from backend.gateway.link import DirectLink
from backend.gateway.messages import CertMode, MsgType, decode, encode, pack_fields
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed

SUITES = [CLASSICAL, PQC, HYBRID]
READINGS = [b'{"kw": 3.4}'] * 3


def _first_and_repeat(suite, config=BASELINE):
    tb = build_testbed(config, n_devices=1, suite=suite, device_ids=["EV_001"])
    dev = tb.devices[0]
    return (run_session(dev, tb.gateway, tb.grid, READINGS, "first"),
            run_session(dev, tb.gateway, tb.grid, READINGS, "repeat"))


# ---------------------------------------------------------------- handshakes ---
@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
@pytest.mark.parametrize("config", [BASELINE, COMBINED], ids=lambda c: c.name)
def test_full_handshake_and_telemetry_succeed_in_every_suite(suite, config):
    first, repeat = _first_and_repeat(suite, config)
    assert first.success, first.reason
    assert repeat.success, repeat.reason


@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_readings_arrive_at_the_grid_server(suite):
    tb = build_testbed(BASELINE, 1, suite=suite)
    rec = run_session(tb.devices[0], tb.gateway, tb.grid, READINGS, "first")
    assert rec.success and len(tb.grid.readings) == len(READINGS)
    assert all(r["reading"] == READINGS[0] for r in tb.grid.readings)


def test_the_default_suite_is_pqc_and_behaviour_did_not_move():
    default = build_testbed(BASELINE, 1, device_ids=["EV_001"])
    assert default.suite is PQC
    first_default = run_session(default.devices[0], default.gateway, default.grid, READINGS, "first")
    first_pqc, _ = _first_and_repeat(PQC)
    assert first_default.handshake_bytes == first_pqc.handshake_bytes
    # Regression guard: the PQC baseline handshake for EV_001 was 25,057 bytes before A1
    # (the 3-device mean in gateway_demo.py is ~25,060). If this fails, the DEFAULT behaviour changed.
    assert first_pqc.handshake_bytes == 25057


# --------------------------------------------------------------------- sizes ---
def test_classical_is_far_smaller_and_hybrid_is_slightly_larger_than_pqc():
    c, _ = _first_and_repeat(CLASSICAL)
    p, _ = _first_and_repeat(PQC)
    h, _ = _first_and_repeat(HYBRID)
    assert c.handshake_bytes < 0.10 * p.handshake_bytes
    assert h.handshake_bytes > p.handshake_bytes
    # hybrid adds exactly the 32-byte X25519 public key and the 32-byte ephemeral key
    assert h.handshake_bytes - p.handshake_bytes == 64


@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_repeat_is_not_bigger_than_first_without_optimizations(suite):
    first, repeat = _first_and_repeat(suite, BASELINE)
    slack = 16 if suite is CLASSICAL else 0        # DER-encoded ECDSA signatures vary by 1 to 2 bytes each
    assert repeat.handshake_bytes <= first.handshake_bytes + slack


@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_caching_still_saves_bytes_in_every_suite(suite):
    first, repeat = _first_and_repeat(suite, CACHE_ONLY)
    assert repeat.cache_hit and repeat.handshake_bytes < first.handshake_bytes


class _RecordingLink(DirectLink):
    def __init__(self):
        super().__init__()
        self.sent = []

    def up(self, data):
        self.sent.append(len(data))
        return super().up(data)

    def down(self, data):
        self.sent.append(len(data))
        return super().down(data)


@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_handshake_bytes_equal_the_length_of_the_messages_actually_sent(suite):
    tb = build_testbed(BASELINE, 1, suite=suite)
    link = _RecordingLink()
    rec = run_session(tb.devices[0], tb.gateway, tb.grid, [], "first", link=link)   # no readings: handshake only
    assert rec.success and len(link.sent) == 4          # hello, server hello, finish, result
    assert rec.handshake_bytes == sum(link.sent) == rec.total_bytes


# ------------------------------------------- suites cannot be mixed silently ---
@pytest.mark.parametrize("dev_suite,gw_suite", list(itertools.permutations(SUITES, 2)),
                         ids=lambda s: s.name)
def test_a_device_from_one_suite_is_rejected_by_a_gateway_of_another(dev_suite, gw_suite):
    dev_tb = build_testbed(BASELINE, 1, suite=dev_suite)
    gw_tb = build_testbed(BASELINE, 1, suite=gw_suite)       # same CA names, different algorithms or keys
    rec = run_session(dev_tb.devices[0], gw_tb.gateway, gw_tb.grid, READINGS, "first")
    assert rec.success is False
    assert len(gw_tb.gateway.sessions) == 0 and gw_tb.grid.readings == []


@pytest.mark.parametrize("dev_kex,gw_kex", [("ML-KEM-768", "X25519+ML-KEM-768"), ("X25519+ML-KEM-768", "ML-KEM-768"),
                                            ("X25519", "ML-KEM-768"), ("ML-KEM-768", "X25519")])
def test_key_exchange_mismatch_fails_even_with_the_same_pki(dev_kex, gw_kex):
    """Same PKI and signature algorithm on both sides: ONLY the key exchange differs."""
    tb = build_testbed(BASELINE, 1, suite=PQC)
    tb.devices[0].kex_alg = dev_kex
    tb.gateway.kex_alg = gw_kex
    rec = run_session(tb.devices[0], tb.gateway, tb.grid, READINGS, "first")
    assert rec.success is False and "ValueError" in rec.reason
    assert len(tb.gateway.sessions) == 0


def test_a_cached_fingerprint_from_one_suite_is_useless_at_another():
    c_tb = build_testbed(CACHE_ONLY, 1, suite=CLASSICAL)
    p_tb = build_testbed(CACHE_ONLY, 1, suite=PQC)
    assert run_session(c_tb.devices[0], c_tb.gateway, c_tb.grid, [], "first").success
    assert run_session(p_tb.devices[0], p_tb.gateway, p_tb.grid, [], "first").success
    for src, dst in ((c_tb, p_tb), (p_tb, c_tb)):
        dev = src.devices[0]
        hello = encode(MsgType.CLIENT_HELLO, dev.device_id.encode(), b"\x01" * 32,
                       bytes([CertMode.FINGERPRINT]), dev.cert.fingerprint())
        resp = dst.gateway.connect().on_client_hello(hello)
        assert resp[0] == MsgType.CERT_REQUIRED               # cache miss: never accepted


# ------------------------------------------------------------------ security ---
@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_every_attack_is_blocked_in_every_suite_and_every_optimization_config(suite):
    results = run_attack_suite(crypto_suite=suite)           # all 8 configs x 11 attacks
    audit = verify_security(results)
    assert audit["total_attacks"] == 88
    assert audit["all_blocked"], audit["failed_attacks"]


def test_attacks_are_blocked_for_the_same_reason_in_every_suite():
    """'Blocked' is not enough: a crash caused by an algorithm mismatch would also count as blocked.
    The rejection reason of every attack must be identical in all three suites."""
    reasons = {}
    for suite in SUITES:
        for r in run_attack_suite([BASELINE, CACHE_ONLY, COMBINED], crypto_suite=suite):
            reasons.setdefault((r.attack_name, r.config_name), {})[suite.name] = r.rejection_reason
    different = {k: v for k, v in reasons.items() if len(set(v.values())) != 1}
    assert not different, different
    crashes = ("AttributeError", "TypeError", "KeyError", "NameError", "IndexError", "OverflowError")
    assert not [v for per in reasons.values() for v in per.values() if any(c in v for c in crashes)]


# ---------------------------------------------------------------- experiment ---
def test_experiment_script_writes_the_expected_files_and_ordering(tmp_path):
    code = crypto_baselines.main(["--trials", "2", "--out", str(tmp_path), "--skip-attacks"])
    assert code == 0
    import csv
    rows = list(csv.DictReader(open(tmp_path / "crypto_baselines.csv")))
    assert len(rows) == 6                                     # 3 suites x (first, repeat)
    hs = {(r["suite"], r["connection"]): float(r["hs_mean_bytes"]) for r in rows}
    assert hs[("classical", "first")] < hs[("pqc", "first")] < hs[("hybrid", "first")]
    pqc_rows = [r for r in rows if r["suite"] == "pqc"]
    assert all(float(r["hs_vs_pqc_pct"]) == 100.0 for r in pqc_rows)
    assert (tmp_path / "crypto_baselines_runs.csv").exists() and (tmp_path / "crypto_baselines_sizes.csv").exists()
    sizes = {r["suite"]: r for r in csv.DictReader(open(tmp_path / "crypto_baselines_sizes.csv"))}
    assert sizes["pqc"]["signature_bytes"] == "3309" and sizes["classical"]["sig_public_key_bytes"] == "65"


def test_every_trial_uses_its_own_link_seed(monkeypatch):
    seen = []
    real = crypto_baselines.EmulatedLink

    def spy(preset=None, seed=0, **kw):
        seen.append(seed)
        return real(preset=preset, seed=seed, **kw)

    monkeypatch.setattr(crypto_baselines, "EmulatedLink", spy)
    crypto_baselines.run_trials(PQC, BASELINE, "rural_2g", trials=4)
    assert seen == list(range(8)) and len(set(seen)) == 8


def test_handshake_runs_over_the_network_model_in_every_suite():
    rows = crypto_baselines.run_trials(CLASSICAL, BASELINE, "urban_5g", 1) \
        + crypto_baselines.run_trials(PQC, BASELINE, "urban_5g", 1)
    assert all(r.success and r.packets > 0 for r, _ in rows)
    c, p = rows[0][0], rows[2][0]
    assert c.packets < p.packets and c.latency_ms < p.latency_ms


@pytest.mark.parametrize("suite", SUITES, ids=lambda s: s.name)
def test_attackers_use_the_same_algorithms_as_the_network_under_test(suite, monkeypatch):
    """An attacker holding keys of the WRONG family would be rejected trivially and prove nothing.
    Every key the attack suite generates must use the suite's signature algorithm."""
    sig_algs, kem_algs = [], []
    real_keygen, real_encap = pqc.sig_keygen, pqc.encapsulate
    monkeypatch.setattr(pqc, "sig_keygen", lambda alg=pqc.SIG_ALG: (sig_algs.append(alg), real_keygen(alg))[1])
    monkeypatch.setattr(pqc, "encapsulate",
                        lambda pk, alg=pqc.KEM_ALG: (kem_algs.append(alg), real_encap(pk, alg))[1])
    run_attack_suite([BASELINE, CACHE_ONLY], crypto_suite=suite)
    assert set(sig_algs) == {suite.sig}
    assert suite.kex in kem_algs        # the stolen-fingerprint attacker encapsulates with the suite's own key exchange
