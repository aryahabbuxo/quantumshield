"""Batch signing (C1): correctness, security and cost (owner: C)."""
import struct

import pytest

from backend.attacks.backhaul import attack_forged_reading_stolen_backhaul_key
from backend.crypto import symmetric
from backend.gateway.config import (ASSISTED_BATCH, ASSISTED_ONLY, BASELINE, COMBINED, COMBINED_BATCH,
                                    OptimizationConfig)
from backend.gateway.link import DirectLink
from backend.gateway.messages import MsgType, decode
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed


def run(cfg, n_devices=3, readings=7, n_gateways=1):
    tb = build_testbed(cfg, n_devices=n_devices, n_gateways=n_gateways)
    link = DirectLink()
    for d in tb.devices:
        assert run_session(d, tb.gateway, tb.grid, [b"r%d" % i for i in range(readings)], link=link).success
    return tb, link


def test_full_batches_are_sent_and_flush_sends_the_rest():
    tb, _ = run(ASSISTED_BATCH)                                  # 3 x 7 = 21 readings, batch size 10
    assert len(tb.grid.readings) == 20 and len(tb.grid.audit_log) == 2
    for up in tb.gateway.flush():
        tb.grid.receive(up)
    assert len(tb.grid.readings) == 21
    assert {r["verified_by"] for r in tb.grid.readings} == {"gateway-batch"}
    assert tb.gateway.flush() == []                              # nothing left


def test_cluster_flush():
    tb, _ = run(COMBINED_BATCH, n_gateways=2)
    for up in tb.gateway.flush():
        tb.grid.receive(up)
    assert len(tb.grid.readings) == 21


def _one_batch(tb):
    tb.gateway.batch.clear()
    run_session(tb.devices[0], tb.gateway, tb.grid, [b"a", b"b"])
    (up,) = tb.gateway.flush()
    return up


def test_tampered_batch_rejected_even_with_stolen_backhaul_key():
    tb = build_testbed(ASSISTED_BATCH, n_devices=1)
    up = _one_batch(tb)
    key = tb.gateway.uplink_key
    inner = symmetric.decrypt(key, up).replace(b"a", b"Z", 1)    # change a reading inside the batch
    with pytest.raises(PermissionError, match="batch signature invalid"):
        tb.grid.receive(symmetric.encrypt(key, inner))


def test_replayed_batch_rejected():
    tb = build_testbed(ASSISTED_BATCH, n_devices=1)
    up = _one_batch(tb)
    tb.grid.receive(up)
    with pytest.raises(PermissionError, match="replayed batch"):
        tb.grid.receive(up)


@pytest.mark.parametrize("cfg", [BASELINE, ASSISTED_BATCH, COMBINED_BATCH], ids=lambda c: c.name)
def test_forged_reading_with_stolen_key_blocked(cfg):
    res = attack_forged_reading_stolen_backhaul_key(build_testbed(cfg, n_devices=1))
    assert res.blocked and not res.rejection_reason.startswith("N/A"), res.rejection_reason


@pytest.mark.parametrize("cfg", [ASSISTED_ONLY, COMBINED], ids=lambda c: c.name)
def test_plain_assisted_is_out_of_scope(cfg):
    res = attack_forged_reading_stolen_backhaul_key(build_testbed(cfg, n_devices=1))
    assert res.rejection_reason.startswith("N/A")


def test_end_to_end_grid_rejects_unsigned_readings():
    """Security fix: an e2e gateway's backhaul can no longer carry 'trust me' readings."""
    tb = build_testbed(BASELINE, n_devices=1)
    run_session(tb.devices[0], tb.gateway, tb.grid, [b"x"])
    inner = symmetric.decrypt(tb.gateway.uplink_key, tb.gateway._uplink(
        MsgType.UPSTREAM_DATA, b"\x01", b"EV_001", struct.pack(">Q", 9), b"fake", b""))
    with pytest.raises(PermissionError, match="unsigned reading not allowed"):
        tb.grid.receive(symmetric.encrypt(tb.gateway.uplink_key, inner))


def test_batch_cost_sits_between_assisted_and_end_to_end():
    per_reading = {}
    for cfg in (ASSISTED_ONLY, ASSISTED_BATCH, OptimizationConfig()):
        tb, link = run(cfg, n_devices=4, readings=5)             # 20 readings = 2 full batches
        per_reading[cfg.name] = link.bytes_upstream / 20
    assert per_reading["assisted"] < per_reading["assisted+batch"] < per_reading["baseline"]


def test_batch_ignored_without_assisted():
    cfg = OptimizationConfig(batch_sign=True)
    assert not cfg.batching and cfg.name == "baseline"
