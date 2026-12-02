"""Measured handshake bytes must equal the analytical size model exactly (owner: C)."""
import pytest

from backend.gateway.config import ALL_CONFIGS
from backend.gateway.protocol import run_session
from backend.gateway.size_model import Sizes, breakdown, predict_handshake
from backend.gateway.testbed import build_testbed


@pytest.mark.parametrize("cfg", ALL_CONFIGS, ids=lambda c: c.name)
def test_measured_bytes_match_model(cfg):
    sz = Sizes.from_liboqs()
    tb = build_testbed(cfg, n_devices=1)
    dev = tb.devices[0]
    for connection in ("first", "repeat"):
        rec = run_session(dev, tb.gateway, tb.grid, [b"r"], connection)
        assert rec.success
        assert rec.handshake_bytes == predict_handshake(cfg, connection, sz, dev.device_id)["total"]


def test_certificates_dominate_baseline():
    b = breakdown(Sizes.from_liboqs())
    assert b["certificates"] > b["handshake_signatures"] > b["key_exchange"]
    assert sum(v for k, v in b.items() if k != "total") == b["total"]
