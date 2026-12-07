"""
Promised in Phase 1 (task B2): a device whose certificate comes from an unknown intermediate CA is rejected.

Four ways an intermediate can be "unknown", each run under every optimization configuration.
"""
import pytest

from backend.crypto import pqc
from backend.crypto.pki import Certificate, CertificateAuthority
from backend.gateway.client import DeviceClient
from backend.gateway.config import ALL_CONFIGS, ASSISTED_BATCH, BASELINE, CHAIN_ONLY, COMBINED_BATCH
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed

READING = b'{"power_kw": 7.2}'
CONFIGS = ALL_CONFIGS + [ASSISTED_BATCH, COMBINED_BATCH]     # includes the Phase 3 batch-signing modes (C1)


def connect(tb, dev, connection="first"):
    return run_session(dev, tb.gateway, tb.grid, [READING], connection)


def device_under(tb, issuer: CertificateAuthority, intermediates: list[Certificate], config, name="EV_UNKNOWN"):
    kp = pqc.sig_keygen()
    cert = issuer.issue(name, kp.public_key)
    return DeviceClient(name, kp, cert, intermediates, tb.devices[0].trust, config)


@pytest.mark.parametrize("config", CONFIGS, ids=lambda c: c.name)
def test_intermediate_from_a_rogue_root_is_rejected(config):
    """Rogue root + rogue intermediate with names the gateway has never seen."""
    tb = build_testbed(config, 1)
    rogue_root = CertificateAuthority.create_root("Rogue Root CA")
    rogue_inter = rogue_root.create_intermediate("Rogue Intermediate CA")
    r = connect(tb, device_under(tb, rogue_inter, [rogue_inter.cert], config))
    assert not r.success
    assert "unknown issuer" in r.reason or "does not chain" in r.reason
    assert len(tb.grid.readings) == 0                       # no data was accepted


@pytest.mark.parametrize("config", CONFIGS, ids=lambda c: c.name)
def test_intermediate_claiming_the_real_root_but_signed_by_another_key_is_rejected(config):
    """The attacker copies the real root's NAME, so only the signature check can catch it."""
    tb = build_testbed(config, 1)
    fake_root = CertificateAuthority.create_root(tb.root.name)           # same name, different key
    fake_inter = fake_root.create_intermediate("QSG Unknown Intermediate CA")
    r = connect(tb, device_under(tb, fake_inter, [fake_inter.cert], config))
    assert not r.success and "bad signature" in r.reason


@pytest.mark.parametrize("config", CONFIGS, ids=lambda c: c.name)
def test_device_cert_naming_a_known_intermediate_but_signed_by_an_unknown_one_is_rejected(config):
    """Leaf says issuer = 'QSG Intermediate CA' but was signed by an attacker's intermediate of the same name."""
    tb = build_testbed(config, 1)
    rogue_root = CertificateAuthority.create_root("Rogue Root CA")
    impostor = rogue_root.create_intermediate(tb.intermediate.name)       # same name as the real one
    r = connect(tb, device_under(tb, impostor, [impostor.cert], config))
    assert not r.success and ("bad signature" in r.reason or "does not chain" in r.reason)


def test_leaf_only_mode_asks_for_the_chain_then_still_rejects():
    """Chain optimization: the device sends only its leaf, the gateway asks for more, the answer is still no."""
    rogue_root = CertificateAuthority.create_root("Rogue Root CA")
    rogue_inter = rogue_root.create_intermediate("Rogue Intermediate CA")

    tb = build_testbed(CHAIN_ONLY, 1)
    leaf_only = connect(tb, device_under(tb, rogue_inter, [rogue_inter.cert], CHAIN_ONLY))
    tb2 = build_testbed(BASELINE, 1)
    full_chain = connect(tb2, device_under(tb2, rogue_inter, [rogue_inter.cert], BASELINE))

    assert not leaf_only.success and not full_chain.success
    assert full_chain.messages == 2          # HELLO up, rejection down
    assert leaf_only.messages == 4           # HELLO, CERT_REQUIRED, HELLO with chain, rejection


def test_valid_second_intermediate_is_accepted_only_when_its_chain_is_sent():
    """Contrast case: an intermediate signed by the REAL root is legitimate even if the gateway has not seen it,
    as long as the device presents it. It must never be accepted from a bare leaf alone."""
    tb = build_testbed(CHAIN_ONLY, 1)
    second = tb.root.create_intermediate("QSG Intermediate CA 2")
    dev = device_under(tb, second, [second.cert], CHAIN_ONLY, "EV_SECOND")
    r = connect(tb, dev)
    assert r.success                                       # chain was requested and validated up to the real root

    bare = device_under(tb, second, [], BASELINE, "EV_BARE")      # sends a FULL_CHAIN hello with no intermediates
    r2 = connect(tb, bare)
    assert not r2.success and "unknown issuer" in r2.reason


def test_unknown_intermediate_does_not_leave_a_cache_entry():
    from backend.gateway.config import CACHE_ONLY
    tb = build_testbed(CACHE_ONLY, 1)
    rogue_root = CertificateAuthority.create_root("Rogue Root CA")
    rogue_inter = rogue_root.create_intermediate("Rogue Intermediate CA")
    dev = device_under(tb, rogue_inter, [rogue_inter.cert], CACHE_ONLY)
    assert not connect(tb, dev).success
    dev.cached_at_gateway = True                            # attacker pretends it was cached
    assert not connect(tb, dev, "repeat").success
