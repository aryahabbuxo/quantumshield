"""Adaptive gateway (C2): link estimation, level choice, safe switching (owner: C)."""
import pytest

from backend.gateway.adaptive import LEVELS, AdaptiveGateway, make_levels
from backend.gateway.protocol import run_session
from backend.gateway.testbed import build_testbed
from backend.network import EmulatedLink, get_preset


def drive(preset_for_round, rounds, n=10, budget=5.0):
    tb = build_testbed(LEVELS[0].config, n_devices=n)
    ad = AdaptiveGateway(tb.gateway, tb.devices, tb.grid, budget_s=budget, window=5)
    results = []
    for r in range(rounds):
        for i, d in enumerate(tb.devices):
            link = EmulatedLink(get_preset(preset_for_round(r)), seed=100 * r + i)
            results.append(run_session(d, tb.gateway, tb.grid, [b"x" * 64] * 5, "first" if r == 0 else "repeat",
                                       link=link))
            ad.observe(link)
    return tb, ad, results


def test_estimator_learns_rural_2g():
    _, ad, _ = drive(lambda r: "rural_2g", 3)
    e, true = ad.estimator, get_preset("rural_2g")
    assert e.bandwidth_bps == pytest.approx(true.bandwidth_bps, rel=0.15)
    assert e.rtt_s == pytest.approx(true.rtt_s, rel=0.25)
    assert e.loss_rate == pytest.approx(true.loss_rate, abs=0.03)
    assert abs(e.mtu - true.mtu) <= 16


def test_strongest_level_on_good_links():
    for preset in ("urban_5g", "highway_4g"):
        _, ad, results = drive(lambda r, p=preset: p, 2)
        assert ad.level == LEVELS[0] and all(r.success for r in results)


def test_lighter_level_on_rural_2g():
    _, ad, _ = drive(lambda r: "rural_2g", 3)
    assert ad.level in (LEVELS[2], LEVELS[3])


def test_switches_down_and_back_up_without_losing_readings():
    tb, ad, results = drive(lambda r: "rural_2g" if 2 <= r < 5 else "highway_4g", 8)
    names = [name for _, name, _ in ad.history]
    assert any(n in (LEVELS[2].name, LEVELS[3].name) for n in names)       # went lighter on 2G
    assert ad.level == LEVELS[0]                                           # and came back
    for up in tb.gateway.flush():
        tb.grid.receive(up)
    ok = [r for r in results if r.success]
    assert len(tb.grid.readings) == 5 * len(ok)                            # every reading delivered


def test_cache_ttl_follows_revocation_risk():
    low_risk = make_levels(cache_ttl_s=4 * 3600)
    assert low_risk[3].exposure_s == 4 * 3600 and low_risk[0].exposure_s == 0
