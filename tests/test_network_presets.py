"""B1 tests: every preset value is cited, and configs.yaml mirrors presets.py (owner: B)."""
from pathlib import Path

import pytest
import yaml

from backend.network import ALL_PRESETS, get_preset
from backend.network.presets import PRESET_SOURCES, SOURCED_PRESETS

CITED_FIELDS = ["bandwidth_bps", "rtt_s", "loss_rate"]       # what the work plan requires
KINDS = {"measured", "regulatory", "standard", "derived", "assumption"}
CONFIGS_YAML = Path(__file__).resolve().parent.parent / "backend" / "experiments" / "configs.yaml"


@pytest.mark.parametrize("key", sorted(SOURCED_PRESETS))
@pytest.mark.parametrize("field", CITED_FIELDS)
def test_every_bandwidth_delay_loss_value_has_a_citation(key, field):
    src = PRESET_SOURCES[key][field]
    assert src.kind in KINDS
    assert src.citation.strip()
    if src.kind == "assumption":
        assert src.confidence == "assumption"          # honest label instead of a fake link
    else:
        assert src.url.startswith("http"), f"{key}.{field} has no source link"


@pytest.mark.parametrize("key", ["urban_5g", "highway_4g", "rural_2g"])
def test_mtu_and_jitter_are_documented_too(key):
    assert "mtu" in PRESET_SOURCES[key] and "jitter_s" in PRESET_SOURCES[key]


def test_no_source_for_a_field_that_does_not_exist():
    for key, fields in PRESET_SOURCES.items():
        for field in fields:
            assert hasattr(SOURCED_PRESETS[key], field), (key, field)


def test_configs_yaml_matches_presets_py():
    listed = yaml.safe_load(CONFIGS_YAML.read_text())["network_presets"]
    assert [p["name"] for p in listed] == [p.name for p in ALL_PRESETS]
    for entry, preset in zip(listed, ALL_PRESETS):
        for field in ("bandwidth_bps", "rtt_s", "loss_rate", "mtu", "jitter_s"):
            assert entry[field] == pytest.approx(getattr(preset, field)), (preset.name, field)


def test_presets_are_ordered_from_best_to_worst_link():
    g5, g4, g2 = ALL_PRESETS
    assert g5.bandwidth_bps > g4.bandwidth_bps > g2.bandwidth_bps
    assert g5.rtt_s < g4.rtt_s < g2.rtt_s
    assert g5.loss_rate < g4.loss_rate < g2.loss_rate


def test_values_respect_trai_regulatory_ceilings_except_the_labelled_2g_stress_case():
    # TRAI QoS Regulations 2024: 4G/5G latency <= 75 ms, packet drop rate <= 2 %, jitter < 50 ms
    for p in ALL_PRESETS[:2]:
        assert p.rtt_s <= 0.075 and p.loss_rate <= 0.02 and p.jitter_s < 0.050
    assert "2.5x the regulatory" in PRESET_SOURCES["rural_2g"]["loss_rate"].note   # stress case is stated


def test_get_preset_still_accepts_the_old_names():
    assert get_preset("Urban 5G") is ALL_PRESETS[0]
    assert get_preset("rural-2g") is ALL_PRESETS[2]
    with pytest.raises(KeyError):
        get_preset("satellite")
