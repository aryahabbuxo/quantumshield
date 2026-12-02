"""
config.py — the three optimization switches.

Every experiment is just a different OptimizationConfig, so the benchmark (Person D)
can test each optimization alone, all combined, and leave-one-out.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class OptimizationConfig:
    cache: bool = False              # certificate caching
    chain_opt: bool = False          # certificate-chain transmission optimization
    gateway_assisted: bool = False   # gateway-assisted validation
    cache_ttl_s: int = 3600          # max age of a cache entry (bounds revocation exposure)
    # Batch signing (only used with gateway_assisted): the gateway signs every `batch_size`
    # readings with its ML-DSA key, so the grid gets verifiable proof of origin for every
    # reading at 1/batch_size of the per-reading signature cost.
    batch_sign: bool = False
    batch_size: int = 10

    @property
    def batching(self) -> bool:
        return self.gateway_assisted and self.batch_sign

    @property
    def name(self) -> str:
        on = [n for n, v in (("cache", self.cache), ("chain", self.chain_opt),
                             ("assisted", self.gateway_assisted), ("batch", self.batching)) if v]
        return "baseline" if not on else "+".join(on)


BASELINE = OptimizationConfig()
CACHE_ONLY = OptimizationConfig(cache=True)
CHAIN_ONLY = OptimizationConfig(chain_opt=True)
ASSISTED_ONLY = OptimizationConfig(gateway_assisted=True)
COMBINED = OptimizationConfig(cache=True, chain_opt=True, gateway_assisted=True)

ALL_CONFIGS = [BASELINE, CACHE_ONLY, CHAIN_ONLY, ASSISTED_ONLY, COMBINED]

# Phase 3 (C1). Kept out of ALL_CONFIGS until the dashboard (E3) and benchmark (D3) add it.
ASSISTED_BATCH = OptimizationConfig(gateway_assisted=True, batch_sign=True)
COMBINED_BATCH = OptimizationConfig(cache=True, chain_opt=True, gateway_assisted=True, batch_sign=True)
