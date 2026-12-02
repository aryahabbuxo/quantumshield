"""
adaptive.py — the adaptive gateway (C2).

A fixed configuration is a compromise: the strongest settings are cheap on 5G but miss any
reasonable time budget on lossy rural 2G, and the lightest settings give up security where
it costs almost nothing. The adaptive gateway instead:

  1. MEASURES its device link from the packets it actually sees (LinkEstimator):
     round-trip time, bandwidth, packet loss and MTU.
  2. PREDICTS the session time of every security level by feeding the analytical message
     sizes (size_model.py, validated byte-exactly in C3) through the network model.
  3. CHOOSES the most secure level whose predicted p95 session time fits the operator's
     budget, re-checking every `window` sessions so it follows changing conditions.

Security levels, most secure first (an operator policy; reorder LEVELS to change it):
  L0  end-to-end          device signs every reading; no certificate cache
  L1  end-to-end + cache  device signs every reading; revoked device may stay cached up to the TTL
  L2  batch signing       gateway signs every batch; no cache
  L3  batch + cache       gateway signs every batch; cache with TTL
All levels keep chain optimization: it removes bytes without weakening any check.
"""
import random
from collections import deque
import statistics as st
from dataclasses import dataclass, field

from backend.network.model import NetworkConfig, simulate_transfer

from .config import OptimizationConfig
from .size_model import Sizes, predict_session


@dataclass(frozen=True)
class Level:
    name: str
    config: OptimizationConfig
    proof: str               # "device" (every reading signed by the device) or "gateway" (signed batches)

    @property
    def exposure_s(self) -> int:
        """Worst-case time a revoked device can still reconnect from the cache."""
        return self.config.cache_ttl_s if self.config.cache else 0


def make_levels(cache_ttl_s: int = 3600, batch_size: int = 10) -> list[Level]:
    """cache_ttl_s: 3600 for high revocation risk; up to 14400 (4 h) when risk is low (see cache_tradeoff.py)."""
    c = dict(chain_opt=True, cache_ttl_s=cache_ttl_s, batch_size=batch_size)
    return [
        Level("L0 end-to-end", OptimizationConfig(**c), "device"),
        Level("L1 end-to-end + cache", OptimizationConfig(cache=True, **c), "device"),
        Level("L2 batch signing", OptimizationConfig(gateway_assisted=True, batch_sign=True, **c), "gateway"),
        Level("L3 batch signing + cache", OptimizationConfig(cache=True, gateway_assisted=True, batch_sign=True, **c),
              "gateway"),
    ]


LEVELS = make_levels()


class LinkEstimator:
    """Estimates link parameters from the per-message log of EmulatedLink (what a gateway's TCP stack
    sees), over a rolling window of the most recent messages so the estimate follows changes."""

    def __init__(self, window: int = 200):
        self.msgs = deque(maxlen=window)
        self.rtt_s = self.bandwidth_bps = self.loss_rate = self.jitter_s = None
        self.mtu = 1500

    def update(self, log: list) -> None:
        self.msgs.extend(m for m in log if m.direction in ("up", "down"))
        msgs = list(self.msgs)
        sent = sum(m.packets + m.retransmissions for m in msgs)
        if sent:
            self.loss_rate = sum(m.retransmissions for m in msgs) / sent

        # a message delivered first time takes RTT/2 + wire_bytes * 8 / bandwidth (+ jitter): fit a line
        clean = [(m.wire_bytes, m.latency_ms / 1000) for m in msgs if m.retransmissions == 0]
        if len({x for x, _ in clean}) >= 2:
            mx, my = st.mean(x for x, _ in clean), st.mean(y for _, y in clean)
            sxx = sum((x - mx) ** 2 for x, _ in clean)
            slope = max(sum((x - mx) * (y - my) for x, y in clean) / sxx, 8 / 10e9)   # at most 10 Gbps
            intercept = my - slope * mx
            # jitter is max(0, N(0, s)): it adds 0.399 s on average and has a spread of 0.584 s
            spread = st.pstdev(y - intercept - slope * x for x, y in clean)
            self.jitter_s = spread / 0.584
            self.bandwidth_bps = 8 / slope
            self.rtt_s = max(2 * (intercept - 0.399 * self.jitter_s), 0.001)

        # every packet but the last is MTU-sized, so mtu <= (wire - 41) / (packets - 1)
        bounds = [(m.wire_bytes - 41) / (m.packets - 1) for m in msgs if m.packets > 1 and m.retransmissions == 0]
        if bounds:
            self.mtu = int(min(bounds))

    @property
    def ready(self) -> bool:
        return None not in (self.rtt_s, self.bandwidth_bps, self.loss_rate)

    def network(self) -> NetworkConfig:
        return NetworkConfig("estimated", self.bandwidth_bps, self.rtt_s, self.loss_rate, self.mtu, self.jitter_s or 0.0)


@dataclass
class AdaptiveGateway:
    """Wraps one site gateway (or cluster) plus its devices and the grid server it reports to."""
    gateway: object
    clients: list
    grid: object
    budget_s: float = 5.0             # p95 session time the operator accepts
    readings: int = 5
    reading_bytes: int = 64
    window: int = 10                  # sessions between re-checks
    levels: list = field(default_factory=lambda: list(LEVELS))
    estimator: LinkEstimator = field(default_factory=LinkEstimator)
    history: list = field(default_factory=list)      # (session number, level name, predictions)
    sessions: int = 0

    def __post_init__(self):
        self.sizes = Sizes.from_liboqs()
        self.level = self.levels[0]                   # start at the most secure level
        self._apply(self.level)

    # ------------------------------------------------------------------ prediction ---
    def predict(self, level: Level, trials: int = 600) -> dict:
        """Monte-Carlo session time for `level` on the ESTIMATED link (steady state: repeat connection)."""
        net, rng = self.estimator.network(), random.Random(7)
        msgs = predict_session(level.config, "repeat", self.sizes, "EV_0001", self.reading_bytes, self.readings)
        times, ok = [], 0
        for _ in range(trials):
            t, good = 0.0, True
            for _, size in msgs:
                r = simulate_transfer(net, size, rng)
                t += r.latency_s
                good &= r.success
            times.append(t)
            ok += good
        times.sort()
        return {"mean_s": st.mean(times), "p95_s": times[int(0.95 * trials) - 1], "success": ok / trials}

    def choose(self) -> tuple[Level, dict]:
        preds = {lv.name: self.predict(lv) for lv in self.levels}
        for lv in self.levels:
            p = preds[lv.name]
            if p["p95_s"] <= self.budget_s and p["success"] >= 0.99:
                return lv, preds
        return self.levels[-1], preds                 # nothing fits: lightest level

    # ------------------------------------------------------------------- control loop ---
    def observe(self, link) -> None:
        """Call after every session with the link it ran on."""
        self.estimator.update(link.log)
        self.sessions += 1
        if self.sessions % self.window == 0 and self.estimator.ready:
            new, preds = self.choose()
            self.history.append((self.sessions, new.name, preds))
            if new != self.level:
                self._apply(new)

    def _apply(self, level: Level) -> None:
        """Switch the site to `level`: deliver any half-full batch first, then reconfigure every party."""
        gws = getattr(self.gateway, "gateways", [self.gateway])
        for up in self.gateway.flush():
            self.grid.receive(up)
        for g in gws:
            g.config = level.config
            g.cache.ttl_s = level.config.cache_ttl_s
            self.grid.update_policy(g)
        if hasattr(self.gateway, "config"):
            self.gateway.config = level.config
        for c in self.clients:
            c.config = level.config
        self.level = level
