"""netem.py — turns a NetworkConfig into the Linux commands that emulate it (owner: B, task B3)."""
from backend.network.model import NetworkConfig


def netem_commands(cfg: NetworkConfig, dev: str = "eth0") -> list[str]:
    """
    Commands to run INSIDE each container (on both sides), so that the round trip sees the full RTT:
    each side delays its own outgoing packets by RTT/2, loses them with the preset's loss rate and
    limits them to the preset's bandwidth. The MTU is set to the preset's MTU.
    """
    qdisc = f"delay {cfg.rtt_s / 2 * 1000:.3f}ms"
    if cfg.jitter_s > 0:
        qdisc += f" {cfg.jitter_s * 1000:.3f}ms distribution normal"
    if cfg.loss_rate > 0:
        qdisc += f" loss {cfg.loss_rate * 100:.4f}%"
    qdisc += f" rate {max(1, int(cfg.bandwidth_bps / 1000))}kbit limit 10000"
    return [
        f"tc qdisc del dev {dev} root 2>/dev/null || true",
        f"ip link set dev {dev} mtu {cfg.mtu}",
        f"ethtool -K {dev} tso off gso off gro off 2>/dev/null || true",
        f"tc qdisc add dev {dev} root netem {qdisc}",
    ]


def reset_commands(dev: str = "eth0") -> list[str]:
    return [f"tc qdisc del dev {dev} root 2>/dev/null || true", f"ip link set dev {dev} mtu 1500"]
