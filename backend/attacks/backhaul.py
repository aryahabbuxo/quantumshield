"""
backhaul.py — attacker who has stolen the gateway<->grid backhaul key (AES-256-GCM).

With that key the attacker can encrypt anything the grid will decrypt, so the question is
whether the grid still refuses FORGED readings:
  * end-to-end mode   -> blocked: every reading needs the device's ML-DSA signature
  * batch signing     -> blocked: every batch needs the gateway's ML-DSA signature
  * plain assisted    -> NOT in scope: the grid trusts the backhaul key by design
                         (this is exactly the gap batch signing closes)
"""
import os
import struct

from backend.crypto import symmetric
from backend.gateway.gateway import Gateway
from backend.gateway.messages import MsgType, encode, pack_fields
from backend.gateway.testbed import Testbed

from .impersonation import AttackResult

NAME = "Forged Reading (Stolen Backhaul Key)"


def attack_forged_reading_stolen_backhaul_key(testbed: Testbed) -> AttackResult:
    gw = testbed.gateway if isinstance(testbed.gateway, Gateway) else testbed.gateway.gateways[0]
    cfg, key = gw.config, gw.uplink_key                     # the stolen key
    device = testbed.devices[0].device_id.encode()
    fake = b'{"kw": 999.0}'

    if cfg.gateway_assisted and not cfg.batching:
        return AttackResult(NAME, "backhaul", device.decode(), cfg.name, True,
                            "N/A (assisted mode trusts the backhaul key by design; batch signing closes this)")

    forgeries = {
        # 1. an unsigned "the gateway checked it" reading
        "unsigned reading": encode(MsgType.UPSTREAM_DATA, b"\x01", device, struct.pack(">Q", 1), fake, b""),
        # 2. an end-to-end reading with a made-up device signature
        "fake device signature": encode(MsgType.UPSTREAM_DATA, b"\x00", device, struct.pack(">Q", 1), fake,
                                        os.urandom(3309)),
        # 3. a batch with a made-up gateway signature
        "fake batch signature": encode(MsgType.UPSTREAM_BATCH, gw.name.encode(), struct.pack(">Q", 10**6),
                                       pack_fields(pack_fields(device, struct.pack(">Q", 1), fake)),
                                       os.urandom(3309)),
    }
    accepted, reasons = [], []
    for label, inner in forgeries.items():
        try:
            testbed.grid.receive(symmetric.encrypt(key, inner))
            accepted.append(label)
        except (PermissionError, ValueError) as e:
            reasons.append(f"{label}: {e}")

    blocked = not accepted
    reason = "; ".join(reasons) if blocked else f"accepted: {', '.join(accepted)}"
    return AttackResult(NAME, "backhaul", device.decode(), cfg.name, blocked, reason)
