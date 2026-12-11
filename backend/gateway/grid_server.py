"""
grid_server.py — the grid operator's server that receives readings from the gateway.

The gateway <-> grid link is a long-lived backhaul channel, set up once with ML-KEM and
authenticated with the gateway's ML-DSA certificate (register_gateway).
"""
import hashlib
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag

from backend.crypto import pqc, symmetric
from backend.crypto.pki import Certificate

from .messages import MsgType, batch_digest, decode, unpack_fields
from .trust_store import TrustStore


@dataclass
class GridServer:
    trust: TrustStore
    readings: list = field(default_factory=list)
    device_certs: dict = field(default_factory=dict)
    channels: dict = field(default_factory=dict)
    # Per-gateway trust policy, fixed at registration: "e2e", "assisted" or "batch".
    # The grid accepts only the kind of reading that gateway's mode allows.
    policy: dict = field(default_factory=dict)
    gateway_certs: dict = field(default_factory=dict)
    batch_seqs: dict = field(default_factory=dict)       # last batch number per gateway (anti-replay)
    audit_log: list = field(default_factory=list)       # signed batches, verifiable later by anyone

    def register_gateway(self, gateway) -> None:
        """One-time ML-KEM backhaul setup, authenticated by the gateway's certificate."""
        self.trust.validate(gateway.cert, [], use_memo=False)
        kem = pqc.kem_keygen()
        ciphertext, gw_secret = pqc.encapsulate(kem.public_key)               # gateway side
        proof = pqc.sign(hashlib.sha256(kem.public_key + ciphertext).digest(), gateway.keypair)
        # The backhaul key exchange is ML-KEM in EVERY crypto suite (so suites differ only on the
        # device side). Its authentication uses whatever signature algorithm the gateway's
        # certificate uses, which is why cert.sig_alg is passed here.
        if not pqc.verify(hashlib.sha256(kem.public_key + ciphertext).digest(), proof,
                          gateway.cert.public_key, gateway.cert.sig_alg):
            raise PermissionError("gateway authentication failed")
        grid_secret = pqc.decapsulate(ciphertext, kem)                       # grid side
        gateway.uplink_key = symmetric.derive_session_key(gw_secret, b"qsg-uplink")
        self.channels[gateway.name] = symmetric.derive_session_key(grid_secret, b"qsg-uplink")
        self.gateway_certs[gateway.name] = gateway.cert
        self.update_policy(gateway)

    def update_policy(self, gateway) -> None:
        """Record which kind of reading this gateway may send. Called at registration and when an
        adaptive gateway changes mode (in deployment: a policy update signed with the gateway's key)."""
        cfg = gateway.config
        self.policy[gateway.name] = "batch" if cfg.batching else "assisted" if cfg.gateway_assisted else "e2e"

    def _open(self, data: bytes) -> tuple[str, bytes]:
        """Find which registered gateway sent this (AES-GCM only opens with the right key)."""
        for name, key in self.channels.items():
            try:
                return name, symmetric.decrypt(key, data)
            except InvalidTag:
                continue
        raise PermissionError("message not from a registered gateway")

    def receive(self, data: bytes) -> dict:
        gateway_name, inner = self._open(data)                             # authenticated channel
        msg_type, f = decode(inner)

        if msg_type == MsgType.UPSTREAM_SESSION:                            # end-to-end mode only
            device_id, chain_b = f[0].decode(), f[1]
            certs = [Certificate.from_bytes(b) for b in unpack_fields(chain_b)]
            self.trust.validate(certs[0], certs[1:], use_memo=False)
            self.device_certs[device_id] = certs[0]
            return {"type": "session", "device": device_id}

        if msg_type == MsgType.UPSTREAM_BATCH:
            return self._receive_batch(gateway_name, f)

        mode, device_id, seq, reading, device_sig = f[0], f[1].decode(), f[2], f[3], f[4]
        if mode != b"\x00" and self.policy.get(gateway_name) != "assisted":
            # an unsigned "trust me" reading is only valid from a gateway registered in assisted mode
            raise PermissionError(f"unsigned reading not allowed from {gateway_name} "
                                  f"({self.policy.get(gateway_name)} mode)")
        if mode == b"\x00":                                                 # end-to-end: verify device
            cert = self.device_certs.get(device_id)
            msg = hashlib.sha256(device_id.encode() + seq + reading).digest()
            if cert is None or not pqc.verify(msg, device_sig, cert.public_key, cert.sig_alg):
                raise PermissionError("device signature invalid at grid server")
        record = {"type": "reading", "device": device_id, "reading": reading, "via": gateway_name,
                  "verified_by": "device" if mode == b"\x00" else "gateway"}
        self.readings.append(record)
        return record

    def _receive_batch(self, gateway_name: str, f: list[bytes]) -> dict:
        claimed, seq, entries, sig = f[0].decode(), f[1], f[2], f[3]
        if self.policy.get(gateway_name) != "batch":
            raise PermissionError(f"{gateway_name} is not registered for batch signing")
        if claimed != gateway_name:
            raise PermissionError("batch claims to come from a different gateway")
        cert = self.gateway_certs[gateway_name]
        if not pqc.verify(batch_digest(gateway_name, seq, entries), sig, cert.public_key, cert.sig_alg):
            raise PermissionError("batch signature invalid")
        (n,) = struct.unpack(">Q", seq)
        if n <= self.batch_seqs.get(gateway_name, 0):
            raise PermissionError("replayed batch")
        self.batch_seqs[gateway_name] = n
        self.audit_log.append({"gateway": gateway_name, "batch_seq": n, "entries": entries, "signature": sig})
        added = []
        for entry in unpack_fields(entries):
            device_id, dev_seq, reading = unpack_fields(entry)
            added.append({"type": "reading", "device": device_id.decode(), "reading": reading,
                          "via": gateway_name, "verified_by": "gateway-batch", "batch_seq": n})
        self.readings.extend(added)
        return {"type": "batch", "gateway": gateway_name, "batch_seq": n, "count": len(added)}
