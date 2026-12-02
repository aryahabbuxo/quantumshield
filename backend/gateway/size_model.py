"""
size_model.py — predicts handshake bytes analytically, without running any cryptography.

Inputs are only (a) the algorithm sizes published by liboqs / FIPS 203-204 and
(b) our wire format (messages.py: 1 type byte + 4-byte length per field;
pki.py: 2-byte length per certificate field). Comparing these predictions with the
bytes measured in real sessions validates the measurements (promised in Phase 1).
"""
from dataclasses import dataclass

from backend.crypto import pqc

from .config import OptimizationConfig

NONCE, SESSION_ID, VALIDITY, SERIAL, FINGERPRINT = 32, 16, 16, 8, 32


def field(n: int) -> int:          # protocol message field (messages.py)
    return 4 + n


def cfield(n: int) -> int:         # certificate field (pki.py)
    return 2 + n


@dataclass(frozen=True)
class Sizes:
    kem_pk: int
    kem_ct: int
    sig_pk: int
    sig: int
    sig_alg: str

    @classmethod
    def from_liboqs(cls, kem_alg: str = pqc.KEM_ALG, sig_alg: str = pqc.SIG_ALG) -> "Sizes":
        s = pqc.algorithm_sizes(kem_alg, sig_alg)
        return cls(s["kem_public_key"], s["kem_ciphertext"], s["sig_public_key"], s["sig_signature_max"], sig_alg)


def cert_bytes(sz: Sizes, subject: str, issuer: str) -> int:
    tbs = (cfield(SERIAL) + cfield(len(subject)) + cfield(len(issuer)) + cfield(VALIDITY)
           + cfield(1) + cfield(len(sz.sig_alg)) + cfield(sz.sig_pk))
    return cfield(tbs) + cfield(sz.sig)


def predict_handshake(cfg: OptimizationConfig, connection: str, sz: Sizes, device_id: str,
                      gateway_id: str = "GW_001", inter_name: str = "QSG Intermediate CA",
                      root_name: str = "QSG Root CA") -> dict:
    """Bytes of each handshake message for one session (no packet loss, no cache miss)."""
    leaf = cert_bytes(sz, device_id, inter_name)
    inter = cert_bytes(sz, inter_name, root_name)
    gw = cert_bytes(sz, gateway_id, inter_name)

    if cfg.cache and connection == "repeat":
        payload = FINGERPRINT
    elif cfg.chain_opt:
        payload = field(leaf)
    else:
        payload = field(leaf) + field(inter)

    msgs = {
        "client_hello": 1 + field(len(device_id)) + field(NONCE) + field(1) + field(payload),
        "server_hello": 1 + field(NONCE) + field(sz.kem_pk) + field(gw) + field(sz.sig),
        "client_finish": 1 + field(sz.kem_ct) + field(sz.sig),
        "handshake_result": 1 + field(1) + field(SESSION_ID),
    }
    msgs["total"] = sum(msgs.values())
    return msgs


AES_GCM_OVERHEAD = 12 + 16            # nonce + tag (symmetric.py)


def predict_telemetry(cfg: OptimizationConfig, sz: Sizes, reading_bytes: int) -> int:
    """One TELEMETRY message: session id, sequence number, AES-GCM blob, device signature (e2e only)."""
    sig = 0 if cfg.gateway_assisted else sz.sig
    return 1 + field(SESSION_ID) + field(8) + field(reading_bytes + AES_GCM_OVERHEAD) + field(sig)


def predict_session(cfg: OptimizationConfig, connection: str, sz: Sizes, device_id: str,
                    reading_bytes: int, n_readings: int) -> list[tuple[str, int]]:
    """Every device<->gateway message of one session, in order, as (direction, bytes)."""
    h = predict_handshake(cfg, connection, sz, device_id)
    return ([("up", h["client_hello"]), ("down", h["server_hello"]), ("up", h["client_finish"]),
             ("down", h["handshake_result"])] + [("up", predict_telemetry(cfg, sz, reading_bytes))] * n_readings)


def breakdown(sz: Sizes, device_id: str = "EV_001") -> dict:
    """Where the baseline handshake's bytes go (for the 'certificates dominate' slide)."""
    total = predict_handshake(OptimizationConfig(), "first", sz, device_id)["total"]
    certs = (cert_bytes(sz, device_id, "QSG Intermediate CA") + cert_bytes(sz, "QSG Intermediate CA", "QSG Root CA")
             + cert_bytes(sz, "GW_001", "QSG Intermediate CA"))
    sigs = 2 * sz.sig                      # gateway's SERVER_HELLO signature + device's transcript proof
    kem = sz.kem_pk + sz.kem_ct
    return {"total": total, "certificates": certs, "handshake_signatures": sigs,
            "key_exchange": kem, "framing_nonces_ids": total - certs - sigs - kem}
