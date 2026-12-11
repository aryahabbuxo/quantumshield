"""
pqc.py — thin wrappers around liboqs for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), plus the
classical and hybrid baselines (A1), behind the SAME function names.

We never implement cryptography ourselves; liboqs (post-quantum) and the `cryptography`
package (X25519, ECDSA P-256) do the real work. These wrappers only give the rest of the project
a small, clean API, and route each call by ALGORITHM NAME:

    sig_keygen(alg) / sign(msg, keypair) / verify(msg, sig, pk, alg)
        "ECDSA-P256"                 -> backend.crypto.classical
        anything else (ML-DSA-xx)    -> liboqs
    kem_keygen(alg) / encapsulate(pk, alg) / decapsulate(ct, keypair)
        "X25519"                     -> backend.crypto.classical
        "X25519+ML-KEM-768" (hybrid) -> backend.crypto.hybrid
        anything else (ML-KEM-xx)    -> liboqs

Every default argument is unchanged, so existing callers behave exactly as before (the PQC
suite is the default). A classical key handed to the post-quantum path (or the other way round)
is rejected with an error / False; it never silently falls back to ML-KEM or ML-DSA.
"""
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path

# Auto-detect local liboqs install if OQS_INSTALL_PATH not explicitly set in environment
if "OQS_INSTALL_PATH" not in os.environ:
    repo_oqs = Path(__file__).resolve().parent.parent.parent / "_oqs"
    if repo_oqs.exists():
        os.environ["OQS_INSTALL_PATH"] = str(repo_oqs)

import oqs

from . import classical
from .suite import KEX_HYBRID, KEX_X25519, SIG_ECDSA_P256

# NIST Security Level 3 by default (change here to sweep parameter sets later)
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"

HYBRID_KEM_ALG = KEX_HYBRID         # "X25519+ML-KEM-768"; its ML-KEM half is always KEM_ALG
CLASSICAL_KEM_ALG = KEX_X25519
CLASSICAL_SIG_ALG = SIG_ECDSA_P256


# ------------------------------------------------- liboqs size cache ---
@lru_cache(maxsize=None)
def _kem_lengths(alg: str) -> dict:
    """Public key / secret key / ciphertext / shared secret lengths of a liboqs KEM, in bytes."""
    with oqs.KeyEncapsulation(alg) as kem:
        d = kem.details
    return {"public_key": d["length_public_key"], "secret_key": d["length_secret_key"],
            "ciphertext": d["length_ciphertext"], "shared_secret": d["length_shared_secret"]}


@lru_cache(maxsize=None)
def _sig_lengths(alg: str) -> dict:
    with oqs.Signature(alg) as sig:
        d = sig.details
    return {"public_key": d["length_public_key"], "secret_key": d["length_secret_key"],
            "signature": d["length_signature"]}


# ---------------------------------------------------------------- ML-DSA ---
@dataclass
class SigKeyPair:
    alg: str
    public_key: bytes
    secret_key: bytes


def sig_keygen(alg: str = SIG_ALG) -> SigKeyPair:
    """Generate a signature key pair (ML-DSA by default; "ECDSA-P256" for the classical baseline)."""
    if alg == CLASSICAL_SIG_ALG:
        pk, sk = classical.sig_keygen()
        return SigKeyPair(alg, pk, sk)
    with oqs.Signature(alg) as signer:
        pk = signer.generate_keypair()
        sk = signer.export_secret_key()
    return SigKeyPair(alg, pk, sk)


def sign(message: bytes, keypair: SigKeyPair) -> bytes:
    """Sign a message with the private key."""
    if keypair.alg == CLASSICAL_SIG_ALG:
        return classical.sign(message, keypair.secret_key)
    with oqs.Signature(keypair.alg, secret_key=keypair.secret_key) as signer:
        return signer.sign(message)


def verify(message: bytes, signature: bytes, public_key: bytes, alg: str = SIG_ALG) -> bool:
    """Return True only if the signature is valid for this message and public key.
    A key or signature of the wrong size for `alg` (e.g. an ECDSA key given to ML-DSA) is False."""
    if alg == CLASSICAL_SIG_ALG:
        return classical.verify(message, signature, public_key)
    n = _sig_lengths(alg)
    if len(public_key) != n["public_key"] or len(signature) > n["signature"]:
        return False
    with oqs.Signature(alg) as verifier:
        return verifier.verify(message, signature, public_key)


# ---------------------------------------------------------------- ML-KEM ---
@dataclass
class KemKeyPair:
    alg: str
    public_key: bytes
    secret_key: bytes


def _mlkem_keygen(alg: str) -> KemKeyPair:
    with oqs.KeyEncapsulation(alg) as kem:
        pk = kem.generate_keypair()
        sk = kem.export_secret_key()
    return KemKeyPair(alg, pk, sk)


def _mlkem_encapsulate(public_key: bytes, alg: str) -> tuple[bytes, bytes]:
    if len(public_key) != _kem_lengths(alg)["public_key"]:
        raise ValueError(f"{alg} public key must be {_kem_lengths(alg)['public_key']} bytes, got {len(public_key)}")
    with oqs.KeyEncapsulation(alg) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
    return ciphertext, shared_secret


def _mlkem_decapsulate(ciphertext: bytes, secret_key: bytes, alg: str) -> bytes:
    n = _kem_lengths(alg)
    if len(ciphertext) != n["ciphertext"]:
        raise ValueError(f"{alg} ciphertext must be {n['ciphertext']} bytes, got {len(ciphertext)}")
    if len(secret_key) != n["secret_key"]:
        raise ValueError(f"{alg} secret key must be {n['secret_key']} bytes, got {len(secret_key)}")
    with oqs.KeyEncapsulation(alg, secret_key=secret_key) as kem:
        return kem.decap_secret(ciphertext)


def kem_keygen(alg: str = KEM_ALG) -> KemKeyPair:
    """Gateway side: generate a key-exchange key pair (ML-KEM, X25519 or the hybrid)."""
    if alg == CLASSICAL_KEM_ALG:
        pk, sk = classical.kem_keygen()
        return KemKeyPair(alg, pk, sk)
    if alg == HYBRID_KEM_ALG:
        from . import hybrid
        pk, sk = hybrid.keygen(KEM_ALG)
        return KemKeyPair(alg, pk, sk)
    return _mlkem_keygen(alg)


def encapsulate(public_key: bytes, alg: str = KEM_ALG) -> tuple[bytes, bytes]:
    """Device side: returns (ciphertext to send, shared secret to keep).
    `alg` must match the gateway's key; a key of the wrong size raises ValueError."""
    if alg == CLASSICAL_KEM_ALG:
        return classical.encapsulate(public_key)
    if alg == HYBRID_KEM_ALG:
        from . import hybrid
        return hybrid.encapsulate(public_key, KEM_ALG)
    return _mlkem_encapsulate(public_key, alg)


def decapsulate(ciphertext: bytes, keypair: KemKeyPair) -> bytes:
    """Gateway side: recover the same shared secret from the ciphertext."""
    if keypair.alg == CLASSICAL_KEM_ALG:
        return classical.decapsulate(ciphertext, keypair.secret_key)
    if keypair.alg == HYBRID_KEM_ALG:
        from . import hybrid
        return hybrid.decapsulate(ciphertext, keypair.secret_key, KEM_ALG)
    return _mlkem_decapsulate(ciphertext, keypair.secret_key, keypair.alg)


# ------------------------------------------------------------- sizes ---
def algorithm_sizes(kem_alg: str = KEM_ALG, sig_alg: str = SIG_ALG) -> dict:
    """Object sizes in bytes, read from liboqs (used in the baseline table)."""
    with oqs.KeyEncapsulation(kem_alg) as kem, oqs.Signature(sig_alg) as sig:
        k, s = kem.details, sig.details
    return {
        "kem_alg": kem_alg,
        "kem_public_key": k["length_public_key"],
        "kem_ciphertext": k["length_ciphertext"],
        "kem_shared_secret": k["length_shared_secret"],
        "sig_alg": sig_alg,
        "sig_public_key": s["length_public_key"],
        "sig_signature_max": s["length_signature"],
    }
