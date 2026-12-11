"""
classical.py: the classical primitives used by the "classical" and "hybrid" baselines.

  * ECDSA P-256 / SHA-256 signatures   (classical certificates and handshake proofs)
  * X25519 key exchange                (ephemeral-static ECDH, shaped like a KEM)

This module needs only the `cryptography` package, NOT liboqs, so it can be tested on its own.
Everything here works on plain bytes; backend/crypto/pqc.py wraps the results into the same
SigKeyPair / KemKeyPair objects as the post-quantum algorithms, so callers do not care which
family they use.

Encodings are fixed so that sizes are comparable across suites:
  ECDSA public key : 65 bytes, X9.62 uncompressed point (0x04 || X || Y)
  ECDSA secret key : 32 bytes, the private scalar, big-endian
  ECDSA signature  : DER-encoded (r, s), 70 to 72 bytes (the standard TLS / X.509 encoding)
  X25519 public key / ciphertext / shared secret : 32 bytes each
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ECDSA_PUBLIC_KEY_LEN = 65
ECDSA_SECRET_KEY_LEN = 32
ECDSA_SIGNATURE_MAX_LEN = 72      # DER (r, s) for P-256; shorter signatures are also valid

X25519_KEY_LEN = 32               # public key, secret key, ciphertext and shared secret


# ------------------------------------------------------- ECDSA P-256 ---
def sig_keygen() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    sk = ec.generate_private_key(ec.SECP256R1())
    pk = sk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return pk, sk.private_numbers().private_value.to_bytes(ECDSA_SECRET_KEY_LEN, "big")


def sign(message: bytes, secret_key: bytes) -> bytes:
    if len(secret_key) != ECDSA_SECRET_KEY_LEN:
        raise ValueError(f"ECDSA-P256 secret key must be {ECDSA_SECRET_KEY_LEN} bytes, got {len(secret_key)}")
    sk = ec.derive_private_key(int.from_bytes(secret_key, "big"), ec.SECP256R1())
    return sk.sign(message, ec.ECDSA(hashes.SHA256()))


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """True only for a valid signature. Returns False (never raises) for a bad signature,
    a malformed signature, or a public key of the wrong length or not on the curve."""
    if len(public_key) != ECDSA_PUBLIC_KEY_LEN or len(signature) > ECDSA_SIGNATURE_MAX_LEN:
        return False
    try:
        pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
        pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# -------------------------------------------------------------- X25519 ---
def kem_keygen() -> tuple[bytes, bytes]:
    """Gateway side. Returns (public_key, secret_key), both 32 bytes."""
    sk = x25519.X25519PrivateKey.generate()
    return (sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            sk.private_bytes_raw())


def encapsulate(peer_public_key: bytes) -> tuple[bytes, bytes]:
    """Device side. Returns (ciphertext to send, shared secret to keep).
    The "ciphertext" is our fresh ephemeral X25519 public key (32 bytes)."""
    if len(peer_public_key) != X25519_KEY_LEN:
        raise ValueError(f"X25519 public key must be {X25519_KEY_LEN} bytes, got {len(peer_public_key)}")
    eph = x25519.X25519PrivateKey.generate()
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public_key))
    return eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), shared


def decapsulate(ciphertext: bytes, secret_key: bytes) -> bytes:
    """Gateway side. Recovers the same shared secret from the device's ephemeral public key."""
    if len(ciphertext) != X25519_KEY_LEN:
        raise ValueError(f"X25519 ciphertext must be {X25519_KEY_LEN} bytes, got {len(ciphertext)}")
    if len(secret_key) != X25519_KEY_LEN:
        raise ValueError(f"X25519 secret key must be {X25519_KEY_LEN} bytes, got {len(secret_key)}")
    sk = x25519.X25519PrivateKey.from_private_bytes(secret_key)
    return sk.exchange(x25519.X25519PublicKey.from_public_bytes(ciphertext))
