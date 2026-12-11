"""
hybrid.py: the hybrid key exchange  X25519 + ML-KEM-768.

Lives in its own module (not in classical.py) so classical.py stays free of liboqs, and so
there is no circular import: hybrid -> classical + pqc's ML-KEM functions; pqc -> hybrid is
imported lazily inside functions.

Wire formats (all by FIXED lengths; nothing is guessed):
    public key  = x25519_pk (32)                || mlkem_pk (1184)
    ciphertext  = x25519_ephemeral_pk (32)      || mlkem_ct (1088)
    secret key  = x25519_sk (32)                || mlkem_sk (2400)      (local only, never sent)
    shared secret = x25519_ss (32) || mlkem_ss (32)   -> HKDF (symmetric.derive_session_key)

The two secrets are simply concatenated and passed to HKDF, as agreed in Step 0. HKDF's info
string already contains the handshake transcript hash, which covers both public keys and both
ciphertexts. If EITHER half is wrong, the two sides derive different keys and the first
AES-GCM message fails to decrypt, so both halves contribute.

NOTE: the hybrid group deployed on the Internet (X25519MLKEM768 in TLS 1.3) concatenates in the
opposite order (ML-KEM first). Message SIZES are identical either way. If the paper wants to claim
wire-compatibility with that group, flip the two orderings below and in the tests.
"""
from . import classical

X25519_LEN = classical.X25519_KEY_LEN


def _mlkem_lengths(alg: str) -> dict:
    from . import pqc                       # lazy: pqc imports this module lazily too
    return pqc._kem_lengths(alg)


def keygen(mlkem_alg: str):
    """Returns (public_key, secret_key) as bytes."""
    from . import pqc
    x_pk, x_sk = classical.kem_keygen()
    m = pqc._mlkem_keygen(mlkem_alg)
    return x_pk + m.public_key, x_sk + m.secret_key


def encapsulate(public_key: bytes, mlkem_alg: str) -> tuple[bytes, bytes]:
    """Device side. Returns (ciphertext to send, shared secret to keep)."""
    from . import pqc
    n = _mlkem_lengths(mlkem_alg)
    if len(public_key) != X25519_LEN + n["public_key"]:
        raise ValueError(f"hybrid public key must be {X25519_LEN + n['public_key']} bytes, got {len(public_key)}")
    x_ct, x_ss = classical.encapsulate(public_key[:X25519_LEN])
    m_ct, m_ss = pqc._mlkem_encapsulate(public_key[X25519_LEN:], mlkem_alg)
    return x_ct + m_ct, x_ss + m_ss


def decapsulate(ciphertext: bytes, secret_key: bytes, mlkem_alg: str) -> bytes:
    """Gateway side. Recovers x25519_ss || mlkem_ss."""
    from . import pqc
    n = _mlkem_lengths(mlkem_alg)
    if len(ciphertext) != X25519_LEN + n["ciphertext"]:
        raise ValueError(f"hybrid ciphertext must be {X25519_LEN + n['ciphertext']} bytes, got {len(ciphertext)}")
    if len(secret_key) != X25519_LEN + n["secret_key"]:
        raise ValueError(f"hybrid secret key must be {X25519_LEN + n['secret_key']} bytes, got {len(secret_key)}")
    x_ss = classical.decapsulate(ciphertext[:X25519_LEN], secret_key[:X25519_LEN])
    m_ss = pqc._mlkem_decapsulate(ciphertext[X25519_LEN:], secret_key[X25519_LEN:], mlkem_alg)
    return x_ss + m_ss
