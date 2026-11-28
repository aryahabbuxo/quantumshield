"""
suite.py: the cryptographic suite used by one testbed (classical, pqc or hybrid).

This is the single place that names the algorithms. A suite is a crypto setting, NOT an
optimization switch, so it lives here and not in backend/gateway/config.py.

    mode        key exchange (device <-> gateway)   signatures (handshake + certificates)
    classical   X25519 (ECDHE)                      ECDSA P-256
    pqc         ML-KEM-768                          ML-DSA-65        <- existing behaviour, the default
    hybrid      X25519 + ML-KEM-768                 ML-DSA-65

Design decisions (see docs/INTERFACES.md, section "Crypto suites"):
  * Hybrid shared secret = X25519_secret || MLKEM_secret, fed to HKDF (symmetric.derive_session_key).
  * Hybrid signatures stay ML-DSA (no ECDSA in hybrid).
  * The gateway <-> grid backhaul key exchange stays ML-KEM in every suite, so the comparison
    isolates the DEVICE side. (Backhaul authentication uses the suite's signature algorithm.)
  * Classical mode uses ECDSA P-256 certificates for the whole PKI.
"""
from dataclasses import dataclass

# Algorithm names. The two "classical" names are ours (liboqs does not provide them).
KEX_X25519 = "X25519"
KEX_MLKEM768 = "ML-KEM-768"
KEX_HYBRID = "X25519+ML-KEM-768"
SIG_ECDSA_P256 = "ECDSA-P256"
SIG_MLDSA65 = "ML-DSA-65"


@dataclass(frozen=True)
class CryptoSuite:
    name: str     # "classical" | "pqc" | "hybrid"
    kex: str      # key-exchange algorithm name
    sig: str      # signature algorithm name (also used for every certificate in the PKI)

    @property
    def post_quantum_kex(self) -> bool:
        """True if the device<->gateway key exchange resists a quantum attacker.
        The paper must say that classical and hybrid rows are NOT equivalent on this point:
        classical has no PQ protection; hybrid is PQ-secure only as long as ML-KEM holds
        (it is at least as strong as the stronger of its two parts)."""
        return "ML-KEM" in self.kex

    @property
    def post_quantum_auth(self) -> bool:
        return self.sig.startswith("ML-DSA")


CLASSICAL = CryptoSuite("classical", kex=KEX_X25519, sig=SIG_ECDSA_P256)
PQC = CryptoSuite("pqc", kex=KEX_MLKEM768, sig=SIG_MLDSA65)
HYBRID = CryptoSuite("hybrid", kex=KEX_HYBRID, sig=SIG_MLDSA65)

SUITES = {s.name: s for s in (CLASSICAL, PQC, HYBRID)}
DEFAULT_SUITE = PQC


def get_suite(name_or_suite) -> CryptoSuite:
    """Accept a CryptoSuite or its name; raise a clear error for anything else."""
    if isinstance(name_or_suite, CryptoSuite):
        return name_or_suite
    try:
        return SUITES[name_or_suite]
    except KeyError:
        raise ValueError(f"unknown crypto suite {name_or_suite!r}; choose from {sorted(SUITES)}") from None
