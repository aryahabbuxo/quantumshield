"""
A1 crypto-layer tests: classical, hybrid and post-quantum suites, PKI per suite.

These tests use ONLY backend/crypto (Person A's own code), so they run without the gateway,
network model or attack suite. Protocol-level tests are in tests/test_baselines_protocol.py.
"""
import pytest
from cryptography.exceptions import InvalidTag

from backend.crypto import classical, hybrid, pki, pqc, symmetric
from backend.crypto.suite import CLASSICAL, DEFAULT_SUITE, HYBRID, PQC, SUITES, get_suite


# ------------------------------------------------------------------ suites ---
def test_suite_definitions():
    assert (CLASSICAL.kex, CLASSICAL.sig) == ("X25519", "ECDSA-P256")
    assert (PQC.kex, PQC.sig) == ("ML-KEM-768", "ML-DSA-65")
    assert (HYBRID.kex, HYBRID.sig) == ("X25519+ML-KEM-768", "ML-DSA-65")
    assert set(SUITES) == {"classical", "pqc", "hybrid"}


def test_pqc_is_the_default_and_matches_the_existing_constants():
    assert DEFAULT_SUITE is PQC
    assert (PQC.kex, PQC.sig) == (pqc.KEM_ALG, pqc.SIG_ALG)


def test_get_suite_accepts_names_and_rejects_unknown():
    assert get_suite("hybrid") is HYBRID and get_suite(PQC) is PQC
    with pytest.raises(ValueError):
        get_suite("rot13")


def test_suites_state_honestly_what_is_post_quantum():
    assert (CLASSICAL.post_quantum_kex, CLASSICAL.post_quantum_auth) == (False, False)
    assert (PQC.post_quantum_kex, PQC.post_quantum_auth) == (True, True)
    assert (HYBRID.post_quantum_kex, HYBRID.post_quantum_auth) == (True, True)


# --------------------------------------------------------- ECDSA P-256 ---
def test_ecdsa_round_trip_and_tamper():
    kp = pqc.sig_keygen("ECDSA-P256")
    assert (len(kp.public_key), len(kp.secret_key)) == (65, 32)
    sig = pqc.sign(b"hello grid", kp)
    assert 68 <= len(sig) <= 72
    assert pqc.verify(b"hello grid", sig, kp.public_key, "ECDSA-P256") is True
    assert pqc.verify(b"hello gr1d", sig, kp.public_key, "ECDSA-P256") is False      # tampered message
    bad = sig[:-1] + bytes([sig[-1] ^ 1])
    assert pqc.verify(b"hello grid", bad, kp.public_key, "ECDSA-P256") is False       # tampered signature
    other = pqc.sig_keygen("ECDSA-P256")
    assert pqc.verify(b"hello grid", sig, other.public_key, "ECDSA-P256") is False    # wrong key


def test_ecdsa_verify_never_raises_on_garbage():
    kp = pqc.sig_keygen("ECDSA-P256")
    assert classical.verify(b"m", b"", kp.public_key) is False
    assert classical.verify(b"m", b"\x00" * 71, kp.public_key) is False
    assert classical.verify(b"m", b"\x30" * 71, b"\x04" + b"\x00" * 64) is False       # not on the curve
    assert classical.verify(b"m", b"\x30" * 71, b"short") is False


# ---------------------------------------------------------------- X25519 ---
def test_x25519_encapsulate_decapsulate_agree():
    kp = pqc.kem_keygen("X25519")
    assert (len(kp.public_key), len(kp.secret_key)) == (32, 32)
    ct, ss_device = pqc.encapsulate(kp.public_key, "X25519")
    assert len(ct) == 32 and len(ss_device) == 32
    assert pqc.decapsulate(ct, kp) == ss_device


def test_x25519_uses_a_fresh_ephemeral_key_each_time():
    kp = pqc.kem_keygen("X25519")
    (ct1, ss1), (ct2, ss2) = pqc.encapsulate(kp.public_key, "X25519"), pqc.encapsulate(kp.public_key, "X25519")
    assert ct1 != ct2 and ss1 != ss2


# ---------------------------------------------------------------- hybrid ---
def test_hybrid_sizes_are_the_sum_of_the_two_parts():
    sizes = pqc.algorithm_sizes()
    kp = pqc.kem_keygen("X25519+ML-KEM-768")
    ct, ss = pqc.encapsulate(kp.public_key, "X25519+ML-KEM-768")
    assert len(kp.public_key) == 32 + sizes["kem_public_key"] == 1216
    assert len(ct) == 32 + sizes["kem_ciphertext"] == 1120
    assert len(ss) == 64


def test_hybrid_secret_is_x25519_secret_then_mlkem_secret():
    """The combiner is exactly what Step 0 says: X25519_secret || MLKEM_secret."""
    kp = pqc.kem_keygen("X25519+ML-KEM-768")
    ct, ss_device = pqc.encapsulate(kp.public_key, "X25519+ML-KEM-768")
    x_part = classical.decapsulate(ct[:32], kp.secret_key[:32])
    m_part = pqc.decapsulate(ct[32:], pqc.KemKeyPair("ML-KEM-768", kp.public_key[32:], kp.secret_key[32:]))
    assert ss_device == x_part + m_part
    assert pqc.decapsulate(ct, kp) == ss_device


@pytest.mark.parametrize("half", ["x25519", "mlkem"])
def test_hybrid_both_halves_contribute(half):
    """Corrupt either half of the ciphertext: the two sides no longer agree, so the session key
    differs and the first AES-GCM message is rejected."""
    kp = pqc.kem_keygen("X25519+ML-KEM-768")
    ct, ss_device = pqc.encapsulate(kp.public_key, "X25519+ML-KEM-768")
    i = 5 if half == "x25519" else 32 + 100
    bad = ct[:i] + bytes([ct[i] ^ 0x01]) + ct[i + 1:]
    ss_gateway = pqc.decapsulate(bad, kp)                         # X25519 and ML-KEM never raise here
    assert ss_gateway != ss_device
    (x_ok, m_ok) = (ss_gateway[:32] == ss_device[:32], ss_gateway[32:] == ss_device[32:])
    assert (x_ok, m_ok) == ((False, True) if half == "x25519" else (True, False))
    key_device = symmetric.derive_session_key(ss_device, b"ctx")
    key_gateway = symmetric.derive_session_key(ss_gateway, b"ctx")
    with pytest.raises(InvalidTag):
        symmetric.decrypt(key_gateway, symmetric.encrypt(key_device, b"reading"))


def test_hybrid_wrong_length_inputs_fail_cleanly():
    kp = pqc.kem_keygen("X25519+ML-KEM-768")
    ct, _ = pqc.encapsulate(kp.public_key, "X25519+ML-KEM-768")
    for bad_pk in (b"", kp.public_key[:-1], kp.public_key + b"\x00", kp.public_key[:32]):
        with pytest.raises(ValueError):
            pqc.encapsulate(bad_pk, "X25519+ML-KEM-768")
    for bad_ct in (b"", ct[:-1], ct + b"\x00", ct[:32]):
        with pytest.raises(ValueError):
            pqc.decapsulate(bad_ct, kp)
    with pytest.raises(ValueError):
        hybrid.decapsulate(ct, kp.secret_key[:-1], "ML-KEM-768")


# ------------------------------------- no silent fallback between families ---
def test_classical_key_sent_to_the_pqc_path_raises():
    """If encapsulate silently fell back to ML-KEM the baseline would look right and be wrong."""
    x_pk = pqc.kem_keygen("X25519").public_key
    with pytest.raises(ValueError):
        pqc.encapsulate(x_pk)                                      # default alg = ML-KEM-768
    with pytest.raises(ValueError):
        pqc.encapsulate(x_pk, "ML-KEM-768")
    hy_pk = pqc.kem_keygen("X25519+ML-KEM-768").public_key
    with pytest.raises(ValueError):
        pqc.encapsulate(hy_pk, "ML-KEM-768")                       # hybrid key into plain ML-KEM
    ml_pk = pqc.kem_keygen("ML-KEM-768").public_key
    with pytest.raises(ValueError):
        pqc.encapsulate(ml_pk, "X25519")                           # ML-KEM key into X25519
    with pytest.raises(ValueError):
        pqc.encapsulate(ml_pk, "X25519+ML-KEM-768")


def test_decapsulate_rejects_a_ciphertext_from_the_wrong_family():
    ml = pqc.kem_keygen("ML-KEM-768")
    x_ct, _ = pqc.encapsulate(pqc.kem_keygen("X25519").public_key, "X25519")
    with pytest.raises(ValueError):
        pqc.decapsulate(x_ct, ml)


def test_signatures_do_not_verify_across_families():
    ec, ml = pqc.sig_keygen("ECDSA-P256"), pqc.sig_keygen("ML-DSA-65")
    s_ec, s_ml = pqc.sign(b"m", ec), pqc.sign(b"m", ml)
    assert pqc.verify(b"m", s_ml, ec.public_key, "ECDSA-P256") is False
    assert pqc.verify(b"m", s_ec, ml.public_key, "ML-DSA-65") is False
    assert pqc.verify(b"m", s_ml, ec.public_key, "ML-DSA-65") is False    # ECDSA key given to ML-DSA
    assert pqc.verify(b"m", s_ec, ec.public_key, "ML-DSA-65") is False


def test_post_quantum_defaults_are_unchanged():
    kp = pqc.sig_keygen()
    assert kp.alg == "ML-DSA-65" and len(kp.public_key) == 1952
    assert pqc.verify(b"x", pqc.sign(b"x", kp), kp.public_key) is True
    kem = pqc.kem_keygen()
    assert kem.alg == "ML-KEM-768" and len(kem.public_key) == 1184
    ct, ss = pqc.encapsulate(kem.public_key)
    assert len(ct) == 1088 and pqc.decapsulate(ct, kem) == ss


# ------------------------------------------------------------------- PKI ---
def _chain(suite):
    root = pki.CertificateAuthority.create_root("QSG Root CA", sig_alg=suite.sig)
    inter = root.create_intermediate("QSG Intermediate CA")
    kp = pqc.sig_keygen(suite.sig)
    leaf = inter.issue("EV_001", kp.public_key)
    return root, inter, leaf


@pytest.mark.parametrize("suite", [CLASSICAL, PQC, HYBRID], ids=lambda s: s.name)
def test_each_suite_builds_and_validates_its_own_chain(suite):
    root, inter, leaf = _chain(suite)
    assert root.keypair.alg == inter.keypair.alg == leaf.sig_alg == suite.sig
    assert pki.validate_chain([leaf, inter.cert], [root.cert]) is leaf


def test_classical_certificates_are_much_smaller():
    sizes = {s.name: len(_chain(s)[2].to_bytes()) for s in (CLASSICAL, PQC)}
    assert sizes["classical"] < 300 < 5000 < sizes["pqc"]


@pytest.mark.parametrize("suite", [CLASSICAL, PQC], ids=lambda s: s.name)
def test_certificate_serialisation_round_trip_for_any_key_size(suite):
    _, _, leaf = _chain(suite)
    again = pki.Certificate.from_bytes(leaf.to_bytes())
    assert again == leaf and again.fingerprint() == leaf.fingerprint()
    assert len(again.public_key) == (65 if suite is CLASSICAL else 1952)


def test_a_classical_chain_is_rejected_by_a_pqc_trust_store_and_vice_versa():
    c_root, c_inter, c_leaf = _chain(CLASSICAL)
    p_root, p_inter, p_leaf = _chain(PQC)
    # same CA NAMES, different algorithms and keys: only the algorithm/keys can be the reason
    with pytest.raises(pki.ValidationError):
        pki.validate_chain([c_leaf, c_inter.cert], [p_root.cert])
    with pytest.raises(pki.ValidationError):
        pki.validate_chain([p_leaf, p_inter.cert], [c_root.cert])
    # mixing inside one chain
    with pytest.raises(pki.ValidationError):
        pki.validate_chain([c_leaf, p_inter.cert], [p_root.cert])


def test_create_intermediate_follows_the_parent_algorithm():
    root = pki.CertificateAuthority.create_root("R", sig_alg="ECDSA-P256")
    assert root.create_intermediate("I").keypair.alg == "ECDSA-P256"
    assert pki.CertificateAuthority.create_root("R").keypair.alg == "ML-DSA-65"     # default unchanged
