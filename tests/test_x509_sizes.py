"""A3 tests: the hand-built DER X.509 chains are structurally valid and the size comparison is sane."""
import shutil
import subprocess

import pytest

from backend.crypto import pqc
from backend.experiments import x509_sizes as x

HAVE_OPENSSL = shutil.which("openssl") is not None


# ------------------------------------------------------------ DER encoder ---
def test_der_known_answers():
    assert x.oid(x.OIDS["ML-DSA-65"]) == bytes.fromhex("0609608648016503040312")
    assert x.oid("1.2.840.10045.4.3.2") == bytes.fromhex("06082a8648ce3d040302")      # ecdsa-with-SHA256
    assert x._len(5) == b"\x05" and x._len(127) == b"\x7f" and x._len(128) == b"\x81\x80"
    assert x._len(300) == b"\x82\x01\x2c"
    assert x.integer(1) == b"\x02\x01\x01" and x.integer(128) == b"\x02\x02\x00\x80"   # stays positive
    assert x.bitstring(b"\xaa") == b"\x03\x02\x00\xaa"
    assert x.utctime(0) == b"\x17\x0d" + b"700101000000Z"


def test_serial_numbers_are_minimal_positive_der_integers():
    for n in (1, 2, 3, 99):
        raw = x._serial(n)
        assert len(raw) == 16 and raw[0] & 0x80 == 0 and raw[0] != 0


# --------------------------------------------------------- chain validity ---
@pytest.mark.parametrize("alg", x.ALGS)
@pytest.mark.parametrize("profile", ["minimal", "typical"])
def test_every_signature_verifies_over_the_exact_tbs_bytes(alg, profile):
    ch = x.build_chain(alg, profile)
    for name, issuer in (("root", "root"), ("intermediate", "root"), ("leaf", "intermediate")):
        tbs, sig = x.tbs_and_signature(ch[name].der)
        assert pqc.verify(tbs, sig, ch[issuer].keypair.public_key, alg), (alg, profile, name)
        bad = tbs[:-1] + bytes([tbs[-1] ^ 1])
        assert not pqc.verify(bad, sig, ch[issuer].keypair.public_key, alg)


@pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl binary not installed")
@pytest.mark.parametrize("alg", x.ALGS)
@pytest.mark.parametrize("profile", ["minimal", "typical"])
def test_openssl_can_parse_every_certificate(alg, profile, tmp_path):
    for name, cert in x.build_chain(alg, profile).items():
        f = tmp_path / f"{name}.der"
        f.write_bytes(cert.der)
        r = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("profile", ["minimal", "typical"])
def test_ecdsa_chain_is_accepted_by_a_strict_independent_parser(profile):
    """The `cryptography` library parses every field strictly and verifies the signatures."""
    from cryptography import x509
    ch = x.build_chain("ECDSA-P256", profile)
    cert = {k: x509.load_der_x509_certificate(c.der) for k, c in ch.items()}
    cert["intermediate"].verify_directly_issued_by(cert["root"])
    cert["leaf"].verify_directly_issued_by(cert["intermediate"])
    cert["root"].verify_directly_issued_by(cert["root"])
    assert cert["leaf"].not_valid_after_utc > cert["leaf"].not_valid_before_utc
    bc = cert["intermediate"].extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True
    assert cert["leaf"].extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    if profile == "typical":
        crl = cert["leaf"].extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        assert crl[0].full_name[0].value.startswith("http://")


# ------------------------------------------------------------ comparison ---
def test_pq_public_keys_and_signatures_dominate_the_certificate():
    ch = x.build_chain("ML-DSA-65", "minimal")
    assert len(ch["leaf"].der) > 1952 + 3309
    assert len(ch["leaf"].der) - (1952 + 3309) < 300                    # everything else is a few hundred bytes


def test_comparison_rows_and_the_custom_format_claim():
    rows = x.compare()
    assert len(rows) == 8
    by = {(r["sig_alg"], r["x509_profile"]): r for r in rows}
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        lo, hi = by[(alg, "minimal")], by[(alg, "typical")]
        assert hi["x509_leaf_bytes"] > lo["x509_leaf_bytes"]
        # real X.509 is LARGER than the custom format, but only by a few percent for ML-DSA
        assert 85.0 < hi["custom_vs_x509_chain_pct"] < lo["custom_vs_x509_chain_pct"] < 100.0
        assert hi["fits_iso15118_20_limit"] is False and lo["leaf_over_iso15118_20_limit_bytes"] > 2000
    c = by[("ECDSA-P256", "typical")]
    assert c["fits_iso15118_20_limit"] is True and c["x509_leaf_bytes"] < 800
    assert by[("ML-DSA-65", "minimal")]["x509_leaf_bytes"] > by[("ML-DSA-44", "minimal")]["x509_leaf_bytes"]


def test_script_writes_csv(tmp_path):
    assert x.main(["--out", str(tmp_path)]) == 0
    text = (tmp_path / "x509_sizes.csv").read_text()
    assert "ML-DSA-65" in text and "x509_chain_leaf_plus_intermediate" in text
