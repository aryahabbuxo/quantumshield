"""
x509_sizes.py: A3, how big are REAL X.509 certificate chains, compared with our custom format?

The testbed uses a compact custom certificate (backend/crypto/pki.py) because standard Python
tooling cannot issue ML-DSA certificates yet. A reviewer will ask "how far is that from real
X.509?". This script answers it by building genuine DER-encoded X.509 v3 chains
(Root -> Intermediate -> Leaf) with the same keys and signatures, and comparing the byte counts.

It is a SIZE comparison only. It is not used by the handshake, and it changes nothing in the testbed.

How the certificates are built (RFC 5280 layout; ML-DSA identifiers as in RFC 9881):
  * ML-DSA: the algorithm identifier is the bare OID (no parameters); the public key and the
    signature are the raw liboqs byte strings inside BIT STRINGs.
  * ECDSA P-256: id-ecPublicKey + prime256v1 and ecdsa-with-SHA256, DER signature.
  * Two extension profiles bound what a real deployment would carry:
      "minimal"  Subject = CN only; extensions = basicConstraints + keyUsage.
      "typical"  Subject = C, O, CN; adds subjectKeyIdentifier, authorityKeyIdentifier, extKeyUsage
                 (leaf) and a CRL distribution point URI.
    Real certificates land between the two.

Checks done on the output (see tests/test_x509_sizes.py):
  * every certificate parses with `openssl asn1parse` (if the openssl binary is present);
  * ECDSA chains are fully signature-verified by the `cryptography` library;
  * ML-DSA signatures are verified with liboqs over the exact TBS bytes.
  The sandbox OpenSSL was 3.0, which cannot read ML-DSA certificates. To cross-check with a real
  OpenSSL 3.5 see docs/A_PART_README.md ("Optional OpenSSL 3.5 cross-check").

The ISO 15118-20 figure below (1,600 B certificate limit, up from 800 B in ISO 15118-2) is taken
from the PNNL report PNNL-35760 and was NOT checked against the standard text (paywalled).
Confirm it before citing the standard.

Run:  python -m backend.experiments.x509_sizes
Out:  results/x509_sizes.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from backend.crypto import pqc
from backend.crypto.suite import CLASSICAL, PQC, CryptoSuite

# --- limits quoted in the paper (see the note above about ISO 15118-20) -------------------------
ISO_15118_2_CERT_LIMIT_BYTES = 800
ISO_15118_20_CERT_LIMIT_BYTES = 1600

OIDS = {
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "ecdsa-with-SHA256": "1.2.840.10045.4.3.2",
    "id-ecPublicKey": "1.2.840.10045.2.1",
    "prime256v1": "1.2.840.10045.3.1.7",
    "C": "2.5.4.6", "O": "2.5.4.10", "CN": "2.5.4.3",
    "basicConstraints": "2.5.29.19", "keyUsage": "2.5.29.15",
    "subjectKeyIdentifier": "2.5.29.14", "authorityKeyIdentifier": "2.5.29.35",
    "extKeyUsage": "2.5.29.37", "cRLDistributionPoints": "2.5.29.31",
    "serverAuth": "1.3.6.1.5.5.7.3.1", "clientAuth": "1.3.6.1.5.5.7.3.2",
}


# ------------------------------------------------------------------ DER encoder ---
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def set_(*parts: bytes) -> bytes:
    return tlv(0x31, b"".join(parts))


def oid(dotted: str) -> bytes:
    a = [int(x) for x in dotted.split(".")]
    body = bytearray([40 * a[0] + a[1]])
    for n in a[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def integer(value: int | bytes) -> bytes:
    raw = value if isinstance(value, bytes) else value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw                 # keep it positive
    return tlv(0x02, raw)


def bitstring(data: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + data)


def octets(data: bytes) -> bytes:
    return tlv(0x04, data)


def boolean(v: bool) -> bytes:
    return tlv(0x01, b"\xff" if v else b"\x00")


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode())


def printable(s: str) -> bytes:
    return tlv(0x13, s.encode())


def ia5(s: str) -> bytes:
    return tlv(0x16, s.encode())


def utctime(ts: int) -> bytes:
    return tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(ts)).encode())


def ctx(n: int, content: bytes, constructed: bool = True) -> bytes:
    return tlv((0xA0 if constructed else 0x80) | n, content)


# ----------------------------------------------------------- X.509 structure ---
def alg_id(sig_alg: str) -> bytes:
    if sig_alg == "ECDSA-P256":
        return seq(oid(OIDS["ecdsa-with-SHA256"]))
    return seq(oid(OIDS[sig_alg]))                       # ML-DSA: bare OID, no parameters (RFC 9881)


def spki(sig_alg: str, public_key: bytes) -> bytes:
    if sig_alg == "ECDSA-P256":
        return seq(seq(oid(OIDS["id-ecPublicKey"]), oid(OIDS["prime256v1"])), bitstring(public_key))
    return seq(seq(oid(OIDS[sig_alg])), bitstring(public_key))


def name(cn: str, profile: str) -> bytes:
    rdns = []
    if profile == "typical":
        rdns += [set_(seq(oid(OIDS["C"]), printable("IN"))),
                 set_(seq(oid(OIDS["O"]), utf8("QuantumShield Grid")))]
    rdns.append(set_(seq(oid(OIDS["CN"]), utf8(cn))))
    return seq(*rdns)


def _ext(ext_oid: str, value: bytes, critical: bool = False) -> bytes:
    return seq(oid(ext_oid), *( [boolean(True)] if critical else [] ), octets(value))


def extensions(is_ca: bool, profile: str, own_pk: bytes, issuer_pk: bytes) -> bytes:
    exts = [_ext(OIDS["basicConstraints"], seq(*([boolean(True)] if is_ca else [])), critical=True)]
    ku = 0x06 if is_ca else 0x80                         # keyCertSign|cRLSign  /  digitalSignature
    unused = 1 if is_ca else 7
    exts.append(_ext(OIDS["keyUsage"], bitstring(bytes([ku]), unused), critical=True))
    if profile == "typical":
        exts.append(_ext(OIDS["subjectKeyIdentifier"], octets(hashlib.sha1(own_pk).digest())))
        exts.append(_ext(OIDS["authorityKeyIdentifier"], seq(ctx(0, hashlib.sha1(issuer_pk).digest(), False))))
        if not is_ca:
            exts.append(_ext(OIDS["extKeyUsage"], seq(oid(OIDS["clientAuth"]), oid(OIDS["serverAuth"]))))
        uri = ctx(6, b"http://crl.quantumshield.example/qsg.crl", False)    # GeneralName: uniformResourceIdentifier [6]
        dp = seq(seq(ctx(0, ctx(0, uri))))                                 # DistributionPoint { fullName [0] { [6] } }
        exts.append(_ext(OIDS["cRLDistributionPoints"], dp))
    return ctx(3, seq(*exts))


def _serial(n: int) -> bytes:
    """A 16-byte serial number in minimal DER form (top bit clear, first byte non-zero), as CAs issue them."""
    raw = hashlib.sha256(b"qsg-serial-%d" % n).digest()[:16]
    return bytes([(raw[0] & 0x3F) | 0x40]) + raw[1:]


@dataclass
class Cert:
    der: bytes
    subject: str
    keypair: pqc.SigKeyPair


def build_cert(subject_cn: str, subject_kp: pqc.SigKeyPair, issuer_cn: str, issuer_kp: pqc.SigKeyPair,
               is_ca: bool, profile: str, serial: int, validity_days: int = 365) -> Cert:
    now = int(time.time())
    tbs = seq(
        ctx(0, integer(2)),                                         # version v3
        integer(_serial(serial)),
        alg_id(issuer_kp.alg),
        name(issuer_cn, profile),
        seq(utctime(now), utctime(now + validity_days * 86400)),
        name(subject_cn, profile),
        spki(subject_kp.alg, subject_kp.public_key),
        extensions(is_ca, profile, subject_kp.public_key, issuer_kp.public_key),
    )
    signature = pqc.sign(tbs, issuer_kp)
    der = seq(tbs, alg_id(issuer_kp.alg), bitstring(signature))
    return Cert(der, subject_cn, subject_kp)


def tbs_and_signature(der: bytes) -> tuple[bytes, bytes]:
    """Split a certificate DER into (TBS bytes, raw signature). Used by the tests to re-verify."""
    def read(buf: bytes, i: int) -> tuple[int, int, int]:
        tag, n = buf[i], buf[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n, i = int.from_bytes(buf[i:i + k], "big"), i + k
        return tag, i, n
    _, start, total = read(der, 0)
    _, tstart, tlen = read(der, start)
    tbs_end = tstart + tlen
    tbs = der[start:tbs_end]
    _, a_start, a_len = read(der, tbs_end)                              # signatureAlgorithm
    _, s_start, s_len = read(der, a_start + a_len)                      # signature BIT STRING
    return tbs, der[s_start + 1:s_start + s_len]


def build_chain(sig_alg: str, profile: str) -> dict[str, Cert]:
    root_kp, inter_kp, leaf_kp = (pqc.sig_keygen(sig_alg) for _ in range(3))
    root = build_cert("QSG Root CA", root_kp, "QSG Root CA", root_kp, True, profile, 1)
    inter = build_cert("QSG Intermediate CA", inter_kp, "QSG Root CA", root_kp, True, profile, 2)
    leaf = build_cert("EV_001", leaf_kp, "QSG Intermediate CA", inter_kp, False, profile, 3)
    return {"root": root, "intermediate": inter, "leaf": leaf}


# ------------------------------------------------------------- comparison ---
def custom_sizes(suite: CryptoSuite) -> dict[str, int]:
    """The same chain in the testbed's custom compact format (backend/crypto/pki.py)."""
    from backend.crypto.pki import CertificateAuthority
    root = CertificateAuthority.create_root("QSG Root CA", sig_alg=suite.sig)
    inter = root.create_intermediate("QSG Intermediate CA")
    kp = pqc.sig_keygen(suite.sig)
    leaf = inter.issue("EV_001", kp.public_key)
    return {"root": len(root.cert.to_bytes()), "intermediate": len(inter.cert.to_bytes()),
            "leaf": len(leaf.to_bytes())}


ALGS = ["ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def compare(algs=ALGS) -> list[dict]:
    rows = []
    for alg in algs:
        suite = CLASSICAL if alg == "ECDSA-P256" else CryptoSuite("probe", kex=PQC.kex, sig=alg)
        custom = custom_sizes(suite)
        for profile in ("minimal", "typical"):
            ch = build_chain(alg, profile)
            x_leaf, x_inter = len(ch["leaf"].der), len(ch["intermediate"].der)
            x_chain = x_leaf + x_inter                       # what a device sends: leaf + intermediate
            c_chain = custom["leaf"] + custom["intermediate"]
            rows.append({
                "sig_alg": alg, "x509_profile": profile,
                "x509_leaf_bytes": x_leaf, "x509_intermediate_bytes": x_inter,
                "x509_root_bytes": len(ch["root"].der), "x509_chain_leaf_plus_intermediate": x_chain,
                "custom_leaf_bytes": custom["leaf"], "custom_intermediate_bytes": custom["intermediate"],
                "custom_chain_leaf_plus_intermediate": c_chain,
                "custom_vs_x509_chain_pct": round(100.0 * c_chain / x_chain, 2),
                "x509_overhead_vs_custom_bytes": x_chain - c_chain,
                "leaf_over_iso15118_2_limit_bytes": max(0, x_leaf - ISO_15118_2_CERT_LIMIT_BYTES),
                "leaf_over_iso15118_20_limit_bytes": max(0, x_leaf - ISO_15118_20_CERT_LIMIT_BYTES),
                "fits_iso15118_20_limit": x_leaf <= ISO_15118_20_CERT_LIMIT_BYTES,
            })
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A3: real X.509 chain sizes vs the custom certificate format")
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv)
    rows = compare()
    path = Path(a.out) / "x509_sizes.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    head = f"{'sig alg':11s}{'profile':9s}{'X.509 leaf':>11s}{'X.509 chain':>12s}{'custom chain':>13s}{'custom/X.509':>13s}{'leaf vs 1600 B':>16s}"
    print(head + "\n" + "-" * len(head))
    for r in rows:
        over = r["leaf_over_iso15118_20_limit_bytes"]
        print(f"{r['sig_alg']:11s}{r['x509_profile']:9s}{r['x509_leaf_bytes']:>11d}"
              f"{r['x509_chain_leaf_plus_intermediate']:>12d}{r['custom_chain_leaf_plus_intermediate']:>13d}"
              f"{str(r['custom_vs_x509_chain_pct']) + '%':>13s}{('fits' if over == 0 else '+' + str(over) + ' B'):>16s}")
    print(f"[+] wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
