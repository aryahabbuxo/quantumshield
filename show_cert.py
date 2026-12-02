"""
show_cert.py — generate a real ML-DSA-65 certificate chain live and print it.

Usage:   python show_cert.py              (device EV-0007)
         python show_cert.py SOLAR-0012   (any device ID)
"""
import sys
import time
import datetime as dt

from backend.crypto import pqc
from backend.crypto.pki import Certificate, CertificateAuthority, ValidationError, validate_chain

device_id = sys.argv[1] if len(sys.argv) > 1 else "EV-0007"
fmt_t = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
short = lambda b: f"{b[:16].hex()}...{b[-4:].hex()}"


def step(msg, fn):
    t0 = time.perf_counter()
    out = fn()
    print(f"  {msg:<52} {(time.perf_counter() - t0) * 1000:6.1f} ms")
    return out


def show(c: Certificate, title: str):
    print(f"\n===== {title} =====")
    print(f"Serial number : {c.serial}")
    print(f"Subject       : {c.subject}")
    print(f"Issuer        : {c.issuer}{'   (self-signed)' if c.subject == c.issuer else ''}")
    print(f"Valid from    : {fmt_t(c.not_before)}")
    print(f"Valid until   : {fmt_t(c.not_after)}")
    print(f"Is a CA       : {c.is_ca}")
    print(f"Sig algorithm : {c.sig_alg}")
    print(f"Public key    : {len(c.public_key):,} B  {short(c.public_key)}")
    print(f"Signature     : {len(c.signature):,} B  {short(c.signature)}")
    print(f"Total size    : {len(c.to_bytes()):,} B")
    print(f"Fingerprint   : {c.fingerprint().hex()}  (32 B)")


print(f"\nGenerating a post-quantum certificate chain for {device_id}  [{pqc.SIG_ALG} via liboqs]\n")
root = step("Root CA: ML-DSA key pair + self-signed cert", lambda: CertificateAuthority.create_root("QSG Root CA"))
inter = step("Intermediate CA: key pair, signed by Root", lambda: root.create_intermediate("QSG Intermediate CA"))
kp = step(f"{device_id}: ML-DSA key pair", pqc.sig_keygen)
dev = step(f"{device_id}: certificate signed by Intermediate", lambda: inter.issue(device_id, kp.public_key))

show(dev, "DEVICE CERTIFICATE")
show(inter.cert, "INTERMEDIATE CA")
show(root.cert, "ROOT CA")

print("\n----- Checks the gateway performs -----")
step("Validate chain: Device -> Intermediate -> Root", lambda: validate_chain([dev, inter.cert], [root.cert]))
print("  Result: VALID")

forged = Certificate.from_bytes(dev.to_bytes())
forged.subject = "EV-9999"                                   # attacker edits one field
try:
    validate_chain([forged, inter.cert], [root.cert])
    print("  Tampered certificate: accepted (unexpected!)")
except ValidationError as e:
    print(f"  Tampered certificate (subject changed to EV-9999): REJECTED  ({e})")

inter.revoke(dev.serial)
try:
    validate_chain([dev, inter.cert], [root.cert], revoked_serials=inter.revoked)
    print("  Revoked certificate: accepted (unexpected!)")
except ValidationError as e:
    print(f"  Revoked certificate: REJECTED  ({e})")

chain = len(dev.to_bytes()) + len(inter.cert.to_bytes())
print(f"\nFull chain sent without optimization : {chain:,} B")
print(f"Leaf only (chain optimization)       : {len(dev.to_bytes()):,} B")
print(f"Fingerprint only (cache hit)         : 32 B   ({chain // 32}x smaller)\n")
