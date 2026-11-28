# Person A: Crypto baselines (A1, A2, A3), package guide

Everything Person A owns for Phase 3, built on the uploaded `quantumshield-main` repo, tested, and packaged so it can be dropped in.

* **A1** classical (X25519 + ECDSA P-256) and hybrid (X25519 + ML-KEM-768) modes, selectable as a setting, plus a script that produces the handshake-bytes table. This is the work instruction you were given.
* **A2** parameter-set sweep: ML-KEM-512/768/1024 and ML-DSA-44/65/87 (768/65 stays the default).
* **A3** real DER X.509 chain sizes compared with the custom certificate format and the ISO 15118-20 limit.

## 1. What is in the package

| Path | Status | Owner | Purpose |
|---|---|---|---|
| `backend/crypto/suite.py` | **new** | A | `CryptoSuite`, `CLASSICAL`, `PQC` (default), `HYBRID` |
| `backend/crypto/classical.py` | **new** | A | ECDSA P-256 and X25519 (needs only `cryptography`, no liboqs) |
| `backend/crypto/hybrid.py` | **new** | A | X25519 + ML-KEM-768 hybrid key exchange |
| `backend/crypto/pqc.py` | modified | A | Same function names; calls are routed by algorithm name; length checks added |
| `backend/crypto/pki.py` | modified | A | Root/intermediate follow the suite's signature algorithm |
| `backend/experiments/crypto_baselines.py` | **new** | A | A1 experiment: CSVs, table, attack matrix per suite |
| `backend/experiments/parameter_sweep.py` | **new** | A | A2 |
| `backend/experiments/x509_sizes.py` | **new** | A | A3 (hand-built DER X.509 chains) |
| `tests/test_crypto_baselines.py` | **new** | A | 25 crypto-layer tests |
| `tests/test_baselines_protocol.py` | **new** | A | 41 protocol, mixing and security tests |
| `tests/test_parameter_sweep.py`, `tests/test_x509_sizes.py` | **new** | A | 4 + 23 tests |
| `docs/INTERFACES.md`, `README.md` | modified | A | Step 0 decisions and new commands |
| `backend/gateway/{gateway,client,grid_server,testbed}.py` | **modified, owned by C** | C reviews | pass the suite through (see section 3) |
| `backend/attacks/{suite,impersonation,revoked}.py` | **modified, owned by D** | D reviews | attackers use the suite under test (see section 3) |
| `results_sample/*.csv` | outputs | | what the scripts produced in my run (regenerate on your machine) |
| `a1-baselines.patch` | | | the same changes as a `git apply` patch |

Totals: 213 tests (120 existing + 93 new), all passing.

## 2. Where to place it and how to set it up

**Option 1, unzip over the repo (simplest).** The zip uses repo-relative paths. From the repo root:

```bash
git checkout main && git pull origin main
git checkout -b phase3-a-baselines
python -m pytest -q                      # BEFORE copying anything: expect 120 passed
unzip -o ../a-part-crypto-baselines.zip  # Windows PowerShell: Expand-Archive -Force ..\a-part-crypto-baselines.zip .
python -m pytest -q                      # expect 213 passed
```

**Option 2, patch (use this if `main` has changed since the zip you uploaded, so nobody's merged work is overwritten).** `git apply --check a1-baselines.patch && git apply a1-baselines.patch` (adds the new files too). Option 1 overwrites whole files, so it is only safe on a `main` identical to the uploaded zip.

**Environment.** Nothing new to install. Requirements are unchanged: `liboqs-python`, `cryptography` (already used), `pytest`, `numpy`, `pyyaml`. liboqs must already work (`python -c "import oqs"`), as in the README. In my verification sandbox I built liboqs 0.16.0 from source with only ML-KEM and ML-DSA enabled (`-DOQS_MINIMAL_BUILD`, no OpenSSL) because it has one CPU core; you do not need to do that. Python 3.12, `cryptography` 50.

**Run the A-part:**

```bash
python -m backend.experiments.crypto_baselines                       # A1: 100 trials, baseline config, direct link
python -m backend.experiments.crypto_baselines --configs baseline combined \
       --networks direct urban_5g highway_4g rural_2g                # the full table (about a minute or two)
python -m backend.experiments.parameter_sweep                        # A2
python -m backend.experiments.x509_sizes                             # A3
python -m backend.experiments.crypto_baselines --trials 5 --skip-attacks   # quick smoke run
```

Using a suite in your own code: `build_testbed(config, n_devices, suite="classical")` (or `"pqc"` default, `"hybrid"`). `run_attack_suite(crypto_suite="hybrid")`.

## 3. What comes from other people (and what I touched in their files)

**Read-only dependencies** (A's scripts import these but do not change them):

| From | Used for |
|---|---|
| C `backend/gateway` | `build_testbed`, `run_session`, `OptimizationConfig`, `SessionRecord`, messages, `DirectLink` |
| B `backend/network` | `EmulatedLink` and the presets (only when `--networks` is not `direct`) |
| D `backend/attacks` | `run_attack_suite`, `verify_security` |
| D `backend/metrics` | `calculate_distribution_stats` (mean, std, median, p95, 95% CI) |

**Standalone slice.** The crypto layer and the A3 script need none of the above. I copied only `backend/crypto/`, `backend/experiments/x509_sizes.py`, `tests/test_crypto_baselines.py` and `tests/test_x509_sizes.py` into an empty folder and all 48 tests passed there.

**Edits to files owned by others.** These are small, and they need the owner's review (the work instruction says C reviews):

| File | Lines | Why it had to change |
|---|---|---|
| `gateway/gateway.py` (C) | +2 | new field `kex_alg` (default ML-KEM-768); `kem_keygen(self.gw.kex_alg)` |
| `gateway/client.py` (C) | +5 | new argument `kex_alg` (default ML-KEM-768); `encapsulate(kem_pk, self.kex_alg)` |
| `gateway/grid_server.py` (C) | +5 | **not in the work instruction.** The backhaul check `pqc.verify(..., gateway.cert.public_key)` used the default ML-DSA, so it would fail for an ECDSA gateway certificate. It now passes `gateway.cert.sig_alg`. The backhaul key exchange stays ML-KEM |
| `gateway/testbed.py` (C) | +16 | `build_testbed(..., suite="pqc")`; `Testbed.suite` |
| `attacks/suite.py` (D) | +7 | `run_attack_suite(..., crypto_suite=...)` |
| `attacks/impersonation.py`, `revoked.py` (D) | +9 | attackers build keys with the testbed's suite (see section 6, item 3) |

Every new argument has a default that equals the old behaviour, so existing callers and the 120 existing tests are unaffected.

## 4. Step 0 design decisions (also written into `docs/INTERFACES.md`)

1. Hybrid secret = `X25519_secret || MLKEM_secret` into HKDF (the existing `derive_session_key`, unchanged).
2. Hybrid signatures stay ML-DSA.
3. The gateway-to-grid backhaul key exchange stays ML-KEM in all modes, so the comparison measures only the device side. State this in the paper.
4. Classical mode uses ECDSA certificates for the whole PKI.

Please confirm 1 with the group: the hybrid group used on the Internet (X25519MLKEM768) concatenates the other way round (ML-KEM first). Sizes are identical, so the byte results do not change; it only matters if the paper claims wire compatibility.

## 5. What I verified (all run in my sandbox, nothing assumed)

| Check | Result |
|---|---|
| `pytest` before any change | 120 passed |
| `pytest` after | **213 passed** (120 existing + 93 new) |
| `gateway_demo.py` | reproduces the numbers in your progress notes exactly: baseline handshake 25,060 B, combined repeat total 15,353 B (-78%) |
| `failover_demo.py`, dashboard module import | still work |
| Full A1 run | 100 trials x 3 suites x 2 configs x 4 networks = **4,800 sessions, all successful** |
| Attack suite in each suite | **88/88 blocked in classical, pqc and hybrid** (all 8 configs x 11 attacks) |
| Same rejection reason in every suite | yes, for every attack (a crash from an algorithm mismatch would also look "blocked", so this is tested separately) |
| Tests have teeth | I broke the code on purpose five ways (hybrid drops the X25519 half, silent fallback to ML-KEM, gateway ignores its suite, attackers use the wrong algorithm, attacker uses the wrong KEM). The first version of the tests missed one of them (attacker keys), so I added a test, and now all five are caught |
| A3 certificates | all 24 hand-built certificates parse with `openssl asn1parse`; the ECDSA chains are fully verified by the `cryptography` library; the ML-DSA signatures are verified by liboqs. The strict parser found one real mistake in my own DER (the CRL distribution point), which is fixed |

## 6. Findings you should know about

1. **The review says `pqc.algorithm_sizes()` does not exist. It does** (it is in the uploaded `pqc.py`). A2 reuses it.
2. **The work instruction missed the backhaul verify** in `grid_server.py` (section 3). Without the fix the classical suite cannot even start.
3. **The attack suite must be suite-aware, and "blocked" is not enough.** I made the attackers use the suite's own algorithms, and added tests that (a) every attacker key uses the suite's algorithm and (b) the rejection reason is identical in all three suites. With the old attackers the classical suite would pass the attack matrix for the wrong reason.
4. **Length checks in `pqc.py`.** The liboqs Python wrapper does not check key sizes. I added checks in `verify`, `encapsulate` and `decapsulate` so a classical key handed to the post-quantum path (or the reverse) fails cleanly instead of being read as raw memory. Valid inputs behave exactly as before.
5. **`Certificate.sig_alg` records the issuer's algorithm.** It also names the subject key's algorithm only because issuer and subject always use the same one. Fine for all three suites; it would need a separate field for mixed-algorithm certificates (that changes byte counts).
6. **ECDSA signatures are DER-encoded, 70 to 72 bytes.** So the classical handshake varies by a few bytes between runs, and "repeat is no bigger than first" holds with a few bytes of slack for classical (the test allows 16), exactly for the others. The PQC row is exact: 25,057 B for device EV_001, 25,060 B averaged over the three device types, which is the number in your notes.
7. **ISO 15118-20 limit of 1,600 B (800 B in ISO 15118-2).** This comes from the PNNL report PNNL-35760. I could not check it against the standard text (paywalled), and neither could the reviewer. Confirm before citing the standard. It is a constant in `x509_sizes.py`.
8. **The custom certificate format flatters the classical row.** See section 7.

## 7. Results (from `results_sample/`, regenerate on your machine and quote from your CSVs, not from this file)

### A1: handshake bytes, baseline configuration, direct link (100 trials each)

| Suite | Key exchange | Signatures | Handshake bytes (mean, first connection) | 95% CI | vs PQC |
|---|---|---|---|---|---|
| classical | X25519 | ECDSA-P256 | 1,004 | ±0.586 | 4.01% |
| pqc | ML-KEM-768 | ML-DSA-65 | 25,060 | ±0.492 | 100.0% |
| hybrid | X25519+ML-KEM-768 | ML-DSA-65 | 25,124 | ±0.492 | 100.26% |

Hybrid adds exactly 64 bytes (the 32-byte X25519 public key and the 32-byte ephemeral key). Classical and hybrid key exchange are not post-quantum secure in the same way: classical has no quantum protection and hybrid stays secure as long as ML-KEM does. The paper must say so next to those rows.

### A1: over the network model (baseline, first connection; 100 trials each)

| Network | Suite | Packets | Mean session latency (ms) | Success |
|---|---|---|---|---|
| urban_5g | classical | 15 | 118 | 100.0% |
| urban_5g | pqc | 58 | 128 | 100.0% |
| urban_5g | hybrid | 58 | 128 | 100.0% |
| highway_4g | classical | 15 | 370 | 100.0% |
| highway_4g | pqc | 58 | 436 | 100.0% |
| highway_4g | hybrid | 58 | 435 | 100.0% |
| rural_2g | classical | 15 | 2,116 | 100.0% |
| rural_2g | pqc | 108 | 7,286 | 100.0% |
| rural_2g | hybrid | 108 | 7,292 | 100.0% |

The network presets are still the project's modelling assumptions (item for Person B).

### A1: with all three optimizations combined (direct link)

| Suite | First connection (B) | Repeat connection (B) | Repeat vs the same suite's baseline |
|---|---|---|---|
| classical | 781 | 593 | 40.9% smaller |
| pqc | 19,713 | 14,401 | 42.5% smaller |
| hybrid | 19,777 | 14,465 | 42.4% smaller |

### Object sizes measured from a real PKI (custom certificate format)

| Suite | KEX public key | KEX ciphertext | Sig public key | Signature | Device cert (custom) | Chain: leaf + intermediate (custom) |
|---|---|---|---|---|---|---|
| classical | 32 | 32 | 65 | 71 | 215 | 433 |
| pqc | 1184 | 1088 | 1952 | 3309 | 5338 | 10681 |
| hybrid | 1216 | 1120 | 1952 | 3309 | 5338 | 10681 |

### A2: parameter sets

| Algorithm | NIST level | Public key | Ciphertext / signature | Keygen (ms) | Encaps / sign (ms) | Decaps / verify (ms) |
|---|---|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 | 768 | 0.0108 | 0.0113 | 0.0131 |
| ML-KEM-768 (default) | 3 | 1184 | 1088 | 0.014 | 0.014 | 0.0166 |
| ML-KEM-1024 | 5 | 1568 | 1568 | 0.0164 | 0.0168 | 0.0203 |
| ML-DSA-44 | 2 | 1312 | 2420 | 0.0212 | 0.0543 | 0.022 |
| ML-DSA-65 (default) | 3 | 1952 | 3309 | 0.0314 | 0.077 | 0.0316 |
| ML-DSA-87 | 5 | 2592 | 4627 | 0.0436 | 0.0938 | 0.0431 |

Times are from this sandbox (optimised liboqs on one core). They show relative cost, not the cost on a constrained device. Full-handshake bytes for every KEM and signature pair, baseline, first connection (percent of the 768/65 default):

| KEM \ signature | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| ML-KEM-512 | 17,988 (71.79%) | 24,353 (97.19%) | 32,863 (131.15%) |
| ML-KEM-768 | 18,692 (74.6%) | 25,057 (100.0%) | 33,567 (133.96%) |
| ML-KEM-1024 | 19,556 (78.05%) | 25,921 (103.45%) | 34,431 (137.41%) |

The signature choice moves the handshake far more than the KEM choice: going from ML-DSA-65 to ML-DSA-44 saves about 25%, while going from ML-KEM-768 to ML-KEM-512 saves about 3%. Note that the hybrid suite is fixed to ML-KEM-768.

### A3: real X.509 chains against the custom format

"minimal" = Subject is CN only, extensions are basicConstraints and keyUsage. "typical" = Subject has C, O and CN, and adds subjectKeyIdentifier, authorityKeyIdentifier, extended key usage and a CRL distribution point. Real certificates fall between the two.

| Signature | Profile | X.509 leaf | X.509 chain (leaf+intermediate) | Custom chain | Custom as % of X.509 | Leaf vs 1,600 B limit |
|---|---|---|---|---|---|---|
| ECDSA-P256 | minimal | 335 | 678 | 432 | 63.72% | fits |
| ECDSA-P256 | typical | 577 | 1131 | 432 | 38.2% | fits |
| ML-DSA-44 | minimal | 3933 | 7874 | 7623 | 96.81% | +2333 B over |
| ML-DSA-44 | typical | 4173 | 8323 | 7623 | 91.59% | +2573 B over |
| ML-DSA-65 | minimal | 5462 | 10932 | 10681 | 97.7% | +3862 B over |
| ML-DSA-65 | typical | 5702 | 11381 | 10681 | 93.85% | +4102 B over |
| ML-DSA-87 | minimal | 7420 | 14848 | 14597 | 98.31% | +5820 B over |
| ML-DSA-87 | typical | 7660 | 15297 | 14597 | 95.42% | +6060 B over |

What this means for the paper:

* For ML-DSA, the custom format is within about 2% to 8% of a real X.509 chain. It slightly **understates** real size, because keys and signatures are almost all of the certificate. That answers the "custom format" criticism for the post-quantum rows.
* For ECDSA, the custom format is only 38% to 64% of a real X.509 chain, so the classical baseline is **flattered**. My estimate (adding the measured size differences to the measured handshakes, not a re-run) is that with real X.509 the handshake would be classical about 1,370 to 2,065 B, post-quantum about 25,435 to 26,124 B, so the PQC/classical ratio would be roughly 12x to 19x instead of 25x. Report the PQC-to-classical ratio with that range, or rebuild the classical PKI with real X.509 before quoting "25 times".
* Every post-quantum leaf certificate is far above the 1,600 B ISO 15118-20 limit (smallest case: ML-DSA-44, 2,300 B to 2,600 B over). The classical leaf fits. (Limit not verified against the standard, see item 7.)

## 8. Not done, and limits

* The A3 certificates use pure ML-DSA signatures from liboqs. My sandbox has OpenSSL 3.0, which cannot read ML-DSA certificates, so I could not cross-check them with a real OpenSSL 3.5. The sizes are exact (DER is deterministic); signature validity was checked with liboqs only. Optional cross-check on a machine with OpenSSL 3.5 (not run by me): `openssl genpkey -algorithm ML-DSA-65 -out root.key`, `openssl req -x509 -new -key root.key -subj "/CN=QSG Root CA" -days 3650 -out root.pem`, then issue an intermediate and a leaf with `openssl req` and `openssl x509 -req -CA ... -CAkey ...`, and compare `openssl x509 -in cert.pem -outform DER | wc -c` with `results/x509_sizes.csv`.
* Falcon / FN-DSA is not covered (not in the plan, and my liboqs build did not include it).
* Tested only on Linux, Python 3.12. Not tried on Windows or with the full liboqs build.
* Key generation and nonces cannot be seeded (OS randomness and liboqs). Only the network-loss pattern is seeded, per trial (seeds 2t and 2t+1, same as `benchmark.py`, the same seeds in all three suites).
* Timings in the CSVs depend on the machine. Byte counts do not (apart from ECDSA by a byte or two).
* I did not open the pull request, get the review, or notify the group. Those steps are yours (section 9).

## 9. Pull request checklist (Step 11 of the work instruction)

Branch `phase3-a-baselines`. Commit message: `A1: classical and hybrid crypto suites with baseline handshake experiment`.

PR description must contain:

1. The four Step 0 decisions (section 4).
2. The results table from **your own** `results/crypto_baselines.csv` (quoted from the file, not retyped).
3. The attack-suite result for each suite (`results/crypto_baselines_attacks.csv`: 264/264 blocked in my run).
4. The sentence: classical and hybrid key exchange are not post-quantum secure in the same way, and the paper must say so when it reports those rows.
5. A note that the changes to `gateway/*` and `attacks/*` are minimal and default-preserving, with the table from section 3.

Ask C to review (and D for `attacks/`). Do not merge your own PR. Post in the group when merged, because D3 is waiting.

Definition of done:

- [x] Design decisions recorded in `docs/INTERFACES.md`
- [x] `CryptoSuite` defined; PQC is the default
- [x] Classical and hybrid primitives implemented and dispatched from `pqc.py`
- [x] Suite passed through testbed, Gateway, DeviceClient
- [x] Certificates signed per suite; cross-suite trust rejected
- [x] `backend/experiments/crypto_baselines.py` writes `results/crypto_baselines.csv`
- [x] All new tests added and passing; full suite passing (213)
- [x] Attack suite blocks 100% in all three suites
- [ ] PR open with the results table and security result; C has reviewed
- [ ] Group notified so D3 can start
