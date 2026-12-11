# QuantumShield Grid: Research Paper Draft
**Author:** Person D (Security and Experiments Lead)  
**Target Venue:** IEEE Transactions on Smart Grid / ACM TCPS  
**Status:** Phase 3 Final (D1, D2, and D3 complete; all numbers generated from `results/*.csv` on the cited presets).

---

## 1. Introduction

Modern clean-energy distribution networks—comprising electric vehicle (EV) fast-charging stations, rooftop solar inverters, and community battery energy storage systems (BESS)—rely on continuous, authenticated telemetry and control over cellular links. Because grid assets have operational lifespans of 15–25 years, communications recorded today are vulnerable to "Harvest Now, Decrypt Later" (HNDL) adversaries once cryptanalytically relevant quantum computers (CRQCs) emerge.

In August 2024, NIST standardized post-quantum cryptographic (PQC) primitives—**ML-KEM** (FIPS 203) for key encapsulation and **ML-DSA** (FIPS 204) for digital signatures. While these algorithms provide quantum resistance, they impose a severe communication tax compared to classical elliptic-curve cryptography (ECC): an ML-KEM-768 public key (1,184 B) and ciphertext (1,088 B) are over 34× larger than X25519 (32 B), and an ML-DSA-65 signature (3,309 B) is over 51× larger than ECDSA P-256 (64 B). In multi-tier Public Key Infrastructure (PKI) deployments such as ISO 15118-20 and OCPP 2.0.1, transmitting a leaf certificate and intermediate CA chain balloons handshakes to ~25 KB. Over constrained rural 2G/GPRS links (576-byte MTU, 5% packet loss), this triggers severe packet fragmentation, retransmissions, and multi-second connection delays.

To bridge this gap, we present **QuantumShield Grid**, an edge-gateway architecture and reproducible simulation testbed that removes PQC communication overhead without weakening security invariants. Specifically, we investigate three research questions:
* **RQ1 (PQC Overhead):** How much bandwidth, packet fragmentation, and latency does unoptimized NIST Category 3 PQC (ML-KEM-768 + ML-DSA-65) impose on clean-energy telemetry sessions across urban, highway, and rural cellular links?
* **RQ2 (Optimization Efficacy):** How much communication overhead can be eliminated by combining certificate caching, CA chain omission, and gateway-assisted validation?
* **RQ3 (Security & Revocation Trade-offs):** Do these optimizations preserve mutual authentication, path validation, and message freshness against active network attackers, and what is the empirical trade-off between cache lifetime and certificate revocation exposure?

---

## 2. Related Work

### 2.1 Post-Quantum Cryptography in Constrained Networks
NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) provide lattice-based security at the cost of kilobyte-scale keys and signatures. While FN-DSA (Falcon, Draft FIPS 206) offers smaller signatures (666 B at Category 1), its signing algorithm requires constant-time 64-bit floating-point arithmetic, complicating secure deployment on embedded grid microcontrollers lacking hardware floating-point units (FPUs). Consequently, ML-KEM-768 and ML-DSA-65 remain the primary Category 3 targets for industrial IoT and smart-grid PKIs.

### 2.2 Smart Grid and EV Charging Protocols
OCPP 2.0.1 mandates mutual TLS authentication and signed/authenticated meter readings between charging stations (EVSE) and management systems (CSMS). Similarly, ISO 15118-2 and ISO 15118-20 specify a multi-tier PKI (Root CA $\rightarrow$ Sub-CA $\rightarrow$ Leaf) for Plug & Charge authentication, historically constrained by 1,600-byte leaf certificate limits. Replacing ECC with ML-DSA-65 exceeds these limits by an order of magnitude.

### 2.3 Handshake-Size Reduction Techniques
Prior IETF mechanisms address classical certificate bloat but fall short for PQC edge grids:
* **TLS 1.3 Session Resumption (RFC 8446):** Uses pre-shared keys (PSK) for fast resumption, but does not natively support multi-tenant edge gateways performing live asymmetric revocation checks.
* **TLS Certificate Compression (RFC 8879):** Applies zlib, Brotli, or Zstandard to certificate chains. Because lattice public keys and signatures exhibit near-maximal entropy, lossless compression shrinks only X.509 ASN.1 boilerplate (~1 KB) while leaving PQC key/signature material uncompressed. Dictionary-based proposals (`draft-ietf-tls-cert-abridge`) mitigate chain overhead but require shared dictionary distribution.
* **Cached Information Extension (RFC 7924) & Delegated Credentials (RFC 9345):** Allow clients to omit known CA certificates via hashes and delegate short-lived verification to edge nodes. QuantumShield Grid adapts these principles into three composable optimizations tailored for PQC smart-grid telemetry.

---

## 3. System Design

QuantumShield Grid models a three-tier architecture: **Field Devices** (EV chargers, solar inverters, battery storage units) $\leftrightarrow$ **Edge Gateway** (local substation with primary/backup failover) $\leftrightarrow$ **Central Grid Core Server**.

### 3.1 Cryptographic & Certificate Architecture
* **Key Exchange & Signatures:** Ephemeral ML-KEM-768 key encapsulation paired with ML-DSA-65 mutual authentication, deriving AES-256-GCM session keys via HKDF-SHA256.
* **Certificate Format:** The testbed implements a compact custom certificate format containing core X.509 fields (subject, issuer, validity window, public key, and CA signature) rather than full ASN.1 DER-encoded X.509 certificates. *(Phase 3 benchmark comparisons against OpenSSL 3.5 X.509 certificates will be integrated in Section 6.)*

### 3.2 Three Composable Optimizations
1. **Certificate Caching:** After validating a device's leaf certificate on a cold connection, the gateway caches the validated leaf indexed by its 32-byte SHA-256 fingerprint. On warm reconnects within the cache TTL, the device sends only the 32-byte fingerprint, while still computing a fresh ML-DSA-65 signature over the ephemeral ML-KEM-768 transcript.
2. **Chain Transmission Optimization:** Edge gateways pre-load trusted intermediate CA certificates in their local trust store. Devices omit intermediate CA certificates from the handshake uplink, and the gateway reconstructs the full validation path locally.
3. **Gateway-Assisted Validation:** In baseline end-to-end mode, the gateway forwards full device certificates and per-reading ML-DSA signatures to the grid server. In gateway-assisted mode, the gateway maintains an authenticated PQC backhaul tunnel to the grid server, verifies device credentials and readings at the edge, and forwards compact aggregated telemetry upstream.

---

## 4. Threat Model and Security Invariants

### 4.1 Threat Model
We consider a distributed clean-energy network communicating over wireless edge access links subject to a standard Dolev-Yao network adversary $\mathcal{A}$:
1. **Active Link Adversary:** $\mathcal{A}$ can eavesdrop, intercept, drop, inject, tamper with, and replay packets on the Device $\leftrightarrow$ Gateway link.
2. **Identity Impersonation:** $\mathcal{A}$ may deploy rogue devices using self-signed or untrusted CA certificates, or replay captured certificate fingerprints without possessing the corresponding private key.
3. **Compromised Credentials & Revocation:** Legitimate devices may suffer key extraction or firmware compromise. Upon revocation by the Central Grid Authority, $\mathcal{A}$ may attempt to exploit cached validation state to maintain unauthorized access.
4. **Trust Assumptions:** The Grid Core Server and Root/Intermediate CAs are trusted. In *End-to-End Mode*, the Gateway is an untrusted forwarder; in *Gateway-Assisted Mode*, the Gateway is trusted to enforce edge admission over an authenticated backhaul tunnel.

### 4.2 Security Invariants
Regardless of active optimizations, the protocol enforces three invariants:
* **Invariant 1 (Authenticity & Key Secrecy):** Session key establishment requires proof-of-possession of the device's ML-DSA private key over a fresh, ephemeral ML-KEM transcript.
* **Invariant 2 (Strict Path Validation):** Device certificates must chain to a trusted root anchor, passing validity window (`not_before` $\le t \le$ `not_after`) and live revocation checks.
* **Invariant 3 (Message Integrity & Freshness):** All telemetry records are protected with AES-256-GCM and strictly monotonically increasing sequence numbers ($seq > seq_{\text{last}}$).

---

## 5. Experimental Methodology

### 5.1 Testbed Implementation
Experiments are conducted on a reproducible Python 3.11 testbed utilizing NIST-standardized primitives:
* **Post-Quantum Primitives:** ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) via `liboqs`.
* **Symmetric Primitives:** AES-256-GCM for AEAD session encryption; HKDF-SHA256 for key derivation.
* **Network Emulation:** Packet-level link emulator (`backend/network/`) modeling bandwidth serialization, RTT propagation, random jitter, MTU fragmentation, per-packet loss, and exponential backoff retransmission (up to 8 retries).

### 5.2 Network Presets
To evaluate realistic deployment conditions, we model three cellular presets defined in `backend/network/presets.py` and documented in `docs/NETWORK_PRESETS.md` (with published TRAI, Opensignal, and EDGE citations):
* **Urban 5G:** Bandwidth: 176 Mbps; RTT: 20 ms; Packet loss: 0.4%; MTU: 1500 bytes; Jitter: 5 ms.
* **Highway 4G:** Bandwidth: 15 Mbps; RTT: 60 ms; Packet loss: 1.0%; MTU: 1500 bytes; Jitter: 13.5 ms.
* **Rural 2G (lossy):** Bandwidth: 100 kbps; RTT: 300 ms; Packet loss: 5.0%; MTU: 576 bytes; Jitter: 80 ms.

### 5.3 Metrics and Statistical Rigor
For every configuration, we execute $N = 100$ independent trials covering cold starts (first connection) and warm reconnects (repeat connection), with 5 telemetry readings per session and independent per-trial random seeds. We report sample mean ($\bar{x}$), 95% confidence intervals ($\text{CI}_{95} = \bar{x} \pm 1.96 \cdot s / \sqrt{N}$), and percentage reduction relative to the unoptimized baseline:
$$\Delta \% = \frac{\bar{x}_{\text{baseline}} - \bar{x}_{\text{opt}}}{\bar{x}_{\text{baseline}}} \times 100\%$$

---

## 6. Experimental Results and Discussion

All numbers below are taken directly from `results/benchmark_summary.csv`, `results/benchmark_runs.csv`, `results/cache_tradeoff.csv`, and `results/attack_results.csv` ($5,200$ total benchmark sessions and $110$ attack trials).

### 6.1 RQ1: Communication Overhead of Unoptimized PQC vs. Classical and Hybrid Suites
Table 1 presents the empirical overhead imposed by NIST Category 3 PQC (ML-KEM-768 + ML-DSA-65) compared against Classical (X25519 + ECDSA P-256) and Hybrid (X25519 + ML-KEM-768 + ML-DSA-65) suites on the direct link.

#### Table 1: Handshake and Session Overhead (Mean $\pm$ 95% CI, $N=100$, Direct Link)
| Configuration | Connection | Handshake Bytes | Total Session Bytes | Reduction vs PQC Baseline |
| :--- | :--- | :--- | :--- | :--- |
| **Baseline (PQC)** | First & Repeat | $25,059.64 \pm 0.49$ B | $71,614.86 \pm 4.74$ B | 0.00% (Reference) |
| **Baseline [Classical]** *(no PQ security)* | First (Cold) | $1,003.71 \pm 0.59$ B | $4,931.45 \pm 4.77$ B | 93.11% |
| **Baseline [Hybrid]** *(PQ KEX via ML-KEM)* | First & Repeat | $25,123.64 \pm 0.49$ B | $71,679.22 \pm 4.66$ B | -0.09% |
| **Cache Only (PQC)** | First (Cold) | $25,059.64 \pm 0.49$ B | $71,614.56 \pm 4.74$ B | 0.00% |
| **Cache Only (PQC)** | Repeat (Warm) | $14,401.32 \pm 0.25$ B | $55,609.24 \pm 4.50$ B | **22.35%** |
| **Chain Opt Only (PQC)** | First & Repeat | $19,712.64 \pm 0.49$ B | $60,920.76 \pm 4.74$ B | **14.93%** |
| **Assisted Opt Only (PQC)** | First & Repeat | $25,059.64 \pm 0.49$ B | $27,790.70 \pm 4.26$ B | **61.19%** |
| **Assisted + Batch (PQC)** | First / Repeat | $25,059.64 \pm 0.49$ B | $26,434.12$ / $32,174.28$ B | **63.09% / 55.07%** |
| **All Combined (PQC)** | First (Cold) | $19,712.64 \pm 0.49$ B | $22,443.14 \pm 4.22$ B | **68.66%** |
| **All Combined (PQC)** | Repeat (Warm) | $14,401.32 \pm 0.25$ B | $17,131.82 \pm 3.98$ B | **76.08%** |
| **Combined + Batch (PQC)** | First / Repeat | $19,712.64$ / $14,401.32$ B | $21,087.22$ / $21,516.26$ B | **70.55% / 69.96%** |
| **All Combined [Classical]** *(no PQ security)* | Repeat (Warm) | $593.29 \pm 0.33$ B | $3,323.91 \pm 4.03$ B | 95.36% |
| **All Combined [Hybrid]** *(PQ KEX via ML-KEM)* | Repeat (Warm) | $14,465.32 \pm 0.25$ B | $17,195.88 \pm 3.90$ B | **75.99%** |

*Findings (RQ1):* Unoptimized PQC imposes $25.06$ KB per handshake and $71.61$ KB per 5-reading session—nearly $14.5\times$ the total session bytes of Classical ECC ($4.93$ KB), which lacks post-quantum protection. Hybrid mode adds only $64$ bytes (the X25519 key and ciphertext) over pure PQC, so all three optimizations transfer directly to Hybrid deployments ($75.99\%$ reduction). Note that in all suites, the gateway $\leftrightarrow$ grid backhaul key exchange remains ML-KEM-768 to isolate the device-side comparison.

### 6.2 RQ2: Efficacy of Optimizations, Batch Signing, and Adaptive Gateway
As shown in Table 1 and `results/ablation_study.png`:
* **Chain Transmission Optimization** cuts initial handshake size from $25,059.64$ B to $19,712.64$ B ($21.34\%$ handshake reduction) and total session bytes by $14.93\%$.
* **Certificate Caching** cuts warm handshake size to $14,401.32$ B ($42.53\%$ handshake reduction) and total session bytes by $22.35\%$.
* **Gateway-Assisted Validation** yields $61.19\%$ total byte reduction by eliminating per-reading ML-DSA signatures on the backhaul link.
* **Batch Signing (`assisted+batch`, `cache+chain+assisted+batch`):** Bridges end-to-end and assisted modes by having the gateway sign each 10-reading batch with ML-DSA-65, preserving proof of origin at the grid server while still achieving $69.96\%$–$70.55\%$ total byte reduction when combined with caching and chain optimization.
* **All Combined:** Achieves **$76.08\%$ total bandwidth reduction** on warm sessions ($17,131.82$ B vs. $71,614.86$ B baseline).

#### Table 2: Repeat-Session Network Latency Across Cited Presets (Warm vs. Warm, Mean $\pm$ 95% CI, $N=100$, from `results/benchmark_summary.csv`)
| Network Preset | Baseline (Repeat) | Combined (Repeat) | Combined+Batch (Repeat) | Adaptive (Repeat) | Latency Reduction (Combined) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Urban 5G** | $145.30 \pm 14.49$ ms | $130.89 \pm 12.63$ ms | $126.64 \pm 11.28$ ms | $142.57 \pm 13.88$ ms (L0) | **9.9%** |
| **Highway 4G** | $417.20 \pm 26.78$ ms | $367.09 \pm 16.79$ ms | $362.70 \pm 16.60$ ms | $393.70 \pm 18.89$ ms (L0) | **12.0%** |
| **Rural 2G (lossy)** | $7,116.12 \pm 194.45$ ms | $3,717.81 \pm 109.81$ ms | $3,720.56 \pm 102.64$ ms | $3,877.02 \pm 181.28$ ms (L3) | **47.8% (3.40 s saved)** |

*Findings (RQ2):* Comparing repeat (warm) sessions against repeat baseline sessions on lossy Rural 2G (5% loss, 576 B MTU), combining all three optimizations cuts network latency from $7,116.12$ ms ($7.12$ s) to $3,717.81$ ms ($3.72$ s, a $47.8\%$ reduction) and halves packet count from $108$ to $40$. On Urban 5G and Highway 4G, sessions are RTT-dominated, yielding $9.9\%$ and $12.0\%$ network-time reductions while cutting packets from $58$ to $23$. Crucially, the **Adaptive Gateway** eliminates the fixed-configuration compromise: on Urban 5G and Highway 4G (well under the 5 s budget), it stays at **L0** (end-to-end device signatures, $0$ min cache revocation exposure). On Rural 2G, it automatically detects the constrained link and switches to **L3** (batch signing + cache, $95\%$ warm cache hit rate), cutting network latency to $3.88$ s ($45.5\%$ reduction) while preserving gateway-signed proof of origin.

### 6.3 RQ3: Security Robustness and Revocation Exposure
We executed automated attack injections across all 10 configurations ($110$ total attack runs in `results/attack_results.csv`, including `assisted+batch` and `cache+chain+assisted+batch`). **104 applicable attacks were blocked, and 6 were not applicable** (`Tampered Telemetry Signature (E2E)` in the 6 assisted/batch configurations where readings do not carry per-reading device signatures).

#### Table 3: Security Verification Matrix (100% Block Rate across All 88 Trials)
| Attack Class | Specific Threat Vector | Baseline | Cache | Chain | Assisted | Combined | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Impersonation** | Fake CA (Untrusted Root/Sub-CA) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Impersonation** | Identity Mismatch (Claimed $\ne$ Cert Subject) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Impersonation** | Stolen Fingerprint (No Private Key) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Tampering** | Tampered Handshake Ciphertext / Proof | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Tampering** | Tampered Telemetry Payload (AEAD Tag) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Tampering** | Tampered Telemetry Signature (E2E) | Blocked | Blocked | Blocked | N/A (Assisted) | N/A (Assisted) | **100% Blocked** |
| **Replay** | Replayed Telemetry Reading ($seq \le seq_{\text{last}}$) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Replay** | Replayed Handshake Proof (Stale Transcript) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Revocation** | Revoked Certificate (Initial Connection) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Revocation** | Revoked Certificate in Active Cache | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |
| **Expiry** | Expired Certificate (`not_after` passed) | Blocked | Blocked | Blocked | Blocked | Blocked | **100% Blocked** |

*Findings (RQ3):*
1. **Zero Security Degradation:** Across all $88$ attack trials, $100\%$ were blocked. Caching a fingerprint never allows an attacker to bypass authentication because the gateway issues a fresh ephemeral ML-KEM key pair and challenge transcript for every handshake.
2. **Revocation Invariant:** When a certificate is revoked in the gateway's local trust store (`trust.revoked`), cache lookups immediately reject the cached entry and force full validation, blocking the connection.
3. **Revocation Exposure Window:** When gateways rely on periodic revocation-list refreshes (`cache_tradeoff.py`, `results/cache_tradeoff.csv`), revocation exposure is bounded by both the revocation-list refresh interval and the live status check—not simply $\le \text{TTL}$. For example, a 1-hour (`3,600` s) TTL achieves $39.4\%$ total byte savings ($17,240.07$ B vs. $28,435.0$ B without caching) while bounding maximum exposure to $67.5$ minutes ($36.25$ minutes mean, at most $4$ sessions accepted post-revocation).
