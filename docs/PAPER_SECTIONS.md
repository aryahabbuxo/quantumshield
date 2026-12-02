# QuantumShield Grid: Research Paper Draft
**Author:** Person D (Security and Experiments Lead)  
**Target Venue:** IEEE Transactions on Smart Grid / ACM TCPS  
**Status:** Phase 3 Draft (D1 numbers corrected from `results/*.csv`; D2 Sections 1–4 drafted; Section 6 will be updated in D3 after A1, A2, B1, C1, and C2 merge).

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
To evaluate realistic deployment conditions, we model three cellular presets defined in `backend/network/presets.py` *(currently modelling assumptions; to be replaced with cited operator figures in Phase 3 B1)*:
* **Urban 5G:** Bandwidth: 100 Mbps; RTT: 20 ms; Packet loss: 0.1%; MTU: 1500 bytes; Jitter: 5 ms.
* **Highway 4G:** Bandwidth: 15 Mbps; RTT: 60 ms; Packet loss: 1.0%; MTU: 1500 bytes; Jitter: 20 ms.
* **Rural 2G (lossy):** Bandwidth: 100 kbps; RTT: 300 ms; Packet loss: 5.0%; MTU: 576 bytes; Jitter: 80 ms.

### 5.3 Metrics and Statistical Rigor
For every configuration, we execute $N = 100$ independent trials covering cold starts (first connection) and warm reconnects (repeat connection), with 5 telemetry readings per session and independent per-trial random seeds. We report sample mean ($\bar{x}$), 95% confidence intervals ($\text{CI}_{95} = \bar{x} \pm 1.96 \cdot s / \sqrt{N}$), and percentage reduction relative to the unoptimized baseline:
$$\Delta \% = \frac{\bar{x}_{\text{baseline}} - \bar{x}_{\text{opt}}}{\bar{x}_{\text{baseline}}} \times 100\%$$

---

## 6. Experimental Results and Discussion

> [!NOTE]
> All numbers below are taken directly from `results/benchmark_summary.csv`, `results/benchmark_runs.csv`, `results/cache_tradeoff.csv`, and `results/attack_results.csv`. They will be regenerated in **D3** once Phase 3 features (A1, A2, B1, C1, C2) are merged.

### 6.1 RQ1: Communication Overhead of Unoptimized PQC
Table 1 presents the empirical overhead imposed by ML-KEM-768 + ML-DSA-65 without optimizations.

#### Table 1: Handshake and Session Overhead (Mean $\pm$ 95% CI, $N=100$, Direct Link)
| Configuration | Connection | Handshake Bytes | Total Session Bytes | Reduction vs Baseline |
| :--- | :--- | :--- | :--- | :--- |
| **Baseline (Unoptimized)** | First (Cold) | $25,059.64 \pm 0.49$ B | $71,614.74 \pm 4.67$ B | 0.00% (Reference) |
| **Baseline (Unoptimized)** | Repeat (Warm) | $25,059.64 \pm 0.49$ B | $71,614.74 \pm 4.67$ B | 0.00% (Reference) |
| **Cache Only** | First (Cold) | $25,059.64 \pm 0.49$ B | $71,614.80 \pm 4.70$ B | 0.00% |
| **Cache Only** | Repeat (Warm) | $14,401.32 \pm 0.25$ B | $55,609.48 \pm 4.46$ B | **22.35%** |
| **Chain Opt Only** | First & Repeat | $19,712.64 \pm 0.49$ B | $60,921.12 \pm 4.71$ B | **14.93%** |
| **Assisted Opt Only** | First & Repeat | $25,059.64 \pm 0.49$ B | $27,790.32 \pm 4.22$ B | **61.19%** |
| **All Combined** | First (Cold) | $19,712.64 \pm 0.49$ B | $22,443.08 \pm 4.23$ B | **68.66%** |
| **All Combined** | Repeat (Warm) | $14,401.32 \pm 0.25$ B | $17,131.76 \pm 3.99$ B | **76.08%** |

*Findings (RQ1):* Baseline PQC imposes $25.06$ KB per handshake. In a 5-reading telemetry session, upstream forwarding of raw certificates and per-reading signatures expands total traffic to $71.61$ KB. Over Rural 2G (lossy) links with 576-byte MTUs, a single baseline session requires an average of $108$ network packets, incurring $7,351.87$ ms ($7.35$ s) of total session latency.

### 6.2 RQ2: Efficacy of Proposed Optimizations (Ablation Analysis)
As shown in Table 1 and `results/ablation_study.png`:
* **Chain Transmission Optimization** removes the intermediate CA certificate from the client uplink, cutting initial handshake size from $25,059.64$ B to $19,712.64$ B ($21.34\%$ handshake reduction) and total session bytes by $14.93\%$.
* **Certificate Caching** replaces the leaf certificate with a 32-byte SHA-256 fingerprint on warm reconnects, cutting handshake size to $14,401.32$ B ($42.53\%$ handshake reduction) and total session bytes by $22.35\%$.
* **Gateway-Assisted Validation** yields the largest single reduction ($61.19\%$), eliminating redundant per-reading ML-DSA signatures on the backhaul link and reducing total session bytes to $27,790.32$ B.
* **All Combined:** Achieves a **$76.08\%$ total bandwidth reduction** on warm sessions ($17,131.76$ B vs. $71,614.74$ B baseline). Over 50 reconnect cycles (`results/cumulative_bytes_timeline.png`), cumulative data transfer drops by **$75.9\%$**.

#### Table 2: Total Session Latency Across Network Presets (Mean $\pm$ 95% CI, $N=100$)
| Network Preset | Baseline Latency (Cold) | Optimized Latency (Warm) | Latency Reduction |
| :--- | :--- | :--- | :--- |
| **Urban 5G** | $185.39 \pm 8.16$ ms | $130.09 \pm 2.10$ ms | **29.8%** |
| **Highway 4G** | $471.68 \pm 22.61$ ms | $399.99 \pm 17.53$ ms | **15.2%** |
| **Rural 2G (lossy)** | $7,351.87 \pm 225.15$ ms | $3,727.92 \pm 109.80$ ms | **49.3% (3.62 seconds saved)** |

*Findings (RQ2):* Bandwidth savings translate directly into latency reductions on lossy, constrained links. Under Rural 2G (5% loss, 576 B MTU), combining all three optimizations reduces mean packet count from $108$ to $40$ packets, cutting total session latency from $7.35$ s to $3.73$ s ($49.3\%$ reduction).

### 6.3 RQ3: Security Robustness and Revocation Exposure
We executed automated attack injections across all 8 configurations ($88$ total attack trials in `results/attack_results.csv`).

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
