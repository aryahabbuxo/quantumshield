# QuantumShield Grid: Literature Review Notes
**Author:** Person D (Security and Experiments Lead)  
**Audience:** Shared with Person A (Crypto Lead) and Person E (Integration & Paper Lead)  
**Target Venue:** IEEE Transactions on Smart Grid / ACM Transactions on Cyber-Physical Systems (Q1)

---

## 1. Post-Quantum Cryptography Standards & Primitives
* **NIST FIPS 203 (ML-KEM):** Standardized in August 2024 based on the Module Learning with Errors (M-LWE) problem [1]. Parameter set ML-KEM-768 provides NIST Security Category 3 (equivalent to AES-192) with a 1,184-byte public key, 1,088-byte ciphertext, and 32-byte shared secret [1]. Compared to classical X25519 (32-byte public key / 32-byte ciphertext [2]), ML-KEM-768 imposes a 37× public-key and 34× ciphertext size overhead per key exchange.
* **NIST FIPS 204 (ML-DSA):** Standardized in August 2024 based on Module Short Integer Solution (M-SIS) and M-LWE [3]. ML-DSA-65 provides Category 3 security with a 1,952-byte public key and 3,309-byte signature [3]. Compared to ECDSA on secp256r1 (64-byte signature, 64-byte uncompressed public key [4]), ML-DSA-65 signatures are over 51× larger.
* **FN-DSA (Falcon):** NTRU-lattice signature scheme selected by NIST for standardization as FIPS 206 [5]. Falcon-512 offers smaller public keys (897 bytes) and signatures (666 bytes) at Category 1, but signing requires constant-time 64-bit IEEE-754 floating-point arithmetic (FFT over NTRU lattices), which is difficult to implement securely and efficiently on constrained embedded microcontrollers lacking hardware floating-point units (FPUs) [5, 6].
* **Smart Grid Urgency (HNDL & Asset Lifespans):** Clean-energy infrastructure assets (EV fast-charging stations, solar inverters, battery storage plants) typically have operational lifespans of 15–25 years [7]. Under "Harvest Now, Decrypt Later" (HNDL) threats highlighted by NIST and CISA, grid telemetry and control traffic recorded today risk retrospective decryption once cryptanalytically relevant quantum computers (CRQCs) emerge [8].

---

## 2. Smart Grid and EV Charging Protocols
* **OCPP 2.0.1 (Open Charge Point Protocol):** Standardized by the Open Charge Alliance (2020), governing communication between Charging Stations (EVSE) and Charging Station Management Systems (CSMS) over WebSockets / TLS [9]. Security Profile 3 mandates mutual TLS (mTLS) device authentication and periodic meter reading transmission [9].
* **ISO 15118-2 & ISO 15118-20 (Plug & Charge):** Standardizes automated EV authentication and billing over PLC and wireless links [10, 11]. It specifies a multi-tier Public Key Infrastructure (PKI):
  - Root Certificate Authority (V2G Root CA)
  - Sub-CA / Intermediate CA (OEM Sub-CA, Mobility Operator Sub-CA)
  - Leaf / Provisioning Certificate on the EV or charger [10, 11].
* **The PQC Scaling Challenge in ISO 15118:** ISO 15118-20 enforces strict certificate size constraints (e.g., 1,600-byte leaf certificate limits in legacy/constrained V2G profiles [11]). In a 2-tier or 3-tier PKI using ML-DSA-65, transmitting a leaf certificate plus 1–2 intermediate CA certificates adds ~10–16 KB of certificate payload (each ML-DSA-65 public key + signature pair alone is 5,261 bytes [3]). Over constrained cellular (e.g., Rural 2G with 576-byte MTU) or PLC links, this induces multi-packet TCP segmentation, packet loss amplification, and elevated handshake latency.

---

## 3. Handshake-Size Reduction Techniques & Related Work
* **RFC 8446 (TLS 1.3 Session Resumption / PSK):** Uses pre-shared keys derived from a previous handshake [12]. While effective for point-to-point resumption, standard TLS session tickets do not natively enforce live asymmetric certificate-revocation checks or multi-tenant edge gateway validation without terminating end-to-end accountability.
* **RFC 8879 (TLS Certificate Compression):** Compresses certificate chains using zlib, Brotli, or Zstandard [13]. However, because lattice-based public keys and signatures (ML-DSA) have near-maximal entropy and resemble pseudorandom data, general-purpose lossless compressors primarily shrink only the X.509 ASN.1 boilerplate/metadata (~1 KB) while leaving the multi-kilobyte PQC key and signature material uncompressed [14]. To address this, the IETF is exploring dictionary-based approaches such as Abridged Certificate Compression (`draft-ietf-tls-cert-abridge`) [14] and Merkle Tree Certificates (`draft-ietf-tls-merkle-tree-certs`).
* **RFC 7924 (TLS Cached Information Extension):** Allows clients to omit certificates or certificate authorities that the server is known to possess by transmitting a cryptographic hash instead [15]. QuantumShield Grid's **Chain Transmission Optimization** and **Certificate Caching** adapt and extend this paradigm specifically for PQC lattice payloads on constrained smart-grid uplinks.
* **RFC 9345 (Delegated Credentials for TLS):** Introduces short-lived delegated credentials signed by long-lived certificates [16]. Similar in spirit to QuantumShield Grid's **Gateway-Assisted Validation**, where the edge gateway acts as an authenticated verifier under an explicit trust model.

---

## 4. Threat Models in Edge-Assisted Smart Grids
* **Dolev-Yao Adversary:** Active network attacker capable of intercepting, dropping, replaying, and modifying packets on the untrusted edge wireless link (Device $\leftrightarrow$ Gateway) [17].
* **Rogue Infrastructure:** Malicious or compromised actors deploying unauthorized charging stations or fake solar inverters using self-signed or rogue CA hierarchies.
* **Stale Cache / Revocation Exposure:** When edge nodes cache validation state to conserve bandwidth, a revocation issued by the Central CA may not immediately invalidate the edge cache until the cache Time-To-Live (TTL) expires or the gateway's revocation list refreshes. We term this the *revocation exposure window* ($\Delta t_{\text{rev}}$).
* **QuantumShield Grid Contribution:** Empirically quantifies this Pareto frontier ($\Delta t_{\text{rev}}$ vs. bandwidth saved) using live ML-DSA status checks (`cache_tradeoff.py`), showing that exposure is bounded by both the revocation-list refresh interval and cache TTL (e.g., a 1-hour TTL achieves 39.4% total byte savings with up to 67.5 minutes of exposure under 15-minute status-check intervals).

---

## References
1. National Institute of Standards and Technology (NIST), *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, FIPS 203, Aug. 2024. https://doi.org/10.6028/NIST.FIPS.203
2. A. Langley, M. Hamburg, and S. Turner, *Elliptic Curves for Security*, IETF RFC 7748, Jan. 2016. https://datatracker.ietf.org/doc/html/rfc7748
3. National Institute of Standards and Technology (NIST), *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, FIPS 204, Aug. 2024. https://doi.org/10.6028/NIST.FIPS.204
4. S. Turner, D. Brown, K. Yiu, R. Housley, and T. Polk, *Elliptic Curve Cryptography Subject Public Key Information*, IETF RFC 5480, Mar. 2009. https://datatracker.ietf.org/doc/html/rfc5480
5. P.-A. Fouque et al., *FALCON: Fast-Fourier Lattice-based Compact Signatures over NTRU*, NIST PQC Round 3 Submission (Draft FIPS 206), 2020. https://falcon-sign.info/
6. T. Pornin, "New Efficient, Constant-Time Implementations of Falcon," *IACR Cryptology ePrint Archive*, 2019/893, 2019. https://eprint.iacr.org/2019/893
7. U.S. Department of Energy (DOE), *Smart Grid System Report*, 2022; and NREL, *Photovoltaic System Lifespan and Degradation*, 2021.
8. CISA, NSA, and NIST, *Quantum-Readiness: Migration to Post-Quantum Cryptography*, Joint Fact Sheet, Aug. 2023. https://www.cisa.gov/quantum
9. Open Charge Alliance (OCA), *OCPP 2.0.1 Specification: Security*, 2020. https://www.openchargealliance.org/
10. International Organization for Standardization, *ISO 15118-2: Road vehicles — Vehicle-to-Grid Communication Interface — Network and application protocol requirements*, 2014.
11. International Organization for Standardization, *ISO 15118-20: Road vehicles — Vehicle-to-Grid Communication Interface — 2nd generation network and application protocol requirements*, 2022.
12. E. Rescorla, *The Transport Layer Security (TLS) Protocol Version 1.3*, IETF RFC 8446, Aug. 2018. https://datatracker.ietf.org/doc/html/rfc8446
13. A. Ghedini and V. Vasiliev, *TLS Certificate Compression*, IETF RFC 8879, Dec. 2020. https://datatracker.ietf.org/doc/html/rfc8879
14. D. Benjamin, *Abridged Certificate Compression for TLS*, IETF Internet-Draft `draft-ietf-tls-cert-abridge`, 2024. https://datatracker.ietf.org/doc/draft-ietf-tls-cert-abridge/
15. S. Santesson and H. Tschofenig, *Transport Layer Security (TLS) Cached Information Extension*, IETF RFC 7924, Jul. 2016. https://datatracker.ietf.org/doc/html/rfc7924
16. R. Barnes, S. Iyengar, N. Sullivan, and E. Rescorla, *Delegated Credentials for (D)TLS*, IETF RFC 9345, Jul. 2023. https://datatracker.ietf.org/doc/html/rfc9345
17. D. Dolev and A. Yao, "On the security of public key protocols," *IEEE Transactions on Information Theory*, vol. 29, no. 2, pp. 198–208, Mar. 1983.
