# QuantumShield Grid: interfaces (agree before building)

These contracts let all five of us build in parallel. Change them only after telling the team.

## 1. Crypto API (owner: A), `backend/crypto/`

| Function | Signature | Returns |
|---|---|---|
| `pqc.sig_keygen()` | `(alg="ML-DSA-65")`; `alg="ECDSA-P256"` for the classical suite | `SigKeyPair(alg, public_key, secret_key)` |
| `pqc.sign()` | `(message: bytes, keypair)` | signature `bytes` |
| `pqc.verify()` | `(message, signature, public_key, alg)` | `bool` (False for a key or signature of the wrong family or size) |
| `pqc.kem_keygen()` | `(alg="ML-KEM-768")`; also `"X25519"` and `"X25519+ML-KEM-768"` | `KemKeyPair` |
| `pqc.encapsulate()` | `(public_key, alg="ML-KEM-768")` | `(ciphertext, shared_secret)`; `ValueError` if the key does not match `alg` |
| `pqc.decapsulate()` | `(ciphertext, keypair)` | `shared_secret` (algorithm taken from `keypair.alg`) |
| `symmetric.derive_session_key()` | `(shared_secret, context)` | 32-byte AES key |
| `symmetric.encrypt()` / `decrypt()` | `(key, data, associated_data)` | `bytes` / raises `InvalidTag` |
| `pki.CertificateAuthority` | `create_root(name, days, sig_alg="ML-DSA-65")`, `create_intermediate` (same algorithm as its parent), `issue`, `revoke` | certificates |
| `pki.Certificate` | `to_bytes`, `from_bytes`, `fingerprint` (32 B SHA-256) | |

### 1b. Crypto suites (A1: classical and hybrid baselines), `backend/crypto/suite.py`

A suite names the algorithms for one testbed. It is a crypto setting, so it is NOT part of `OptimizationConfig`.

| Suite | Key exchange (device <-> gateway) | Signatures and certificates |
|---|---|---|
| `classical` | X25519 | ECDSA P-256 |
| `pqc` (default, unchanged behaviour) | ML-KEM-768 | ML-DSA-65 |
| `hybrid` | X25519 + ML-KEM-768 | ML-DSA-65 |

Decisions (agreed in Step 0 of the A1 work instruction; tell the team before changing any of them):

1. **Hybrid combiner.** `shared_secret = X25519_secret || MLKEM_secret`, passed to HKDF (`symmetric.derive_session_key`, unchanged). Public key = `x25519_pk(32) || mlkem_pk(1184)`; ciphertext = `x25519_ephemeral_pk(32) || mlkem_ct(1088)`. The deployed TLS group X25519MLKEM768 concatenates in the opposite order (ML-KEM first); sizes are identical, so this only matters if the paper claims wire-compatibility.
2. **Hybrid signatures stay ML-DSA.** No ECDSA in hybrid.
3. **The gateway <-> grid backhaul key exchange stays ML-KEM in every suite**, so the comparison measures only the device side. Its authentication uses the gateway certificate's own algorithm (ECDSA in classical, ML-DSA otherwise). State this in the paper.
4. **Classical mode uses ECDSA certificates for the whole PKI** (root, intermediate, gateway, device).
5. `Certificate.sig_alg` names the algorithm that SIGNED the certificate. In every suite issuer and subject use the same algorithm, so the field also names the algorithm of the certificate's public key. If suites with mixed algorithms are ever added, the certificate needs a separate key-algorithm field (this changes the wire format and the byte counts).
6. Classical and hybrid key exchange are not post-quantum secure in the same way as `pqc`. `CryptoSuite.post_quantum_kex` / `post_quantum_auth` record this, and the paper must say so next to those rows.
7. Wrong-family inputs never fall back silently: an X25519 key given to the ML-KEM path raises `ValueError`, and `verify()` returns False across families.

Callers that build keys by hand (attacks, tests) must use `testbed.suite.sig` and `testbed.suite.kex`.

## 2. Protocol and gateway (owner: C), `backend/gateway/`

| Use | Call |
|---|---|
| Build a full network | `testbed.build_testbed(config, n_devices, ..., suite="pqc")` returns root, intermediate, gateway, grid, devices, suite |
| Run one device session | `protocol.run_session(client, gateway, grid, readings, connection="first", link=None)` returns `SessionRecord` |
| Optimization switches | `config.OptimizationConfig(cache, chain_opt, gateway_assisted, cache_ttl_s)`; presets in `ALL_CONFIGS` |
| Device side (for B) | `client.DeviceClient`, which B's simulators wrap; they never call crypto directly |

Message types are listed in `messages.py`. Each message is 1 type byte followed by length-prefixed fields, so `len(message)` equals the bytes on the wire.

## 3. Network model (owner: B), `backend/network/`

`EmulatedLink(preset, seed)` implements the same methods as `gateway.link.DirectLink`, so the real
handshake runs over it: `run_session(..., link=EmulatedLink(RURAL_2G, seed=1))`.

```python
up(data) / down(data) / upstream(data) -> data   # raises LinkFailure if a message is lost after all retries
bytes_up, bytes_down, bytes_upstream, messages    # payload counters
network_s, wire_bytes, packets_transmitted, packets_retransmitted
log: list[MessageLog]                             # per message: kind, direction, bytes, packets, resent, ms
```

Presets (one source of truth: `backend/network/presets.py`): `URBAN_5G`, `HIGHWAY_4G`, `RURAL_2G`,
`BACKHAUL_FIBRE`; `get_preset("rural_2g")`. All values are stated assumptions until cited.

## 3b. Devices and fleet (owner: B), `backend/devices/`

| Use | Call |
|---|---|
| Telemetry simulators | `EVCharger`, `SolarInverter`, `Battery` (seeded; each has a Bangalore lat/lon) |
| Fleet with real PQC | `build_fleet(n, config, preset, n_gateways=1, seed=0)` |
| Run it | `await run_fleet(fleet, rounds, readings_per_session, time_scale, on_event)` returns `list[SessionRecord]` |

## 4. Metrics record (C produces, D consumes)

One `SessionRecord.to_dict()` row per session:

`config, device_id, connection, success, reason, cache_hit, bytes_up, bytes_down, bytes_upstream, handshake_bytes, messages, device_ms, gateway_ms, grid_ms, network_ms, network, wire_bytes, packets, retransmissions, total_bytes, latency_ms`

## 5. Live dashboard (owner: E), `backend/api/server.py` + `frontend/index.html`

Run: `python -m uvicorn backend.api.server:app --port 8000`, then open http://localhost:8000

| Endpoint | Purpose |
|---|---|
| `POST /api/start` | `{cache, chain_opt, gateway_assisted, preset, devices, speed}` starts the live fleet |
| `POST /api/stop` | stop |
| `GET /api/attacks`, `POST /api/attack/{i}` | run one of D's attacks against the current configuration |
| `POST /api/gateway/GW_001/fail` / `recover` | failover demo |
| `GET /api/results`, `POST /api/experiments/run` | Experiment Lab: charts and CSV headlines from `results/` |
| `WS /ws` | events: `state`, `session` (record + per-message packet log), `reference`, `attack`, `gateway`, `experiments_done` |
