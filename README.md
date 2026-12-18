# QuantumShield Grid

A simulation testbed that measures how much communication overhead post-quantum cryptography
(ML-KEM-768, ML-DSA-65) adds to clean-energy device networks, and how much of it three gateway
optimizations remove without weakening security, plus a live control-room dashboard.

## Setup (once)

Prerequisites: Python 3.10+, a C compiler, CMake and Git.
On Windows: Visual Studio Build Tools with "Desktop development with C++", and run the first
`import oqs` inside the "x64 Native Tools Command Prompt for VS 2022" (or use WSL2).

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell   (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
python -c "import oqs; print(oqs.oqs_version())"   # first run compiles liboqs (can take 30+ min, once)
python -m pytest -q                                 # all tests must pass
```

## Run with Docker (no Python or compiler setup)

Prerequisite: [Docker Desktop](https://www.docker.com/products/docker-desktop/), running.

```bash
git clone https://github.com/aryahabbuxo/quantumshield.git
cd quantumshield
docker compose up --build
```

- The first build compiles liboqs inside the image, which can take 30+ minutes. It happens once; later starts take seconds.
- When you see `Uvicorn running on http://0.0.0.0:8000`, open **http://localhost:8000**.
- Stop with `Ctrl+C`, or run `docker compose down` from another terminal.
- Benchmark CSVs and charts are written to `./results` on your machine, so they survive restarts.
- Run the tests in the container: `docker compose run --rm dashboard python -m pytest -q`
- Rebuild after code changes with `docker compose up --build`.
- Optional: `docker-compose.netem.yml` is a separate pair of containers used only for the tc netem validation (B3, see `docs/NETEM_VALIDATION.md`). It does not start the dashboard.

### Record the demo video (backup recording)

The Experiment Lab scene shows benchmark charts, and those are not stored in Git, so a fresh clone must generate them once.

1. Start the dashboard and leave it running: `docker compose up --build`
2. In a second terminal, once: `docker compose run --rm dashboard python -m backend.experiments.benchmark` (fills `./results`; takes a while)
3. In a third terminal: `cd demo`, then `npm run setup` (once), then `npm run record`
4. The video is saved in `demo/out/` (a `.webm` file, about 4 minutes). Do not set `HEADED=1` unless you want to watch it; a window smaller than 1440x810 leaves grey areas in the video.

## Run

| Command | What it does |
|---|---|
| `python -m backend.experiments.benchmark` | Full benchmark: 100 trials x 10 configs, 3 networks, 110 attack runs (104 applicable, all blocked; 6 N/A by design); CSVs + charts in `results/` |
| `python scale_test.py` | 1 to 1,000 devices, real handshakes, every network (`--counts 1 10 100` for a quick run) |
| `python cache_tradeoff.py` | Cache lifetime vs revocation exposure |
| `python readings_sweep.py` | Savings vs readings per session |
| `python failover_demo.py` | Primary gateway crash and recovery |
| `python gateway_demo.py` / `python phase1_demo.py` | Quick protocol and crypto walkthroughs |
| `python -m backend.experiments.crypto_baselines` | A1: classical vs post-quantum vs hybrid handshake bytes (`--configs baseline combined --networks direct urban_5g highway_4g rural_2g` for the full table) |
| `python -m backend.experiments.parameter_sweep` | A2: ML-KEM-512/768/1024 and ML-DSA-44/65/87, sizes, times and full-handshake bytes |
| `python -m backend.experiments.x509_sizes` | A3: real DER X.509 chain sizes vs our custom certificate format |
| `python -m uvicorn backend.api.server:app --port 8000` | **Live dashboard** at http://localhost:8000 |

## Structure

| Folder | Owner | Contents |
|---|---|---|
| `backend/crypto/` | A | ML-KEM, ML-DSA, AES-GCM, PKI |
| `backend/devices/` | B | EV charger, solar inverter and battery simulators; fleet of 1-1,000+ devices |
| `backend/network/` | B | Packet-level network model (bandwidth, RTT, loss, MTU, retransmission) and presets |
| `backend/gateway/` | C | Protocol, gateway, cache, trust store, failover cluster, grid server, testbed |
| `backend/attacks/`, `backend/metrics/`, `backend/experiments/` | D | Attacks, metrics, benchmark and charts |
| `backend/api/`, `frontend/` | E | Live dashboard |
| `docs/` | All | `INTERFACES.md` (contracts), `INTEGRATION_NOTES.md`, paper drafts |

## Rules

- One branch per task; open a pull request; one review; tests must pass before merging.
- Every number in the report comes from benchmark CSVs. Nothing is typed by hand.
- Network presets are modelling assumptions until replaced with cited figures.
