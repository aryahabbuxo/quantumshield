"""
run_validation.py — runs the whole netem validation from the host (owner: B, task B3).

    python -m backend.network.validate.capture_traces      # once; needs liboqs (or run it in the dashboard container)
    python -m backend.network.validate.run_validation      # needs Docker; about 15-45 minutes
    python -m backend.network.validate.run_validation --dry-run     # only prints what it would do
    python -m backend.network.validate.run_validation --runs 20 --presets rural_2g   # quick check

Per network: apply the preset with tc netem inside BOTH containers (docker-compose.netem.yml), replay each
recorded handshake over real TCP, then remove netem. At the end it calls compare.py.
"""
import argparse
import subprocess
import sys

from backend.network.presets import PRESETS
from backend.network.validate.compare import compare, write
from backend.network.validate.netem import netem_commands, reset_commands

COMPOSE = ["docker", "compose", "-f", "docker-compose.netem.yml"]
TRACES = ["baseline_first", "combined_first", "combined_repeat"]
DEFAULT_RUNS = {"urban_5g": 100, "highway_4g": 100, "rural_2g": 50}     # 2G runs take seconds each


def sh(cmd, dry, check=True):
    print("$ " + " ".join(cmd), flush=True)
    if not dry:
        subprocess.run(cmd, check=check)


def in_container(service, shell_cmd, dry):
    sh(COMPOSE + ["exec", "-T", service, "sh", "-c", shell_cmd], dry)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--presets", nargs="+", default=list(PRESETS), choices=list(PRESETS))
    ap.add_argument("--runs", type=int, default=None, help="runs per network and handshake (default 100/100/50)")
    ap.add_argument("--traces", nargs="+", default=TRACES)
    ap.add_argument("--no-calibration", action="store_true")
    ap.add_argument("--keep-up", action="store_true", help="leave the containers running afterwards")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)

    sh(COMPOSE + ["up", "-d", "--build"], a.dry_run)

    def run(label, trace, runs):
        out = f"/results/netem/measured_{label}_{trace}.csv"
        in_container("client", f"python /app/peer.py client --server server --trace {trace} "
                               f"--runs {runs} --label {label} --out {out}", a.dry_run)

    if not a.no_calibration:                      # no netem: how fast is the plain container network?
        for t in a.traces:
            run("none", t, 30)
    for key in a.presets:
        for service in ("server", "client"):
            for c in netem_commands(PRESETS[key]):
                in_container(service, c, a.dry_run)
        for t in a.traces:
            run(key, t, a.runs or DEFAULT_RUNS[key])
        for service in ("server", "client"):
            for c in reset_commands():
                in_container(service, c, a.dry_run)
    if not a.keep_up:
        sh(COMPOSE + ["down"], a.dry_run)
    if a.dry_run:
        return 0
    rows = compare()
    print(write(rows) if rows else "no measurements found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
