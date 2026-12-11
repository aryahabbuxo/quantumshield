# Validating the network model against real TCP (task B3)

Goal: show how close `backend/network/model.py` is to a real TCP connection on a link with the same bandwidth,
delay, loss and MTU. Two Docker containers, Linux `tc netem` on both, the REAL handshake bytes sent over real TCP.

## Run it

```bash
# 1. record the real handshake messages (needs liboqs: your machine or the dashboard container)
python -m backend.network.validate.capture_traces
#    or: docker compose exec dashboard python -m backend.network.validate.capture_traces

# 2. run the experiment (needs Docker; roughly 15-45 minutes, Rural 2G is the slow one)
python -m backend.network.validate.run_validation
#    quick check:  --runs 20 --presets rural_2g        preview only:  --dry-run

# 3. the table (also printed at the end of step 2)
python -m backend.network.validate.compare      # -> results/netem_validation.csv and .md
```

## What happens
* `docker-compose.netem.yml` starts `server` and `client` (Python standard library only, plus `tc`).
* For each preset, both containers get `tc qdisc ... netem delay RTT/2 jitter loss rate` and the preset MTU, so the
  round trip sees the full RTT. Commands come from `backend/network/validate/netem.py` and the values from
  `presets.py`, so the emulated link and the model always use the same numbers.
* The client replays three recorded handshakes (baseline first connection, all-optimizations first connection,
  all-optimizations repeat with cache hit) on a fresh TCP connection per run, and measures the time from the first
  byte sent to the last byte received. Compute time is zero on both sides, like the model (the model only models
  the network). The server verifies that it received the exact bytes.
* `compare.py` simulates the same message sizes 5,000 times in the model and reports
  `% difference = (model - real) / real x 100` per network (negative = the model is faster than real TCP).

## Differences you should expect (write them in the paper)
The model leaves out TCP connection setup (the harness reports `tcp_connect_mean_s` separately), slow start and
congestion control (Rural 2G with MTU 576 needs several round trips for a 10 KB message; the model needs none),
delayed ACKs, and loss of ACKs. netem loses packets in both directions and with large jitter can reorder packets;
the model draws loss only for data packets and never reorders. The model adds half-normal jitter (average about
0.4 x jitter per message), netem adds symmetric normal jitter. Expect the model to be faster than real TCP on lossy
links; the size of that gap is the result.

## Things to check before trusting the numbers
* `run_validation.py` first runs a "no netem" calibration (`measured_none_*.csv`): the floor of the harness itself.
* The compose file sets `net.ipv4.tcp_timestamps=0` so segments carry 40 B headers like the model. If your Docker
  refuses the sysctl, delete those two lines and say so in the paper.
* `ethtool -K eth0 tso off gso off gro off` is best effort. If it fails, large packets reach netem and loss
  counts become less accurate.
* This could not be run in the environment where it was written (no Docker or `tc`). The peer, trace capture,
  compare and command generation are tested (`tests/test_netem_validation.py`); the netem run itself is not.
