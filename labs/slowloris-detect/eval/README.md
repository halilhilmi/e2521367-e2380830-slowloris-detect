# Evaluation sweep (authors)

This directory holds the intensity-sweep helper and a small CSV of measured
results used in the technical report.

## Procedure (on a Linux Labtainers host)

1. `rebuild -f slowloris-detect`
2. For each `(N, drip)` of interest, temporarily set those values in
   `attacker/slowloris.py` (or rely on a seeded instance) and run:
   - baseline / during / after phases with `clients.py`
   - `detector.py` with a correct `detector.conf`
   - `mitigate_on.sh` before the after phase
3. Copy `benign.log`, `detector.log`, and `slowloris.log` into
   `eval/runs/run_N{N}_D{drip}/`
4. `python3 sweep.py --runs ./runs --out results.csv`

Do **not** commit pcaps or multi-megabyte raw logs. The committed
`results.csv` is enough for the report tables and plots.

## Columns

| column | meaning |
|--------|---------|
| n_conn | attacker concurrent incomplete connections |
| drip_sec | seconds between keep-alive header drips |
| phase | baseline / during / after |
| fast_rate / slow_rate | percent successful requests |
| detected_attacker | 1 if detector flagged 172.25.1.20 |
| flagged_benign | 1 if detector flagged 172.25.1.30 (FP) |
| detection_delay_s | seconds from first long-incomplete conn to DETECTED |

The `lowthr` / `highthr` rows document that a threshold at or below the
honest-slow pool produces false positives, and a threshold above the attack
concurrency misses the attacker.
