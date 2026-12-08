#!/usr/bin/env python3
"""Author-only intensity sweep helper (not part of the student path).

Given collected per-run log directories, emit a CSV row with:
  n_conn, drip_sec, phase, fast_rate, slow_rate, detected_attacker,
  flagged_benign, detection_delay_s

Expected layout for each run directory:
  run_N{n}_D{d}/
    benign.log
    detector.log
    slowloris.log   (optional)

Example:
  python3 sweep.py --runs ./runs --out results.csv
"""

from __future__ import print_function

import argparse
import csv
import os
import re
import sys

ATTACKER = "172.25.1.20"
BENIGN = "172.25.1.30"


def parse_rates(path):
    out = {}
    if not os.path.isfile(path):
        return out
    with open(path) as fh:
        for line in fh:
            m = re.search(
                r"done phase=(\w+) fast_success_rate=([0-9.]+)% .* "
                r"slow_success_rate=([0-9.]+)%",
                line)
            if m:
                out[m.group(1)] = (float(m.group(2)), float(m.group(3)))
    return out


def parse_detector(path):
    detected = False
    flagged_benign = False
    delay = ""
    if not os.path.isfile(path):
        return detected, flagged_benign, delay
    with open(path) as fh:
        for line in fh:
            if "DETECTED SLOWLORIS src=%s" % ATTACKER in line:
                detected = True
                m = re.search(r"detection_delay=([0-9.]+)s", line)
                if m:
                    delay = m.group(1)
            if "DETECTED SLOWLORIS src=%s" % BENIGN in line:
                flagged_benign = True
    return detected, flagged_benign, delay


def parse_attack_params(path):
    n_conn = ""
    drip = ""
    if not os.path.isfile(path):
        return n_conn, drip
    with open(path) as fh:
        for line in fh:
            m = re.search(r"connections=(\d+) drip=(\d+)s", line)
            if m:
                return m.group(1), m.group(2)
    return n_conn, drip


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True, help="directory of run_* folders")
    ap.add_argument("--out", default="results.csv")
    args = ap.parse_args()

    rows = []
    for name in sorted(os.listdir(args.runs)):
        rundir = os.path.join(args.runs, name)
        if not os.path.isdir(rundir):
            continue
        n_conn, drip = parse_attack_params(os.path.join(rundir, "slowloris.log"))
        # Fallback: parse from directory name run_N40_D12
        if not n_conn:
            m = re.search(r"N(\d+)_D(\d+)", name)
            if m:
                n_conn, drip = m.group(1), m.group(2)
        rates = parse_rates(os.path.join(rundir, "benign.log"))
        detected, flagged_benign, delay = parse_detector(
            os.path.join(rundir, "detector.log"))
        for phase, (fr, sr) in rates.items():
            rows.append({
                "run": name,
                "n_conn": n_conn,
                "drip_sec": drip,
                "phase": phase,
                "fast_rate": fr,
                "slow_rate": sr,
                "detected_attacker": int(detected),
                "flagged_benign": int(flagged_benign),
                "detection_delay_s": delay,
            })

    fields = ["run", "n_conn", "drip_sec", "phase", "fast_rate", "slow_rate",
              "detected_attacker", "flagged_benign", "detection_delay_s"]
    with open(args.out, "w") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in rows:
            w.writerow(row)
    print("wrote %d rows to %s" % (len(rows), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
