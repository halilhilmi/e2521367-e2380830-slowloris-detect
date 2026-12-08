#!/usr/bin/env python3
"""Summarize lab artifacts for the student (and for the report's metrics).

Reads:
  ~/detector.log          (local)
  /home copies are also accepted via optional CLI paths so the author sweep
  can point at collected logs without sharing a filesystem.

Prints success rates, detection delay, and a simple TP/FP/TN/FN table based on
known lab addresses (attacker 172.25.1.20, benign-gen 172.25.1.30).
"""

from __future__ import print_function

import argparse
import os
import re
import sys

ATTACKER = "172.25.1.20"
BENIGN = "172.25.1.30"


def read_lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path) as fh:
        return fh.read().splitlines()


def parse_benign(lines):
    phases = {}
    for line in lines:
        m = re.search(
            r"RESULT phase=(\w+) "
            r"(?:verdict=(\w+)|fast_verdict=(\w+)|slow_verdict=(\w+))",
            line)
        if not m:
            continue
        phase = m.group(1)
        entry = phases.setdefault(phase, {})
        if m.group(2):
            entry["verdict"] = m.group(2)
        if m.group(3):
            entry["fast"] = m.group(3)
        if m.group(4):
            entry["slow"] = m.group(4)
        m2 = re.search(
            r"done phase=%s fast_success_rate=([0-9.]+)%% .* "
            r"slow_success_rate=([0-9.]+)%%" % re.escape(phase),
            line)
        if m2:
            entry["fast_rate"] = float(m2.group(1))
            entry["slow_rate"] = float(m2.group(2))
    # Also catch done lines independently.
    for line in lines:
        m = re.search(
            r"done phase=(\w+) fast_success_rate=([0-9.]+)% .* "
            r"slow_success_rate=([0-9.]+)%",
            line)
        if m:
            entry = phases.setdefault(m.group(1), {})
            entry["fast_rate"] = float(m.group(2))
            entry["slow_rate"] = float(m.group(3))
    return phases


def parse_detector(lines):
    detected = set()
    benign = set()
    delay = None
    for line in lines:
        m = re.search(r"DETECTED SLOWLORIS src=([0-9.]+).*detection_delay=([0-9.]+)s",
                      line)
        if m:
            detected.add(m.group(1))
            if m.group(1) == ATTACKER:
                delay = float(m.group(2))
        m = re.search(r"BENIGN src=([0-9.]+)", line)
        if m:
            benign.add(m.group(1))
    return detected, benign, delay


def main():
    ap = argparse.ArgumentParser(description="Summarize slowloris-detect logs")
    ap.add_argument("--benign", default=os.path.expanduser("~/benign.log"))
    ap.add_argument("--detector", default=os.path.expanduser("~/detector.log"))
    ap.add_argument("--attack", default=os.path.expanduser("~/slowloris.log"))
    args = ap.parse_args()

    # attack log may live on the attacker container; optional here.
    attack_lines = read_lines(args.attack)
    benign_lines = read_lines(args.benign)
    detector_lines = read_lines(args.detector)

    print("=== Attack log (%s) ===" % args.attack)
    if attack_lines:
        for line in attack_lines[:5]:
            print(line)
        if len(attack_lines) > 5:
            print("... (%d more lines)" % (len(attack_lines) - 5))
    else:
        print("(missing -- run on attacker or pass --attack)")

    print("\n=== Availability by phase ===")
    phases = parse_benign(benign_lines)
    if not phases:
        print("(no benign RESULT lines found)")
    for phase in ("baseline", "during", "after"):
        e = phases.get(phase, {})
        print("  %-8s overall=%-8s fast=%-8s slow=%-8s "
              "fast_rate=%s slow_rate=%s"
              % (phase,
                 e.get("verdict", "?"),
                 e.get("fast", "?"),
                 e.get("slow", "?"),
                 e.get("fast_rate", "?"),
                 e.get("slow_rate", "?")))

    print("\n=== Detector decisions ===")
    detected, benign, delay = parse_detector(detector_lines)
    print("  DETECTED sources: %s" % (sorted(detected) or "(none)"))
    print("  BENIGN sources:   %s" % (sorted(benign) or "(none)"))
    print("  detection_delay_s (attacker): %s" % (delay if delay is not None else "?"))

    # Confusion against known lab roles.
    tp = int(ATTACKER in detected)
    fp = int(BENIGN in detected)
    tn = int(BENIGN in benign and BENIGN not in detected)
    fn = int(ATTACKER not in detected)
    print("\n=== Confusion (attacker=%s, benign=%s) ===" % (ATTACKER, BENIGN))
    print("  TP=%d FP=%d TN=%d FN=%d" % (tp, fp, tn, fn))
    prec = (float(tp) / (tp + fp)) if (tp + fp) else 0.0
    rec = (float(tp) / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    print("  Precision=%.2f Recall=%.2f F1=%.2f" % (prec, rec, f1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
