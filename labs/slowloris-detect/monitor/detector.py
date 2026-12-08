#!/usr/bin/env python3
"""Connection-state Slowloris detector (custom implementation).

Sniffs HTTP traffic forwarded through this inline monitor toward the victim
and keeps, per source IP, how many connections are open and how long each has
sat in the header-reading phase without completing (no blank line / CRLFCRLF).

A source is labelled DETECTED only when many connections stay incomplete longer
than slow_seconds. A busy source whose requests complete is labelled BENIGN.
That combination is what separates Slowloris from honest-slow clients.

Thresholds are read from ~/detector.conf (written by the student):
    conc_threshold=<int>
    slow_seconds=<int>

Run as root so the capture works:
    sudo python3 ~/detector.py
"""

from __future__ import print_function

import os
import subprocess
import threading
import time

from scapy.all import IP, Raw, TCP, sniff

VICTIM_IP = "172.25.2.10"
VICTIM_PORT = 80
SERVER_SIDE_IP = "172.25.2.1"
# Absolute paths: when started with sudo, expanduser("~") would be /root.
STUDENT_HOME = "/home/ubuntu"
CONF_PATH = os.path.join(STUDENT_HOME, "detector.conf")
LOG_PATH = os.path.join(STUDENT_HOME, "detector.log")
CHECK_EVERY = 2

# conns[(src_ip, src_port)] = {"start": t, "last": t, "complete": bool, "bytes": n}
conns = {}
flagged = set()
benign_logged = set()
first_slow_seen = {}
lock = threading.Lock()


def log(msg):
    line = "%s DETECTOR %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    with open(LOG_PATH, "a") as fh:
        fh.write(line + "\n")


def load_conf():
    conc = None
    slow = None
    if not os.path.isfile(CONF_PATH):
        raise SystemExit(
            "Missing %s. Create it with lines:\n"
            "  conc_threshold=<N>\n"
            "  slow_seconds=<N>\n"
            "Choose N by measuring attacker vs honest-slow concurrency."
            % CONF_PATH)
    with open(CONF_PATH) as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, val = [x.strip() for x in line.split("=", 1)]
            if key == "conc_threshold":
                conc = int(val)
            elif key == "slow_seconds":
                slow = int(val)
    if conc is None or slow is None:
        raise SystemExit(
            "%s must define both conc_threshold and slow_seconds" % CONF_PATH)
    if conc < 1 or slow < 1:
        raise SystemExit("thresholds must be positive integers")
    return conc, slow


def find_iface_for_ip(ip):
    """Locate the NIC that owns SERVER_SIDE_IP (server-side of the monitor)."""
    try:
        out = subprocess.check_output(
            ["ip", "-o", "-4", "addr", "show"], universal_newlines=True)
    except Exception as exc:
        raise SystemExit("cannot list interfaces: %s" % exc)
    for line in out.splitlines():
        # 2: eth1    inet 172.25.2.1/24 ...
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1]
        addr = parts[3].split("/")[0]
        if addr == ip:
            return iface
    raise SystemExit("no interface owns %s; is routing set up?" % ip)


def on_packet(pkt):
    if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
        return
    ip, tcp = pkt[IP], pkt[TCP]
    # Client -> victim:80 (forwarded through this host).
    if ip.dst != VICTIM_IP or int(tcp.dport) != VICTIM_PORT:
        return
    key = (ip.src, int(tcp.sport))
    now = time.time()
    with lock:
        flags = int(tcp.flags)
        if flags & 0x02:  # SYN
            conns[key] = {"start": now, "last": now, "complete": False, "bytes": 0}
            return
        if flags & 0x01 or flags & 0x04:  # FIN or RST
            conns.pop(key, None)
            return
        entry = conns.setdefault(
            key, {"start": now, "last": now, "complete": False, "bytes": 0})
        entry["last"] = now
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            entry["bytes"] += len(payload)
            # Terminating blank line => request is complete (honest client).
            if b"\r\n\r\n" in payload:
                entry["complete"] = True


def evaluate(conc_threshold, slow_seconds):
    while True:
        time.sleep(CHECK_EVERY)
        now = time.time()
        per_src_slow = {}
        per_src_complete = {}
        with lock:
            for (src_ip, _sport), e in list(conns.items()):
                if e["complete"]:
                    per_src_complete[src_ip] = per_src_complete.get(src_ip, 0) + 1
                    continue
                age = now - e["start"]
                if age < slow_seconds:
                    continue
                per_src_slow[src_ip] = per_src_slow.get(src_ip, 0) + 1
                if src_ip not in first_slow_seen:
                    first_slow_seen[src_ip] = e["start"]

        for src_ip, slow_open in per_src_slow.items():
            if slow_open >= conc_threshold and src_ip not in flagged:
                flagged.add(src_ip)
                delay = now - first_slow_seen.get(src_ip, now)
                log("DETECTED SLOWLORIS src=%s slow_open_conns=%d "
                    "conc_threshold=%d slow_seconds=%ds detection_delay=%.1fs"
                    % (src_ip, slow_open, conc_threshold, slow_seconds, delay))

        # Sources that complete requests and stay under the incomplete threshold
        # are labelled BENIGN so silence cannot pass the false-positive goal.
        for src_ip, completed in per_src_complete.items():
            if src_ip in flagged or src_ip in benign_logged:
                continue
            if completed >= 1 and per_src_slow.get(src_ip, 0) < conc_threshold:
                benign_logged.add(src_ip)
                log("BENIGN src=%s completed_conns=%d slow_open_conns=%d"
                    % (src_ip, completed, per_src_slow.get(src_ip, 0)))


def main():
    conc_threshold, slow_seconds = load_conf()
    iface = find_iface_for_ip(SERVER_SIDE_IP)
    log("start watching victim=%s:%d iface=%s "
        "conc_threshold=%d slow_seconds=%ds"
        % (VICTIM_IP, VICTIM_PORT, iface, conc_threshold, slow_seconds))
    t = threading.Thread(
        target=evaluate, args=(conc_threshold, slow_seconds), daemon=True)
    t.start()
    sniff(iface=iface, filter="tcp port %d" % VICTIM_PORT,
          prn=on_packet, store=False)


if __name__ == "__main__":
    main()
