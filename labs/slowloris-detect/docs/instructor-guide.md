# Instructor / Solution Guide — slowloris-detect

## 1. Architecture

Four containers, two Docker networks:

| Host | Addresses | Role |
|------|-----------|------|
| monitor | 172.25.1.1 (CLIENT_NET), 172.25.2.1 (SERVER_NET) | Inline router + detector |
| victim | 172.25.2.10 | Apache prefork, MaxRequestWorkers=20 |
| attacker | 172.25.1.20 | Custom `slowloris.py` |
| benign-gen | 172.25.1.30 | Concurrent fast + honest-slow clients |

Clients route `172.25.2.0/24` via the monitor; the victim routes
`172.25.1.0/24` via the monitor. IP forwarding is enabled on the monitor so
`detector.py` can sniff the server-side NIC that carries victim traffic. A
single flat LAN is insufficient on a Docker bridge because the monitor would
not see attacker↔victim frames.

## 2. Threat model

- **Protected system:** HTTP availability of the prefork victim.
- **Attacker:** one on-path client; can open many connections and control
  request completeness/timing; no spoofing, no root on victim.
- **Objective:** exhaust workers so legitimate requests fail, at low bandwidth.
- **Defender visibility:** connection concurrency, header-phase duration,
  completion (presence of `CRLFCRLF`). Not intent.
- **Violated property:** availability.

## 3. Expected attack behavior

`slowloris.py` opens `NUM_CONNECTIONS` (parameterized, typically 30–90)
incomplete HTTP requests and drips a header line every `DRIP_INTERVAL`
seconds (10–20). Bytes sent stay small; `ss` / `server-status` show workers
parked. During the attack, `clients.py during` should report
`verdict=DEGRADED` (overall success &lt; 60%).

## 4. Reference solution

### 4.1 Measure concurrency

While the attack and benign generator run:

- Attacker holds roughly `N` incomplete sockets (from the start log).
- Honest-slow uses about 8 concurrent workers (`SLOW_WORKERS` in `clients.py`).

### 4.2 `~/detector.conf` on monitor

```
conc_threshold=15
slow_seconds=5
```

Any threshold strictly above honest-slow concurrency (~8) and at or below the
attacker's incomplete count works. Example that fails grading:

- `conc_threshold=5` → flags 172.25.1.30 (false positive).
- `conc_threshold=100` → misses 172.25.1.20.

### 4.3 Student command sequence

1. benign-gen: `python3 ~/clients.py baseline`
2. monitor: write `detector.conf`, then `sudo python3 ~/detector.py`
3. attacker: `python3 ~/slowloris.py`
4. benign-gen: `python3 ~/clients.py during`
5. victim: `bash ~/mitigate_on.sh`
6. benign-gen: `python3 ~/clients.py after`
7. `checkwork`

### 4.4 Mitigation (already in `mitigate_on.sh`)

- `RequestReadTimeout header=8-20,MinRate=1` — reaps sockets that never finish
  headers; MinRate is 1 so honest-slow (few bytes / second) survives.
- `connlimit-above 12` — above honest-slow pool, below MaxRequestWorkers and
  the smallest parameterized `N` (30).

## 5. Automated assessment

Artifacts (home-relative paths):

| Result tag | Source |
|------------|--------|
| `_attack_started` | `attacker:slowloris.log` contains `SLOWLORIS start` |
| `_detector_started` | `monitor:detector.log` contains `DETECTOR start` |
| `_detected_attacker` | DETECTED for `172.25.1.20` |
| `_benign_labelled` | BENIGN for `172.25.1.30` |
| `_flagged_benign` | DETECTED for `172.25.1.30` |
| `_during_degraded` | `RESULT phase=during verdict=DEGRADED` |
| `_after_fast_ok` / `_after_slow_ok` | after-phase verdicts |
| `_mitigation_on` | `victim:mitigation.log` |

Goals:

1. `attack_effective` — during degraded
2. `detector_fires` — attacker DETECTED **and** benign BENIGN
3. `low_false_positives` — benign labelled and not DETECTED
4. `mitigation_restores` — after fast OK, after slow OK, mitigation on
5. `custom_code_executed` — start markers

Silence does not pass: without an explicit BENIGN label, goals 2 and 3 fail.

## 6. Expected experimental results

See `eval/results.csv`. Qualitatively:

- Intensity↑ ⇒ during-phase fast/slow success↓.
- Detection delay typically a few seconds after incomplete sockets age past
  `slow_seconds`.
- After mitigation, both populations recover to &gt; ~88% in author runs.
- Low threshold produces FP on benign-gen; high threshold produces FN on
  attacker.

## 7. Known limitations

- Prefork-specific; event/worker MPMs and reverse proxies behave differently.
- One attacker IP; distributed Slowloris is out of scope for the core lab.
- Cleartext HTTP only (no TLS).
- Docker bridge + inline router approximates, but is not, a campus LAN.
- Optional HAProxy extension (see `extension/`) is not required for grading.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| No route to victim | `rc.local` / `fixlocal` route missing | `route add -net 172.25.2.0/24 gw 172.25.1.1` on clients |
| Detector sees nothing | sniffing wrong NIC / not root | run with sudo; iface must own 172.25.2.1 |
| `NUM_CONNECTIONS` NameError | parameterization did not run | rebuild; confirm `parameter.config` |
| `15 = 15` SyntaxError | token equaled variable name | tokens are `NUM_CONNECTIONS` / `DRIP_INTERVAL` only on RHS |
| Apache not listening | prefork/fixlocal failed | check `systemctl status apache2` |
| Honest-slow dies after mitigate | MinRate too high | use shipped `mitigate_on.sh` (MinRate=1) |
| `checkwork` false positive goal fails | threshold ≤ ~8 | raise `conc_threshold` |
| Permission on detector.log | root-owned file | `fixlocal` chowns it; or `sudo chown ubuntu` |

## 9. Parameterization

`parameter.config` randomizes attack `NUM_CONNECTIONS` ∈ [30,90] step 5 and
`DRIP_INTERVAL` ∈ [10,20]. Detector thresholds are **not** baked in; students
must write `detector.conf`.
