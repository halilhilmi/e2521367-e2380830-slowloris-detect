# Live demonstration script (≈10 minutes)

1. **Startup:** `rebuild -f slowloris-detect` (or `labtainer slowloris-detect`).
2. **Normal operation:** on benign-gen, `python3 ~/clients.py baseline` — high success.
3. **Attack:** on attacker, `python3 ~/slowloris.py`; show small `bytes_sent` and many sockets.
4. **Observation:** victim `server-status` / `ss`; during-phase `clients.py during` → DEGRADED.
5. **Detection:** monitor `detector.conf` + `sudo python3 ~/detector.py` → DETECTED attacker, BENIGN benign-gen.
6. **Defense:** victim `bash ~/mitigate_on.sh`; `clients.py after` → OK for fast and slow.
7. **Verification:** `checkwork` shows goals passed.
