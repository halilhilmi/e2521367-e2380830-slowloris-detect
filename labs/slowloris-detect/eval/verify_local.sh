#!/bin/bash
# Local static verification (runs on any host; does NOT replace Linux rebuild).
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
echo "Lab path: $LAB"

fail=0
need() {
  if [[ ! -f "$1" ]]; then echo "MISSING $1"; fail=1; else echo "OK $1"; fi
}

echo "=== Required files ==="
for f in \
  config/start.config config/parameter.config config/about.txt config/keywords.txt \
  instr_config/goals.config instr_config/results.config \
  attacker/slowloris.py benign-gen/clients.py monitor/detector.py monitor/analyze.py \
  victim/mitigate_on.sh victim/mitigate_off.sh victim/_bin/fixlocal.sh \
  attacker/_system/etc/rc.local benign-gen/_system/etc/rc.local \
  victim/_system/etc/rc.local monitor/_system/etc/rc.local \
  docs/slowloris-detect.pdf docs/read_first.txt docs/instructor-guide.md docs/report.pdf \
  dockerfiles/Dockerfile.slowloris-detect.attacker.student \
  dockerfiles/Dockerfile.slowloris-detect.benign-gen.student \
  dockerfiles/Dockerfile.slowloris-detect.monitor.student \
  dockerfiles/Dockerfile.slowloris-detect.victim.student
 do
  need "$LAB/$f"
done

echo "=== Topology sanity ==="
grep -q 'CLIENT_NET' "$LAB/config/start.config" || { echo "no CLIENT_NET"; fail=1; }
grep -q 'SERVER_NET' "$LAB/config/start.config" || { echo "no SERVER_NET"; fail=1; }
grep -q '172.25.1.1' "$LAB/config/start.config" || { echo "monitor client IP missing"; fail=1; }
grep -q '172.25.2.1' "$LAB/config/start.config" || { echo "monitor server IP missing"; fail=1; }

echo "=== Parameterization tokens ==="
# RHS tokens must exist; must not self-assign the same identifier.
if grep -n 'DRIP_SECONDS = DRIP_SECONDS\|CONC_THRESHOLD = CONC_THRESHOLD\|SLOW_THRESHOLD = SLOW_THRESHOLD' \
    "$LAB"/attacker/slowloris.py "$LAB"/monitor/detector.py 2>/dev/null; then
  echo "self-assign token bug present"; fail=1
else
  echo "OK no self-assign tokens"
fi
grep -q 'NUM_CONNECTIONS' "$LAB/attacker/slowloris.py" || { echo "missing NUM_CONNECTIONS"; fail=1; }
grep -q 'DRIP_INTERVAL' "$LAB/attacker/slowloris.py" || { echo "missing DRIP_INTERVAL"; fail=1; }

echo "=== Assessment fail-closed ==="
grep -q '_benign_labelled' "$LAB/instr_config/goals.config" || { echo "benign label not required"; fail=1; }
grep -q 'and_not _flagged_benign' "$LAB/instr_config/goals.config" || { echo "FP goal missing"; fail=1; }
grep -q 'slowloris.log' "$LAB/instr_config/results.config" || { echo "home-relative attack log missing"; fail=1; }
grep -qv '/var/log' "$LAB/instr_config/results.config" || true
if grep -q '/var/log' "$LAB/instr_config/results.config"; then
  echo "results still reference /var/log"; fail=1
else
  echo "OK home-relative logs"
fi

echo "=== Python AST ==="
python3 - <<PY
import ast, pathlib, sys
lab = pathlib.Path("$LAB")
for p in lab.rglob("*.py"):
    if "extension" in str(p):
        continue
    ast.parse(p.read_text())
    print("AST OK", p.relative_to(lab))
PY

echo "=== Defense tuning ==="
grep -q 'MinRate=1' "$LAB/victim/mitigate_on.sh" || { echo "MinRate not safe for honest-slow"; fail=1; }
grep -q 'connlimit-above 12' "$LAB/victim/mitigate_on.sh" || { echo "connlimit missing"; fail=1; }
if grep -q 'httpserver.sh' "$LAB/victim/_system/sbin/faux_init"; then
  echo "stray httpserver.sh in faux_init"; fail=1
else
  echo "OK faux_init clean"
fi

if [[ "$fail" -ne 0 ]]; then
  echo "LOCAL VERIFY FAILED"
  exit 1
fi
echo "LOCAL VERIFY PASSED"
echo
echo "Linux Labtainers host still required for:"
echo "  cd \$LABTAINER_DIR/scripts/labtainer-student"
echo "  rebuild -f slowloris-detect"
echo "  # then baseline -> attack -> detect -> mitigate -> checkwork"
