## Open this PR (course repo)

Branch is pushed to:
`https://github.com/halilhilmi/e2521367-e2380830-slowloris-detect/tree/project/e2521367-e2380830-slowloris-detect`

Create against **cengwins/Labtainers** (signed in as the fork owner):

https://github.com/cengwins/Labtainers/compare/master...halilhilmi:e2521367-e2380830-slowloris-detect:project/e2521367-e2380830-slowloris-detect?quick_pull=1&title=%5BLAB%5D%20slowloris-detect%3A%20Slowloris%20detection%20laboratory

**Title:** `[LAB] slowloris-detect: Slowloris detection laboratory`

## Summary
- New reusable Labtainers laboratory `slowloris-detect` for application-layer Slowloris DoS, detection, and mitigation.
- Inline dual-homed monitor between CLIENT_NET and SERVER_NET so the custom connection-state detector can observe traffic.
- Custom `slowloris.py`, concurrent fast/honest-slow `clients.py`, `detector.py` with student-written `detector.conf`, and retuned `mod_reqtimeout` + per-IP cap.
- Fail-closed automated assessment, parameterization of attack intensity, student/instructor docs, evaluation CSV, and optional HAProxy extension (ungraded).

## Test plan
- [ ] `bash labs/slowloris-detect/eval/verify_local.sh` passes
- [ ] On a Linux Labtainers host: `rebuild -f slowloris-detect`
- [ ] Baseline / during / after sequence; detector distinguishes attacker vs benign-gen
- [ ] `checkwork` passes with a correct `detector.conf`
- [ ] Too-low threshold fails `low_false_positives`; too-high fails `detector_fires`
- [ ] Second student seed yields a different `NUM_CONNECTIONS`
