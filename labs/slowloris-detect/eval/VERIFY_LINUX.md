# Linux verification checklist (Labtainers VM / Docker host)

This Mac/workspace checkout can edit and statically validate the lab, but
`rebuild` must run on a Linux Labtainers host.

## Steps

1. Sync this branch onto the Labtainers tree used by the course VM.
2. From `scripts/labtainer-student`:
   ```bash
   rebuild -f slowloris-detect
   ```
3. Confirm four terminals and:
   - `ping` / `curl http://172.25.2.10/` from attacker via the monitor
   - `ip_forward=1` on monitor
   - Apache answers on victim
4. Run the student sequence (see instructor-guide.md §4.3).
5. Confirm `checkwork` passes with a sensible `detector.conf` (e.g. 15 / 5).
6. Confirm a too-low threshold fails `low_false_positives`.
7. Confirm a too-high threshold fails `detector_fires`.
8. `stoplab`, grade the zip from the instructor tools.
9. Restart with a different student email/seed and confirm `NUM_CONNECTIONS`
   differs.

## Static pre-check (any host)

```bash
bash labs/slowloris-detect/eval/verify_local.sh
```
