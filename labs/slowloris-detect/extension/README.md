# Optional extension: HAProxy edge defense (not required for core grading)

This extension asks where the defense should live — at each Apache backend, or
at an L4 load balancer in front of a small cluster. **Core automated goals do
not depend on these files.** Enable them only after the four-node lab passes
`checkwork`.

## Topology (extension)

```
CLIENT_NET                         BACKEND_NET
attacker ----\                     /---- backend1 (Apache)
              +---- haproxy ------+
benign-gen --/     (L4 TCP)        \---- backend2 (Apache)
                 monitor still observes the client-facing side
```

Because HAProxy runs in TCP mode it does not reassemble HTTP, so incomplete
Slowloris requests pass through and are spread across backends. A real defense
is still required. At the edge, HAProxy stick-tables track concurrent
connections per source IP and reject sources above a cap; a timeout reclaims
idle sockets.

## What to compare (Q6)

1. Backend-only defense (`mitigate_on.sh` on each Apache).
2. Edge-only defense (stick-table + timeout on HAProxy; backends vulnerable).
3. Combined.

Measure: during-phase availability, connections per backend (`server-status`),
and whether a single attacker IP can still exhaust the cluster.

## Files

| File | Purpose |
|------|---------|
| `haproxy.cfg` | L4 frontend with stick-table conn limit (disabled by default comments) |
| `haproxy.cfg.defend` | Same with edge defense enabled |
| `start.config.extension` | Example container/network layout |
| `run_compare.sh` | Helper notes for collecting comparison metrics |

Wire these into the main `start.config` only after rebuilding and verifying the
core lab on a Linux Labtainers host. Prefer keeping graded goals on the core
path so a proxy misconfiguration cannot zero the assessment.
