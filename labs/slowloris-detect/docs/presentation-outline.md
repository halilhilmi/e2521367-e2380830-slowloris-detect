# Presentation outline (short)

1. **Problem** — Slowloris vs volumetric DoS; prefork worker exhaustion.
2. **Topology** — inline monitor between CLIENT_NET and SERVER_NET.
3. **Attack vs honest-slow** — incomplete vs complete-but-slow requests.
4. **Detector rule** — concurrency of aged incomplete connections; BENIGN label.
5. **Defense** — reqtimeout + per-IP cap; honest-slow must survive.
6. **Results** — intensity vs availability; detection delay; FP from bad thresholds.
7. **Contribution** — new Labtainers lab, custom code, automated assessment, reusable docs.
