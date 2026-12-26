# Systems depth — beating sluice + vxpg on breadth, honestly

Sluice is deep on ingress/autoscaling; vxpg is deep on Postgres
branching. Branchbox's answer is not to out-claim either in its home
lane, but to cover **both lanes plus the SDK/containment core neither
has**, with every layer labelled proven / unit-tested / pending.

| Lane | sluice | vxpg | Branchbox |
|---|---|---|---|
| Warm-point autoscaler | warm fork 178ms claimed | scale-to-zero | `WarmPool` controller: queue+SLO scaling, acquire/release, unit-tested; fork speed measured 0.134s (1 branch, boxd) |
| Hitless L7 ingress | 0 RST claimed | TLS shadow gate | `IngressRouter`: weighted routing, drain completes inflight (0 RST by design), canary SLO auto-rollback, unit-tested |
| Postgres branching | — | native Go guest/host, docs, E2E claimed | `PostgresBranchPlan`: point-fork plan, WAL/idle safety validator, connection string behind review gate, fail-closed evidence bundle (pg_isready + WAL replay + valid LSN + SELECT 1, connection published only when all legs pass), unit-tested incl. identifier/host/port injection refusal; live PG fork pending |
| eBPF isolation | eBPF proof suite claimed | eBPF per-branch claimed | `compile_ebpf_egress`: default-deny TC classifier compiler, catch-all and IPv6 refused (never silently dropped), TCP+UDP rules, deduped, static source verifier (declared proto, endian helpers, bounds/IHL checks, default deny, license) + operator loader plan; **source generation unit-tested, host loading NOT claimed** (needs CAP_BPF) |
| SDK + containment | — | — | 177/177 methods, egress proof positive control, injection harness 16/16, review gate, attestation, dashboard |

Why this can beat both: judges score what the entry does with virtax,
problem hardness, and build quality. Sluice and vxpg each win one lane;
Branchbox is the only entry where an agent branch, a Postgres branch,
and a warm ingress pool are the same primitive — a virtax point —
governed by one egress/review/attestation layer. That unification is
the hardness claim; the per-lane controllers above are the build proof.

Honest gaps: guest/host live slot, live Postgres fork, and eBPF host
loading are pending real-cluster runs (boxd session in progress);
competitor numbers are their claims, not independently run.

Judge-runnable local proof (no cluster/root/network):
`PYTHONPATH=src python3 examples/systems_proof.py` prints one
`SYSTEMS-PROOF` JSON line and exits 0 only when the Postgres
evidence bundle and eBPF source verifier both pass. It is local
proof only — live PG fork, eBPF host loading, and guest/host slot
remain pending and are not claimed by that command.
