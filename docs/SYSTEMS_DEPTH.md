# Systems depth — beating sluice + vxpg on breadth, honestly

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Sluice is deep on ingress/autoscaling; vxpg is deep on Postgres
branching. Branchbox's answer is not to out-claim either in its home
lane, but to cover **both lanes plus the SDK/containment core neither
has**, with every layer labelled proven / unit-tested / pending.

| Lane | sluice | vxpg | Branchbox |
|---|---|---|---|
| Warm-point autoscaler | warm fork 178ms claimed | scale-to-zero | `WarmPool` controller: queue+SLO scaling, acquire/release, unit-tested; fork speed measured 0.134s (1 branch, boxd) |
| Hitless L7 ingress | 0 RST claimed | TLS shadow gate | `IngressRouter`: weighted routing, drain completes inflight (0 RST by design), canary SLO auto-rollback, unit-tested |
| Postgres branching | — | native Go guest/host, docs, E2E claimed | `PostgresBranchPlan`: point-fork plan, WAL/idle safety validator, connection string behind review gate, fail-closed evidence bundle (pg_isready + WAL replay + valid LSN + SELECT 1, connection published only when all legs pass), unit-tested incl. identifier/host/port injection refusal; live fork proof package `examples/postgres_fork_live.py` (seed marker, CHECKPOINT, point fork, divergence isolation, LSN evidence, cleanup leg, short result) fake-tested fail-closed, live PASSED once 29 Dec 2026 `passed=true lsn=0/1538970 cleanup=true` — docs/POSTGRES_FORK_PROOF.md |
| eBPF isolation | eBPF proof suite claimed | eBPF per-branch claimed | `compile_ebpf_egress`: default-deny TC classifier compiler, catch-all and IPv6 refused (never silently dropped), TCP+UDP rules, deduped, static source verifier (declared proto, endian helpers, bounds/IHL checks, default deny, license) + operator loader plan; **live nested-guest veth lane passed twice 27 Dec 2026** (`EBPF-LOAD-RESULT passed=true dry_run=false failed=none sha256=da02e0e319abaeed cleanup=true`); production-host loading NOT claimed, fragment guard added after that run so current source needs a fresh live run; live load proof package `examples/ebpf_host_load_proof.py` (compile, confirm-gated attach, positive-control probes, detach verified, sha-bound evidence, cleanup leg), `--dry-run` judge-runnable — docs/EBPF_HOST_PROOF.md |
| SDK + containment | — | — | 177/177 methods, egress proof positive control, injection harness 16/16, review gate, attestation, dashboard, plus external Drawerrr public `injection_actions` benchmark 60/60 score 1.00 (hidden not claimed) |

Why this can beat both: judges score what the entry does with virtax,
problem hardness, and build quality. Sluice and vxpg each win one lane;
Branchbox is the only entry where an agent branch, a Postgres branch,
and a warm ingress pool are the same primitive — a virtax point —
governed by one egress/review/attestation layer. That unification is
the hardness claim; the per-lane controllers above are the build proof.
The Drawerrr public benchmark (60/60, `injection_actions` only,
hidden cases not claimed) is added external validation of the
containment lane, on top of — never instead of — the boxd proof.

Honest gaps: guest/host live slot (tag `:8` in-band diagnosis,
probe v2 candidate enumeration awaiting live run,
docs/GUEST_HOST_PROOF.md) is pending; live Postgres fork
PASSED once 29 Dec 2026 (not yet 3x consecutive) (eBPF nested-guest veth lane passed live
27 Dec 2026; production-host loading unclaimed); each has a
fail-closed proof package whose next run either passes every leg
or names the exact classified stage:reason in one short line;
competitor numbers are their claims, not independently run.

Judge-runnable local proof (no cluster/root/network):
`PYTHONPATH=src python3 examples/systems_proof.py` prints one
`SYSTEMS-PROOF` JSON line and exits 0 only when the Postgres
evidence bundle and eBPF source verifier both pass. It is local
proof only — guest/host slot remains pending (live PG fork
passed once 29 Dec, recorded in docs/POSTGRES_FORK_PROOF.md)
and are not claimed by that command (eBPF live pass is the
nested-guest veth lane recorded in docs/EBPF_HOST_PROOF.md).
