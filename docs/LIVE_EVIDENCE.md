# Live evidence ledger — mechanical score gate

The live score is not prose. `branchbox.live_evidence` parses the
short result lines the live proofs print and awards points only
for what those lines prove:

| leg | points | evidence line |
|---|---|---|
| egress positive control | 20 | `EGRESS-PROOF ... "positive_control": true` |
| eBPF attach live | 15 | `EBPF-LOAD-RESULT passed=true` |
| benchmark measured | 10 | checkpoint/fork numbers |
| guest echo live | 10 (5 serving-only) | `BRANCHBOX-PROOF-RESULT` |
| host probe live | 15 | `host_probe=true` / full pass |
| postgres fork 1x | 15 | `POSTGRES-FORK-RESULT passed=true cleanup=true` |
| postgres fork 3x consecutive | +10 | three such lines in a row |
| cleanup everywhere | 5 | every parsed line `cleanup=true` |

## Current captured evidence (29 Dec 2026)

```
LIVE-EVIDENCE-RESULT score=70 gate_90=false postgres_streak=1 gaps=guest_echo_live,host_probe_live,postgres_fork_3x_consecutive(streak=1)
```

Honest reading: egress, eBPF, benchmark and one Postgres fork
pass are live-proven; guest/host report serving but the
guest_echo/host_probe legs have not passed live, and Postgres
fork has passed once, not three consecutive times. This strict
leg score (70) is deliberately harsher than a category estimate
that also credits breadth; either way it is **below 90 and is
not claimed as 90**.

## Path to >=90 (exact, no inflation)

1. Guest/host client leg exits 0 on boxd (probe v2: every
   own-address candidate x declared+fallback port, strict
   machine-id binding, fallback labelled `host_via=fallback`):
   +5 guest echo completion, +15 host probe.
2. `python3 examples/postgres_fork_repeat.py --runs 3` on the
   same cluster exits 0 with
   `LIVE-REPEAT-RESULT runs=3 passed=3 cleanup=true gate_3x=true`:
   +10.
3. Re-score the captured lines; only then claim >=90.

A single Postgres pass never counts as three, a broken streak
resets the count, and any `cleanup=false` zeroes the cleanup
points and the Postgres points for that run
(`tests/test_live_evidence_gate.py`).
