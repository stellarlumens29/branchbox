# Live evidence ledger — mechanical score gate

The live score is not prose. `branchbox.live_evidence` parses the
short result lines the live proofs print and awards points only
for what those lines prove:

| leg | points | evidence line |
|---|---|---|
| egress positive control | 20 | `EGRESS-PROOF ... "positive_control": true` |
| eBPF attach live | 15 | `EBPF-LOAD-RESULT passed=true` |
| benchmark measured | 10 | anchored `BENCHMARK {json}` / `BENCHMARK-RESULT checkpoint_mean_s=.. fork_mean_s=..` |
| guest echo live | 10 (5 serving-only) | `BRANCHBOX-PROOF-RESULT` |
| host probe live | 15 | explicit `host_probe=true` AND `guest_echo=true` (passed=true alone insufficient) |
| postgres fork 1x | 15 | `POSTGRES-FORK-RESULT passed=true cleanup=true` |
| postgres fork 3x consecutive | +10 | three such lines in a row |
| cleanup everywhere | 5 | every parsed line `cleanup=true` |

## Current captured evidence (1 Jan 2027: proof97 guest/host PASS + proof131 Postgres 3/3, strict mechanical 100, host repo-code re-verify caveat — see dated sections below; the 29 Dec score=70 block is superseded history)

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

## 31 Dec 2026 Boxd attempts 4-14 (failed, disclosed)

Run 13:10-17:17 WIB on boxd, virtax 0.1.25 pin held (no staged
upgrade). Guest `~/gate/cluster.toml` `outside="eth0"` was fixed
to `outside="ens3"` (the machine's real external interface;
`docker0` is the docker bridge).

- Attempts 4-6: cluster `toml-invalid` / pool / api-missing —
  cluster did not come up, legs skipped classified.
- Attempt 7: **cluster `up=ok`** (progress: the ens3 fix let the
  cluster converge), then guest-host `timeout-600s`, Postgres
  `timeout-900s`, eBPF `permission-denied`. Cluster-up is not a
  leg pass and awards no points.
- Attempts 8-9: same leg timeouts. A stale `VIRTAX_API` pointing
  at a dead cluster was found and removed from the path.
- Attempt 11: API auto-discovery worked
  (`api=cluster-toml key=virtax-state`), guest_echo
  `virtaxerror-unavailable-unreachable attempts=18`, host_probe
  `bind:permission-denied`, Postgres `runs=3 passed=0`, eBPF
  `permission-denied`.
- Attempt 12: sudo retry, identical classified reasons.
- Attempts 13-14: same classified reasons, no variable left that
  changed the outcome inside this run.

Cleanup verified: both boxd machines STOPPED, 0 running, credit
$22.22 after the run. **No leg passed in attempts 4-14, no pass
claimed, strict score unchanged at 70, `gate_90=false`.** The
classified blockers are guest/host reachability
(unavailable-unreachable / bind permission) and eBPF permission
on the nested guest, not the cluster converge step, which now
reaches `up=ok`.

## 31 Dec 2026 evening: fresh-host verdict, launcher fix, bisect (failed, disclosed)

Two parallel routes were run after attempts 4-14. No leg passed,
no pass claimed, strict score unchanged at 70, `gate_90=false`.

**Fresh host `stellar-box` — proven not viable on current kernel
(external blocker).** Nested KVM itself works (raw QEMU guest
booted, `Hypervisor detected: KVM`, eth0, 16 vCPU / 32 GiB), and
kvm-group-before-worker, registry push via host IP, and
dummy/geneve/veth/nft drivers all verified. But kernel
`6.18.0-boxd7` ships no `linux-headers-$(uname -r)`, no
`/proc/config.gz`, no `/boot/config-*`, no build tree. DKMS
`virtax-host/0.1.25` was built against the nearest available
header tree with vermagic forced to `6.18.0-boxd7`, yet
`modprobe virtax_host` fails `Exec format error`:
`.gnu.linkonce.this_module section size must match the kernel's
built struct module size` — the boxd7 `struct module` differs
from every header available on the machine and cannot be
reconstructed from inside it. BTF (`/sys/kernel/btf/vmlinux`) is
also absent, which is the classified root of eBPF
`attach:invalid-argument` on this kernel. Opening this route
needs official boxd7 headers+config from boxd, or a host kernel
with matching headers. Machine stopped, credit $21.56 after
this route. This is an external kernel-packaging blocker, not a
Branchbox code failure, and it is disclosed as such — no points
claimed from it.

**`stellar-virtax` — launcher bug found and fixed in our code.**
A minimal `python:3.12-slim` machine reached running and
`exec /bin/true` ok (also two machines + network), proving
KVM/worker/cluster healthy. The proof-image service command
died first `Code(1)` (`dirname` absent in the proof image),
then `Code(2)` (launcher usage exit when argv[1] is not
`guest|host`). Fix landed in commit `04b6bd3`: mode inference
never exits 2 (explicit `guest|host` wins; `--listen`/`host`/
`whois` arg or `branchbox-whois`/`/host/` path infers host;
else default guest; original args preserved; inferred+argc
logged), and `self_dir` via shell `${0%/*}` with no `dirname`
binary. 757 tests.

**After the fix, still not passing (disclosed).** Proof image
`:24` rebuilt; instrumented argv verified correct
(`guest /branchbox-service guest /run/q.sock`), host stage
serving, `ready_timeout=600`, `guest_attempts=60`, guest_echo
still `unreachable` (worker/init does not answer). So the
remaining failure is not the launcher exit and not a short
timeout. Bisect, one variable at a time: **A** python image in
slot shape (own network + 4 GiB) **PASS** — machine shape is
healthy; **B/C/D** proof:24 variants failed **before init** on
registry access to `proof:24`. Current classified blocker is
therefore **registry access / image reference** for the proof
image (stale registry refs `5055` / `10.0.2.15:5000` were seen
refused/timeout in worker journal while layers were kept
locally); registry bind/catalog/image-ref fix is in flight.
Boxd credit about $21.39 at last check. Guest/host and
Postgres 3x remain pending, labelled pending everywhere.

### 31 Dec 22:32 WIB update: bisect A/B/C/D all pass, runner ping is the remaining break

Registry access fixed: ports 5000/5001 listening, `proof:24`
present, 5057 initially not listening; systemd `registry-5057`
socat `10.35.155.53:5057 -> 127.0.0.1:5000` added, catalog
`proof:24` + `postgres:17-alpine` OK, cluster credentials exist
for 5057 (not 5000 — that was why B/C/D failed before init).

Bisect rerun, one variable at a time, all attempt 2:
**A** python slot shape PASS, **B** proof minimal PASS,
**C** proof own-network 4 GiB simple command PASS,
**D** proof own-network 4 GiB service `guest /run/q.sock`
exec PASS. So registry, network, RAM, and entrypoint exec are
all proven healthy in the slot shape.

Full runner `proof60`: registry started, proof-image
manifest-ok, cluster up, host serving — but `guest_echo`
service PING unreachable, `guest_attempts=18`, `cleanup=true`;
Postgres leg not reached. Remaining classified break is
therefore the **runner guest service ping configuration vs the
D proven shape** (service name/command/socket/env/ports/ping
target/timing diff in flight), not registry/network/RAM/
entrypoint. No leg passed in the runner, no points claimed,
strict score unchanged 70, `gate_90=false`. Machines stopped,
0 running, Boxd credit $21.31. No top-up, delete, submit, or
virtax upgrade.

### 1 Jan 2027 04:10 WIB: GATE 1 PASS — guest/host live, strict 90

Runner `proof97 passed=true`: guest attempts=1, host
attempts=59, `host_via=machine-list`, `cleanup=true`.
What changed vs proof60: guest assets fixed to the init shape
the slot expects, and host who_is RST now falls back to a
machine.list lookup (labelled `host_via=machine-list`, never
dressed as the direct path). Strict live score recomputed
70 + 5 (guest_echo) + 15 (host_probe) = **90, gate_90=true**.

Postgres 3x in the same window: **failed, disclosed** —
`source-ready:machine-stopped`, `gate_3x=false`. Postgres
fork remains one captured pass (29 Dec) plus 3x pending;
that leg is +10 to a strict 100.

Ported (host later re-verified proof135): the init-shape fix
(services declared at machine create, no add_service attach),
machine-list fallback (who_is RST -> client.machine.list()
address lookup, error recorded, via=machine-list), and
DEFAULT_TAG 8->24 were local proof-guest patches at capture
time and are now in this repo with tests. Boxd credit $20.59.
No top-up, delete, submit, or virtax upgrade.

### 1 Jan 2027 09:33 WIB: Postgres 3/3 PASS — strict 100 mechanical

Runner `proof131`: `guest_echo=true`, Postgres fork **3/3
consecutive passed**, `gate_3x=true`. What changed: digest
service old 404 fixed via registry socat, branchbox-proof:24
control/worker/ingress toml, Postgres socket /tmp.

Same run, disclosed: `host_probe=false`, whois HTTP 500
RST_STREAM. The full runner did **not** pass all legs in one
run. Strict live score recomputed 90 + 10 (Postgres 3x) =
**100 mechanical** — sum of captured legs (gate1 proof97
guest/host PASS + proof131 Postgres 3/3). No single-run
all-legs pass claimed; host leg closed by proof135 below.


### 1 Jan 2027: HOST PASS proof135 — machine-list-client

Runner `proof135 passed=true`: `guest_echo=true`,
`host_probe=true`, `host_via=machine-list-client`.
Mechanism: probe parses the whois HTTP 500 body (candidate
self + who_is_error RST_STREAM), client verifies candidate
self via machine.list exact address + expected machine id,
labelled machine-list-client, never dressed as who_is.
Ported into repo (`client_fallback_envelope` + probe
HTTPError body parse) with tests. Host re-verify caveat
closed. Strict live score **100 mechanical** captured legs:
proof97/135 guest/host + proof131 Postgres runs=3 passed=3.
No single all-legs runner run claimed.
