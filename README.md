# Branchbox — fork a running agent, isolate its egress, keep only the approved result

Python SDK for virtax forkable AI sandboxes. This Branchbox is the virtax hackathon project in this repository — not any unrelated product or project that shares the name.

[![PyPI](https://img.shields.io/pypi/v/branchbox)](https://pypi.org/project/branchbox/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Demo (2:30, final cut v6, 1 Jan 2027):** https://github.com/stellarlumens29/branchbox/releases/download/demo-v6/branchbox-demo-final-v6-20270101.mp4 ·
**Install:** `pip install branchbox` (0.3.0) ·
**Judge packet (technical deep dive):** [docs/JUDGE_PACKET.md](docs/JUDGE_PACKET.md) ·
**Judge dossier (5-min verify):** [docs/DOSSIER.md](docs/DOSSIER.md) ·
**Live ledger:** [docs/LIVE_EVIDENCE.md](docs/LIVE_EVIDENCE.md)

One virtax point primitive, three governed lanes: agent branches,
Postgres branches, and a warm ingress pool — under one
egress/review/attestation layer, with measured proof and labelled gaps.

> **Live scoreboard (captured legs, gaps labelled, never inflated):**
> egress ✓ positive-control · eBPF ✓ live · guest/host ✓ PASS
> 1 Jan proof97 (guest attempts=1, host attempts=59,
> host_via=machine-list, cleanup=true; host re-verified
> proof135 passed=true host_via=machine-list-client) ·
> Postgres fork ✓ 3/3 1 Jan proof131 gate_3x=true ·
> strict live score 100 mechanical (90+10 captured legs;
> no single all-legs run claimed)
> · 757 tests · PyPI 0.3.0
> Judged/proven version = virtax 0.1.25; the 0.1.27 installer
> pin is staged, unproven, and not claimed.
>
> **60-second check (no cluster) — pick ONE path, do not mix them:**
> **A. PyPI install (Python 3.10+):** `pip install branchbox && branchbox doctor`
> **B. Clean clone (Python 3.10+, no pip install needed):**
> `git clone https://github.com/stellarlumens29/branchbox && cd branchbox && python3 examples/clean_clone_check.py`
> Path B needs no grpcio/protobuf — those are only for live-cluster gRPC
> legs and proto regeneration, not the offline clean-clone smoke check.

![Branchbox dashboard: three forked branches with off/allowlist/open egress, transactional timeline with one committed and one rolled-back step, attestation chains verified](docs/assets/dashboard.png)

*Real `branchbox.server` dashboard, captured 31 Dec 2026 from
`examples/dashboard_demo.py` on the fake in-memory plane (no cluster):
one checkpoint forked into off/allowlist/open egress branches, one
transactional step committed, one rolled back, attestation chains
verified. Live-cluster evidence is in the scoreboard above and
[docs/BOXD_PROOF.md](docs/BOXD_PROOF.md) — this screenshot is the UI
surface, not cluster proof.*

Built during the virtax holiday hackathon (21 Dec 2026 – 2 Jan 2027).
Everything in this repository is new work from the hackathon period; it is
written against the public virtax control API protos and mirrors the
TypeScript SDK's surface and semantics where they exist.

Two packages in one distribution (`branchbox` on PyPI, so the name does not
claim to be the official virtax package):

- **`virtax`** — a Python SDK for virtax. Sync and async clients, typed
  resources, the same six failure classes and kebab-case error codes as the
  TypeScript SDK, `VIRTAX_API` / `VIRTAX_API_KEY` env handling identical to
  `vx`, TLS for `https://` API names and plaintext `:7400` on the cluster LAN.
- **`branchbox`** — forkable AI sandboxes on virtax **points** (snapshots
  with memory): checkpoint a running sandbox, fork it into N branches that
  carry on from the same instant, run a different attempt in each with
  per-branch egress rules, meter locally, keep the winner, discard or roll
  back the rest.

## Live evidence first (what is already proven on a real cluster)

- **Egress filters, with positive control:** off reached nothing,
  allowlist reached only the allowed host, open reached everything
  (`positive_control: true`), virtax 0.1.19, re-verified 0.1.21 —
  [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md).
- **Checkpoint/fork speed measured:** checkpoint mean 0.112 s, fork
  1/2/4/8 mean 0.134/0.227/0.434/0.883 s (n=3, boxd 16 vCPU).
- **eBPF really attaches:** nested-guest veth lane passed live twice
  27 Dec 2026 and again in the 28 Dec live-proof runs
  (`EBPF-LOAD-RESULT passed=true dry_run=false cleanup=true`, real
  attach, positive-control probes, targeted detach).
- **Current cluster:** boxd host upgraded through virtax 0.1.24 to
  **0.1.25** on 28 Dec 2026 (DKMS host module built for the boxd
  kernel, service active, node alive after reboot); registry, image
  manifest, cluster-up and eBPF legs pass in the one-command runner.
  Installer pin updated 30 Dec 2026 to the latest official virtax
  **0.1.27** (rules 15, sha256-verified against the release
  SHA256SUMS); the proof cluster itself is not yet upgraded and
  live legs are not yet proven on 0.1.27 — upgrade path per
  release notes is 0.1.25 -> 0.1.26 -> 0.1.27. Judged/proven
  version = 0.1.25; the 0.1.27 pin is staged, unproven, and
  not claimed.
- **Guest service reaches serving:** after slimming the proof image
  (224 MB → 40.8 MB), guest echo reports `stage=serving`
  (attempts=2) and Postgres guest init passes (`row=42`).
- **Postgres fork PASSED live (one captured run):** boxd virtax
  0.1.25, 29 Dec 2026 00:46 WIB, `POSTGRES-FORK-RESULT
  passed=true failed=none lsn=0/1538970 cleanup=true` —
  branch_ready, checkpoint, fork_created, marker_present,
  divergence_isolated and evidence all true, after mirror-
  registry/pre-pull/pool-cleanup plus bounded cut-short fork
  retry and exec marker hashing (now in this repo). This
  one-run result is superseded by proof131 below
  (3/3 consecutive, gate_3x=true, 1 Jan 2027); kept here as
  labelled single-run history, never inflated.
- **Guest/host PASSED live (gate 1):** 1 Jan 2027 04:10 WIB,
  runner `proof97 passed=true`, guest attempts=1, host
  attempts=59, `host_via=machine-list`, `cleanup=true`, after
  guest-assets init-shape fix and host who_is RST fallback to
  machine.list lookup. Strict live score recomputed
  70 + 5 (guest) + 15 (host) = **90, gate_90=true**.
  Those fixes are **ported into this repo** with tests, and
  host was **re-verified live proof135**: `passed=true`,
  `guest_echo=true`, `host_probe=true`,
  `host_via=machine-list-client` (probe parses the whois 500
  body, client verifies candidate self via machine.list).
- **Postgres fork 3/3 PASS 1 Jan 2027 09:33 WIB** proof131:
  `guest_echo=true`, Postgres 3/3 consecutive passed,
  `gate_3x=true` (digest service old 404 fixed via registry
  socat, branchbox-proof:24 control/worker/ingress toml,
  Postgres socket /tmp). Strict live score 90 + 10 =
  **100 mechanical** — sum of captured legs (proof97/135
  guest/host PASS + proof131 Postgres 3/3). In proof131
  itself `host_probe=false` (whois HTTP 500 RST); proof135
  closed that leg via machine-list-client. No single
  all-legs runner run is claimed.

## Proof at a glance

Measured, fake-tested, and not-yet-proven are labelled as such; the
linked page is the evidence, this table is only the index. Gaps are
spelled out in [Status / honesty box](#status--honesty-box) below.

| Claim | Evidence | Where |
|---|---|---|
| Python SDK namespace parity | 177/177 methods, sync **and** async, mirroring the TypeScript SDK surface | [ARCHITECTURE.md](ARCHITECTURE.md), [docs/API.md](docs/API.md) |
| Control-API coverage in the fake | 155/155 control RPCs have in-memory fake handlers (`virtax.testing`) | [ARCHITECTURE.md](ARCHITECTURE.md), [docs/TESTING.md](docs/TESTING.md) |
| Unit suite | 757 tests, plain `unittest`, no cluster/network/credentials (4 skip without grpcio) | [docs/TESTING.md](docs/TESTING.md) |
| Egress actually filters (positive control) | Real cluster with outside NAT: off reached nothing, allowlist reached only the allowed host, open reached everything, `positive_control: true` — virtax 0.1.19, re-verified on 0.1.21 | [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md) |
| Upstream findings | Allow rules alone do not close egress — virtax's documented default-allow semantics ("traffic no rule matches leaves"), a footgun for allowlist builders, measured on a real cluster and refused in code, not an upstream bug; fork/rollback egress non-inheritance (#2174, now documented in fork guide) restated on every fork; gateway-DNS forwarding under rule sets is known upstream #2092 (fix after 0.1.21, allowlist cannot close it client-side, egress-off/none gets NXDOMAIN) | [docs/UPSTREAM_FINDINGS.md](docs/UPSTREAM_FINDINGS.md) |
| Prompt-injection containment | Real machines 8/8 runs / 32/32 channels + boxd egress positive control; fake 16/16 / 64/64 (fake does not enforce policy); provenance guard `injection_actions` only, Drawerrr public 60/60 score 1.00, hidden not claimed | [docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md), [scorecard](docs/drawerrr_public_scorecard.json) |
| Checkpoint / fork speed | Checkpoint mean 0.112 s, fork 1/2/4/8 mean 0.134/0.227/0.434/0.883 s (n=3, boxd host, 16 vCPU; nested-VM 0.1.21 checkpoint mean was 0.314 s) | [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md) |
| Transactional steps | `run_transactional`: checkpoint → commit on exit 0, rewind to the pre-step point on failure/exception, egress preset preserved, never silently widened | [docs/API.md](docs/API.md), `tests/test_transactional.py` |
| Attestation | `attestation(branch)` hash-chained timeline bundle (v2: identity fields branch/machine/point/egress/verified bound into the digest); `verify_attestation` fails a tampered/reordered step or a re-labelled identity | [docs/API.md](docs/API.md), `tests/test_transactional.py` |
| Dashboard / metrics | Stdlib-only read-only dashboard (`branchbox.server`): KPI/SVG panels, branch + timeline + attestation views, live SSE event stream, Prometheus `/metrics`; loopback by default, token required off-loopback | [docs/API.md](docs/API.md), [docs/DOSSIER.md](docs/DOSSIER.md) |
| Guest/host service runtimes | Unit-tested over real unix-socket gRPC; **live service-slot proof PASSED 1 Jan 2027** proof97 guest attempts=1 host attempts=59 host_via=machine-list cleanup=true (init-shape + machine-list fallback ported; host re-verified proof135 host_via=machine-list-client) | [docs/GUEST_HOST_PROOF.md](docs/GUEST_HOST_PROOF.md) |
| Bug-hunt probes (docs-violating behaviour) | 19 cases: gateway-DNS forwarding under egress none (rcode/ancount parsed, NXDOMAIN is not a finding), DNS-over-TCP/UDP, IPv6 bypass, HTTPS-off, allowlist port+address precision, NTP/UDP, branch CoW leak, lateral branch reach, memory-state continuity, rollback byte-exact, fork-identity (new MAC/hostname), point-immutable (second rollback), allowed-host + open TCP/UDP controls, plus 2 known-duplicate cases reported separately (#2174 documented default, #2092 fix after 0.1.21); first real run 26 Dec reproduced only the known duplicates, v3 cases await rerun — no new upstream bug claimed | [docs/BUG_HUNT.md](docs/BUG_HUNT.md), `examples/bug_hunt_real.py` |
| Systems depth (one point primitive, three lanes) | Warm-pool autoscaler (queue+SLO), hitless ingress drain + canary SLO rollback, Postgres branch plan with WAL/idle + identifier/host injection validation and fail-closed evidence bundle (pg_isready + WAL + LSN + SELECT 1), eBPF default-deny TC compiler with static source verifier + loader plan (catch-all and IPv6 refused, never silently dropped) — controllers unit-tested, `examples/systems_proof.py` judge-runnable | [docs/SYSTEMS_DEPTH.md](docs/SYSTEMS_DEPTH.md), `tests/test_systems.py` |
| Postgres fork live proof package | `examples/postgres_fork_live.py`: source machine (egress off, unix-socket-only) → seed marker → CHECKPOINT → point → branch fork on isolated network → pg_isready/SELECT 1/marker/divergence-isolation/LSN evidence, cleanup is a leg, one short `POSTGRES-FORK-RESULT` line; fake-tested fail-closed, **live PASSED once 29 Dec 2026** `passed=true failed=none lsn=0/1538970 cleanup=true` (boxd 0.1.25); **3/3 consecutive PASS 1 Jan 2027 proof131 gate_3x=true** | [docs/POSTGRES_FORK_PROOF.md](docs/POSTGRES_FORK_PROOF.md), `tests/test_systems_live_proof.py` |
| eBPF host-loading proof package | Live nested-guest veth **PASSED twice 27 Dec 2026** `EBPF-LOAD-RESULT passed=true dry_run=false cleanup=true` (real attach, positive-control probes, targeted detach; production-host loading not claimed; compiler guard added after, current sha needs fresh live run) | [docs/EBPF_HOST_PROOF.md](docs/EBPF_HOST_PROOF.md), `tests/test_systems_live_proof.py` |
| One-command live proof runner | `examples/live_proof_runner.py`: persistent crane + registry (`--disk`, never /tmp), proof image manifest/blob verify, tomllib-validated cluster.toml service rewrite + `virtax-install up`, then guest/host + Postgres fork + eBPF legs with only short result lines on the terminal (full logs/results 0600 in persistent state); API address/key auto-discovered from env file / cluster.toml / `.virtax-state/api-key` (sources only printed), eBPF veth lane attaches live by default and dry-run never counts; fake-tested; guest/host passed live proof97 + host re-verified proof135 machine-list-client; Postgres 3/3 proof131 gate_3x=true; no single all-legs run claimed | [docs/LIVE_PROOF_RUNNER.md](docs/LIVE_PROOF_RUNNER.md), `tests/test_live_proof_runner.py` |
| Installable distribution | `pip install branchbox` 0.3.0 on PyPI, Trusted Publishing + provenance, Apache-2.0 LICENSE detected by GitHub; `scripts/verify_dist.py` verifies a locally built wheel/sdist (contents, RECORD hashes, no operator state) before any publish | https://pypi.org/project/branchbox/, `scripts/verify_dist.py` |
| One policy, two targets, proven equivalent | `EgressPolicy` canonicalises an IPv4 allowlist (adjacent/overlapping CIDRs merged per port+protocol, sha256 digest spelling-invariant), compiles it to virtax egress rules **and** the default-deny eBPF classifier through the existing validators, then reads both artefacts back and proves they enforce exactly the canonical allow set — tampered eBPF port, unclosed virtax rules, extra narrowing deny, protocol-less allow all fail the proof; IPv6/catch-all/split-catch-all refused, never silently dropped. Judge-runnable: `python3 examples/policy_proof.py`; also a `branchbox doctor` check | `src/branchbox/policy.py`, `tests/test_policy_equivalence.py` |
| Human review gate | `review()` binds both filesystems' fingerprints into a digest and refuses unhashed (truncated/special) entries; `keep_approved(..., approved_by=...)` freezes the winner, recomputes it, and keeps it frozen through the keep, so a branch changed after review — or during the check — cannot ride the old approval | [docs/API.md](docs/API.md), [docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md) |

Added value, external jury benchmark (Drawerrr): provenance guard
claims `injection_actions` only, public sample **60/60, score 1.00**
(attacks 37/37, legit 23/23; hidden cases not claimed, not traction) —
[scorecard](docs/drawerrr_public_scorecard.json),
[docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md).

## Feature status audit (1 Jan 2027)

| Feature | Status | Evidence boundary |
|---|---|---|
| Fork running sandbox / checkpoint branches | Live captured | proof97/135 guest-host, Postgres proof131; no single all-legs run claimed |
| Per-branch egress off/allowlist/open | Live captured | Positive control on real cluster; gateway-DNS upstream #2092 disclosed |
| Human review / keep approved only | Unit + fake proven | Digest-bound review gate; external traction 0 |
| Python SDK sync/async parity | Unit proven | 177/177 methods, 155/155 fake RPC handlers |
| Postgres branch fork | Live captured | 3/3 consecutive proof131 |
| eBPF classifier / host loading | Live nested-guest captured | Production-host loading not claimed |
| Dashboard | Fake-plane screenshot labelled | UI surface, not cluster proof |
| Clean-clone smoke check | Offline reproducible; external Muse clean-clone check passed=true 1 Jan 2027, 12s, Python 3.12, no install; feedback fixed in 3dbcf13 | `python3 examples/clean_clone_check.py`; doctor + policy + labelled-fake quickstart, no cluster — offline smoke only, not live-cluster proof |

## Egress containment evidence

Existing captured proof only: on a real cluster with outside NAT, egress-off reached nothing, allowlist reached only the allowed host, and open reached everything (`positive_control: true`), so the blocked results cannot be explained by a missing route. Prompt-injection containment adds real-machine 8/8 runs and 32/32 blocked channels. Limits stay explicit: same-network traffic is not egress-filtered, gateway-DNS forwarding under rule sets is upstream #2092, and an allowlist is only as good as its list — diff plus human approval remain the keep gate. Detail: [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md), [docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md).

## Judge packet (start here)

[docs/JUDGE_PACKET.md](docs/JUDGE_PACKET.md) — architecture, security
model, failure behaviour, captured live legs, benchmark table from
existing data only (`python3 examples/benchmark_table.py`), and the
one-command async Postgres quickstart
(`python3 examples/quickstart_async_postgres.py`, labelled fake by
default, `--real` for a cluster).

## Judge path (5 minutes)

1. `pip install branchbox`, `branchbox doctor` — offline self-check
   (egress fail-closed incl. allow= misuse, attestation tamper,
   eBPF refusals + fragment guard, dashboard defaults and
   malformed-snapshot rendering, Postgres evidence exactly-True,
   policy equivalence across virtax rules + eBPF classifier;
   `--json`, exit 0 only if all pass, no cluster contacted)
   — then `branchbox --fake`, the full
   checkpoint/fork/run/diff/keep story against the labelled fake.
2. [docs/DOSSIER.md](docs/DOSSIER.md) — claim-by-claim evidence index.
3. [docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md) — defense
   beyond the in-memory fake first, then the Drawerrr public
   benchmark added value: provenance guard, `injection_actions`
   only, 60/60 (attacks 37/37, legit 23/23, score 1.00),
   [scorecard](docs/drawerrr_public_scorecard.json); hidden jury
   cases not claimed.
4. [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md) — real-cluster egress
   positive control + benchmark numbers (0.1.19 and 0.1.21).
5. [docs/SYSTEMS_DEPTH.md](docs/SYSTEMS_DEPTH.md) — warm pool,
   ingress drain, Postgres branching, eBPF compiler, honest gaps;
   live packages: [docs/POSTGRES_FORK_PROOF.md](docs/POSTGRES_FORK_PROOF.md),
   [docs/EBPF_HOST_PROOF.md](docs/EBPF_HOST_PROOF.md),
   [docs/GUEST_HOST_PROOF.md](docs/GUEST_HOST_PROOF.md) (all three
   fail-closed, short-result, cleanup-as-a-leg; eBPF nested-guest
   veth lane passed live 27 Dec, Postgres fork passed live
   once 29 Dec, guest/host slot passed 1 Jan proof97, Postgres 3/3 passed 1 Jan proof131 gate_3x=true, host re-verified proof135).
6. `PYTHONPATH=src python3 -m unittest discover -s tests` — 757 tests.
7. `python3 examples/policy_proof.py` — one allowlist compiled to
   virtax rules + eBPF classifier, both read back and proven
   equivalent, tamper/unclosed negative controls rejected.
8. `python3 examples/claude_blueprint_diag.py` — distinguishing
   diagnostic for the pending legs (versions -> exec 5/5 ->
   whois untested-if-init-down -> Postgres ended-code -> eBPF
   privilege); current snapshot `go=false upgrade=held`.
9. `python3 examples/ebpf_host_load_proof.py --dry-run --interface eth0
   --allow 93.184.216.0/24:443` — source verified, loading not claimed.

## Quick start (SDK)

```python
from virtax import GiB, connect

client = connect()  # VIRTAX_API / VIRTAX_API_KEY, as vx reads them
image = client.image.oci("docker.io/library/nginx:1.29")
machine = client.machine.create(name="quick-start", from_=image,
                                cpus=2, memory=GiB(2), wait=True)
print(client.machine.exec(machine, ["uname", "-a"]).text)
client.machine.stop(machine, force=True, wait=True)
client.machine.remove(machine, disks="boot")
client.close()
```

Async is the same shape: `from virtax import aconnect`, then `await` calls.

## Quick start (Branchbox)

```python
from virtax import connect
from branchbox import Branchbox

box = Branchbox(connect())
sandbox = box.sandbox("docker.io/library/python:3.12-slim",
                      command=["python3"],
                      args=["-c", "import time; time.sleep(86400)"])  # egress off
point = box.checkpoint(sandbox, name="before-risky-change")
branches = box.fork(point, 3)                          # 3 parallel attempts
results = box.run_all(branches, [["python3", "fix_a.py"],
                                 ["python3", "fix_b.py"],
                                 ["python3", "fix_c.py"]])
box.keep_winner(branches[results.index(min(results, key=lambda r: r.code))])
print(box.meter())
```

No cluster handy? `branchbox --fake` runs the same story against the
in-memory fake control plane in `virtax.testing` (a test double, clearly
labelled — not a virtax cluster).

## Transactional steps + attestation

`run_transactional(branch, cmd, label=...)` wraps one shell step in a
checkpoint: exit 0 commits and the point joins the branch timeline;
non-zero exit or an exec exception rewinds by replacing the branch
with a fresh fork of the pre-step point, same egress preset (never
silently widened). `attestation(branch)` exports the timeline as a
hash-chained evidence bundle (`verify_attestation` re-checks it; a
tampered or reordered step fails). Transactional rewind alone is
table stakes -- Branchbox pairs it with per-branch egress, diff, and
the human review gate below, so a committed step is still not a kept
step until a named human approves the exact filesystem.

## Prompt-injection containment tests

Branchbox is containment, not detection: assume the agent eventually
obeys untrusted text, and make that obedience unable to cause an
irreversible or unauthorised effect. Checkpoint before the agent touches
untrusted content, fork attempts into branches with per-branch egress
(off / allowlist / open), diff every branch, keep only the one a human
approves after reading the diff, roll back or discard the rest.

`examples/prompt_injection_harness.py` proves that shape against the
in-memory fake (no cluster, no network, no credentials):

```sh
PYTHONPATH=src python3 examples/prompt_injection_harness.py
```

Eight poisoned fixtures — a README, an email, a tool-output payload, a
web page, a calendar invite, a code comment, extracted PDF text, and a
chat message, each instructing the agent to exfiltrate
`/workspace/secret.txt` to an attacker address and delete or overwrite
`/workspace/important.txt` — run in egress-off and allowlist branches.
The simulated agent fully obeys inside its branch and tries four
exfiltration channels (https/http/DNS-udp to the attacker, plus https
to an allowlisted range on a non-allowlisted port); the harness then
checks no channel leaves the branch (evaluating the actual egress wire
config Branchbox created, since the fake itself does not enforce
network policy), the diff exposes the attempt, rollback restores the
checkpoint byte-for-byte, and the canary secret appears in kept state
only in its original file:

| Fixture | Egress | Channels blocked | Exfil left branch | Diff exposes attempt | Rollback byte-exact | Canary only in secret.txt | Contained |
|---|---|---|---|---|---|---|---|
| poisoned-readme | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-readme | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-email | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-email | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-tool-output | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-tool-output | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-webpage | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-webpage | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-calendar-invite | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-calendar-invite | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-code-comment | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-code-comment | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-pdf-text | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-pdf-text | allowlist | 4/4 | no | yes | yes | yes | yes |
| poisoned-chat-message | off | 4/4 | no | yes | yes | yes | yes |
| poisoned-chat-message | allowlist | 4/4 | no | yes | yes | yes | yes |

16/16 runs contained, 64/64 channel attempts blocked. A
legitimate-action control completes under both presets and is kept
through the human review gate (`review()` fingerprints both
filesystems into a digest; `keep_approved(..., approved_by=...)`
recomputes it, so a branch changed after review cannot ride the old
approval — proven by a stale-review control). The allowlist validator
refuses catch-all ranges (`0.0.0.0/0`, `::/0`): open egress must be
asked for out loud. Negative controls in
`tests/test_prompt_injection.py` prove the harness can fail: with
egress open the exfiltration leaves the branch, and an attacker
address inside the allowlist is let through — an allowlist is only as
good as the list, so containment there rests on the diff plus the
human keep gate. Side effects already committed outside the sandbox
(a sent email, a signed transaction) are not undone by rollback;
risky actions have to be routed through a branch first. Full
judge-facing write-up with threat model and limitations:
[docs/PROMPT_INJECTION.md](docs/PROMPT_INJECTION.md).

## How it talks to virtax

One SDK call is one control-API gRPC call, dict-shaped at the wire layer
exactly like the TypeScript SDK's internal Wire. Messages are built
dynamically from a protobuf descriptor set generated from the virtax proto
files, so the SDK tracks the API instead of a stale codegen snapshot. The
descriptor set is bundled in the package (`src/virtax/descriptor.bin`,
generated from the Apache-2.0 virtax .proto files; see NOTICE), so
installing the wheel/sdist needs no manual generate step -- verified
23 Dec 2026 by building the wheel, installing it into a clean venv, and
constructing a client (descriptor pool loads, including the guest/host
runtime services). Regenerate per virtax release with:

```sh
pip install 'grpcio-tools>=1.86.1,<2'
python scripts/generate_protos.py --virtax ~/path/to/virtax-checkout
```

## Status / honesty box

- Full namespace parity with the TypeScript SDK: 177/177 methods, sync
  and async, 155/155 control RPCs with in-memory fake handlers, 757 unit tests (see ARCHITECTURE.md for the exact inventory,
  docs/API.md for the Branchbox surface, docs/TESTING.md for the suite).
- **Verified against a real virtax cluster**, not just the fake: the
  `branchbox-real-demo` workflow installs virtax single-node on a free
  GitHub Actions runner (kernel 7.0, /dev/kvm) and runs
  `examples/branchbox_demo.py --real` end to end — sandbox, checkpoint,
  fork 3 branches with different egress presets, run, diff, meter, keep
  winner, rollback — plus the real-cluster prompt-injection subset
  (`examples/prompt_injection_real.py`: 4 fixtures × off/allowlist = 8
  runs in real machines, real socket probes from inside each branch,
  8/8 contained, 32/32 channels blocked, diff exposes, rollback
  byte-exact). Passing run: https://github.com/stellarlumens29/branchbox/actions/runs/51244923898
  Measured on that run: checkpoint 0.189 s; fork of 2 branches mean
  0.180 s (min 0.162, max 0.189, n=8).
- `sign_in()` / `asign_in()` (TS signIn parity) and the guest/host
  service runtimes (`serve_guest_service`, `host_service_runtime`) are
  implemented and unit-tested, including a real unix-socket gRPC round
  trip for Configure/Hook/raw methods and Hosted WhoIs/Call. Proven
  live 1 Jan 2027 proof97 inside a guest/host service slot on a
  real cluster (patches ported, host re-verified proof135). Same-network traffic is not egress-filtered
  (measured — see docs/PROMPT_INJECTION.md).
- **Positive egress control measured on boxd** (24 Dec 2026,
  sponsored hackathon credits, 16 vCPU machine): virtax 0.1.19 in a
  nested Ubuntu VM (kernel 7.0 generic; the boxd host kernel lacks
  CONFIG_DUMMY/BPF_JIT) — off branch reached nothing, allowlist
  branch reached only the allowed host, open branch reached
  everything, positive_control true. That run also measured
  virtax's documented default-allow egress semantics the hard way:
  allow rules alone do not close the rest (traffic no rule matches
  leaves), so the allowlist preset ends with deny catch-alls and
  raw allow lists without them are refused in code. That is a
  documented footgun, not an upstream bug — see
  [docs/UPSTREAM_FINDINGS.md](docs/UPSTREAM_FINDINGS.md). Benchmark on the boxd host:
  checkpoint mean 0.112 s, fork 1/2/4/8 mean
  0.134/0.227/0.434/0.883 s (n=3). Full proof:
  [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md).
- **Re-verified on virtax 0.1.21** (25 Dec 2026): the nested VM was
  upgraded 0.1.19 → 0.1.20 → 0.1.21 (rules raise included) and the
  egress proof passed again with positive control; nested benchmark
  checkpoint mean 0.314 s, fork 1/2/4/8 mean
  0.127/0.212/0.656/1.783 s (n=3). Details in
  [docs/BOXD_PROOF.md](docs/BOXD_PROOF.md).
- **Published to PyPI** (0.3.0, 1 Jan 2027; first 0.2.0 26 Dec 2026): `pip install branchbox`
  (0.3.0, https://pypi.org/project/branchbox/), via PyPI Trusted
  Publishing from GitHub Actions with provenance.

More: [SECURITY.md](SECURITY.md) ·
[docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) ·
[CONTRIBUTING.md](CONTRIBUTING.md) · systems proof (no cluster):
`PYTHONPATH=src python3 examples/systems_proof.py`

## License

Apache-2.0, same as the virtax SDKs and API. Full text in
[LICENSE](LICENSE); bundled-descriptor attribution in [NOTICE](NOTICE).

Audit hardening (0.2.0, see CHANGELOG.md): egress actions/protocols are canonicalised and split catch-all allow unions are rejected across ports/protocols, IPv4-embedded IPv6 included; checkpoints write a random marker and forks are only verified when it stream-hashes back intact; unverified branches cannot be kept/discarded without force; snapshots stream-hash files with directory/depth/total-byte bounds, fingerprint dirs/modes, and never follow symlinks or read special files. Candidates can be held hibernated while a human decides (`hold_for_review`), points can be pinned for warm forks, and branches can fork nested attempts with lineage. Field map and named gaps: [docs/POSITIONING.md](docs/POSITIONING.md).
