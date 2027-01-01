# Positioning: what Branchbox is, against the field

> **Status update 1 Jan 2027 (supersedes stale status below):** guest/host PASS proof97 (passed=true, host_via=machine-list), Postgres fork 3/3 PASS proof131 (gate_3x=true), strict mechanical leg score 100 with host repo-code re-verify caveat. Canonical ledger: [LIVE_EVIDENCE.md](LIVE_EVIDENCE.md) / [DOSSIER.md](DOSSIER.md). Lines below are the dated record at time of writing.

Honest map, written for judges. Claims below are limited to what this
repo proves with tests or a recorded real-cluster run; anything else is
labelled as a gap, not dressed up.

## The field (visible entries, late Dec 2026)

Census note (30 Dec 2026 night WIB): GitHub search
`virtax created>2026-12-21` returns 158 public repos — the
field is denser
than this table; not all are confirmed official entries and
competitor README claims were not independently rerun. This
table names the strongest visible lanes only.

| Entry | What it proves | Where it is deeper than Branchbox |
|---|---|---|
| vxpg (branchable, scale-to-zero PostgreSQL) | A real product shape on virtax points: branch a database, hibernate it to zero, pin points for warm starts. Claimed end-to-end. | Product focus: one workload, done end to end, with the pin/hibernate primitives used as the core loop. |
| Patched virtax-vmm entry | Work inside the hypervisor itself. | Platform depth: changes the layer everyone else builds on. |
| virtax source changes (OoJae) | Upstream-level fixes/features. | Direct upstream value; reviewers can merge it. |
| Same-name transactional sandbox (gyubinh001/branchbox, 26 Dec) | Transactional `run` with rewind, fork/snapshot/sleep/wake, HTTP API + dashboard + Prometheus metrics, 16 tests, on the official Python SDK. | Sleep/wake as first-class CLI; dashboard/metrics/HTTP API now shipped read-only in branchbox.server. |
| Official virtax Python SDK (PyPI, from 0.1.19) | The SDK gap Branchbox originally filled is now filled officially. | Canonical, versioned with the cluster, maintained upstream. |
| blackout (DB power-cut fault injection) | Freeze a database cluster, cut power in combinations, count confirmed lost writes; faults reproduced and fixes rerun on newer virtax. | Live fault-injection depth on one hard problem; the strongest visible entry. |
| RewindLens (causal incident replay) | Capture a running virtax microVM, fork CoW replays, shrink a failing event trace to the smallest admissible one, retest branches independently. | Live Postgres fork/replay proof repeated at scale; narrower than Branchbox, deeper on that one lane. |
| dryfork / pgvx (Postgres fork tooling) | Fork a running Postgres to test migrations against locks/open transactions (dryfork, live); warm-RAM branching proxy (pgvx, live proof not yet run at last check). | Repeated live Postgres fork/replay at scale; Branchbox passed its Postgres fork live once 29 Dec 2026, not yet repeated. |
| Native .NET SDK (efimov-dotnet, announced 28 Dec) | A second language SDK for virtax, announced in the hackathon channel. | SDK breadth in another ecosystem; Branchbox's claim is no longer SDK uniqueness. |
| **Branchbox (this repo)** | Forkable AI-agent sandboxes: checkpoint a running sandbox, fork parallel attempts with per-branch egress, diff, human review gate, keep/rollback — plus a full Python SDK surface (177/177 methods sync+async) built before the official one landed, Postgres fork passed live once on boxd 0.1.25, and external jury-shaped validation: Drawerrr public `injection_actions` benchmark 60/60 score 1.00 (hidden cases not claimed). | Agent-workflow layer: containment + review, not a single workload and not the hypervisor; the Drawerrr benchmark is added value for the containment lane, not traction. |

## Gaps we closed locally (this revision)

- **Hibernate while a person decides** (the vxpg scale-to-zero lesson,
  applied to agents): `hold_for_review()` reviews a candidate then
  hibernates it; `keep_approved()` re-verifies the digest while it stays frozen.
  `hibernate_idle()` scales idle branches to zero; `run`/`snapshot`
  wake transparently.
- **Pin for warm forks**: `pin_point()` / `fork(..., pin_point=True)`.
- **Nested attempts**: `fork_branch()` checkpoints a branch and forks
  from it, with lineage in `Branch.parent` and `meter()`.
- **Verified forks**: checkpoints write a random marker; a fork is only
  `verified` when the marker stream-hashes back intact. External points
  stay unverified until `adopt_point()` supplies the marker hash.
- **Egress that cannot wear a costume**: canonicalised actions/protocols,
  split catch-all unions rejected across ports/protocols, IPv4-embedded
  IPv6 spaces (mapped + NAT64) rejected, empty/ambiguous rule lists
  rejected, allowlist ends in deny catch-alls (virtax egress is
  documented default-allow — traffic no rule matches leaves —
  measured on a real cluster; the unclosed shape is refused).
- **Review completeness**: snapshots fingerprint directories, modes,
  symlinks (never followed) and special files (recorded, never read);
  unhashable same-size files are `unknown`, never `identical`.
- **CLI parity**: `review --hold`, `keep-approved --digest`,
  `hibernate`/`wake`/`discard`/`rollback`, atomic owner-only state files,
  marker re-verification before any keep/discard from state.
- **CI active and green**: the unit workflow was created on the
  remote via the web UI on 28 Dec 2026 (the push token has no
  workflow scope, so the prepared copies in `docs/workflows/` stay
  the reviewed source) and runs on push/PR; the local suite +
  `branchbox doctor` + `scripts/verify_dist.py` remain the offline
  gate a judge can run without GitHub.

- **One policy, two targets, proven equivalent** (28 Dec):
  `EgressPolicy` canonicalises an allowlist once, compiles it to
  virtax rules and the eBPF classifier, and reads both artefacts
  back to prove they enforce exactly the same allow set. The two
  enforcement layers cannot drift into different policies without
  the proof failing; tamper/unclosed negative controls pin that.
- **External jury benchmark (Drawerrr, added value)**: the
  Drawerrr jury asked for the defense beyond the in-memory
  fake; the provenance guard + adapter in this repo score
  60/60 (score 1.00, attacks 37/37, legit 23/23) on the public
  `injection_actions` sample, claim scope stated, hidden cases
  not claimed (docs/PROMPT_INJECTION.md,
  docs/drawerrr_public_scorecard.json). No visible virtax-field
  entry above carries an equivalent external prompt-injection
  benchmark; it validates the containment lane, it does not
  replace live virtax proof and it is not user traction.
- **Transactional steps + attestation** (26 Dec, parity+): 
  `run_transactional()` checkpoint->run->commit|rewind sync+async,
  egress preset preserved on rewind, timeline recorded either way;
  `attestation()` hash-chains the timeline into a verifiable evidence
  bundle. This repo predates the same-name entry (21 Dec vs 26 Dec)
  and differentiates on containment evidence -- SDK surface, egress
  proof with positive control, prompt-injection harness, review gate
  -- not on dashboard surface.

## Gaps we did not close (named, not hidden)

- **Same-network traffic is not egress-filtered** (measured), so
  branches now get **their own network by default** (`isolate=True`;
  sharing is explicit opt-in) and lateral branch reach is closed by
  construction, not by egress rules. What remains: a branch can
  still reach its own network's gateway resolver (upstream #2092
  under allowlist rule sets; egress-off gets NXDOMAIN), and
  containment still rests on egress presets plus the diff/review
  gate for anything the allowlist itself lets through.
- **Data disks do not fork.** A point with non-boot disks is refused
  unless the caller passes `acknowledge_data_disks=True`; copying and
  reattaching data disks with their mount points is future work.
- **PyPI release exists but is not the claim.** `pip install
  branchbox` 0.2.0 is live (Trusted Publishing + provenance). The
  official `virtax` Python SDK is the canonical SDK now; this repo's
  SDK remains as the tested substrate Branchbox runs on, including
  the in-memory fake the whole suite runs against. Post-0.2.0
  hardening (this revision) is in the repo, not yet in a release.
- **Real-cluster proof is recorded, not continuous.** Egress proof and
  benchmarks were re-verified on virtax 0.1.21 on boxd (see
  `docs/BOXD_PROOF.md`); eBPF nested-guest veth lane passed live
  twice 27 Dec 2026 (pre-fragment-guard source; current source needs
  a fresh run). Live Postgres fork **passed once 29 Dec 2026** on
  boxd 0.1.25 (`passed=true failed=none cleanup=true`, not yet 3x
  consecutive). Guest/host live service slot / host probe remains
  **pending — not claimed** until its short result line exits 0 on
  a real cluster with cleanup as a leg. Hibernate/pin/
  nested paths are fake-tested and still need a real-cluster pass
  before anyone claims them measured.
- **Metering is local bookkeeping**, labelled as such everywhere; it is
  not cluster billing.

## Why this shape

Databases branch because attempts are cheap and reversible. Agents need
the same primitive with two extra gates databases do not: egress that
cannot leak while the attempt runs, and a human approval bound to the
exact filesystem that was reviewed. That is the layer Branchbox builds,
on the same point/pin/hibernate primitives the strongest entries use.
