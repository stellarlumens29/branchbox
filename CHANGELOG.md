# Changelog

## Unreleased

- `branchbox doctor [--json]`: offline judge self-check (python,
  package version, bundled virtax descriptor parse/pool, egress
  fail-closed incl. deny catch-alls v4+v6, attestation tamper
  rejection, eBPF compiler default-deny + IPv6/catch-all refusal,
  dashboard loopback/token defaults) — no network, credentials,
  cluster or server; exit 0 only if every check passes.
- eBPF live claim corrected to the measured record: nested-guest
  veth lane passed twice 27 Dec 2026 (`EBPF-LOAD-RESULT
  passed=true dry_run=false failed=none
  sha256=da02e0e319abaeed cleanup=true`); production-host loading,
  guest/host slots and Postgres fork remain unclaimed/pending.

- Push/PR CI (`.github/workflows/ci.yml`): unit suite on Python
  3.10–3.13 plus sdist/wheel contents check; all actions SHA-pinned,
  read-only permissions, no persisted credentials. (The 0.2.0 notes
  below claimed this workflow before it existed — corrected here.)
- SECURITY.md + CONTRIBUTING.md; dependabot PR limits/groups;
  dashboard: every non-GET/HEAD verb (incl. OPTIONS/TRACE/CONNECT)
  is a clean 405 with CSP, Permissions-Policy and
  Cross-Origin-Resource-Policy on all responses; live workflows
  default to the proven virtax 0.1.21; package metadata URLs and
  classifiers completed; stale test counts and PyPI status in docs
  corrected and test-pinned (508 tests).

## 0.2.0 — audit hardening + competitor-gap features (published 26 Dec 2026)

Security / correctness audit (three passes, every fix test-pinned):

- Round 3 (213 tests): transactional rollback preserves branch
  name/TTL/lineage/metering (a failed step no longer makes the branch
  immortal or renames it branch-0-0-0...); per-branch networks are
  named in the dashboard and removed on discard/fork-failure/sandbox
  discard instead of leaking; attestation/dashboard survive malformed
  timeline rows and `verify_attestation` never raises; dashboard
  numeric fields cannot inject markup/metrics; non-ASCII
  Authorization is a clean 401 (was a crashed handler), bad
  Last-Event-ID is 400, read-only methods require auth; event-journal
  seqs stay unique under parallel run_all; raw egress allow rules
  without deny catch-alls are rejected as fail-open; CLI state
  validates field types, persists timeline/egress/network, and is
  saved after partial failures; malformed endpoints and int
  exec/file/secret input raise clean errors instead of zero bytes.

- Egress: actions/protocols canonicalised and validated at both the
  Branchbox and wire layers; split catch-all allow unions rejected
  across ports and protocols; IPv4-embedded IPv6 (mapped, NAT64)
  rejected; empty rule lists, missing actions, unknown keys, bool/float/
  string ports rejected instead of silently widening a rule.
- Fork verification: checkpoints write a random owner-only marker
  (planted symlinks refused); forks stream-hash it before `verified`.
  External points are unverified until `adopt_point()`; unverified
  branches cannot be kept/discarded without `force=True`. Async fork
  partial-failure leak fixed.
- Snapshot/diff: stream-hash with dir/depth/count/total bounds, path
  normalisation (no `../` escape), symlinks recorded never followed,
  directories/modes/special files fingerprinted, `unknown` is not
  `identical`, review bounds stored and reused by `keep_approved`.
- Exec: command must be a list of strings; per-run output cap
  (`max_output_bytes`, default 16 MiB) enforced while streaming.
- CLI: atomic owner-only (0600) state files, malformed-state guards,
  marker re-verification before keep/discard, cleanup if state save
  fails after fork.
- Transport: optional RPC `timeout` on connect/sign-in, IPv6 endpoints,
  loud warning when a Bearer proof would go over plaintext to a public
  endpoint.
- Fake control plane fidelity: directories persist and list, point
  contents freeze at capture (later source writes do not leak into
  forks), CLI fake state round-trips dirs and point snapshots.

Features:

- `hold_for_review()` — review a candidate, hibernate it while a human
  decides; `keep_approved()` wakes and re-verifies. `hibernate()` /
  `wake()` / `hibernate_idle()` scale-to-zero; `run`/`snapshot` wake
  transparently.
- `pin_point()` / `unpin_point()` / `fork(..., pin_point=True)` warm
  forks; `fork_branch()` nested attempts with lineage (`Branch.parent`).
- CLI: `review --hold`, `keep-approved`, `hibernate`, `wake`,
  `discard`, `rollback`, `branch --pin`; demo now ends in the review
  gate. New `examples/agent_attempts.py` (fake by default, `--real`).
- `py.typed`; package metadata. (CI unit workflow landed later — see Unreleased.)
- Docs: `docs/POSITIONING.md` (field map + named gaps), API/testing
  counts and surface updated (test count at that point; current count in README).

## 0.1.0

Initial entry: Python SDK (177/177 methods sync+async), Branchbox
forkable sandboxes, egress presets, diff/meter/keep/rollback, CLI,
prompt-injection harness, real-cluster proof on virtax 0.1.19–0.1.21.
