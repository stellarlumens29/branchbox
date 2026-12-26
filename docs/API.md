# Branchbox API reference

`branchbox` is the forkable-sandbox layer; `virtax` is the underlying
Python SDK for the virtax control API. This page documents the Branchbox
surface. For the SDK namespaces see `ARCHITECTURE.md` (177/177 methods,
sync + async, mirroring the TypeScript SDK).

## Concepts

- **Sandbox** — a fresh OCI machine on its own network, egress off by
  default.
- **Point** — a virtax snapshot with memory. Checkpointing a running
  sandbox captures disk + RAM at one instant.
- **Branch** — a machine forked from a point: it carries on from the
  checkpoint instant with its own copied boot disk and its own network
  device, so branches diverge without touching each other or the sandbox.
- **Winner** — the branch you keep; keeping it discards every other
  branch and clears its TTL.

## Sync: `Branchbox`

```python
from virtax import connect
from branchbox import Branchbox

box = Branchbox(connect(), default_ttl=3600)   # branches die after 1h
```

Constructor: `Branchbox(client, network=None, clock=time.monotonic,
default_ttl=None, max_output_bytes=16MiB)`. `clock` is injectable for
TTL tests. `connect(timeout=...)` bounds every RPC; a Bearer proof sent
over plaintext to a public endpoint warns loudly (use `https://name`).

| Method | Behaviour |
|---|---|
| `sandbox(image_ref, *, name, cpus=2, memory=GiB(2), egress="off", allow=None, command, args)` | Fresh OCI sandbox; returns the `Machine`. |
| `checkpoint(machine, *, name="checkpoint")` | Write a random owner-only marker, capture a point (waits for ready). Forks are `verified` only when the marker stream-hashes back intact. |
| `adopt_point(point, marker_sha256)` / `marker_sha256(point)` | Register/read a checkpoint marker hash learned out of band so external points can fork verified. Without it, external forks stay unverified (keep/discard need `force`). |
| `pin_point(point, *, on=None)` / `unpin_point(point)` | Pin a point for warm forks without touching the pool. |
| `fork(point, count, *, prefix="branch", egress="off", allow=None, ttl=None, egresses=None, pin_point=False, acknowledge_data_disks=False)` | `count` (1–256) branches from one point. `egresses` gives a per-branch preset list. Partial failure discards branches already made — a failed fork leaks nothing. Duplicate names get `-2`, `-3` suffixes. Points with data disks are refused unless acknowledged (data disks do not fork). |
| `fork_branch(branch, count, **fork_kw)` | Nested fork: checkpoint a branch, fork attempts from it; lineage in `Branch.parent`. Egress defaults to off, never silently inherited. |
| `hibernate(branch)` / `wake(branch)` / `hibernate_idle(idle_seconds)` | Scale branches to zero and back. `run`/`snapshot` wake transparently. |
| `hold_for_review(left, right, root=...)` | Review a candidate, then hibernate it while a human decides; `keep_approved` wakes and re-verifies. |
| `run(branch, command, **exec_kw)` | Exec a list-of-strings command in one branch; records metering; output capped while streaming (`max_output_bytes`). Raises `BranchExpired` past TTL. |
| `run_all(branches, commands, *, parallel=False, max_workers=None)` | One command per branch, results in branch order. Lengths must match (`strict`). `parallel=True` fans out on threads. |
| `set_egress(branch, egress, *, allow=None)` | Change a live branch's egress preset. |
| `snapshot(branch, root="/workspace", *, max_files=1000, max_dirs=1000, max_depth=32, max_total_bytes=256MiB, max_hash_bytes=64MiB)` | Bounded recursive `FileFingerprint` map: files stream-hashed, directories/modes/symlinks fingerprinted (symlinks never followed), special files recorded never read, paths normalised so entries cannot escape the root. Oversize files are size-only (`truncated=True`) and diff as `unknown`, never `identical`. (`max_file_bytes` is accepted for compatibility and ignored.) |
| `diff(left, right, root=..., **snapshot_kw)` | `FsDiff` with `added` / `removed` / `changed` / `unknown` / `unchanged`, `identical`, `summary()`, `to_dict()`. |
| `keep_winner(winner)` | Discard all other branches, clear winner TTL. All discards attempted even if one fails; failures raise together and those branches stay registered for retry. |
| `review(left, right, root='/workspace')` | Diff `right` against reference `left` and bind both filesystems' exact fingerprints (path/type/size/sha256) into a `Review` digest a human can approve. |
| `keep_approved(winner, review, approved_by=...)` | Human gate over `keep_winner`: winner must be the reviewed branch, unchanged since review (digest recomputed — same-path content swaps invalidate approval), approver must be named. |
| `discard(branch, *, force=False)` | Stop + remove machine, boot disk, and the branch's own per-branch network. Idempotent: re-discard returns `False`. Unverified branches need `force=True`. |
| `discard_sandbox(machine)` | Remove a sandbox machine and its per-sandbox network (when this box created one). |
| `rollback(point, *, name="rollback", egress, allow, ttl, replace=None)` | Fresh branch from the point. With `replace`, the old branch is discarded only after the new one runs — a failed rollback leaves the old branch untouched — and the fresh branch keeps the replaced branch's name (when `name` matches), TTL, lineage and metering. |
| `reap_expired(now=None)` | Discard every TTL-expired branch; returns reaped names. |
| `get(name)` | Branch by name; `KeyError` lists known branches. |
| `meter()` / `meter_summary()` | Per-branch local metering: execs, input/output bytes, wall seconds, egress, TTL left, last exit code. **Local bookkeeping, not cluster billing.** |
| `events(since=0, limit=200)` | Bounded event journal (branch registered/discarded/hibernated/woken, egress changed, exec finished). Scalar detail only; commands and exec IO are never journalled. |
| `dashboard_snapshot()` | One JSON-safe dict for the dashboard: metering + timeline + attestation chain status per branch, aggregates by egress/state, journal tail. Malformed timeline rows are coerced, never crash it. |

## Dashboard server: `branchbox.server`

`serve(box, host="127.0.0.1", port=8765, token=None)` — stdlib-only,
read-only. Panels: KPI cards, SVG metrics charts (egress/state,
execs/wall/output per branch), branch table, transactional timeline,
attestation chain status, live SSE event stream. Routes: `/`,
`/api/snapshot`, `/api/branches[/<name>]`, `/api/timeline`,
`/api/attestation/<name>`, `/api/events?since=&limit=`,
`/api/events/stream` (SSE, `Last-Event-ID` resume, `?once=1` drain),
`/metrics` (Prometheus), `/healthz`. Non-loopback bind requires a
bearer token (>=16 chars, header only); Host/Origin checks refuse
DNS-rebinding reads; mutations return 405.

## Async: `AsyncBranchbox`

Same surface with `await`. Differences worth knowing:

- `fork` creates branch machines concurrently (`asyncio.gather`);
  partial failure discards the branches that did come up.
- `run_all(..., return_exceptions=True)` yields a failed branch's
  exception in place instead of cancelling its peers.
- `diff`/`review` snapshot both branches concurrently.

## Egress presets

`normalize_egress(egress, allow=None) -> (label, wire_value)`:

| Preset | Meaning |
|---|---|
| `"off"` (default) | Nothing leaves the branch. |
| `"open"` | Everything out. |
| `"allowlist"` + `allow=[...]` | Only the listed CIDRs. Entries: `"203.0.113.0/24"` (port 443), `("10.0.0.0/8", [53, (8000, 8100)])`, or `{"to": cidr, "ports": [...], "protocol": "tcp"\|"udp"}`. Deny rules are rejected here — pass raw rules for those. |
| `True` / `False` | Raw bool passthrough (`open` / `off`). |
| raw rule list | Canonicalised as `custom`; every rule needs explicit `action`, `to`, and ports. A list carrying `allow` rules must end with deny catch-alls for both families (virtax egress is documented default-allow: traffic no rule matches leaves, so allow rules alone do not close egress — measured on a real cluster); deny-only lists stay legal. |

Invalid CIDRs, ports outside 1–65535, reversed port ranges, unknown
protocols/actions/keys, empty rule lists, and allow unions that cover
every address — split across ranges, ports, or protocols, or via
IPv4-embedded IPv6 (mapped/NAT64) — raise `ValueError` before anything
is created. Open egress must be asked for out loud.

## Errors

- `BranchExpired` (subclass of `TimeoutError`) — `run` on a branch past
  its TTL. `reap_expired()` or `rollback()` from its point.
- `ValueError` — bad fork count, egress list length mismatch, unknown
  preset, snapshot over `max_files`, winner not a live branch.
- `RuntimeError` — `keep_winner` could not discard some branches
  (named in the message; they stay registered).
- SDK failures surface as the six `virtax` failure classes with
  kebab-case codes, same as the TypeScript SDK.

## CLI

```sh
branchbox --fake                 # full demo story on the in-memory fake
branchbox branch --branches 3 --state s.json
branchbox run --state s.json -- python3 -V
branchbox diff branch-0 branch-1 --state s.json
branchbox review branch-0 branch-1 --hold --state s.json   # prints digest, hibernates candidate
branchbox keep-approved branch-1 --left branch-0 --digest <digest> --approved-by stellar --state s.json
branchbox hibernate branch-1 --state s.json   # wake / discard likewise
branchbox rollback --replace branch-1 --state s.json
branchbox keep branch-0 --state s.json
branchbox meter --state s.json
```

`--fake` runs against `virtax.testing.InMemoryControl` and is labelled
on every invocation — it is a test double, not a cluster. Without
`--fake` the CLI talks to a real cluster via `VIRTAX_API` /
`VIRTAX_API_KEY`. State files record which mode made them; mixing modes
is rejected with a clear error. State files are written atomically with
owner-only permissions, and keep/discard re-verify checkpoint markers
instead of trusting the saved `verified` flag.
