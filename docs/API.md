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
default_ttl=None)`. `clock` is injectable for TTL tests.

| Method | Behaviour |
|---|---|
| `sandbox(image_ref, *, name, cpus=2, memory=GiB(2), egress="off", allow=None, command, args)` | Fresh OCI sandbox; returns the `Machine`. |
| `checkpoint(machine, *, name="checkpoint")` | Capture a point (waits for ready). |
| `fork(point, count, *, prefix="branch", egress="off", allow=None, ttl=None, egresses=None)` | `count` branches from one point. `egresses` gives a per-branch preset list. Partial failure discards branches already made — a failed fork leaks nothing. Duplicate names get `-2`, `-3` suffixes. |
| `run(branch, command, **exec_kw)` | Exec in one branch; records metering. Raises `BranchExpired` past TTL. |
| `run_all(branches, commands, *, parallel=False, max_workers=None)` | One command per branch, results in branch order. Lengths must match (`strict`). `parallel=True` fans out on threads. |
| `set_egress(branch, egress, *, allow=None)` | Change a live branch's egress preset. |
| `snapshot(branch, root="/workspace", *, max_files=1000, max_file_bytes=1MiB)` | Recursive `FileFingerprint` map (sha256). Oversize files are size-only (`truncated=True`); symlinks recorded, never followed. |
| `diff(left, right, root=..., **snapshot_kw)` | `FsDiff` with `added` / `removed` / `changed` / `unknown` / `unchanged`, `identical`, `summary()`, `to_dict()`. |
| `keep_winner(winner)` | Discard all other branches, clear winner TTL. All discards attempted even if one fails; failures raise together and those branches stay registered for retry. |
| `review(left, right, root='/workspace')` | Diff `right` against reference `left` and bind both filesystems' exact fingerprints (path/type/size/sha256) into a `Review` digest a human can approve. |
| `keep_approved(winner, review, approved_by=...)` | Human gate over `keep_winner`: winner must be the reviewed branch, unchanged since review (digest recomputed — same-path content swaps invalidate approval), approver must be named. |
| `discard(branch)` | Stop + remove machine and boot disk. Idempotent: re-discard returns `False`. |
| `rollback(point, *, name="rollback", egress, allow, ttl, replace=None)` | Fresh branch from the point. With `replace`, the old branch is discarded only after the new one runs — a failed rollback leaves the old branch untouched. |
| `reap_expired(now=None)` | Discard every TTL-expired branch; returns reaped names. |
| `get(name)` | Branch by name; `KeyError` lists known branches. |
| `meter()` / `meter_summary()` | Per-branch local metering: execs, input/output bytes, wall seconds, egress, TTL left, last exit code. **Local bookkeeping, not cluster billing.** |

## Async: `AsyncBranchbox`

Same surface with `await`. Differences worth knowing:

- `fork` creates branch machines concurrently (`asyncio.gather`);
  partial failure discards the branches that did come up.
- `run_all(..., return_exceptions=True)` yields a failed branch's
  exception in place instead of cancelling its peers.
- `diff` snapshots both branches concurrently; `snapshot` reads files
  concurrently after the directory walk.

## Egress presets

`normalize_egress(egress, allow=None) -> (label, wire_value)`:

| Preset | Meaning |
|---|---|
| `"off"` (default) | Nothing leaves the branch. |
| `"open"` | Everything out. |
| `"allowlist"` + `allow=[...]` | Only the listed CIDRs. Entries: `"203.0.113.0/24"` (port 443), `("10.0.0.0/8", [53, (8000, 8100)])`, or `{"to": cidr, "ports": [...], "protocol": "tcp"\|"udp"}`. Deny rules are rejected here — pass raw rules for those. |
| `True` / `False` | Raw bool passthrough (`open` / `off`). |
| raw rule list | Passed through as `custom`. |

Invalid CIDRs, ports outside 1–65535, reversed port ranges, and unknown
protocols raise `ValueError` before anything is created.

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
branchbox keep branch-0 --state s.json
branchbox meter --state s.json
```

`--fake` runs against `virtax.testing.InMemoryControl` and is labelled
on every invocation — it is a test double, not a cluster. Without
`--fake` the CLI talks to a real cluster via `VIRTAX_API` /
`VIRTAX_API_KEY`. State files record which mode made them; mixing modes
is rejected with a clear error.
