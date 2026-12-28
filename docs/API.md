# Branchbox API reference

`branchbox` is the forkable-sandbox layer; `virtax` is the underlying
Python SDK for the virtax control API. This page documents the Branchbox
surface. For the SDK namespaces see `ARCHITECTURE.md` (177/177 methods,
sync + async, mirroring the TypeScript SDK).

## Validation semantics (audit round 5)

Flags are strict booleans: `force="false"`, `recursive="false"`,
`wait="false"` and kin raise instead of reading truthy. Lists of
strings are never a bare string (`tags="prod"`, `command="ls -la"`
raise; pass `["prod"]`, `["ls", "-la"]`). Egress allow rules whose
union covers a whole address family — including split catch-alls
and broad IPv4-embedded IPv6 (`::ffff:0:0/96`, `64:ff9b::/96`,
`64:ff9b:1::/48`) — are refused; ask for open egress out loud.
Exec/fs streams that end without an exit status / end marker fail
`cut-short` rather than inventing a result; `fs.read` caps at
`max_bytes=64MiB` by default (use `read_stream` for larger).
Ingress `point(from_=[...])` applies the restriction even without
a target. `connect(transport=...)` refuses endpoint/api_key/
session alongside it instead of silently ignoring them.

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
| `hold_for_review(left, right, root=...)` | Review a candidate, then hibernate it while a human decides; `keep_approved` re-verifies while it stays frozen (explicit `wake` resumes it). |
| `run(branch, command, **exec_kw)` | Exec a list-of-strings command in one branch; records metering; output capped while streaming (`max_output_bytes`). Raises `BranchExpired` past TTL. |
| `run_all(branches, commands, *, parallel=False, max_workers=None)` | One command per branch, results in branch order. Lengths must match (`strict`). `parallel=True` fans out on threads. |
| `set_egress(branch, egress, *, allow=None)` | Change a live branch's egress preset. |
| `snapshot(branch, root="/workspace", *, max_files=1000, max_dirs=1000, max_depth=32, max_total_bytes=256MiB, max_hash_bytes=64MiB)` | Bounded recursive `FileFingerprint` map: files stream-hashed, directories/modes/symlinks fingerprinted (symlinks never followed), special files recorded never read, paths normalised so entries cannot escape the root. Oversize files are size-only (`truncated=True`) and diff as `unknown`, never `identical`. The tree is re-listed and compared after hashing, so a swap during the snapshot refuses (TOCTOU guard). `wake=False` fingerprints a hibernated branch without resuming it. (`max_file_bytes` is accepted for compatibility and ignored.) |
| `diff(left, right, root=..., **snapshot_kw)` | `FsDiff` with `added` / `removed` / `changed` / `unknown` / `unchanged`, `identical`, `summary()`, `to_dict()`. |
| `keep_winner(winner)` | Discard all other branches, clear winner TTL. All discards attempted even if one fails; failures raise together and those branches stay registered for retry. |
| `review(left, right, root='/workspace')` | Diff `right` against reference `left` and bind both filesystems' exact fingerprints (path/type/size/sha256) into a `Review` digest a human can approve. Refuses if any entry is unhashed (truncated/special): a size-only digest cannot gate a keep — raise `max_hash_bytes` instead. |
| `keep_approved(winner, review, approved_by=...)` | Human gate over `keep_winner`: winner must be the reviewed branch, unchanged since review (digest recomputed — same-path content swaps invalidate approval), approver must be named. The winner is hibernated before re-verification and stays hibernated through the keep, so its agent cannot mutate between check and discard (TOCTOU guard). |
| `discard(branch, *, force=False)` | Stop + remove machine, boot disk, and the branch's own per-branch network. Idempotent: re-discard returns `False`. Unverified branches need `force=True`. |
| `discard_sandbox(machine)` | Remove a sandbox machine and its per-sandbox network (when this box created one). |
| `rollback(point, *, name="rollback", egress, allow, ttl, replace=None)` | Fresh branch from the point. With `replace`, the old branch is discarded only after the new one runs — a failed rollback leaves the old branch untouched — and the fresh branch keeps the replaced branch's name (when `name` matches), TTL, lineage and metering. |
| `reap_expired(now=None)` | Discard every TTL-expired branch; returns reaped names. |
| `get(name)` | Branch by name; `KeyError` lists known branches. |
| `meter()` / `meter_summary()` | Per-branch local metering: execs, input/output bytes, wall seconds, egress, TTL left, last exit code. **Local bookkeeping, not cluster billing.** |
| `events(since=0, limit=200)` | Bounded event journal (branch registered/discarded/hibernated/woken, egress changed, exec finished). Scalar detail only; commands and exec IO are never journalled. |
| `attestation(branch)` / `verify_attestation(bundle)` | Hash-chained timeline bundle; the v2 digest also binds identity fields (branch/machine/point/parent/egress/verified/marker/network/state/execs), so re-labelling a bundle fails verification. Pre-v2 bundles fail closed — re-export. |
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
bearer token (>=16 chars, header only) and warns loudly: the server
speaks plain HTTP, so the token crosses the wire in clear text —
front it with TLS or an SSH tunnel. Connections are capped
(`max_connections=64`, excess get 503; SSE clients capped
separately). Host/Origin checks refuse DNS-rebinding reads;
mutations return 405.

## Async: `AsyncBranchbox`

Same surface with `await`. Differences worth knowing:

- `fork` creates branch machines concurrently (`asyncio.gather`);
  partial failure discards the branches that did come up.
- `run_all(..., return_exceptions=True)` yields a failed branch's
  exception in place instead of cancelling its peers.
- `diff`/`review` snapshot both branches concurrently.
- `rewind` mirrors the sync method (public method sets are
  test-pinned identical); `allow=` next to a non-allowlist preset
  is refused in both, never silently ignored.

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

The raw `virtax` SDK is fail-closed the same way: a net device with no
egress stated is sent as `egress=False` (never the wire's
everything-out omission), raw allow rule lists are validated as CIDRs,
canonicalised, and closed with appended deny catch-alls for both
families, and ingress publishing requires explicit CIDR blocks:
`port/gateway/host.allow(..., from_=[...])`, and likewise
`allocate`/`create`/`point` with a target (`to=...`) — absent/empty
`from_` means everyone on the wire and is refused; everyone is
stated as `["0.0.0.0/0", "::/0"]`. Reserving a port/gateway/host
without a target may still omit `from_` (nothing is reachable).
Leader following likewise never redirects to an unknown address:
plaintext endpoints follow `Cluster.Nodes` only to an address the
configured endpoint already resolved to, and `https://` endpoints
never follow (the Bearer token only goes to the configured TLS name).

## One policy, two targets: `EgressPolicy`

`EgressPolicy.from_entries([("203.0.113.0/24", 443),
("198.51.100.0/24", 53, "udp")])` canonicalises an IPv4 allowlist
(overlapping/adjacent CIDRs merged per port+protocol; `.digest` is a
sha256 over the canonical form, so two spellings of one allow set
digest identically; empty entries = egress off). `.to_virtax_rules()`
compiles through `normalize_egress` (closed rule list, or `False`
when off), `.to_ebpf_source()` through `compile_ebpf_egress`
(default-deny classifier), `.allows(ip, port, protocol)` is the pure
decision function, and `.explain()` renders reviewer lines.
`.equivalence()` / `policy_equivalence(policy, virtax_value,
ebpf_source)` read both compiled artefacts back and prove they
enforce exactly the canonical allow set — a tampered eBPF port,
unclosed virtax rules, an extra narrowing deny, or a protocol-less
allow (tcp+udp, not tcp) fails the proof; malformed artefacts answer
False, never raise. IPv6 entries are refused, not dropped: the eBPF
target is IPv4-only, and a silently dropped rule would make the two
targets enforce different policies. Judge-runnable proof:
`python3 examples/policy_proof.py`.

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
